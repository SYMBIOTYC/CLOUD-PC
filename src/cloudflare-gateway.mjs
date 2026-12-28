import { createHash } from "node:crypto";
import { requireCloudflareAccess } from "./cloudflare-access.mjs";
import { SessionRouter } from "./session-router.mjs";
import { CheckpointQuotaObject } from "./checkpoint-quota.mjs";

const SESSION_PATH = /^\/v1\/sessions\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})(\/.*)?$/;
const CHECKPOINT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_CHUNK_BYTES = 7 * 1024 * 1024;
const MAX_CHUNKS = 64;
const MAX_SESSION_BYTES = 448 * 1024 * 1024;

function json(status, body) {
  return Response.json(body, { status, headers: { "cache-control": "no-store" } });
}

function decodeKey(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(value)) {
    throw new Error("CHECKPOINT_KEY_NOT_CONFIGURED");
  }
  const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  if (bytes.byteLength !== 32) throw new Error("CHECKPOINT_KEY_NOT_CONFIGURED");
  return bytes;
}

async function checkpointCrypto(env, keyId = env.CHECKPOINT_ENCRYPTION_ACTIVE_KEY_ID) {
  let keyring;
  try { keyring = JSON.parse(env.CHECKPOINT_ENCRYPTION_KEYS || ""); }
  catch { throw new Error("CHECKPOINT_KEY_NOT_CONFIGURED"); }
  if (!keyring || typeof keyring !== "object" || Array.isArray(keyring) ||
      typeof keyId !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) {
    throw new Error("CHECKPOINT_KEY_NOT_CONFIGURED");
  }
  const raw = decodeKey(keyring[keyId]);
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  return { key, keyId };
}

function quotaStub(env) {
  if (!env.CHECKPOINT_QUOTA) throw new Error("CHECKPOINT_QUOTA_UNAVAILABLE");
  return env.CHECKPOINT_QUOTA.get(env.CHECKPOINT_QUOTA.idFromName("global"));
}

function safeId(value) {
  return typeof value === "string" && CHECKPOINT_ID.test(value);
}

function workerToken(request) {
  const value = request.headers.get("x-worker-authorization") || "";
  return /^Bearer [A-Za-z0-9_.-]{1,8192}$/.test(value) ? value : null;
}

async function groupCall(env, action, body, token = null) {
  if (!env?.GROUP || typeof env.GROUP.fetch !== "function" ||
      typeof env.GROUP_INTERNAL_TOKEN !== "string" || env.GROUP_INTERNAL_TOKEN.length < 32) {
    throw new Error("GROUP_LEASE_AUTHORITY_UNAVAILABLE");
  }
  const headers = {
    "content-type": "application/json",
    "x-cloud-pc-internal-token": env.GROUP_INTERNAL_TOKEN
  };
  if (token) headers["x-worker-authorization"] = token;
  const response = await env.GROUP.fetch(`https://group.internal/internal/cloud-pc/leases/${action}`, {
    method: "POST", headers, body: JSON.stringify(body)
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "GROUP_LEASE_REQUEST_FAILED");
  if (action === "validate" && result.valid !== true) throw new Error("SESSION_LEASE_STALE");
  return result;
}

async function readBodyLimited(request, maxBytes) {
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("CHECKPOINT_CHUNK_TOO_LARGE");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.byteLength; }
  return output;
}

async function requireLease(env, request, sessionId, { requireWorker = true } = {}) {
  const workerId = request.headers.get("x-cloud-pc-worker-id") || "";
  const epochText = request.headers.get("x-cloud-pc-lease-epoch") || "";
  const leaseEpoch = /^\d{1,16}$/.test(epochText) ? Number(epochText) : NaN;
  const token = requireWorker ? workerToken(request) : null;
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(workerId) ||
      !Number.isSafeInteger(leaseEpoch) || leaseEpoch < 1 ||
      requireWorker && !token) {
    throw new Error("SESSION_LEASE_IDENTITY_REQUIRED");
  }
  const result = await groupCall(env, "validate", {
    session_id: sessionId, worker_id: workerId, lease_epoch: leaseEpoch
  }, token);
  if (result.valid !== true || !result.lease) throw new Error("SESSION_LEASE_STALE");
  return { workerId, leaseEpoch, lease: result.lease };
}

function accessError(error) {
  const code = error?.message || "ACCESS_DENIED";
  return json(code === "ACCESS_TRUST_NOT_CONFIGURED" || code === "ACCESS_JWKS_UNAVAILABLE" ? 503 : 401, { error: code });
}

async function handleLease(request, env, sessionId, action) {
  const token = workerToken(request);
  if (!token) return json(401, { error: "WORKER_CREDENTIAL_REQUIRED" });
  let body;
  try { body = await request.json(); }
  catch { return json(400, { error: "INVALID_JSON" }); }
  const input = { session_id: sessionId };
  if (action === "acquire") {
    input.request_id = body.request_id;
    input.lease_seconds = body.lease_seconds ?? 30;
  } else {
    input.lease_epoch = body.lease_epoch;
    if (action === "renew") input.lease_seconds = body.lease_seconds ?? 30;
  }
  try {
    const result = await groupCall(env, action, input, token);
    return json(200, result);
  } catch (error) {
    const code = error?.message || "SESSION_LEASE_FAILED";
    return json(code === "SESSION_LEASE_CONFLICT" || code === "SESSION_LEASE_STALE" ? 409 :
      code === "WORKER_CREDENTIAL_INVALID" || code === "WORKER_CREDENTIAL_REQUIRED" ? 401 : 503, { error: code });
  }
}

async function handleRoute(request, env, sessionId, stub) {
  if (request.method !== "PUT") return json(405, { error: "METHOD_NOT_ALLOWED" });
  let body;
  try { body = await request.json(); }
  catch { return json(400, { error: "INVALID_JSON" }); }
  const token = workerToken(request);
  if (!token) return json(401, { error: "WORKER_CREDENTIAL_REQUIRED" });
  if (body?.sessionId !== sessionId) return json(422, { error: "SESSION_ID_MISMATCH" });
  try {
    await groupCall(env, "validate", {
      session_id: sessionId,
      worker_id: body.workerId,
      lease_epoch: body.leaseEpoch
    }, token);
  } catch (error) {
    return json(409, { error: error?.message || "SESSION_LEASE_STALE" });
  }
  const internal = new Request("https://session.internal/_route", {
    method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify(body)
  });
  return stub.fetch(internal);
}

async function uploadChunk(request, env, sessionId, checkpointId, index, stub) {
  if (request.method !== "PUT") return json(405, { error: "METHOD_NOT_ALLOWED" });
  if (!safeId(checkpointId) || !Number.isSafeInteger(index) || index < 0 || index >= MAX_CHUNKS) {
    return json(422, { error: "CHECKPOINT_CHUNK_ID_INVALID" });
  }
  let lease;
  try { lease = await requireLease(env, request, sessionId); }
  catch (error) { return json(error.message === "SESSION_LEASE_STALE" ? 409 : 401, { error: error.message }); }

  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_CHUNK_BYTES) return json(413, { error: "CHECKPOINT_CHUNK_TOO_LARGE" });
  let plaintext;
  try { plaintext = await readBodyLimited(request, MAX_CHUNK_BYTES); }
  catch (error) { return json(413, { error: error.message }); }
  if (!plaintext.byteLength || plaintext.byteLength > MAX_CHUNK_BYTES) {
    return json(413, { error: "CHECKPOINT_CHUNK_SIZE_INVALID" });
  }
  const digest = createHash("sha256").update(plaintext).digest("hex");
  if (request.headers.get("x-chunk-sha256") !== digest) {
    return json(422, { error: "CHECKPOINT_CHUNK_DIGEST_MISMATCH" });
  }

  let cryptoInfo;
  try { cryptoInfo = await checkpointCrypto(env); }
  catch (error) { return json(503, { error: error.message }); }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(`${sessionId}:${checkpointId}:${index}`);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad }, cryptoInfo.key, plaintext
  ));

  let quota;
  try { quota = quotaStub(env); }
  catch (error) { return json(503, { error: error.message }); }
  const reservation = await quota.fetch(new Request("https://quota.internal/reserve", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ sessionId, checkpointId, index, bytes: ciphertext.byteLength })
  }));
  const reservationBody = await reservation.json();
  if (!reservation.ok) return json(reservation.status, reservationBody);

  const stored = await stub.fetch(new Request(
    `https://session.internal/_checkpoint/${checkpointId}/chunks/${index}?session=${encodeURIComponent(sessionId)}`,
    {
      method: "PUT",
      headers: {
        "x-chunk-sha256": digest,
        "x-chunk-iv": btoa(String.fromCharCode(...iv)),
        "x-chunk-key-id": cryptoInfo.keyId,
        "x-worker-id": lease.workerId,
        "x-lease-epoch": String(lease.leaseEpoch),
        "x-chunk-bytes": String(plaintext.byteLength)
      },
      body: ciphertext
    }
  ));
  if (!stored.ok && !reservationBody.replayed) {
    await quota.fetch(new Request("https://quota.internal/release", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ sessionId, checkpointId, index })
    })).catch(() => {});
  }
  return stored;
}

async function commitCheckpoint(request, env, sessionId, checkpointId, stub) {
  if (request.method !== "POST") return json(405, { error: "METHOD_NOT_ALLOWED" });
  if (!safeId(checkpointId)) return json(422, { error: "CHECKPOINT_ID_INVALID" });
  let body;
  try { body = await request.json(); }
  catch { return json(400, { error: "INVALID_JSON" }); }
  const token = workerToken(request);
  if (!token) return json(401, { error: "WORKER_CREDENTIAL_REQUIRED" });
  const workerId = request.headers.get("x-cloud-pc-worker-id") || "";
  const leaseEpoch = Number(request.headers.get("x-cloud-pc-lease-epoch"));
  if (body?.workerId !== workerId || body?.leaseEpoch !== leaseEpoch ||
      !Number.isSafeInteger(body?.chunkCount) || body.chunkCount < 1 || body.chunkCount > MAX_CHUNKS ||
      !/^[a-f0-9]{64}$/.test(body?.archiveSha256 || "")) {
    return json(422, { error: "CHECKPOINT_MANIFEST_INVALID" });
  }
  try { await requireLease(env, request, sessionId); }
  catch (error) { return json(error.message === "SESSION_LEASE_STALE" ? 409 : 401, { error: error.message }); }

  const manifest = {
    schemaVersion: 1, sessionId, checkpointId, workerId, leaseEpoch,
    archiveSha256: body.archiveSha256, chunkCount: body.chunkCount,
    chunkSize: MAX_CHUNK_BYTES, encryption: "AES-256-GCM",
    createdAt: new Date().toISOString()
  };
  const response = await stub.fetch(new Request(
    `https://session.internal/_checkpoint/commit?session=${encodeURIComponent(sessionId)}`,
    { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(manifest) }
  ));
  if (!response.ok) return response;
  const committed = await response.json();
  let quotaPrunePending = false;
  try {
    const quota = quotaStub(env);
    const pruned = await quota.fetch(new Request("https://quota.internal/prune", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ sessionId, keepCheckpointId: checkpointId })
    }));
    quotaPrunePending = !pruned.ok;
  } catch { quotaPrunePending = true; }
  return json(response.status, { ...committed, quotaPrunePending });
}

function buildBackendHeaders(request, route) {
  const headers = new Headers(request.headers);
  const websocket = request.headers.get("upgrade")?.toLowerCase() === "websocket";
  const blocked = [
    "cf-access-jwt-assertion", "cf-access-client-id", "cf-access-client-secret",
    "x-cloud-pc-internal-token", "x-worker-authorization",
    "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding"
  ];
  if (!websocket) blocked.push("connection", "upgrade");
  for (const name of blocked) headers.delete(name);
  headers.set("x-cloud-pc-session", route.sessionId);
  headers.set("x-cloud-pc-lease-epoch", String(route.leaseEpoch));
  headers.set("x-cloud-pc-generation", String(route.generation));
  return headers;
}

async function proxySession(request, env, sessionId, suffix, stub) {
  const stateResponse = await stub.fetch(new Request("https://session.internal/_route"));
  if (!stateResponse.ok) return json(503, { error: "SESSION_ROUTE_STATE_UNAVAILABLE" });
  const state = await stateResponse.json();
  const route = state.route;
  if (!route || route.sessionId !== sessionId) return json(503, { error: "SESSION_ROUTE_NOT_CONFIGURED" });
  let lease;
  try {
    const result = await groupCall(env, "validate", {
      session_id: sessionId, worker_id: route.workerId, lease_epoch: route.leaseEpoch
    });
    lease = result.lease;
  } catch (error) {
    const code = error?.message || "SESSION_LEASE_STALE";
    return json(code === "SESSION_LEASE_STALE" ? 409 : 503, { error: code });
  }
  if (!lease?.expires_at || Date.parse(lease.expires_at) <= Date.now()) {
    return json(409, { error: "SESSION_LEASE_EXPIRED" });
  }

  const target = new URL(route.backendUrl);
  const backendPath = suffix === "/proxy" ? "/" : suffix.slice("/proxy".length);
  target.pathname = backendPath.startsWith("/") ? backendPath : "/" + backendPath;
  target.search = new URL(request.url).search;
  const headers = buildBackendHeaders(request, route);
  const fetchImpl = env.FETCH_BACKEND || fetch;
  try {
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      const upstreamResponse = await fetchImpl(new Request(target, {
        method: "GET", headers, redirect: "manual"
      }));
      if (upstreamResponse.status !== 101 || !upstreamResponse.webSocket) return upstreamResponse;
      const upstream = upstreamResponse.webSocket;
      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];
      server.accept();
      upstream.accept();
      server.binaryType = "arraybuffer";
      upstream.binaryType = "arraybuffer";
      const relay = (from, to) => {
        from.addEventListener("message", event => {
          try { to.send(event.data); }
          catch { try { from.close(1011, "Peer unavailable"); } catch { } }
        });
        from.addEventListener("close", event => {
          const code = event.code === 1005 || event.code === 1006 ? 1000 : event.code;
          try { to.close(code, event.reason || ""); } catch { }
        });
        from.addEventListener("error", () => {
          try { to.close(1011, "Peer error"); } catch { }
        });
      };
      relay(server, upstream);
      relay(upstream, server);
      const responseHeaders = new Headers();
      const protocol = upstreamResponse.headers.get("sec-websocket-protocol");
      if (protocol) responseHeaders.set("sec-websocket-protocol", protocol);
      return new Response(null, { status: 101, headers: responseHeaders, webSocket: client });
    }
    const init = { method: request.method, headers, redirect: "manual" };
    if (request.method !== "GET" && request.method !== "HEAD") init.body = request.body;
    if (init.body) init.duplex = "half";
    return await fetchImpl(new Request(target, init));
  } catch {
    return json(502, { error: "SESSION_BACKEND_UNAVAILABLE" });
  }
}

async function checkpointManifest(request, env, sessionId, checkpointId, stub) {
  if (request.method !== "GET" || !safeId(checkpointId)) return json(405, { error: "METHOD_NOT_ALLOWED" });
  try { await requireLease(env, request, sessionId); }
  catch (error) { return json(error.message === "SESSION_LEASE_STALE" ? 409 : 401, { error: error.message }); }
  return stub.fetch(new Request(`https://session.internal/_checkpoint/${checkpointId}?session=${encodeURIComponent(sessionId)}`));
}

async function downloadChunk(request, env, sessionId, checkpointId, index, stub) {
  if (request.method !== "GET" || !safeId(checkpointId) || !Number.isSafeInteger(index) || index < 0 || index >= MAX_CHUNKS) {
    return json(405, { error: "METHOD_NOT_ALLOWED" });
  }
  try { await requireLease(env, request, sessionId); }
  catch (error) { return json(error.message === "SESSION_LEASE_STALE" ? 409 : 401, { error: error.message }); }

  const stored = await stub.fetch(new Request(
    `https://session.internal/_checkpoint/${checkpointId}/chunks/${index}?session=${encodeURIComponent(sessionId)}`
  ));
  if (!stored.ok) return stored;
  const sha256 = stored.headers.get("x-chunk-sha256") || "";
  const ivText = stored.headers.get("x-chunk-iv") || "";
  const keyId = stored.headers.get("x-chunk-key-id") || "";
  const byteCount = Number(stored.headers.get("x-chunk-bytes"));
  if (!/^[a-f0-9]{64}$/.test(sha256) || !/^[A-Za-z0-9+/]{16}$/.test(ivText) ||
      !/^[A-Za-z0-9._-]{1,64}$/.test(keyId) || !Number.isSafeInteger(byteCount) ||
      byteCount < 1 || byteCount > MAX_CHUNK_BYTES) {
    return json(409, { error: "CHECKPOINT_CHUNK_METADATA_INVALID" });
  }
  let cryptoInfo;
  try { cryptoInfo = await checkpointCrypto(env, keyId); }
  catch (error) { return json(503, { error: error.message }); }
  const ciphertext = await stored.arrayBuffer();
  const iv = Uint8Array.from(atob(ivText), c => c.charCodeAt(0));
  if (iv.byteLength !== 12 || ciphertext.byteLength !== byteCount + 16) {
    return json(409, { error: "CHECKPOINT_CHUNK_METADATA_INVALID" });
  }
  const aad = new TextEncoder().encode(`${sessionId}:${checkpointId}:${index}`);
  let plaintext;
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad }, cryptoInfo.key, ciphertext
    ));
  } catch {
    return json(409, { error: "CHECKPOINT_CHUNK_AUTHENTICATION_FAILED" });
  }
  const digest = createHash("sha256").update(plaintext).digest("hex");
  if (digest !== sha256) return json(409, { error: "CHECKPOINT_CHUNK_DIGEST_MISMATCH" });
  return new Response(plaintext, {
    status: 200,
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(plaintext.byteLength),
      "x-chunk-sha256": digest,
      "cache-control": "private, no-store"
    }
  });
}

export class SessionRouterObject extends SessionRouter {}
export { CheckpointQuotaObject };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return json(200, {
        status: "ok",
        service: "cloud-pc-session-gateway",
        checkpointStorage: Boolean(env.SESSION_ROUTER && env.CHECKPOINT_QUOTA),
        groupLeaseAuthority: Boolean(env.GROUP && env.GROUP_INTERNAL_TOKEN),
        accessConfigured: Boolean(env.ACCESS_TEAM_DOMAIN && env.ACCESS_AUD),
        routeConfigured: Boolean(env.SESSION_ROUTER)
      });
    }

    const match = url.pathname.match(SESSION_PATH);
    if (!match) return json(404, { error: "NOT_FOUND" });
    const sessionId = match[1];
    try { await requireCloudflareAccess(request, env, { fetchImpl: env.FETCH_ACCESS || fetch }); }
    catch (error) { return accessError(error); }

    const suffix = match[2] || "/";
    const stub = env.SESSION_ROUTER.get(env.SESSION_ROUTER.idFromName(sessionId));

    const leaseMatch = suffix.match(/^\/lease\/(acquire|renew|release)$/);
    if (leaseMatch) return handleLease(request, env, sessionId, leaseMatch[1]);

    if (suffix === "/route") return handleRoute(request, env, sessionId, stub);
    if (suffix === "/status" && request.method === "GET") {
      return stub.fetch(new Request("https://session.internal/_route"));
    }

    const uploadMatch = suffix.match(/^\/checkpoints\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/chunks\/(\d{1,3})$/);
    if (uploadMatch && request.method === "PUT") {
      return uploadChunk(request, env, sessionId, uploadMatch[1], Number(uploadMatch[2]), stub);
    }
    const commitMatch = suffix.match(/^\/checkpoints\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/commit$/);
    if (commitMatch && request.method === "POST") {
      return commitCheckpoint(request, env, sessionId, commitMatch[1], stub);
    }
    const manifestMatch = suffix.match(/^\/checkpoints\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/manifest$/);
    if (manifestMatch && request.method === "GET") {
      return checkpointManifest(request, env, sessionId, manifestMatch[1], stub);
    }
    const downloadMatch = suffix.match(/^\/checkpoints\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/chunks\/(\d{1,3})$/);
    if (downloadMatch && request.method === "GET") {
      return downloadChunk(request, env, sessionId, downloadMatch[1], Number(downloadMatch[2]), stub);
    }

    if (suffix === "/proxy" || suffix.startsWith("/proxy/")) {
      return proxySession(request, env, sessionId, suffix, stub);
    }
    return json(404, { error: "NOT_FOUND" });
  }
};

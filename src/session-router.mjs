const SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const WORKER_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MAX_CHUNK_BYTES = 7 * 1024 * 1024;
const MAX_CHUNKS = 64;
const MAX_SESSION_BYTES = 448 * 1024 * 1024;

function chunkKey(checkpointId, index) { return `snapshot:${checkpointId}:chunk:${String(index).padStart(3, "0")}`; }
function chunkMetaKey(checkpointId, index) { return `snapshot-meta:${checkpointId}:chunk:${String(index).padStart(3, "0")}`; }

function json(status, body) {
  return Response.json(body, { status, headers: { "cache-control": "no-store" } });
}

function allowedBackend(value, env) {
  let url;
  try { url = new URL(value); } catch { throw new Error("BACKEND_URL_INVALID"); }
  if (url.protocol !== "https:" || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) throw new Error("BACKEND_URL_INVALID");
  const suffixes = String(env.BACKEND_HOST_SUFFIXES || "").split(",").map(x => x.trim().toLowerCase()).filter(Boolean);
  const host = url.hostname.toLowerCase();
  if (!suffixes.length || !suffixes.some(suffix => host === suffix || host.endsWith("." + suffix))) {
    throw new Error("BACKEND_HOST_NOT_ALLOWED");
  }
  return url.origin;
}

async function validateLease(env, route) {
  if (!env?.GROUP || typeof env.GROUP.fetch !== "function" ||
      typeof env.GROUP_INTERNAL_TOKEN !== "string" || env.GROUP_INTERNAL_TOKEN.length < 32) {
    throw new Error("GROUP_LEASE_AUTHORITY_UNAVAILABLE");
  }
  const response = await env.GROUP.fetch("https://group.internal/internal/cloud-pc/leases/validate", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-cloud-pc-internal-token": env.GROUP_INTERNAL_TOKEN
    },
    body: JSON.stringify({
      session_id: route.sessionId,
      worker_id: route.workerId,
      lease_epoch: route.leaseEpoch
    })
  });
  if (!response.ok) throw new Error("GROUP_LEASE_VALIDATION_FAILED");
  const result = await response.json();
  if (result.valid !== true) throw new Error("SESSION_LEASE_STALE");
  return result.lease;
}

function proxyHeaders(request, route) {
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

export class SessionRouter {
  constructor(state, env) {
    this.state = state;
    this.env = env;
  }

  async storeCheckpointChunk(request, checkpointId, index, url) {
    const sessionId = url.searchParams.get("session") || "";
    if (!SESSION_ID.test(sessionId) || !SESSION_ID.test(checkpointId) ||
        !Number.isSafeInteger(index) || index < 0 || index >= MAX_CHUNKS) {
      return json(422, { error: "CHECKPOINT_CHUNK_ID_INVALID" });
    }
    const sha256 = request.headers.get("x-chunk-sha256") || "";
    const iv = request.headers.get("x-chunk-iv") || "";
    const keyId = request.headers.get("x-chunk-key-id") || "";
    const workerId = request.headers.get("x-worker-id") || "";
    const leaseEpoch = Number(request.headers.get("x-lease-epoch"));
    const bytes = Number(request.headers.get("x-chunk-bytes"));
    if (!/^[a-f0-9]{64}$/.test(sha256) || !/^[A-Za-z0-9+/]{16}$/.test(iv) ||
        !/^[A-Za-z0-9._-]{1,64}$/.test(keyId) || !WORKER_ID.test(workerId) ||
        !Number.isSafeInteger(leaseEpoch) || leaseEpoch < 1 ||
        !Number.isSafeInteger(bytes) || bytes < 1 || bytes > MAX_CHUNK_BYTES) {
      return json(422, { error: "CHECKPOINT_CHUNK_METADATA_INVALID" });
    }
    let ciphertext;
    try { ciphertext = new Uint8Array(await request.arrayBuffer()); }
    catch { return json(400, { error: "CHECKPOINT_CHUNK_BODY_INVALID" }); }
    if (ciphertext.byteLength !== bytes + 16 || ciphertext.byteLength > MAX_CHUNK_BYTES + 16) {
      return json(413, { error: "CHECKPOINT_CHUNK_SIZE_INVALID" });
    }
    const metadata = { sessionId, checkpointId, index, workerId, leaseEpoch, sha256, iv, keyId, bytes };
    const key = chunkKey(checkpointId, index);
    const metadataKey = chunkMetaKey(checkpointId, index);
    const result = await this.state.storage.transaction(async txn => {
      if (await txn.get("checkpoint:" + checkpointId)) return "committed";
      const existing = await txn.get(metadataKey);
      if (existing) {
        const existingData = await txn.get(key);
        if (!existingData) {
          metadata.createdAt = Date.now();
          await txn.put(key, ciphertext);
          await txn.put(metadataKey, metadata);
          return "stored";
        }
        return existing.sessionId === sessionId && existing.sha256 === sha256 &&
          existing.workerId === workerId && existing.leaseEpoch === leaseEpoch && existing.bytes === bytes
          ? "replayed" : "conflict";
      }
      metadata.createdAt = Date.now();
      const latest = await txn.get("latest-checkpoint");
      const all = await txn.list({ prefix: "snapshot-meta:" });
      let storedBytes = 0;
      for (const [storedMetaKey, oldMeta] of all) {
        if (Date.now() - Number(oldMeta.createdAt || 0) > 24 * 60 * 60 * 1000 &&
            oldMeta.checkpointId !== latest?.checkpointId) {
          await txn.delete(storedMetaKey);
          await txn.delete(chunkKey(oldMeta.checkpointId, oldMeta.index));
          continue;
        }
        storedBytes += Number(oldMeta.bytes || 0) + 16;
      }
      if (storedBytes + ciphertext.byteLength > MAX_SESSION_BYTES * 2) return "storage-quota";
      await txn.put(key, ciphertext);
      await txn.put(metadataKey, metadata);
      return "stored";
    });
    if (result === "committed") return json(409, { error: "CHECKPOINT_ALREADY_COMMITTED" });
    if (result === "conflict") return json(409, { error: "CHECKPOINT_CHUNK_CONFLICT" });
    if (result === "storage-quota") return json(507, { error: "CHECKPOINT_SESSION_STORAGE_LIMIT" });
    return json(result === "stored" ? 201 : 200, { stored: true, replayed: result === "replayed", index, sha256 });
  }

  async readCheckpointChunk(checkpointId, index, url) {
    const sessionId = url.searchParams.get("session") || "";
    if (!SESSION_ID.test(sessionId) || !SESSION_ID.test(checkpointId) ||
        !Number.isSafeInteger(index) || index < 0 || index >= MAX_CHUNKS) {
      return json(422, { error: "CHECKPOINT_CHUNK_ID_INVALID" });
    }
    const metadata = await this.state.storage.get(chunkMetaKey(checkpointId, index));
    if (!metadata || metadata.sessionId !== sessionId) return json(404, { error: "CHECKPOINT_CHUNK_NOT_FOUND" });
    const ciphertext = await this.state.storage.get(chunkKey(checkpointId, index));
    if (!ciphertext) return json(404, { error: "CHECKPOINT_CHUNK_NOT_FOUND" });
    return new Response(ciphertext, {
      status: 200,
      headers: {
        "content-type": "application/octet-stream",
        "x-chunk-sha256": metadata.sha256,
        "x-chunk-iv": metadata.iv,
        "x-chunk-key-id": metadata.keyId,
        "x-chunk-bytes": String(metadata.bytes),
        "cache-control": "private, no-store"
      }
    });
  }

  async fetch(request) {
    const url = new URL(request.url);
    const checkpointChunkMatch = url.pathname.match(/^\/_checkpoint\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/chunks\/(\d{1,3})$/);
    if (checkpointChunkMatch && request.method === "PUT") {
      return this.storeCheckpointChunk(request, checkpointChunkMatch[1], Number(checkpointChunkMatch[2]), url);
    }
    if (checkpointChunkMatch && request.method === "GET") {
      return this.readCheckpointChunk(checkpointChunkMatch[1], Number(checkpointChunkMatch[2]), url);
    }
    if (url.pathname === "/_checkpoint/commit" && request.method === "POST") {
      let manifest;
      try { manifest = await request.json(); }
      catch { return json(400, { error: "INVALID_JSON" }); }
      if (!manifest || manifest.schemaVersion !== 1 ||
          !SESSION_ID.test(manifest.sessionId || "") ||
          !SESSION_ID.test(manifest.checkpointId || "") ||
          !WORKER_ID.test(manifest.workerId || "") ||
          !Number.isSafeInteger(manifest.leaseEpoch) || manifest.leaseEpoch < 1 ||
          !Number.isSafeInteger(manifest.chunkCount) || manifest.chunkCount < 1 || manifest.chunkCount > MAX_CHUNKS ||
          !/^[a-f0-9]{64}$/.test(manifest.archiveSha256 || "") ||
          manifest.encryption !== "AES-256-GCM" || manifest.chunkSize !== MAX_CHUNK_BYTES) {
        return json(422, { error: "CHECKPOINT_MANIFEST_INVALID" });
      }
      if (url.searchParams.get("session") !== manifest.sessionId) {
        return json(422, { error: "CHECKPOINT_SESSION_MISMATCH" });
      }
      const result = await this.state.storage.transaction(async txn => {
        const manifestKey = "checkpoint:" + manifest.checkpointId;
        const existing = await txn.get(manifestKey);
        if (existing) {
          return existing.sessionId === manifest.sessionId &&
            existing.archiveSha256 === manifest.archiveSha256 &&
            existing.chunkCount === manifest.chunkCount ? "replayed" : "conflict";
        }

        let totalBytes = 0;
        for (let index = 0; index < manifest.chunkCount; index += 1) {
          const metadata = await txn.get(chunkMetaKey(manifest.checkpointId, index));
          if (!metadata || metadata.sessionId !== manifest.sessionId ||
              metadata.checkpointId !== manifest.checkpointId ||
              metadata.index !== index || metadata.workerId !== manifest.workerId ||
              metadata.leaseEpoch !== manifest.leaseEpoch ||
              !/^[a-f0-9]{64}$/.test(metadata.sha256 || "") ||
              !/^[A-Za-z0-9._-]{1,64}$/.test(metadata.keyId || "") ||
              metadata.bytes < 1 || metadata.bytes > MAX_CHUNK_BYTES) return "chunks-invalid";
          if (index < manifest.chunkCount - 1 && metadata.bytes !== MAX_CHUNK_BYTES) return "chunk-size-invalid";
          totalBytes += metadata.bytes;
          if (totalBytes > MAX_SESSION_BYTES) return "session-quota";
        }

        const previous = await txn.get("latest-checkpoint");
        if (previous?.sessionId === manifest.sessionId && previous.checkpointId !== manifest.checkpointId) {
          for (let index = 0; index < previous.chunkCount; index += 1) {
            await txn.delete(chunkKey(previous.checkpointId, index));
            await txn.delete(chunkMetaKey(previous.checkpointId, index));
          }
          await txn.delete("checkpoint:" + previous.checkpointId);
        }
        const committed = { ...manifest, totalBytes, committedAt: new Date().toISOString() };
        await txn.put(manifestKey, committed);
        await txn.put("latest-checkpoint", {
          sessionId: manifest.sessionId,
          checkpointId: manifest.checkpointId,
          chunkCount: manifest.chunkCount,
          totalBytes
        });
        return "created";
      });
      if (result === "conflict") return json(409, { error: "CHECKPOINT_ID_CONFLICT" });
      if (result === "chunks-invalid") return json(409, { error: "CHECKPOINT_CHUNK_MISSING_OR_STALE" });
      if (result === "chunk-size-invalid") return json(422, { error: "CHECKPOINT_CHUNK_SIZE_INVALID" });
      if (result === "session-quota") return json(507, { error: "CHECKPOINT_SESSION_QUOTA_EXCEEDED" });
      const stored = await this.state.storage.get("checkpoint:" + manifest.checkpointId);
      return json(result === "created" ? 201 : 200, {
        committed: true, replayed: result === "replayed", manifest: stored
      });
    }
    const checkpointMatch = url.pathname.match(/^\/_checkpoint\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})$/);
    if (request.method === "GET" && checkpointMatch) {
      const manifest = await this.state.storage.get("checkpoint:" + checkpointMatch[1]);
      return manifest ? json(200, manifest) : json(404, { error: "CHECKPOINT_NOT_FOUND" });
    }
    if (url.pathname === "/_route" && request.method === "PUT") return this.updateRoute(request);
    if (url.pathname === "/_route" && request.method === "GET") {
      const route = await this.state.storage.get("route");
      return json(200, { active: Boolean(route), generation: route?.generation ?? 0, route: route || null });
    }

    const route = await this.state.storage.get("route");
    if (!route) return json(503, { error: "SESSION_ROUTE_NOT_CONFIGURED" });
    let authoritativeLease;
    try { authoritativeLease = await validateLease(this.env, route); }
    catch (error) {
      const code = error?.message || "GROUP_LEASE_VALIDATION_FAILED";
      return json(code === "SESSION_LEASE_STALE" ? 409 : 503, { error: code });
    }
    if (!authoritativeLease?.expires_at || Date.parse(authoritativeLease.expires_at) <= Date.now()) {
      return json(409, { error: "SESSION_LEASE_EXPIRED" });
    }

    const suffix = url.pathname.startsWith("/proxy/") ? url.pathname.slice("/proxy".length) :
      url.pathname === "/proxy" ? "/" : null;
    if (suffix === null) return json(404, { error: "NOT_FOUND" });
    const target = new URL(route.backendUrl);
    target.pathname = suffix.startsWith("/") ? suffix : "/" + suffix;
    target.search = url.search;
    const headers = proxyHeaders(request, route);
    const fetchImpl = this.env.FETCH || fetch;
    try {
      if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
        const upstreamResponse = await fetchImpl(new Request(target, {
          method: "GET", headers, redirect: "manual"
        }));
        if (upstreamResponse.status !== 101 || !upstreamResponse.webSocket) {
          return upstreamResponse;
        }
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

  async updateRoute(request) {
    let body;
    try { body = await request.json(); }
    catch { return json(400, { error: "INVALID_JSON" }); }
    const allowed = new Set(["sessionId", "workerId", "leaseEpoch", "backendUrl", "expectedGeneration"]);
    if (!body || typeof body !== "object" || Array.isArray(body) ||
        Object.keys(body).some(key => !allowed.has(key)) ||
        !SESSION_ID.test(body.sessionId || "") || !WORKER_ID.test(body.workerId || "") ||
        !Number.isSafeInteger(body.leaseEpoch) || body.leaseEpoch < 1 ||
        !Number.isSafeInteger(body.expectedGeneration) || body.expectedGeneration < 0) {
      return json(422, { error: "SESSION_ROUTE_INVALID" });
    }
    let backendUrl;
    try { backendUrl = allowedBackend(body.backendUrl, this.env); }
    catch (error) { return json(422, { error: error.message }); }

    const current = await this.state.storage.get("route");
    const generation = current?.generation ?? 0;
    if (generation !== body.expectedGeneration) {
      return json(409, { error: "SESSION_ROUTE_GENERATION_CONFLICT", generation });
    }
    const candidate = {
      sessionId: body.sessionId,
      workerId: body.workerId,
      leaseEpoch: body.leaseEpoch,
      backendUrl,
      generation: generation + 1
    };
    let authoritativeLease;
    try { authoritativeLease = await validateLease(this.env, candidate); }
    catch (error) {
      const code = error?.message || "GROUP_LEASE_VALIDATION_FAILED";
      return json(code === "SESSION_LEASE_STALE" ? 409 : 503, { error: code });
    }
    if (!authoritativeLease?.expires_at || Date.parse(authoritativeLease.expires_at) <= Date.now()) {
      return json(409, { error: "SESSION_LEASE_EXPIRED" });
    }
    candidate.leaseExpiresAt = authoritativeLease.expires_at;

    const committed = await this.state.storage.transaction(async txn => {
      const latest = await txn.get("route");
      if ((latest?.generation ?? 0) !== generation) return false;
      await txn.put("route", candidate);
      return true;
    });
    if (!committed) {
      const latest = await this.state.storage.get("route");
      return json(409, { error: "SESSION_ROUTE_GENERATION_CONFLICT", generation: latest?.generation ?? 0 });
    }
    return json(200, { active: true, generation: candidate.generation, workerId: candidate.workerId, leaseEpoch: candidate.leaseEpoch });
  }
}

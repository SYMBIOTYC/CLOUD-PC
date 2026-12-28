import test from "node:test";
import assert from "node:assert/strict";
import gateway from "../src/cloudflare-gateway.mjs";
import { createHash, webcrypto } from "node:crypto";

function b64(value) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  return btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

let accessFixture;
async function makeAccess() {
  if (!accessFixture) {
  const pair = await webcrypto.subtle.generateKey({
    name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256"
  }, true, ["sign", "verify"]);
  const jwk = await webcrypto.subtle.exportKey("jwk", pair.publicKey);
  jwk.kid = "gateway-test-key";
  jwk.use = "sig";
  accessFixture = { pair, jwk };
  }
  const { pair, jwk } = accessFixture;
  const now = Math.floor(Date.now() / 1000);
  const header = b64(JSON.stringify({ alg: "RS256", typ: "JWT", kid: jwk.kid }));
  const payload = b64(JSON.stringify({
    iss: "https://team.cloudflareaccess.com", aud: "gateway-app",
    exp: now + 300, nbf: now - 10, iat: now - 10
  }));
  const input = header + "." + payload;
  const signature = await webcrypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(input)
  );
  return {
    jwt: input + "." + b64(new Uint8Array(signature)),
    fetch: async () => Response.json({ keys: [jwk] })
  };
}

function makeR2() {
  const objects = new Map();
  return {
    objects,
    async put(key, body, options = {}) {
      if (options.onlyIf?.etagDoesNotMatch === "*" && objects.has(key)) return null;
      const bytes = Buffer.from(body);
      const object = { bytes, customMetadata: options.customMetadata || {} };
      objects.set(key, object);
      return { etag: "etag" };
    },
    async head(key) {
      const item = objects.get(key);
      return item ? { customMetadata: item.customMetadata } : null;
    },
    async get(key) {
      const item = objects.get(key);
      return item ? {
        customMetadata: item.customMetadata,
        arrayBuffer: async () => item.bytes.buffer.slice(item.bytes.byteOffset, item.bytes.byteOffset + item.bytes.byteLength)
      } : null;
    }
  };
}

function environment(access, r2, routerStub) {
  return {
    ACCESS_TEAM_DOMAIN: "https://team.cloudflareaccess.com",
    ACCESS_AUD: "gateway-app",
    FETCH_ACCESS: access.fetch,
    CHECKPOINT_ENCRYPTION_KEYS: JSON.stringify({ "key-1": Buffer.alloc(32, 9).toString("base64") }),
    CHECKPOINT_ENCRYPTION_ACTIVE_KEY_ID: "key-1",
    CHECKPOINTS: r2,
    GROUP_INTERNAL_TOKEN: "g".repeat(48),
    GROUP: {
      async fetch(_url, init) {
        assert.equal(init.headers["x-cloud-pc-internal-token"], "g".repeat(48));
        assert.equal(JSON.parse(init.body).session_id, "session-a");
        return Response.json({ valid: true, lease: {
          session_id: "session-a", worker_id: "worker-a", lease_epoch: 4,
          expires_at: new Date(Date.now() + 60_000).toISOString()
        }});
      }
    },
    SESSION_ROUTER: {
      idFromName: value => value,
      get: () => routerStub
    }
  };
}

function headers(access, digest) {
  return {
    "cf-access-jwt-assertion": access.jwt,
    "x-cloud-pc-worker-id": "worker-a",
    "x-cloud-pc-lease-epoch": "4",
    "x-worker-authorization": "Bearer " + "w".repeat(64),
    ...(digest ? { "x-chunk-sha256": digest } : {})
  };
}

test("Gateway encrypts uploaded checkpoint chunks in R2 and decrypts verified chunks on restore", async () => {
  const access = await makeAccess();
  const r2 = makeR2();
  const stub = { async fetch() { return Response.json({}); } };
  const env = environment(access, r2, stub);
  const plaintext = Buffer.from("Windows workspace snapshot chunk");
  const digest = createHash("sha256").update(plaintext).digest("hex");
  const upload = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/checkpoints/checkpoint-a/chunks/0",
    { method: "PUT", headers: headers(access, digest), body: plaintext }
  ), env);
  assert.equal(upload.status, 201);
  const stored = [...r2.objects.values()][0];
  assert.notDeepEqual(stored.bytes, plaintext);
  assert.equal(stored.customMetadata.sha256, digest);
  assert.equal(stored.customMetadata.keyId, "key-1");

  const download = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/checkpoints/checkpoint-a/chunks/0",
    { method: "GET", headers: headers(access) }
  ), env);
  assert.equal(download.status, 200);
  assert.deepEqual(Buffer.from(await download.arrayBuffer()), plaintext);
  assert.equal(download.headers.get("x-chunk-sha256"), digest);
});

test("Gateway refuses checkpoint uploads without an Access assertion", async () => {
  const access = await makeAccess();
  const env = environment(access, makeR2(), { async fetch() { return Response.json({}); } });
  const response = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/checkpoints/checkpoint-a/chunks/0",
    { method: "PUT", headers: { "x-cloud-pc-worker-id": "worker-a", "x-cloud-pc-lease-epoch": "4" }, body: "x" }
  ), env);
  assert.equal(response.status, 401);
});

test("Gateway refuses checkpoint chunks with incorrect plaintext digest", async () => {
  const access = await makeAccess();
  const env = environment(access, makeR2(), { async fetch() { return Response.json({}); } });
  const response = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/checkpoints/checkpoint-a/chunks/0",
    { method: "PUT", headers: headers(access, "0".repeat(64)), body: "tampered" }
  ), env);
  assert.equal(response.status, 422);
  assert.equal((await response.json()).error, "CHECKPOINT_CHUNK_DIGEST_MISMATCH");
});

test("Gateway commit requires every encrypted chunk to belong to the current fenced lease", async () => {
  const access = await makeAccess();
  const r2 = makeR2();
  let manifest;
  const stub = {
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === "/_checkpoint/commit") {
        manifest = await request.json();
        return Response.json({ committed: true }, { status: 201 });
      }
      return Response.json({ error: "unexpected" }, { status: 404 });
    }
  };
  const env = environment(access, r2, stub);
  const data = Buffer.from("chunk");
  const digest = createHash("sha256").update(data).digest("hex");
  await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/checkpoints/checkpoint-b/chunks/0",
    { method: "PUT", headers: headers(access, digest), body: data }
  ), env);
  const commit = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/checkpoints/checkpoint-b/commit",
    {
      method: "POST", headers: { ...headers(access), "content-type": "application/json" },
      body: JSON.stringify({
        workerId: "worker-a", leaseEpoch: 4, chunkCount: 1, archiveSha256: "a".repeat(64)
      })
    }
  ), env);
  assert.equal(commit.status, 201);
  assert.equal(manifest.sessionId, "session-a");
  assert.equal(manifest.chunkCount, 1);
  assert.equal(manifest.encryption, "AES-256-GCM");
});

test("Gateway refuses proxy route promotion if GROUP rejects the Worker lease", async () => {
  const access = await makeAccess();
  const env = environment(access, makeR2(), { async fetch() { return Response.json({}); } });
  env.GROUP.fetch = async () => Response.json({ valid: false, error: "SESSION_LEASE_STALE" });
  const response = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/route",
    {
      method: "PUT", headers: { ...headers(access), "content-type": "application/json" },
      body: JSON.stringify({
        sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
        backendUrl: "https://runner.workers.dev", expectedGeneration: 0
      })
    }
  ), env);
  assert.equal(response.status, 409);
});

test("edge Gateway resolves the durable route, fences it through GROUP, and proxies HTTP", async () => {
  const access = await makeAccess();
  const r2 = makeR2();
  let forwarded;
  const route = {
    sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
    backendUrl: "https://runner.workers.dev", generation: 9,
    leaseExpiresAt: new Date(Date.now() + 60_000).toISOString()
  };
  const stub = {
    async fetch(request) {
      assert.equal(new URL(request.url).pathname, "/_route");
      return Response.json({ active: true, generation: 9, route });
    }
  };
  const env = environment(access, r2, stub);
  env.FETCH_BACKEND = async request => {
    forwarded = request;
    return new Response("desktop", { status: 200 });
  };
  const response = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/proxy/desktop?scale=2",
    { headers: { "cf-access-jwt-assertion": access.jwt, "x-test": "kept" } }
  ), env);
  assert.equal(await response.text(), "desktop");
  assert.equal(forwarded.url, "https://runner.workers.dev/desktop?scale=2");
  assert.equal(forwarded.headers.get("x-cloud-pc-session"), "session-a");
  assert.equal(forwarded.headers.get("x-cloud-pc-generation"), "9");
  assert.equal(forwarded.headers.get("cf-access-jwt-assertion"), null);
});

test("edge Gateway refuses to proxy when GROUP says the route lease is stale", async () => {
  const access = await makeAccess();
  const route = {
    sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
    backendUrl: "https://runner.workers.dev", generation: 9
  };
  const env = environment(access, makeR2(), {
    async fetch() { return Response.json({ active: true, generation: 9, route }); }
  });
  let backendCalled = false;
  env.FETCH_BACKEND = async () => { backendCalled = true; return new Response("should-not-run"); };
  env.GROUP.fetch = async () => Response.json({ valid: false, lease: null });
  const response = await gateway.fetch(new Request(
    "https://gateway.example/v1/sessions/session-a/proxy/",
    { headers: { "cf-access-jwt-assertion": access.jwt } }
  ), env);
  assert.equal(response.status, 409);
  assert.equal(backendCalled, false);
});

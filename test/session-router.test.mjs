import test from "node:test";
import assert from "node:assert/strict";
import { SessionRouter } from "../src/session-router.mjs";

function storage() {
  const values = new Map();
  return {
    values,
    async get(key) { return values.get(key) ?? null; },
    async put(key, value) { values.set(key, structuredClone(value)); },
    async list({ prefix = "" } = {}) { return new Map([...values.entries()].filter(([key]) => key.startsWith(prefix))); },
    async transaction(fn) {
      const draft = new Map(values);
      const txn = {
        get: async key => draft.get(key) ?? null,
        put: async (key, value) => draft.set(key, structuredClone(value)),
        delete: async key => draft.delete(key),
        list: async ({ prefix = "" } = {}) => new Map([...draft.entries()].filter(([key]) => key.startsWith(prefix)))
      };
      const result = await fn(txn);
      values.clear();
      for (const [key, value] of draft) values.set(key, value);
      return result;
    }
  };
}

async function addCheckpointChunk(router, checkpointId, index, sessionId = "session-a") {
  const bytes = Buffer.from("chunk");
  const ciphertext = Buffer.alloc(bytes.length + 16, 1);
  return router.fetch(new Request(
    `https://do.internal/_checkpoint/${checkpointId}/chunks/${index}?session=${sessionId}`,
    {
      method: "PUT",
      headers: {
        "x-chunk-sha256": "a".repeat(64),
        "x-chunk-iv": "AAAAAAAAAAAAAAAA",
        "x-chunk-key-id": "key-1",
        "x-worker-id": "worker-a",
        "x-lease-epoch": "4",
        "x-chunk-bytes": String(bytes.length)
      },
      body: ciphertext
    }
  ));
}

function env({ valid = true, fetchImpl } = {}) {
  return {
    BACKEND_HOST_SUFFIXES: "workers.dev",
    GROUP_INTERNAL_TOKEN: "x".repeat(48),
    GROUP: {
      async fetch(_url, init) {
        const body = JSON.parse(init.body);
        assert.equal(body.session_id, "session-a");
        assert.equal(body.worker_id, "worker-a");
        assert.equal(body.lease_epoch, 4);
        return Response.json(valid ? {
          valid: true,
          lease: { expires_at: new Date(Date.now() + 60_000).toISOString() }
        } : { valid: false, lease: null });
      }
    },
    FETCH: fetchImpl
  };
}

test("route promotion stores authoritative GROUP lease expiry and increments generation", async () => {
  const router = new SessionRouter({ storage: storage() }, env());
  const response = await router.fetch(new Request("https://do.internal/_route", {
    method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify({
      sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
      backendUrl: "https://runner.workers.dev", expectedGeneration: 0
    })
  }));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    active: true, generation: 1, workerId: "worker-a", leaseEpoch: 4
  });
  const status = await router.fetch(new Request("https://do.internal/_route"));
  const statusBody = await status.json();
  assert.equal(statusBody.active, true);
  assert.equal(statusBody.generation, 1);
  assert.equal(statusBody.route.workerId, "worker-a");
});

test("route promotion rejects stale GROUP lease and leaves route unchanged", async () => {
  const store = storage();
  const router = new SessionRouter({ storage: store }, env({ valid: false }));
  const response = await router.fetch(new Request("https://do.internal/_route", {
    method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify({
      sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
      backendUrl: "https://runner.workers.dev", expectedGeneration: 0
    })
  }));
  assert.equal(response.status, 409);
  assert.equal(await store.get("route"), null);
});

test("route promotion rejects unapproved backend origins", async () => {
  const router = new SessionRouter({ storage: storage() }, env());
  const response = await router.fetch(new Request("https://do.internal/_route", {
    method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify({
      sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
      backendUrl: "https://evil.example", expectedGeneration: 0
    })
  }));
  assert.equal(response.status, 422);
  assert.equal((await response.json()).error, "BACKEND_HOST_NOT_ALLOWED");
});

test("route promotion uses compare-and-swap generation", async () => {
  const store = storage();
  const router = new SessionRouter({ storage: store }, env());
  await store.put("route", {
    sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
    backendUrl: "https://runner.workers.dev", generation: 2,
    leaseExpiresAt: new Date(Date.now() + 60_000).toISOString()
  });
  const response = await router.fetch(new Request("https://do.internal/_route", {
    method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify({
      sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
      backendUrl: "https://runner.workers.dev", expectedGeneration: 1
    })
  }));
  assert.equal(response.status, 409);
  assert.equal((await store.get("route")).generation, 2);
});

test("proxy routes new requests to the current backend and forwards generation metadata", async () => {
  let forwarded;
  const router = new SessionRouter({ storage: storage() }, env({
    fetchImpl: async request => {
      forwarded = request;
      return new Response("ok");
    }
  }));
  await router.state.storage.put("route", {
    sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
    backendUrl: "https://runner.workers.dev", generation: 3,
    leaseExpiresAt: "2026-12-28T10:01:00.000Z"
  });
  const response = await router.fetch(new Request("https://do.internal/proxy/desktop?view=1", {
    headers: { "cf-access-jwt-assertion": "sensitive", "x-test": "pass" }
  }));
  assert.equal(await response.text(), "ok");
  assert.equal(forwarded.url, "https://runner.workers.dev/desktop?view=1");
  assert.equal(forwarded.headers.get("x-cloud-pc-generation"), "3");
  assert.equal(forwarded.headers.get("x-cloud-pc-lease-epoch"), "4");
  assert.equal(forwarded.headers.get("cf-access-jwt-assertion"), null);
});

test("proxy fails closed when GROUP no longer recognizes the lease", async () => {
  const store = storage();
  await store.put("route", {
    sessionId: "session-a", workerId: "worker-a", leaseEpoch: 4,
    backendUrl: "https://runner.workers.dev", generation: 1,
    leaseExpiresAt: "2026-12-28T10:01:00.000Z"
  });
  const router = new SessionRouter({ storage: store }, env({ valid: false }));
  const response = await router.fetch(new Request("https://do.internal/proxy/"));
  assert.equal(response.status, 409);
});

test("checkpoint manifest commits once and identical retries are idempotent", async () => {
  const router = new SessionRouter({ storage: storage() }, env());
  const manifest = {
    schemaVersion: 1, sessionId: "session-a", checkpointId: "checkpoint-a",
    workerId: "worker-a", leaseEpoch: 4, archiveSha256: "a".repeat(64),
    chunkCount: 1, chunkSize: 7 * 1024 * 1024, encryption: "AES-256-GCM"
  };
  await addCheckpointChunk(router, "checkpoint-a", 0);
  const first = await router.fetch(new Request("https://do.internal/_checkpoint/commit?session=session-a", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify(manifest)
  }));
  const second = await router.fetch(new Request("https://do.internal/_checkpoint/commit?session=session-a", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify(manifest)
  }));
  assert.equal(first.status, 201);
  assert.equal(second.status, 200);
  assert.equal((await second.json()).replayed, true);
});

test("checkpoint manifest rejects a conflicting checkpoint id", async () => {
  const router = new SessionRouter({ storage: storage() }, env());
  const base = {
    schemaVersion: 1, sessionId: "session-a", checkpointId: "checkpoint-a",
    workerId: "worker-a", leaseEpoch: 4, archiveSha256: "a".repeat(64),
    chunkCount: 1, chunkSize: 7 * 1024 * 1024, encryption: "AES-256-GCM"
  };
  await addCheckpointChunk(router, "checkpoint-a", 0);
  await router.fetch(new Request("https://do.internal/_checkpoint/commit?session=session-a", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(base)
  }));
  const conflict = await router.fetch(new Request("https://do.internal/_checkpoint/commit?session=session-a", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...base, archiveSha256: "b".repeat(64) })
  }));
  assert.equal(conflict.status, 409);
});

test("checkpoint manifest can be read after Durable Object hibernation", async () => {
  const store = storage();
  const router = new SessionRouter({ storage: store }, env());
  const manifest = {
    schemaVersion: 1, sessionId: "session-a", checkpointId: "checkpoint-a",
    workerId: "worker-a", leaseEpoch: 4, archiveSha256: "a".repeat(64),
    chunkCount: 1, chunkSize: 7 * 1024 * 1024, encryption: "AES-256-GCM"
  };
  await addCheckpointChunk(router, "checkpoint-a", 0);
  await router.fetch(new Request("https://do.internal/_checkpoint/commit?session=session-a", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(manifest)
  }));
  const restarted = new SessionRouter({ storage: store }, env());
  const response = await restarted.fetch(new Request("https://do.internal/_checkpoint/checkpoint-a?session=session-a"));
  const restored = await response.json();
  assert.equal(restored.archiveSha256, manifest.archiveSha256);
  assert.equal(restored.checkpointId, manifest.checkpointId);
  assert.equal(restored.totalBytes, 5);
  assert.ok(restored.committedAt);
});

test("checkpoint chunks persist encrypted bytes separately from small metadata", async () => {
  const store = storage();
  const router = new SessionRouter({ storage: store }, env());
  const uploaded = await addCheckpointChunk(router, "checkpoint-read", 0);
  assert.equal(uploaded.status, 201);
  const keys = [...store.values.keys()];
  assert.ok(keys.some(key => key.startsWith("snapshot:checkpoint-read:chunk:")));
  assert.ok(keys.some(key => key.startsWith("snapshot-meta:checkpoint-read:chunk:")));
  const response = await router.fetch(new Request(
    "https://do.internal/_checkpoint/checkpoint-read/chunks/0?session=session-a"
  ));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-chunk-key-id"), "key-1");
  assert.equal(response.headers.get("x-chunk-bytes"), "5");
  assert.equal((await response.arrayBuffer()).byteLength, 21);
});

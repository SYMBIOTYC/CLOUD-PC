import test from "node:test";
import assert from "node:assert/strict";
import { CheckpointQuotaObject } from "../src/checkpoint-quota.mjs";

function makeStorage() {
  const values = new Map();
  return {
    values,
    async get(key) { return values.get(key) ?? null; },
    async put(key, value) { values.set(key, structuredClone(value)); },
    async delete(key) { values.delete(key); },
    async list({ prefix = "" } = {}) {
      return new Map([...values.entries()].filter(([key]) => key.startsWith(prefix)));
    },
    async transaction(fn) {
      const draft = new Map([...values.entries()].map(([key, value]) => [key, structuredClone(value)]));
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

function request(path, body) {
  return new Request("https://quota.internal" + path, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body)
  });
}

test("quota reservations are atomic and idempotent", async () => {
  const state = { storage: makeStorage() };
  const quota = new CheckpointQuotaObject(state, { CHECKPOINT_GLOBAL_QUOTA_BYTES: "1000" });
  const body = { sessionId: "session-a", checkpointId: "checkpoint-a", index: 0, bytes: 600 };
  const first = await quota.fetch(request("/reserve", body));
  const replay = await quota.fetch(request("/reserve", body));
  assert.equal(first.status, 201);
  assert.equal(replay.status, 200);
  assert.equal((await replay.json()).replayed, true);
  assert.equal(await state.storage.get("usedBytes"), 600);
});

test("global quota rejects writes before they can exceed the configured free storage cap", async () => {
  const state = { storage: makeStorage() };
  const quota = new CheckpointQuotaObject(state, { CHECKPOINT_GLOBAL_QUOTA_BYTES: "1000" });
  await quota.fetch(request("/reserve", {
    sessionId: "session-a", checkpointId: "checkpoint-a", index: 0, bytes: 600
  }));
  const response = await quota.fetch(request("/reserve", {
    sessionId: "session-b", checkpointId: "checkpoint-b", index: 0, bytes: 500
  }));
  assert.equal(response.status, 507);
  assert.equal(await state.storage.get("usedBytes"), 600);
});

test("reservation conflicts cannot silently change an already stored chunk size", async () => {
  const quota = new CheckpointQuotaObject({ storage: makeStorage() }, {
    CHECKPOINT_GLOBAL_QUOTA_BYTES: "1000"
  });
  await quota.fetch(request("/reserve", {
    sessionId: "session-a", checkpointId: "checkpoint-a", index: 0, bytes: 600
  }));
  const response = await quota.fetch(request("/reserve", {
    sessionId: "session-a", checkpointId: "checkpoint-a", index: 0, bytes: 601
  }));
  assert.equal(response.status, 409);
});

test("release is idempotent and returns quota to the pool", async () => {
  const state = { storage: makeStorage() };
  const quota = new CheckpointQuotaObject(state, { CHECKPOINT_GLOBAL_QUOTA_BYTES: "1000" });
  const body = { sessionId: "session-a", checkpointId: "checkpoint-a", index: 0, bytes: 600 };
  await quota.fetch(request("/reserve", body));
  await quota.fetch(request("/release", body));
  await quota.fetch(request("/release", body));
  assert.equal(await state.storage.get("usedBytes"), 0);
});

test("committing a new snapshot prunes older reservations for the same session only", async () => {
  const state = { storage: makeStorage() };
  const quota = new CheckpointQuotaObject(state, { CHECKPOINT_GLOBAL_QUOTA_BYTES: "1000" });
  await quota.fetch(request("/reserve", {
    sessionId: "session-a", checkpointId: "old", index: 0, bytes: 300
  }));
  await quota.fetch(request("/reserve", {
    sessionId: "session-a", checkpointId: "new", index: 0, bytes: 400
  }));
  await quota.fetch(request("/reserve", {
    sessionId: "session-b", checkpointId: "other", index: 0, bytes: 200
  }));
  const response = await quota.fetch(request("/prune", {
    sessionId: "session-a", keepCheckpointId: "new"
  }));
  const result = await response.json();
  assert.equal(result.freedBytes, 300);
  assert.equal(result.usedBytes, 600);
  assert.equal(await state.storage.get("reservation:session-a:old:0"), null);
  assert.notEqual(await state.storage.get("reservation:session-a:new:0"), null);
  assert.notEqual(await state.storage.get("reservation:session-b:other:0"), null);
});

test("reservation identifiers and per-chunk bytes are bounded", async () => {
  const quota = new CheckpointQuotaObject({ storage: makeStorage() }, {});
  const response = await quota.fetch(request("/reserve", {
    sessionId: "../bad", checkpointId: "c", index: 0, bytes: 1
  }));
  assert.equal(response.status, 422);
});

import test from "node:test";
import assert from "node:assert/strict";
import { createCheckpoint, restoreCheckpoint } from "../src/checkpoint.mjs";

function memoryStore() {
  const values = new Map();
  return {
    values,
    async put(key, value) { values.set(key, Buffer.from(value)); },
    async get(key) { const value = values.get(key); return value && Buffer.from(value); },
    async putIfAbsent(key, value) {
      if (values.has(key)) return false;
      values.set(key, Buffer.from(value));
      return true;
    },
    async delete(key) { values.delete(key); }
  };
}
const key = Buffer.alloc(32, 7);
const base = {
  sessionId: "session-123",
  generation: 4,
  idempotencyKey: "checkpoint-0001",
  encryptionKey: key
};

test("checkpoint encrypts workspace files and restores byte-identical content", async () => {
  const storage = memoryStore();
  const files = [{ path: "workspace/project.txt", data: Buffer.from("hello") }];
  const manifest = await createCheckpoint({ ...base, files, storage });
  assert.equal(manifest.generation, 4);
  assert.equal((await storage.get(manifest.files[0].objectKey)).includes(Buffer.from("hello")), false);
  const restored = await restoreCheckpoint({ manifest, storage, encryptionKey: key, sessionId: base.sessionId });
  assert.equal(restored.files[0].data.toString(), "hello");
});

test("interrupted object upload leaves no committed manifest and cleans partial objects", async () => {
  const storage = memoryStore();
  let puts = 0;
  const originalPut = storage.put;
  storage.put = async (...args) => {
    puts += 1;
    if (puts === 2) throw new Error("UPLOAD_INTERRUPTED");
    return originalPut(...args);
  };
  await assert.rejects(createCheckpoint({
    ...base, files: [
      { path: "a.txt", data: "A" },
      { path: "b.txt", data: "B" }
    ], storage
  }), /UPLOAD_INTERRUPTED/);
  assert.equal([...storage.values.keys()].some(k => k.includes("/manifest/")), false);
  assert.equal(storage.values.size, 0);
});

test("restore rejects a corrupted manifest or encrypted object", async () => {
  const storage = memoryStore();
  const manifest = await createCheckpoint({
    ...base, files: [{ path: "a.txt", data: "original" }], storage
  });
  const object = await storage.get(manifest.files[0].objectKey);
  object[0] ^= 0xff;
  storage.values.set(manifest.files[0].objectKey, object);
  await assert.rejects(
    restoreCheckpoint({ manifest, storage, encryptionKey: key, sessionId: base.sessionId }),
    /CHECKPOINT_AUTHENTICATION_FAILED/
  );
});

test("duplicate idempotency key returns the committed checkpoint without duplicating objects", async () => {
  const storage = memoryStore();
  const input = { ...base, files: [{ path: "a.txt", data: "same" }], storage };
  const first = await createCheckpoint(input);
  const count = storage.values.size;
  const second = await createCheckpoint(input);
  assert.equal(second.checkpointId, first.checkpointId);
  assert.equal(storage.values.size, count);
});

test("rejects stale generation and unsafe workspace paths", async () => {
  const storage = memoryStore();
  await assert.rejects(createCheckpoint({
    ...base, generation: 0, files: [{ path: "a", data: "x" }], storage
  }), /GENERATION_INVALID/);
  await assert.rejects(createCheckpoint({
    ...base, files: [{ path: "../secret", data: "x" }], storage
  }), /WORKSPACE_PATH_INVALID/);
});

test("restore rejects a checkpoint from a stale generation", async () => {
  const storage = memoryStore();
  const manifest = await createCheckpoint({
    ...base, files: [{ path: "a.txt", data: "old" }], storage
  });
  await assert.rejects(
    restoreCheckpoint({ manifest, storage, encryptionKey: key, sessionId: base.sessionId, expectedGeneration: 5 }),
    /CHECKPOINT_GENERATION_MISMATCH/
  );
});

test("old worker generation is fenced after lease promotion", async () => {
  const { assertWritableGeneration } = await import("../src/checkpoint.mjs");
  assert.equal(assertWritableGeneration({ workerGeneration: 5, leaseGeneration: 5 }), true);
  assert.throws(
    () => assertWritableGeneration({ workerGeneration: 4, leaseGeneration: 5 }),
    /STALE_GENERATION/
  );
});

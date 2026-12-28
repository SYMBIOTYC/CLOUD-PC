import test from "node:test";
import assert from "node:assert/strict";
import { R2CheckpointStorage } from "../src/r2-checkpoint-storage.mjs";

function bucketFake() {
  const objects = new Map();
  return {
    objects,
    async put(key, value, options = {}) {
      if (options.onlyIf?.etagDoesNotMatch === "*" && objects.has(key)) return null;
      const bytes = Buffer.from(value);
      const object = { bytes, etag: "etag-" + bytes.toString("hex").slice(0, 12) };
      objects.set(key, object);
      return { etag: object.etag };
    },
    async get(key) {
      const item = objects.get(key);
      return item ? { arrayBuffer: async () => item.bytes.buffer.slice(item.bytes.byteOffset, item.bytes.byteOffset + item.bytes.byteLength) } : null;
    },
    async delete(key) { objects.delete(key); }
  };
}

test("R2 adapter stores and retrieves checkpoint bytes without text conversion", async () => {
  const bucket = bucketFake();
  const storage = new R2CheckpointStorage(bucket);
  const data = Buffer.from([0, 1, 2, 250, 255]);
  await storage.put("cloud-pc/v1/sessions/s1/blob", data);
  assert.deepEqual(await storage.get("cloud-pc/v1/sessions/s1/blob"), data);
});

test("R2 adapter implements atomic create-if-absent", async () => {
  const bucket = bucketFake();
  const storage = new R2CheckpointStorage(bucket);
  assert.equal(await storage.putIfAbsent("cloud-pc/v1/sessions/s1/manifest/key", Buffer.from("one")), true);
  assert.equal(await storage.putIfAbsent("cloud-pc/v1/sessions/s1/manifest/key", Buffer.from("two")), false);
  assert.equal((await storage.get("cloud-pc/v1/sessions/s1/manifest/key")).toString(), "one");
});

test("R2 adapter deletes objects and reports missing keys", async () => {
  const bucket = bucketFake();
  const storage = new R2CheckpointStorage(bucket);
  await storage.put("cloud-pc/v1/sessions/s1/blob", Buffer.from("x"));
  await storage.delete("cloud-pc/v1/sessions/s1/blob");
  assert.equal(await storage.get("cloud-pc/v1/sessions/s1/blob"), null);
});

test("R2 adapter rejects unsafe or cross-tenant object keys", async () => {
  const storage = new R2CheckpointStorage(bucketFake());
  await assert.rejects(storage.put("../escape", Buffer.from("x")), /OBJECT_KEY_INVALID/);
  await assert.rejects(storage.get("/absolute"), /OBJECT_KEY_INVALID/);
});

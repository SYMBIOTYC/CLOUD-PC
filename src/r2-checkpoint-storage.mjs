const ROOT = "cloud-pc/v1";

function validateObjectKey(key) {
  if (typeof key !== "string" || !key.startsWith(ROOT + "/") ||
      key.length > 1024 || key.includes("\\") || key.split("/").some(
        (part, index) => index > 0 && (!part || part === "." || part === "..")
      )) {
    throw new Error("OBJECT_KEY_INVALID");
  }
  return key;
}

/**
 * Durable checkpoint storage adapter backed by a private Cloudflare R2 bucket.
 * R2's conditional PutObject semantics provide an atomic create-once primitive.
 */
export class R2CheckpointStorage {
  constructor(bucket) {
    if (!bucket || typeof bucket.put !== "function" ||
        typeof bucket.get !== "function" || typeof bucket.delete !== "function") {
      throw new TypeError("A Cloudflare R2 bucket binding is required");
    }
    this.bucket = bucket;
  }

  async put(key, value) {
    validateObjectKey(key);
    await this.bucket.put(key, value, {
      httpMetadata: { contentType: "application/octet-stream", cacheControl: "private, no-store" }
    });
  }

  async get(key) {
    validateObjectKey(key);
    const object = await this.bucket.get(key);
    if (!object) return null;
    return Buffer.from(await object.arrayBuffer());
  }

  async delete(key) {
    validateObjectKey(key);
    await this.bucket.delete(key);
  }

  async putIfAbsent(key, value) {
    validateObjectKey(key);
    const result = await this.bucket.put(key, value, {
      onlyIf: { etagDoesNotMatch: "*" },
      httpMetadata: { contentType: "application/json", cacheControl: "private, no-store" }
    });
    return result !== null;
  }
}

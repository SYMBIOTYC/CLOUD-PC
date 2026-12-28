import {
  createCipheriv, createDecipheriv, createHash, createHmac,
  randomBytes, randomUUID, timingSafeEqual
} from "node:crypto";

const ROOT = "cloud-pc/v1";
const MAX_FILES = 2000;
const MAX_FILE_BYTES = 256 * 1024 * 1024;

function validSegment(value) {
  return typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value)
    && value !== "." && value !== "..";
}

function validatePath(value) {
  if (typeof value !== "string" || value.length > 1024 || value.startsWith("/") || value.includes("\\") ) {
    throw new Error("WORKSPACE_PATH_INVALID");
  }
  const parts = value.split("/");
  if (!parts.length || parts.some(part => !validSegment(part))) throw new Error("WORKSPACE_PATH_INVALID");
  return parts.join("/");
}

function validateInput({ sessionId, generation, idempotencyKey, encryptionKey, files, storage }) {
  if (!validSegment(sessionId)) throw new Error("SESSION_ID_INVALID");
  if (!Number.isSafeInteger(generation) || generation < 1) throw new Error("GENERATION_INVALID");
  if (!validSegment(idempotencyKey)) throw new Error("IDEMPOTENCY_KEY_INVALID");
  if (!Buffer.isBuffer(encryptionKey) || encryptionKey.length !== 32) throw new Error("ENCRYPTION_KEY_INVALID");
  if (!Array.isArray(files) || files.length > MAX_FILES) throw new Error("FILES_INVALID");
  if (!storage || typeof storage.put !== "function" || typeof storage.get !== "function"
      || typeof storage.delete !== "function" || typeof storage.putIfAbsent !== "function") {
    throw new Error("STORAGE_ADAPTER_INVALID");
  }
  const seen = new Set();
  let total = 0;
  const normalized = files.map(file => {
    const path = validatePath(file?.path);
    if (seen.has(path)) throw new Error("DUPLICATE_WORKSPACE_PATH");
    seen.add(path);
    const data = Buffer.isBuffer(file.data) ? Buffer.from(file.data) : Buffer.from(String(file.data ?? ""));
    if (data.length > MAX_FILE_BYTES) throw new Error("WORKSPACE_FILE_TOO_LARGE");
    total += data.length;
    if (total > MAX_FILE_BYTES) throw new Error("WORKSPACE_SNAPSHOT_TOO_LARGE");
    return { path, data };
  });
  return normalized;
}

function sign(payload, key) {
  return createHmac("sha256", key).update("CLOUD-PC-CHECKPOINT-MANIFEST-V1\\0").update(JSON.stringify(payload)).digest("hex");
}

function verifyManifest(manifest, key) {
  if (!manifest || typeof manifest !== "object" || typeof manifest.mac !== "string") {
    throw new Error("CHECKPOINT_MANIFEST_INVALID");
  }
  const { mac, ...payload } = manifest;
  const expected = Buffer.from(sign(payload, key), "hex");
  const actual = Buffer.from(mac, "hex");
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new Error("CHECKPOINT_MANIFEST_TAMPERED");
  }
  return payload;
}

function manifestKey(sessionId, idempotencyKey) {
  return `${ROOT}/${sessionId}/manifest/${idempotencyKey}.json`;
}

export async function createCheckpoint(input) {
  const files = validateInput(input);
  const { sessionId, generation, idempotencyKey, encryptionKey, storage } = input;
  const key = manifestKey(sessionId, idempotencyKey);
  const existing = await storage.get(key);
  if (existing) {
    const manifest = JSON.parse(existing.toString("utf8"));
    const payload = verifyManifest(manifest, encryptionKey);
    if (payload.sessionId !== sessionId || payload.generation !== generation || payload.idempotencyKey !== idempotencyKey) {
      throw new Error("IDEMPOTENCY_CONFLICT");
    }
    return manifest;
  }

  const checkpointId = randomUUID();
  const uploaded = [];
  const entries = [];
  try {
    for (const file of files) {
      const iv = randomBytes(12);
      const aad = Buffer.from(`${sessionId}:${generation}:${file.path}`);
      const cipher = createCipheriv("aes-256-gcm", encryptionKey, iv);
      cipher.setAAD(aad);
      const encrypted = Buffer.concat([cipher.update(file.data), cipher.final()]);
      const objectKey = `${ROOT}/${sessionId}/objects/${checkpointId}/${file.path}`;
      await storage.put(objectKey, encrypted);
      uploaded.push(objectKey);
      entries.push({
        path: file.path,
        objectKey,
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
        size: file.data.length,
        sha256: createHash("sha256").update(file.data).digest("hex")
      });
    }

    const payload = {
      schemaVersion: 1,
      checkpointId,
      sessionId,
      generation,
      idempotencyKey,
      createdAt: new Date().toISOString(),
      encryption: "AES-256-GCM",
      files: entries
    };
    const manifest = { ...payload, mac: sign(payload, encryptionKey) };
    const committed = await storage.putIfAbsent(key, Buffer.from(JSON.stringify(manifest)));
    if (!committed) {
      const winnerBytes = await storage.get(key);
      if (!winnerBytes) throw new Error("CHECKPOINT_COMMIT_CONFLICT");
      const winner = JSON.parse(winnerBytes.toString("utf8"));
      const winnerPayload = verifyManifest(winner, encryptionKey);
      if (winnerPayload.sessionId !== sessionId || winnerPayload.generation !== generation || winnerPayload.idempotencyKey !== idempotencyKey) {
        throw new Error("IDEMPOTENCY_CONFLICT");
      }
      return winner;
    }
    return manifest;
  } catch (error) {
    await Promise.all(uploaded.map(object => storage.delete(object).catch(() => {})));
    throw error;
  }
}

export async function restoreCheckpoint({ manifest, storage, encryptionKey, sessionId, expectedGeneration }) {
  const payload = verifyManifest(manifest, encryptionKey);
  if (payload.schemaVersion !== 1 || payload.encryption !== "AES-256-GCM"
      || payload.sessionId !== sessionId || !Number.isSafeInteger(payload.generation)
      || payload.generation < 1 || !Array.isArray(payload.files)) {
    throw new Error("CHECKPOINT_MANIFEST_INVALID");
  }
  if (expectedGeneration !== undefined && payload.generation !== expectedGeneration) {
    throw new Error("CHECKPOINT_GENERATION_MISMATCH");
  }

  const restored = [];
  for (const entry of payload.files) {
    const path = validatePath(entry.path);
    const encrypted = await storage.get(entry.objectKey);
    if (!encrypted) throw new Error("CHECKPOINT_OBJECT_MISSING");
    try {
      const decipher = createDecipheriv("aes-256-gcm", encryptionKey, Buffer.from(entry.iv, "base64"));
      decipher.setAAD(Buffer.from(`${payload.sessionId}:${payload.generation}:${path}`));
      decipher.setAuthTag(Buffer.from(entry.tag, "base64"));
      const data = Buffer.concat([decipher.update(encrypted), decipher.final()]);
      if (data.length !== entry.size
          || createHash("sha256").update(data).digest("hex") !== entry.sha256) {
        throw new Error("CHECKPOINT_DIGEST_MISMATCH");
      }
      restored.push({ path, data });
    } catch (error) {
      if (error.message === "CHECKPOINT_DIGEST_MISMATCH") throw error;
      throw new Error("CHECKPOINT_AUTHENTICATION_FAILED");
    }
  }
  return { sessionId: payload.sessionId, generation: payload.generation, files: restored };
}

export function assertWritableGeneration({ workerGeneration, leaseGeneration }) {
  if (!Number.isSafeInteger(workerGeneration) || !Number.isSafeInteger(leaseGeneration)
      || workerGeneration !== leaseGeneration) {
    throw new Error("STALE_GENERATION");
  }
  return true;
}

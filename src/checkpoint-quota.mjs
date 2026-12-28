const SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const CHUNK_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const DEFAULT_GLOBAL_QUOTA = 4 * 1024 * 1024 * 1024;
const MAX_CHUNK_BYTES = 7 * 1024 * 1024 + 16;
const RESERVATION_TTL_MS = 24 * 60 * 60 * 1000;

function json(status, body) {
  return Response.json(body, { status, headers: { "cache-control": "no-store" } });
}

export class CheckpointQuotaObject {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    const configured = Number(env.CHECKPOINT_GLOBAL_QUOTA_BYTES);
    this.maxBytes = Number.isSafeInteger(configured) && configured > 0
      ? Math.min(configured, DEFAULT_GLOBAL_QUOTA)
      : DEFAULT_GLOBAL_QUOTA;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      const usedBytes = Number(await this.state.storage.get("usedBytes") || 0);
      return json(200, { usedBytes, maxBytes: this.maxBytes });
    }
    if (request.method !== "POST") return json(405, { error: "METHOD_NOT_ALLOWED" });
    let body;
    try { body = await request.json(); }
    catch { return json(400, { error: "INVALID_JSON" }); }

    if (url.pathname === "/reserve") return this.reserve(body);
    if (url.pathname === "/release") return this.release(body);
    if (url.pathname === "/prune") return this.prune(body);
    return json(404, { error: "NOT_FOUND" });
  }

  async reserve(body) {
    if (!SESSION_ID.test(body?.sessionId || "") || !CHUNK_ID.test(body?.checkpointId || "") ||
        !Number.isSafeInteger(body?.index) || body.index < 0 || body.index >= 128 ||
        !Number.isSafeInteger(body?.bytes) || body.bytes < 1 || body.bytes > MAX_CHUNK_BYTES) {
      return json(422, { error: "CHECKPOINT_RESERVATION_INVALID" });
    }
    const key = `reservation:${body.sessionId}:${body.checkpointId}:${body.index}`;
    const now = Date.now();
    const result = await this.state.storage.transaction(async txn => {
      let used = Number(await txn.get("usedBytes") || 0);
      const all = await txn.list({ prefix: "reservation:" });
      for (const [reservationKey, reservation] of all) {
        if (now - reservation.createdAt > RESERVATION_TTL_MS) {
          used -= reservation.bytes;
          await txn.delete(reservationKey);
        }
      }
      const existing = await txn.get(key);
      if (existing) {
        await txn.put("usedBytes", Math.max(0, used));
        if (existing.bytes !== body.bytes) return { status: "conflict", usedBytes: used };
        return { status: "replayed", usedBytes: used };
      }
      if (used + body.bytes > this.maxBytes) {
        await txn.put("usedBytes", Math.max(0, used));
        return { status: "full", usedBytes: used };
      }
      await txn.put(key, {
        sessionId: body.sessionId,
        checkpointId: body.checkpointId,
        index: body.index,
        bytes: body.bytes,
        createdAt: now
      });
      used += body.bytes;
      await txn.put("usedBytes", used);
      return { status: "reserved", usedBytes: used };
    });
    if (result.status === "full") return json(507, { error: "CHECKPOINT_GLOBAL_QUOTA_EXCEEDED", usedBytes: result.usedBytes, maxBytes: this.maxBytes });
    if (result.status === "conflict") return json(409, { error: "CHECKPOINT_RESERVATION_CONFLICT" });
    return json(result.status === "reserved" ? 201 : 200, {
      reserved: true, replayed: result.status === "replayed",
      usedBytes: result.usedBytes, maxBytes: this.maxBytes
    });
  }

  async release(body) {
    if (!SESSION_ID.test(body?.sessionId || "") || !CHUNK_ID.test(body?.checkpointId || "") ||
        !Number.isSafeInteger(body?.index) || body.index < 0 || body.index >= 128) {
      return json(422, { error: "CHECKPOINT_RESERVATION_INVALID" });
    }
    const key = `reservation:${body.sessionId}:${body.checkpointId}:${body.index}`;
    const usedBytes = await this.state.storage.transaction(async txn => {
      const existing = await txn.get(key);
      let used = Number(await txn.get("usedBytes") || 0);
      if (existing) {
        used = Math.max(0, used - existing.bytes);
        await txn.delete(key);
        await txn.put("usedBytes", used);
      }
      return used;
    });
    return json(200, { released: true, usedBytes });
  }

  async prune(body) {
    if (!SESSION_ID.test(body?.sessionId || "") || !CHUNK_ID.test(body?.keepCheckpointId || "")) {
      return json(422, { error: "CHECKPOINT_PRUNE_INVALID" });
    }
    const result = await this.state.storage.transaction(async txn => {
      const all = await txn.list({ prefix: `reservation:${body.sessionId}:` });
      let freedBytes = 0;
      let deleted = 0;
      for (const [key, reservation] of all) {
        if (reservation.checkpointId === body.keepCheckpointId) continue;
        freedBytes += reservation.bytes;
        deleted += 1;
        await txn.delete(key);
      }
      const used = Math.max(0, Number(await txn.get("usedBytes") || 0) - freedBytes);
      await txn.put("usedBytes", used);
      return { freedBytes, deleted, usedBytes: used };
    });
    return json(200, result);
  }
}

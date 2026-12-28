import http from "node:http";
import https from "node:https";
import { timingSafeEqual } from "node:crypto";

const MAX_CONTROL_BODY = 16 * 1024;

function validBackend(value) {
  let url;
  try { url = new URL(value); } catch { return false; }
  return ["http:", "https:"].includes(url.protocol)
    && !url.username && !url.password && !url.search && !url.hash
    && (url.pathname === "/" || url.pathname === "");
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
}

function probeBackend(value) {
  return new Promise(resolve => {
    const url = new URL(value);
    const transport = url.protocol === "https:" ? https : http;
    const request = transport.get({
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port || (url.protocol === "https:" ? 443 : 80),
      path: "/health",
      headers: { host: url.host }
    }, response => {
      response.resume();
      resolve(response.statusCode >= 200 && response.statusCode < 300);
    });
    request.setTimeout(2000, () => request.destroy(new Error("PROBE_TIMEOUT")));
    request.on("error", () => resolve(false));
  });
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store"
  });
  res.end(body);
}

async function readJson(req) {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (Buffer.byteLength(raw) > MAX_CONTROL_BODY) throw new Error("BODY_TOO_LARGE");
  }
  try { return JSON.parse(raw); } catch { throw new Error("INVALID_JSON"); }
}

export function createGateway({ token, initialBackend }) {
  if (!token || !validBackend(initialBackend)) {
    throw new Error("GATEWAY_CONFIG_INVALID");
  }

  let active = { url: new URL(initialBackend), generation: 1 };
  const connections = new Map();
  let nextConnectionId = 1;

  function track(socket, generation) {
    const id = nextConnectionId++;
    connections.set(id, { generation, socket });
    const cleanup = () => connections.delete(id);
    socket.once("close", cleanup);
    socket.once("error", cleanup);
    return cleanup;
  }

  function counts() {
    const result = {};
    for (const entry of connections.values()) {
      result[entry.generation] = (result[entry.generation] || 0) + 1;
    }
    return result;
  }

  const server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url, "http://gateway.invalid").pathname;

    if (req.method === "GET" && pathname === "/health") {
      return sendJson(res, 200, {
        service: "cloud-pc-session-gateway",
        ready: true,
        generation: active.generation,
        activeConnections: counts()
      });
    }

    if (pathname === "/admin/backend" && req.method === "PUT") {
      const authorization = req.headers.authorization || "";
      if (!authorization.startsWith("Bearer ") || !safeEqual(authorization.slice(7), token)) {
        return sendJson(res, 401, { error: "UNAUTHORIZED" });
      }
      let body;
      try { body = await readJson(req); }
      catch (error) {
        return sendJson(res, error.message === "BODY_TOO_LARGE" ? 413 : 400, { error: error.message });
      }
      if (!body || typeof body.backend !== "string" || !validBackend(body.backend)
          || !Number.isSafeInteger(body.expectedGeneration)) {
        return sendJson(res, 400, { error: "INVALID_REQUEST" });
      }
      if (body.expectedGeneration !== active.generation) {
        return sendJson(res, 409, { error: "GENERATION_CONFLICT", generation: active.generation });
      }
      if (!(await probeBackend(body.backend))) {
        return sendJson(res, 503, { error: "BACKEND_NOT_READY" });
      }
      // Re-check after the asynchronous readiness probe to prevent concurrent stale promotions.
      if (body.expectedGeneration !== active.generation) {
        return sendJson(res, 409, { error: "GENERATION_CONFLICT", generation: active.generation });
      }
      active = { url: new URL(body.backend), generation: active.generation + 1 };
      return sendJson(res, 200, { switched: true, generation: active.generation });
    }

    if (pathname.startsWith("/admin/")) {
      return sendJson(res, 404, { error: "NOT_FOUND" });
    }

    const selected = active;
    const transport = selected.url.protocol === "https:" ? https : http;
    const upstream = transport.request({
      protocol: selected.url.protocol,
      hostname: selected.url.hostname,
      port: selected.url.port || (selected.url.protocol === "https:" ? 443 : 80),
      method: req.method,
      path: req.url,
      headers: { ...req.headers, host: selected.url.host }
    }, upstreamResponse => {
      res.writeHead(upstreamResponse.statusCode || 502, upstreamResponse.headers);
      upstreamResponse.pipe(res);
    });
    track(upstream, selected.generation);
    upstream.on("error", () => {
      if (!res.headersSent) sendJson(res, 502, { error: "UPSTREAM_UNAVAILABLE" });
      else res.destroy();
    });
    req.pipe(upstream);
    res.on("close", () => upstream.destroy());
  });

  server.on("upgrade", (req, clientSocket, head) => {
    const selected = active;
    const transport = selected.url.protocol === "https:" ? https : http;
    const upstream = transport.request({
      protocol: selected.url.protocol,
      hostname: selected.url.hostname,
      port: selected.url.port || (selected.url.protocol === "https:" ? 443 : 80),
      method: req.method,
      path: req.url,
      headers: { ...req.headers, host: selected.url.host }
    });
    track(clientSocket, selected.generation);
    upstream.on("upgrade", (response, upstreamSocket, upstreamHead) => {
      const statusLine = `HTTP/1.1 ${response.statusCode || 101} ${response.statusMessage || "Switching Protocols"}\r\n`;
      const headers = Object.entries(response.headers)
        .map(([key, value]) => `${key}: ${Array.isArray(value) ? value.join(", ") : value}\r\n`).join("");
      clientSocket.write(statusLine + headers + "\r\n");
      if (upstreamHead?.length) clientSocket.write(upstreamHead);
      if (head?.length) upstreamSocket.write(head);
      clientSocket.pipe(upstreamSocket).pipe(clientSocket);
      const closeBoth = () => { clientSocket.destroy(); upstreamSocket.destroy(); };
      clientSocket.once("error", closeBoth);
      upstreamSocket.once("error", closeBoth);
      clientSocket.once("close", () => upstreamSocket.destroy());
      upstreamSocket.once("close", () => clientSocket.destroy());
    });
    upstream.on("response", response => {
      clientSocket.end(`HTTP/1.1 ${response.statusCode} ${response.statusMessage}\r\n\r\n`);
    });
    upstream.on("error", () => clientSocket.destroy());
    upstream.end();
  });

  return {
    server,
    getState: () => ({ generation: active.generation, activeConnections: counts() }),
    close: () => new Promise(resolve => server.close(resolve))
  };
}

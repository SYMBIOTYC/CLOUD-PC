import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { once } from "node:events";
import { createGateway } from "../src/gateway.mjs";

async function close(server) {
  if (!server.listening) return;
  for (const socket of server.__testSockets ?? []) socket.destroy();
  server.closeAllConnections?.();
  await new Promise(resolve => server.close(resolve));
}
async function listen(server) {
  server.__testSockets = new Set();
  server.on("connection", socket => {
    server.__testSockets.add(socket);
    socket.once("close", () => server.__testSockets.delete(socket));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}
function backend(name) {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/plain", "x-backend": name });
    res.end(name);
  });
  server.on("upgrade", (req, socket) => {
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Backend: ${name}\r\n\r\n`);
    socket.on("data", data => socket.write(data));
  });
  return server;
}
async function get(port, path = "/") {
  return new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port, path }, res => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", chunk => body += chunk);
      res.on("end", () => resolve({ status: res.statusCode, body, backend: res.headers["x-backend"] }));
    }).on("error", reject);
  });
}

test("health reports stable gateway identity and active generation", async t => {
  const upstream = backend("A");
  const upstreamPort = await listen(upstream);
  const gateway = createGateway({ token: "test-secret", initialBackend: `http://127.0.0.1:${upstreamPort}` });
  const port = await listen(gateway.server);
  t.after(async () => { await Promise.all([close(gateway.server), close(upstream)]); });
  const result = await get(port, "/health");
  assert.equal(result.status, 200);
  assert.match(result.body, /"generation":1/);
  assert.match(result.body, /"ready":true/);
});

test("backend switch affects new requests without changing gateway listener", async t => {
  const a = backend("A"), b = backend("B");
  const ap = await listen(a), bp = await listen(b);
  const gateway = createGateway({ token: "test-secret", initialBackend: `http://127.0.0.1:${ap}` });
  const port = await listen(gateway.server);
  t.after(async () => { await Promise.all([close(gateway.server), close(a), close(b)]); });
  assert.equal((await get(port)).body, "A");
  const response = await fetch(`http://127.0.0.1:${port}/admin/backend`, {
    method: "PUT", headers: { authorization: "Bearer test-secret", "content-type": "application/json" },
    body: JSON.stringify({ backend: `http://127.0.0.1:${bp}`, expectedGeneration: 1 })
  });
  assert.equal(response.status, 200);
  assert.equal((await get(port)).body, "B");
  assert.equal(gateway.server.address().port, port);
});

test("backend switch rejects unauthenticated and stale-generation requests", async t => {
  const a = backend("A"), b = backend("B");
  const ap = await listen(a), bp = await listen(b);
  const gateway = createGateway({ token: "test-secret", initialBackend: `http://127.0.0.1:${ap}` });
  const port = await listen(gateway.server);
  t.after(async () => { await Promise.all([close(gateway.server), close(a), close(b)]); });
  const denied = await fetch(`http://127.0.0.1:${port}/admin/backend`, {
    method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify({ backend: `http://127.0.0.1:${bp}`, expectedGeneration: 1 })
  });
  assert.equal(denied.status, 401);
  const stale = await fetch(`http://127.0.0.1:${port}/admin/backend`, {
    method: "PUT", headers: { authorization: "Bearer test-secret", "content-type": "application/json" },
    body: JSON.stringify({ backend: `http://127.0.0.1:${bp}`, expectedGeneration: 0 })
  });
  assert.equal(stale.status, 409);
  assert.equal((await get(port)).body, "A");
});

test("existing websocket remains pinned to old backend while new websocket uses new backend", async t => {
  const a = backend("A"), b = backend("B");
  const ap = await listen(a), bp = await listen(b);
  const gateway = createGateway({ token: "test-secret", initialBackend: `http://127.0.0.1:${ap}` });
  const port = await listen(gateway.server);
  t.after(async () => { await Promise.all([close(gateway.server), close(a), close(b)]); });
  async function connectWs() {
    const socket = net.connect(port, "127.0.0.1");
    await once(socket, "connect");
    socket.write("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let data = "";
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("websocket handshake timeout")), 1500);
      socket.on("data", chunk => { data += chunk.toString(); if (data.includes("101 Switching")) { clearTimeout(timeout); resolve(); } });
      socket.on("error", reject);
    });
    return { socket, response: data };
  }
  const old = await connectWs();
  const switched = await fetch(`http://127.0.0.1:${port}/admin/backend`, {
    method: "PUT", headers: { authorization: "Bearer test-secret", "content-type": "application/json" },
    body: JSON.stringify({ backend: `http://127.0.0.1:${bp}`, expectedGeneration: 1 })
  });
  assert.equal(switched.status, 200);
  const fresh = await connectWs();
  assert.match(old.response, /X-Backend: A/i);
  assert.match(fresh.response, /X-Backend: B/i);
  assert.equal(old.socket.destroyed, false);
  assert.equal(fresh.socket.destroyed, false);
  old.socket.destroy(); fresh.socket.destroy();
});

test("unhealthy replacement is rejected without changing the active backend", async t => {
  const a = backend("A");
  const ap = await listen(a);
  const unhealthy = http.createServer((req, res) => { res.writeHead(503); res.end("not ready"); });
  const up = await listen(unhealthy);
  const gateway = createGateway({ token: "test-secret", initialBackend: `http://127.0.0.1:${ap}` });
  const port = await listen(gateway.server);
  t.after(async () => { await Promise.all([close(gateway.server), close(a), close(unhealthy)]); });
  const response = await fetch(`http://127.0.0.1:${port}/admin/backend`, {
    method: "PUT", headers: { authorization: "Bearer test-secret", "content-type": "application/json" },
    body: JSON.stringify({ backend: `http://127.0.0.1:${up}`, expectedGeneration: 1 })
  });
  assert.equal(response.status, 503);
  assert.equal((await get(port)).body, "A");
});

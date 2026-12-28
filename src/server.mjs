import { createGateway } from "./gateway.mjs";

const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || "127.0.0.1";
const token = process.env.GATEWAY_ADMIN_TOKEN;
const initialBackend = process.env.INITIAL_BACKEND;

if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("PORT_INVALID");
const gateway = createGateway({ token, initialBackend });

gateway.server.listen(port, host, () => {
  process.stdout.write(`CLOUD-PC Session Gateway listening on ${host}:${port}\n`);
});

function shutdown() {
  gateway.server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

# CLOUD-PC

Cross-repository controller for the temporary Windows desktop in [SYMBIOTYC/Windows-PC](https://github.com/SYMBIOTYC/Windows-PC).

## Session Continuity architecture

See [Session Continuity Architecture](docs/session-continuity-architecture.md). The target design keeps one stable Session Gateway endpoint while Windows workers rotate through checkpoint → prepare → restore → validate → lease fence → route cutover → retire. It explicitly distinguishes application-level recovery from unsupported arbitrary RAM/process migration.

**Status:** P1 Gateway prototype and P2 encrypted workspace-checkpoint contract are implemented on the integration branch. CI passed on the combined implementation before rebasing onto current `main`; the integrated branch is undergoing its final CI run. No persistent storage provider, GROUP lease adapter, Windows quiesce/restore adapter or production Gateway is configured; no paid always-on infrastructure is provisioned.

## Current handoff path

1. Run **Actions → CLOUD-PC handoff controller → Run workflow**.
2. Select `prepare` or `start`; set worker lifetime (1–300 minutes).
3. The controller dispatches `repository_dispatch: cloud_pc_handoff` to Windows-PC.
4. Windows-PC starts a fresh Windows-hosted worker and publishes its own temporary noVNC URL in that run's summary/artifact.

## Required secret

Add repository Actions secret `WINDOWS_PC_DISPATCH_TOKEN` to this repository. It must be a fine-grained GitHub token scoped only to `SYMBIOTYC/Windows-PC`, with permission to trigger repository dispatch / Actions. Do not put tokens in workflow files or logs.

## Important limits

This is currently a **worker dispatcher**, not a live VM migration system. GitHub-hosted Windows runners are disposable and isolated. They do not expose a supported way to clone a running OS, transfer RAM/process state, preserve an active VNC TCP connection, or silently replace the machine underneath the same connection.

The current implementation can start a replacement worker; it does not yet transfer a complete desktop session, automatically perform a verified cutover, or guarantee continuous availability. The replacement runner receives a new temporary noVNC URL; the user must reconnect.

For actual transparent failover, the planned design uses a persistent Session Gateway on an already-authorized host, with durable shared state and a session broker. The host and gateway are not currently provisioned or verified.

## Security

- No credentials are stored in source.
- Dispatch token is read only from Actions secrets.
- Do not upload VNC passwords, tokens, cookies, or private session data as artifacts.
- Worker URLs are ephemeral and should be treated as sensitive.
\n\n## P2 durable checkpoint prototype\n\nSee [P2 Durable Checkpoint Contract](docs/p2-durable-checkpoint.md). The implementation encrypts workspace files with AES-256-GCM, authenticates manifests, commits manifests atomically, validates hashes on restore, handles interrupted uploads/idempotency, and rejects stale worker generations. The included storage adapter contract is provider-neutral; tests use in-memory storage only. This does not snapshot Windows RAM or migrate live processes/VNC sockets.\n

## Persistent Gateway, Durable Object checkpoints and Windows restore

The implementation branch `p3/production-session-runtime` adds a Cloudflare Worker edge Gateway, Durable Object session router, encrypted chunked Durable Object checkpoint storage, GROUP Service Binding, and a PowerShell 7 Windows workspace snapshot/restore adapter. See [Production Session Runtime](docs/production-session-runtime.md).

**Deployment is blocked, not claimed complete:** the correct Cloudflare account (hosting GROUP and RemoteView) is identified, and the Gateway is configured for free-tier SQLite Durable Objects without R2. Cloudflare Access app/secrets are not configured; GROUP production D1 still has only migrations 0001–0003 and its Worker Registry rollout is HOLD; Worker JWT refresh/rotation is not implemented. No Cloudflare resources, production secrets, D1 migrations, routes or deployments were changed.

The adapter migrates workspace files and restarts configured processes. It does not migrate Windows RAM, kernel state, open process handles, or established VNC/WebSocket sessions.


## Scope boundary: Windows Cloud-PC vs persistent Ubuntu

CLOUD-PC's Gateway/checkpoint/restore contract applies to the disposable Windows worker in SYMBIOTYC/Windows-PC. It is not the lifecycle authority for persistent Ubuntu servers.

Ubuntu hosts use [SYMBIOTYC/UBUNTU-TIME](https://github.com/SYMBIOTYC/UBUNTU-TIME) with Cloud-Compute Worker Registry, a separately enrolled host agent and Cloudflare Tunnel. UBUNTU-RUNNER remains disposable. Its rotation must not restart or replace the Ubuntu host, desktop, user services, persistent data, browser profile or integrations.

Do not reuse the Windows GROUP lease contract or this Windows Gateway as a second Ubuntu lease authority. See the [Ubuntu continuity architecture](https://github.com/SYMBIOTYC/UBUNTU-TIME/blob/feature/ubuntu-time-host-agent/docs/session-continuity-architecture.md).

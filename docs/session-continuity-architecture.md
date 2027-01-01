# Session Continuity Architecture

> **Scope:** this design is for the Windows Cloud-PC product and its Windows-PC workers. It is not the lease, gateway or lifecycle contract for persistent Ubuntu servers. Ubuntu host continuity is documented in [SYMBIOTYC/UBUNTU-TIME](https://github.com/SYMBIOTYC/UBUNTU-TIME).

Status: **architecture and control contract defined; runtime implementation and transparent cutover are not yet verified**.

Date: 2026-12-28. Owners: `SYMBIOTYC/CLOUD-PC` (session gateway/orchestration), `SYMBIOTYC/Windows-PC` (Windows worker), Symbiotyc Cloud/GROUP (identity, admission, lifecycle and audit).

## Goal

Keep one stable browser endpoint and session identity while replacing disposable Windows workers. The user should not need to close the client or manually discover a new worker URL. A short frozen frame/reconnect at cutover is acceptable for the first release; zero-frame-loss migration is not claimed.

## Core design

- **Stable Session Gateway:** long-lived, independently hosted endpoint terminates the user's WebSocket/noVNC connection. It routes VNC traffic to the currently active worker. The gateway is not hosted inside a rotating GitHub Actions job.
- **Worker A/B/C:** disposable Windows workers. Each has a unique enrolled identity, generation number, lease, health heartbeat and short-lived credentials. Only one generation is authoritative for writes at a time.
- **Durable session state:** versioned manifests, user workspace, selected application launch descriptors, window/layout metadata, task queue and checkpoints. Store only encrypted, integrity-checked, tenant-scoped data. Never put VNC passwords, tokens, cookies or process memory dumps into ordinary Actions artifacts.
- **Checkpoint/restore adapter:** applications are quiesced where possible; files are flushed and snapshotted; supported applications are relaunched on the replacement worker. This is application-level recovery, not arbitrary Windows RAM/process migration.
- **Controller:** prepare → enroll → restore → validate → fence old generation → switch gateway route → verify → retire old worker. Failed validation leaves the old worker active. If the old worker is already lost, recover from the last durable checkpoint.
- **Audit:** append-only records for generation, lease, heartbeat, checkpoint digest, validation result, route switch, rollback and retirement.

## Handoff protocol

1. At T+4h30m, controller requests a checkpoint and starts a replacement worker in parallel.
2. The active worker remains authoritative while the replacement enrolls and restores the latest committed checkpoint.
3. The replacement runs readiness probes: authenticated worker identity, lease epoch, VNC listener, gateway reachability, workspace hash, required application probes and session manifest version.
4. Controller asks the active worker to quiesce writes and produce a final delta checkpoint.
5. The controller atomically advances the session generation/lease. The gateway routes new traffic to the replacement and drains the old backend.
6. The replacement acknowledges the new generation. The old worker is fenced from writes before retirement.
7. If route or application verification fails, roll back only if the previous lease is still valid; otherwise fail closed and restore the latest committed checkpoint.
8. Repeat the cycle. Keep one active and at most one warm standby unless capacity policy explicitly permits otherwise.

## Consistency and safety

- Use monotonically increasing generation and lease epochs; reject stale worker writes.
- Checkpoint manifests include schema version, generation, timestamp, file list, byte sizes and SHA-256 digests.
- Use idempotency keys for every checkpoint and handoff command.
- Never run two writable primaries. Split-brain prevention takes priority over availability.
- Worker identity and tenant/project scope come from authenticated enrollment, not payload fields.
- Credentials are short-lived and rotated; no secrets in source, artifacts, logs or documentation.
- Preserve ACLs, permissions and append-only audit. RemoteView remains the required authorized device-access path where physical host administration is needed.

## GitHub-hosted runner constraints

GitHub-hosted Windows jobs have a six-hour maximum job execution time. Each hosted job is a fresh disposable environment; GitHub Actions cache/artifacts transfer files, not RAM, kernel state, arbitrary process handles or an established VNC TCP connection. The gateway can preserve the client-side endpoint while changing its backend, but the desktop may briefly freeze and unsupported applications may restart. See [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits) and [hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

## Infrastructure constraint

No paid always-on service may be introduced without approval. The stable gateway must run on an already-authorized continuously available host (candidate: enrolled iMac/RemoteView node) or an existing approved platform service. The current session has not proven RemoteView MCP registration, iMac worker enrollment, gateway availability or a persistent host. Do not claim the gateway is live until those are verified. GitHub Actions can provision/test worker generations but cannot itself be the always-on gateway.

## Delivery phases and acceptance

- **P0 Contract/docs:** architecture, states, API/event schemas, threat model and repository ownership.
- **P1 Gateway prototype:** local/in-process reverse proxy, stable session ID, backend registration, health and route swap; tests prove route changes without dropping the gateway client socket.
- **P2 Durable checkpoints:** encrypted workspace snapshot, manifest hashing, restore and stale-generation fencing; tests cover interrupted upload, corrupt digest, duplicate command and rollback.
- **P3 Worker enrollment:** GROUP-backed identity/lease/heartbeat integration. This is blocked until the existing GROUP production schema/authentication/backup gates are cleared; no direct bypass.
- **P4 Windows integration:** noVNC backend adapter, application launch descriptors, file/workspace restore and Windows smoke tests.
- **P5 Cutover rehearsal:** A→B→C rotation, forced worker death, gateway restart, stale-worker write rejection, rollback, audit readback and 5-hour timer.
- **P6 Production admission:** only after persistent gateway host, RemoteView authorization, secrets handoff, ACL/audit, recovery and end-to-end evidence are independently verified.

### Acceptance criteria

1. Browser remains connected to the same gateway URL during an A→B switch.
2. Gateway socket remains open in the happy-path route swap; a brief frozen frame is documented.
3. Replacement cannot write before lease promotion; old worker cannot write after fencing.
4. A corrupted/incomplete checkpoint is rejected.
5. Failed replacement does not evict a healthy active worker.
6. Restarted controller reconciles actual worker leases before issuing another handoff.
7. No credentials or private session material appear in logs/artifacts.
8. A full A→B→C rehearsal passes and its append-only audit trail is retrievable.

## Current status

This document is an architecture/contract baseline. It does **not** assert that a stable gateway, persistent Windows worker, checkpoint engine, GROUP enrollment integration or seamless live process migration has been implemented. Existing Windows-PC hosted workflow remains a disposable VNC worker with an ephemeral URL. No production secret, Cloudflare resource, D1 schema, billing setting or deployment is changed by this document.


## P1 prototype implementation (2026-12-28)

A first local Gateway prototype is available in [Draft PR #1](https://github.com/SYMBIOTYC/CLOUD-PC/pull/1), branch `p1/stable-session-gateway`:

- `src/gateway.mjs`: stable HTTP listener, HTTP proxy, WebSocket proxy, authenticated `PUT /admin/backend`, compare-and-swap generation, and replacement `GET /health` readiness probe.
- `src/server.mjs`: environment-configured process entrypoint (`HOST`, `PORT`, `INITIAL_BACKEND`, `GATEWAY_ADMIN_TOKEN`).
- `test/gateway.test.mjs`: health, backend routing, stable listener, auth, stale generation, unhealthy replacement rejection, and WebSocket backend affinity tests.
- `.github/workflows/session-gateway-tests.yml`: Node 22 CI.

**Verification status:** CI runs were created for the branch and were still queued/in progress at the last observation. Do not mark P1 tested or merge until a run for the latest branch head completes successfully. The implementation is not deployed and does not provide a public stable endpoint yet.

**Cutover semantics:** existing WebSocket connections stay pinned to their original backend and are allowed to drain; new connections use the new backend after a successful health probe and generation-checked promotion. This preserves the client-to-gateway socket only if the gateway process itself remains alive. It does not transfer an existing noVNC/RFB protocol session to a different Windows machine or migrate process memory.
\n\n## P2 durable checkpoint prototype (2026-12-28)\n\nThe integration branch `p1-p2/integrated-main` adds `src/checkpoint.mjs` and `test/checkpoint.test.mjs`, plus [P2 contract documentation](p2-durable-checkpoint.md). The prototype encrypts workspace files with AES-256-GCM, authenticates versioned manifests with HMAC-SHA-256, writes manifests last through an atomic `putIfAbsent` storage contract, verifies per-file size/SHA-256 during restore, cleans partial uploads, handles idempotent retries, and rejects stale generation writes through a lease-generation guard.\n\n**Verification boundary:** the storage adapter used by tests is in-memory. No durable cloud storage, key-management service, GROUP lease authority, Windows checkpoint/restore adapter, persistent Gateway host or production cutover is configured. This is workspace checkpointing, not Windows RAM/process migration or VNC TCP-session transfer. CI must pass before merge.\n

## Product boundary: Ubuntu is separate

The Windows worker replacement/checkpoint flow described in this file must not be copied onto persistent Ubuntu desktops as a Runner-rotation mechanism.

The Ubuntu product uses:
- persistent Ubuntu host and host-owned systemd services;
- UBUNTU-TIME heartbeat agent and host lifecycle policy;
- Cloud-Compute Worker Registry identity and host-presence lease;
- Cloudflare Tunnel + dedicated Access policy for stable remote desktop ingress;
- disposable UBUNTU-RUNNER jobs for CI/administrative operations only.

Ubuntu Runner replacement must not restart or replace the host or user integrations. This Windows document and GROUP-backed lease adapter do not authorize an Ubuntu host transition.

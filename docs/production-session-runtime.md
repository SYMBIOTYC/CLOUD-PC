# CLOUD-PC persistent session runtime

**Implementation:** branch `p3/production-session-runtime`  
**Deployment:** not deployed. No Cloudflare resources, secrets, routes, or production configuration were changed.

## Runtime architecture

- **Edge Gateway:** `src/cloudflare-gateway.mjs` is a Cloudflare Worker entrypoint. The stable Worker URL is the ingress; all session routes require a verified Cloudflare Access JWT assertion. `/health` is read-only.
- **Durable routing:** `SessionRouterObject` stores per-session backend, route generation and lease identity in Durable Object SQLite storage. Route promotion uses compare-and-swap generation and validates the current GROUP lease before committing. Every proxied HTTP/WebSocket request revalidates the lease through the GROUP Service Binding. Existing WebSocket connections remain attached to their original backend; new connections use the promoted route.
- **Persistent checkpoint objects:** SQLite-backed Durable Objects store encrypted checkpoint chunks and manifests durably. Each chunk is encrypted by the Gateway with AES-256-GCM using session/checkpoint/index as additional authenticated data. The Gateway checks the plaintext SHA-256 before encryption and again after decryption. Conditional transactional writes make chunk retries create-once. The per-session object retains the current checkpoint plus an in-progress replacement; after commit, the previous checkpoint is deleted.
- **Lease authority:** GROUP owns session leases. Worker acquire/renew/release requires a short-lived ES256 Worker JWT, and D1 binds the JWT JTI/registration epoch to the current Worker row. Gateway proxy validation uses a separate internal-only token over the Cloudflare Service Binding. See the GROUP repository's [Session Lease Fencing Contract](https://github.com/SYMBIOTYC/GROUP/blob/main/docs/cloud-pc-session-lease-contract.md).
- **Windows adapter:** `windows/CloudPcCheckpoint.ps1` creates a workspace archive, splits it into bounded chunks, uploads and commits it, acquires a new lease on restore, downloads/decrypts/validates chunks, safely extracts into a staging directory, swaps the workspace, updates the Gateway route and optionally restarts locally configured processes.

## Gateway API

- `GET /health` — readiness flags; no secrets are returned.
- `POST /v1/sessions/{session}/lease/acquire` — requires Access assertion and `X-Worker-Authorization`.
- `POST /v1/sessions/{session}/lease/renew` and `/release` — same identity requirements.
- `PUT /v1/sessions/{session}/route` — compare-and-swap route promotion; requires current Worker JWT.
- `GET /v1/sessions/{session}/status` — current route generation.
- `PUT /v1/sessions/{session}/checkpoints/{checkpoint}/chunks/{index}` — encrypted Durable Object chunk upload; 7 MiB maximum per chunk, 64 chunks maximum.
- `POST /v1/sessions/{session}/checkpoints/{checkpoint}/commit` — verifies all chunks belong to the current lease and commits the manifest in Durable Object storage.
- `GET /v1/sessions/{session}/checkpoints/{checkpoint}/manifest` and `/chunks/{index}` — restore only under a current GROUP lease.
- `/v1/sessions/{session}/proxy/*` — HTTP/WebSocket proxy to the active backend.

## Required Cloudflare configuration

The checked-in `wrangler.jsonc` declares:
- Worker `cloud-pc-session-gateway`, with workers.dev ingress and Preview URLs disabled.
- SQLite-backed Durable Object class `SessionRouterObject`.
- A second SQLite-backed Durable Object class `CheckpointQuotaObject` provides a global hard quota. No R2 bucket or billing activation is required.
- Service Binding `GROUP` to `symbiotyc-group-control-plane`.

The intended Cloudflare account is the one already hosting `symbiotyc-group-control-plane` and the Symbiotyc RemoteView Durable Object namespaces (account ID `8a7eca45979876a80ff1b2a3e82e3c4c`). The second connected account has no Durable Object namespaces. The Gateway Service Binding must be deployed in the GROUP account.

Configure these values through Cloudflare variables/secrets, never Git:
- Gateway vars: `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and the narrow `BACKEND_HOST_SUFFIXES` allowlist for the Windows backend tunnel hostname.
- Gateway secrets: `GROUP_INTERNAL_TOKEN` (at least 32 random characters), `CHECKPOINT_ENCRYPTION_KEYS` (JSON key-ID to base64 32-byte AES key map), `CHECKPOINT_ENCRYPTION_ACTIVE_KEY_ID`.
- GROUP secret: `CLOUD_PC_INTERNAL_TOKEN`, matching the Gateway token. GROUP also needs the verified Worker JWT issuer, audience and public-key set.
- Cloudflare Access application: protect the exact Gateway workers.dev hostname; allow only the intended operators and the Windows service token. The Worker independently verifies `Cf-Access-Jwt-Assertion`; missing configuration fails closed.
- Backend origin: set only the exact host suffix controlled by the authorized Windows tunnel. Never allow arbitrary hostnames or a broad public suffix.

Keep old checkpoint encryption keys in `CHECKPOINT_ENCRYPTION_KEYS` while any snapshots encrypted with those key IDs remain. Change the active key ID only after adding the new key. Removing an old key makes its snapshots unreadable. Cloudflare documents a 1 GiB per-object SQLite storage limit on Workers Free and 5 GB total included SQLite storage. This implementation caps all checkpoint reservations at 1 GiB globally and each checkpoint at 448 MiB (64 chunks × 7 MiB). A session Durable Object retains the last committed checkpoint while its replacement uploads, so it needs at most 896 MiB during handoff. Deletes are applied after successful replacement. See [Durable Objects limits](https://developers.cloudflare.com/durable-objects/platform/limits/) and [Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/). The quota leaves headroom for existing account storage; if the account is already over the included storage allowance, the Free plan rejects writes rather than charging.

## Windows execution

PowerShell 7 is required. The adapter accepts Access client credentials and a Worker JWT as SecureString parameters so the script does not write them to disk. Obtain these from the approved Windows secret store; do not paste tokens into Git, logs or chat.

Snapshot:
- Supply the current Worker ID and lease epoch.
- Optionally pass `-QuiesceProcessNames` to close the configured application processes before archive creation; the adapter waits up to `-QuiesceTimeoutSeconds`, then force-stops remaining processes.
- The adapter uploads chunks, commits the manifest, then releases the old lease.

Restore:
- The new Worker acquires a new lease, downloads the committed snapshot, verifies per-chunk and whole-archive SHA-256, extracts safely to staging, swaps the workspace, promotes the Gateway route and optionally runs a local restart-command JSON file.
- If the swap or later restore steps fail, the prior workspace backup is restored where possible.

Run the local Windows helper tests with `pwsh -File windows/CloudPcCheckpoint.Tests.ps1`. GitHub Actions also runs them on `windows-latest`.

## Explicit limits and remaining blockers

This is a workspace checkpoint, not a Windows VM snapshot:
- It does not preserve RAM, kernel state, open handles, running process memory, established VNC/RFB TCP sessions, or live WebSocket sessions.
- NTFS ACLs, alternate data streams, reparse points and machine-specific drivers are not preserved by the ZIP archive.
- Applications must be quiesced and restarted from host-local configuration; restart command files must not contain credentials.
- The old backend's existing WebSocket sessions drain on the old machine; they are not migrated.

The Windows agent currently has no production Worker-JWT refresh/rotation endpoint. The Worker credential contract is short-lived (five minutes), so a long-running agent cannot renew a 30-second session lease indefinitely until the independent Provisioner/enrollment/credential-refresh lifecycle is deployed and verified.

GROUP production D1 currently has only migrations 0001–0003. Its 0004–0006 Worker Registry rollout remains HOLD. Migration 0008 and the new lease routes must not be deployed until those trust and migration gates are resolved. No production D1 migration, secret, Access policy, Worker deployment, or route was changed by this PR.

A successful GitHub Actions run proves code/tests only. Production acceptance still requires account selection, Access policy, secret handoff, GROUP migration/credential lifecycle, a real enrolled Windows Worker, two fresh heartbeat samples, lease-renewal testing and a real noVNC/WebSocket end-to-end cutover.

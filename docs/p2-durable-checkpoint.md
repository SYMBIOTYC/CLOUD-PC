# P2 Durable Checkpoint Contract

Status: **provider-neutral implementation and tests added; no production storage or Windows worker adapter is configured**.

## Implemented

- Workspace file snapshots are encrypted with AES-256-GCM before storage.
- The versioned manifest records session ID, generation, idempotency key, per-file size and SHA-256 digest, object key, IV and authentication tag.
- The manifest is authenticated with HMAC-SHA-256 and committed last through the storage adapter's atomic `putIfAbsent` operation.
- Interrupted uploads clean up objects written by that attempt and never publish a manifest.
- Restore verifies manifest authentication, session identity, expected generation, GCM authentication, file size and SHA-256 digest before returning any restored workspace data.
- Duplicate idempotency keys return the already committed checkpoint; conflicting session/generation reuse is rejected.
- `assertWritableGeneration` rejects a worker whose generation does not match the authoritative lease generation.

## Storage adapter contract

The adapter must provide `put(key, bytes)`, `get(key)`, `delete(key)`, and an atomic `putIfAbsent(key, bytes)`. Production adapters must guarantee durable writes and atomic manifest creation. The included tests use an in-memory adapter only; this is not durable production storage.

## Security and limits

- The caller supplies a 32-byte encryption key from a secret manager; keys are never persisted in the manifest.
- The adapter must enforce tenant isolation, ACLs, encryption at rest, retention, backup and append-only audit.
- Do not store VNC credentials, cookies, access tokens, process memory dumps or OS/kernel state in these workspace snapshots.
- Current implementation snapshots workspace files, not Windows RAM, open process handles, kernel state or established VNC TCP sessions.
- A real handoff still requires an authenticated lease authority, worker enrollment, Windows quiesce/restore adapter, persistent storage provider and an independently hosted Gateway.
- Generation checking is a guard function; it must be enforced by the trusted worker/lease boundary for every write. It does not replace GROUP lease fencing.

## Verification

Run `node --test` on Node 22. Tests cover encryption/restore, interrupted uploads, tamper rejection, idempotency, path validation, generation mismatch and stale-worker fencing. CI must pass before merge. No production resources, secrets, D1 schema or deployment are changed by this implementation.

# CLOUD-PC

Cross-repository controller for the temporary Windows desktop in [SYMBIOTYC/Windows-PC](https://github.com/SYMBIOTYC/Windows-PC).

## Current handoff path

1. Run **Actions → CLOUD-PC handoff controller → Run workflow**.
2. Select `prepare` or `start`; set worker lifetime (1–300 minutes).
3. The controller dispatches `repository_dispatch: cloud_pc_handoff` to Windows-PC.
4. Windows-PC starts a fresh Windows-hosted worker and publishes its own temporary noVNC URL in that run's summary/artifact.

## Required secret

Add repository Actions secret `WINDOWS_PC_DISPATCH_TOKEN` to this repository. It must be a fine-grained GitHub token scoped only to `SYMBIOTYC/Windows-PC`, with permission to trigger repository dispatch / Actions. Do not put tokens in workflow files or logs.

## Important limits

This is a **worker dispatcher**, not a live VM migration system. GitHub-hosted Windows runners are disposable and isolated. They do not expose a supported way to clone a running OS, transfer RAM/process state, preserve an active VNC TCP connection, or silently replace the machine underneath the same connection.

The current implementation can start a replacement worker and can later be extended to restore explicitly exported files/configuration. It does not yet transfer a complete desktop session, automatically perform a verified cutover, or guarantee continuous availability. The replacement runner receives a new temporary noVNC URL; the user must reconnect.

For actual transparent failover, use a persistent Windows host (self-hosted runner) with durable shared storage and a stable remote-desktop gateway/session broker. This repository does not provision paid infrastructure or change production secrets.

## Security

- No credentials are stored in source.
- Dispatch token is read only from Actions secrets.
- Do not upload VNC passwords, tokens, cookies, or private session data as artifacts.
- Worker URLs are ephemeral and should be treated as sensitive.

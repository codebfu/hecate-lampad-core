# Changelog

## Unreleased

- `android.pinch` (two-finger zoom in/out) and `android.gesture` (up to 10 simultaneous finger strokes) multi-touch Android commands (high risk).
- `android.screen.unlock` (high risk; approval decided by Hecate grants, opt-in on the device) and `android.screen.lock` (low risk) Android commands.

- In-process host bridge (`host_bridge`) for embedded lampads (Android APK): `desktop.*` helper methods, new `android.*` commands, APK package installs, reboot and privileged exec (root `su` or Shizuku) are routed to the host app; `android:*` capability tags.
- CI: Android cross-compile check (arm64-v8a, x86_64); refresh `Cargo.lock` for the 1.0.9 package version so `cargo test --locked` passes.

## 1.0.7 — 2026-09-22

- Re-validate `desktop.app.launch` against the signed task `shell_policy` before forwarding to the desktop helper (defense in depth for the §11 sandbox escape).

## 1.0.6 — 2026-09-22

- Auto-repair `desktop.sock` / `ipc.token` group to `hecate-ipc` when the helper recreates them without group write access (fixes sticky `gui:none` after helper restart / agent update).

## 1.0.5 — 2026-09-22

- Distinguish permission-denied vs missing config in agent readiness (clearer status when `/etc/hecate-lampad` ownership is wrong).

## 1.0.4 — 2026-09-21

- After a successful Linux desktop package install, re-run session activation so `/run/hecate-lampad` is ready and live GUI sessions get the helper started.

## 1.0.3 — 2026-08-31

- Auto-repair pull sessions: reload config/key from disk after enroll or re-enroll without a manual service restart.
- Reset HTTP client and heartbeat thread after sustained pull/heartbeat failures or when no pull succeeds within the startup grace window.

## 1.0.1 — 2026-08-31

- Sync local `agent_state` from the server after operator approval (service pull loop and `status` command).

## 1.0.0 — 2026-08-31

Initial public release.

- Add `forget` command to clear local agent enrollment (config, key, runtime status).

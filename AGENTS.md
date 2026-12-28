# AGENTS.md — Repository Rules & Safety Guardrails

This file guides AI coding agents and human contributors working in **USB Guardian**.

## Hard Safety Rules

1. **Never run `sudo` or escalate privileges** during development or testing.
2. **Never write to** `/sys/bus/usb/devices/*/authorized`, `authorized_default`, or any `sysfs` / `udev` / `usbguard` / `systemd` configuration without explicit human approval and a verified recovery plan.
3. **Never install packages globally** or enable login autostart / background services automatically.
4. **Never claim frontend-only prompts provide real USB security.** Real enforcement requires the privileged daemon (`usb-guardian-daemon`) acting before driver binding or mounting.
5. **Never fake cross-platform support.** Windows and macOS modules must explicitly report `Unsupported` until real, signed/entitled native implementations exist and are tested.
6. **Never claim software can universally stop electrical USB charging.** Always note hardware/OS limitations for `ChargeOnly`.
7. **Always label simulated data** clearly (`SIMULATION`) and separate it from read-only host hardware (`HOST · READ-ONLY`).
8. **Minimize stored device metadata.** Do not store file contents, keystrokes, or raw unhashed serial numbers where a SHA-256 fingerprint suffices.

## Engineering Conventions

- **Rust (`crates/`, `src-tauri/`):**
  - Workspace forbids `unsafe` (`unsafe_code = "deny"`). Any future FFI in OS backends must be isolated, explicitly allowed per-module, justified, and audited.
  - Avoid `.unwrap()` / `.expect()` in production code; return typed `Result<T, E>` using `thiserror`.
  - Never construct shell commands from USB device strings (VID/PID/product/manufacturer/serial).
  - Keep dependencies minimal.
  - Write unit tests for classification, policy evaluation, persistence, and audit logging.
- **Frontend (`src/`):**
  - Strict TypeScript (`strict: true`, no unused locals/params).
  - Mirror Rust `serde` types accurately in `src/types/usb.ts`.
  - Keep CSS clean, modular, dark-themed, responsive, and free of heavy animations.
  - Keep the UI thin: policy logic belongs in `usb-guardian-core` (mirrored in `src/simulation/` solely for standalone browser preview when Tauri IPC is unavailable).
- **Tauri 2 (`src-tauri/`):**
  - Maintain strict CSP and least-privilege `capabilities/default.json`.
  - Do not enable `tauri-plugin-shell` or broad filesystem plugins for the webview.

## Verification Checklist

- `npm run typecheck`
- `npm test`
- `npm run build`
- `cargo test --workspace` (when Rust toolchain is installed)
- `cargo clippy --workspace --all-targets` (when Rust toolchain is installed)

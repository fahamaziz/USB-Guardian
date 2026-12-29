# USB Guardian

Cross-platform USB device permission manager built with **Rust**, **Tauri 2**, **React**, and **TypeScript**.

> **Current Status — Stage 1 & Stage 2 (Foundation + Functional Prototype)**
>
> USB Guardian currently operates in **Simulation Mode** with optional **read-only** Linux `sysfs` hardware inspection.
> It does **not** currently modify kernel USB authorization, udev rules, USBGuard policies, or system services.
> Real enforcement belongs in the privileged background daemon planned for **Stage 3 & Stage 4** — a desktop UI alone cannot protect a computer from malicious USB devices.

## Screenshots

### Dashboard
![USB Guardian Dashboard](screenshots/dashboard.png)

### Connected Devices
![Connected Devices](screenshots/connected-devices.png)

### Device Permissions
![Device Permissions](screenshots/device-permissions.png)

### Trusted Devices
![Trusted Devices](screenshots/trusted-devices.png)

### Device Blocking
![Device Blocking](screenshots/device-blocking.png)

## Goals

- Control access to newly connected USB devices before drivers bind or storage mounts.
- Support **Smart Mode** (default) and **Strict Mode**.
- Provide clear, honest permission controls:
  - Allow once
  - Always trust this device
  - Charge only *(hardware/OS-dependent — software cannot universally cut 5V VBUS power)*
  - Allow file transfer
  - Allow selected device functions (composite devices)
  - Block device
  - Revoke permission
- Develop **Linux** support first while keeping explicit, honest abstraction boundaries for **Windows** and **macOS**.

## Architecture

```text
crates/
  usb-guardian-core/    # OS-independent Rust security engine (classifier, policy, store, audit, simulator)
  usb-guardian-os/      # Platform traits + read-only Linux sysfs reader + honest Windows/macOS stubs
  usb-guardian-daemon/  # Stage 3/4 privileged background daemon skeleton & IPC protocol
src-tauri/              # Thin Tauri 2 desktop shell (least-privilege capabilities, strict CSP)
src/                    # React + TypeScript + CSS dark cybersecurity UI
docs/                   # Architecture, Linux enforcement notes, development instructions
```

See [docs/architecture.md](docs/architecture.md), [docs/linux-enforcement.md](docs/linux-enforcement.md), and [docs/development.md](docs/development.md).

## Safety Guarantees (Current Release)

- No `sudo` commands or privileged operations.
- No writes to `/sys/bus/usb/devices/*/authorized` or `authorized_default`.
- No udev rule modifications, systemd services, or login autostart entries.
- No sensitive user data stored (serial numbers are SHA-256 hashed for trust fingerprints; no file contents or keystrokes are read).
- Simulation events are clearly labeled **`SIMULATION`**; host devices are labeled **`HOST · READ-ONLY`**.

## Quick Start

### Browser Preview (Frontend Simulation)

Requires only Node.js and npm:

```bash
npm install
npm run dev      # http://localhost:1420 (clearly labeled Browser Simulation)
npm test         # Vitest unit tests
npm run build    # TypeScript check + production Vite build
```

### Desktop App (Tauri 2 + Rust Backend + Read-Only Linux sysfs)

Requires Rust (`rustc` / `cargo` >= 1.80) and Tauri 2 Linux `-dev` packages (see [docs/development.md](docs/development.md)):

```bash
cargo test --workspace
npm run tauri dev
```

## Roadmap

- **Stage 1 (Done):** Workspace foundation, core security engine, OS abstraction, Tauri 2 shell, documentation.
- **Stage 2 (Verified & Hardened):**
  - Frontend: `npm run typecheck`, `npm test` (8/8), `npm run build`, and `npm audit` (**0 vulnerabilities**) passed.
  - Full Rust workspace (`usb-guardian-core`, `usb-guardian-os`, `usb-guardian-daemon`, `usb-guardian` Tauri shell): `cargo fmt --all -- --check`, `cargo test --workspace` (**25/25 passed**), `cargo clippy --workspace --all-targets -- -D warnings` (**0 warnings**), and `cargo build --workspace` passed on Rust `1.101.0`.
  - Desktop launch verified with `npm run tauri dev` (live window running in `SIMULATION MODE · READ-ONLY HOST`, owner-only `0600` `audit.jsonl` created with `source: "simulation"` events; read-only Linux `sysfs` reports real host devices `usb1`–`usb4`, `3-8`, `3-10`).
- **Stage 3 (Pending):** Real Linux enforcement via USBGuard IPC and/or kernel `sysfs` authorization + udev monitoring (requires explicit approval and experimental verification).
- **Stage 4 (Pending):** Independent privileged daemon, system tray (`libayatana-appindicator3`), opt-in login autostart, graceful shutdown/recovery.
- **Stage 5 (Pending):** Native Windows (`SetupAPI` / PnP / signed filter driver) and macOS (`IOKit` / Disk Arbitration / `EndpointSecurity` / `DriverKit`) integrations.
# USB-Guardian


# Development Guide

## Prerequisites

### For Frontend Simulation & Tests (works immediately)

- Node.js >= 20 (detected: `v24.24.0`)
- npm >= 10 (detected: `11.21.3`)

```bash
npm install
npm run typecheck
npm test
npm run build
npm run dev
```

When opened in a browser (`http://localhost:1420`), USB Guardian automatically detects that it is outside Tauri and runs the **Browser Simulation Adapter**, clearly labeled **`SIMULATION · BROWSER PREVIEW`**.

### Verified Toolchain Status (Ubuntu 26.04.1 LTS)

- Node.js `v24.24.0`, npm `11.21.3` — **installed** (`npm audit`: 0 vulnerabilities with `vite@^7.3.8`, `@vitejs/plugin-react@^5.2.0`, `vitest@^5.1.2`).
- Rust `1.101.0` (`rustc`, `cargo`, `clippy`, `rustfmt`) — **installed user-locally** in `$HOME/.rustup` / `$HOME/.cargo`.
- Tauri 2 Linux `-dev` packages — **installed and verified** (`webkit2gtk-4.1` `2.52.6`, `gtk+-3.0` `3.24.52`, `ayatana-appindicator3-0.1` `0.5.94`, `librsvg-2.0` `2.61.3`, `openssl` `3.5.5`).
- Full workspace (`cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --workspace`) and `npm run tauri dev` — **verified passing**.

### For Rust Backend & Tauri 2 Desktop App (Ubuntu / Debian)

Install Rust (user-local via `rustup`, no `sudo` needed for Rust itself):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Or install Ubuntu's packaged toolchain:

```bash
sudo apt install rustc cargo
```

Install Tauri v2 Linux system `-dev` dependencies (required to link WebKit2GTK 4.1, tray support, SVG, OpenSSL):

```bash
sudo apt update
sudo apt install libwebkit2gtk-4.1-dev \
  build-essential curl wget file \
  libxdo-dev libssl-dev \
  libayatana-appindicator3-dev librsvg2-dev
```

*(Optional later for Stage 3 Linux integration: `sudo apt install libudev-dev libdbus-1-dev usbguard`.)*

## Running Tests & Builds

```bash
# Frontend
npm run typecheck
npm test
npm run build

# Rust workspace (once Rust toolchain is installed)
cargo test --workspace
cargo clippy --workspace --all-targets

# Tauri 2 desktop app (once Rust + -dev packages are installed)
npm run tauri dev
npm run tauri build
```

## Notes on Wayland & System Tray

- On Ubuntu GNOME Wayland, Tauri uses WebKit2GTK 4.1. Subtle CSS alpha transparency degrades cleanly to solid dark surfaces where the compositor does not support window translucency.
- The `ubuntu-appindicators@ubuntu.com` extension and `libayatana-appindicator3-1` runtime library support the Stage 4 system tray integration.

## Security Reminders During Development

- Never run the UI or `npm run dev` as root.
- Stage 1 & 2 never write to `sysfs`, `udev`, or USB policies.
- Any real enforcement changes in Stage 3 must be explicitly approved and tested on disposable hardware.

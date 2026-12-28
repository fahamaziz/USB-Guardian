# Linux Enforcement Design Notes (Stage 3 Reference)

> **Status: Design only. Nothing described here is active in Stage 1 & Stage 2.**

## 1. Current Host Observation (Read-Only)

Inspected on Ubuntu 26.04.1 LTS (kernel `7.0.0-56-generic`):

- Root hubs `usb1`–`usb4` have `authorized=1` and `authorized_default=1`.
- Internal peripherals observed: `3-8` (`13d3:540a` Integrated Camera) and `3-10` (`8087:0026` Intel AX201 Bluetooth).
- `sysfs` files `/sys/bus/usb/devices/*/authorized` are `root:root 0644` (world-readable, root-writable).
- `usbguard` package `1.1.4+ds-2` is available in apt, currently not installed / inactive.

## 2. Two Enforcement Options

### Option A: USBGuard IPC Backend (Preferred when installed)

- **Why:** Reuses a mature, audited Linux USB authorization daemon instead of reinventing kernel policy enforcement.
- **How:**
  1. `usbguard-daemon` monitors kernel/udev events and enforces `allow`/`block`/`reject` rules before driver binding.
  2. `usb-guardian-daemon` (or Polkit-authorized client) communicates via USBGuard's D-Bus/IPC API (`IPCAllowedUsers` / `IPCAllowedGroups`).
  3. USB Guardian maps its `PolicyDecision` and `PermissionAction` to USBGuard rule syntax without shell interpolation.
- **Pros:** Battle-tested, handles initial boot-time allowlisting (`usbguard generate-policy`), supports per-interface rules (`with-interface`).
- **Cons:** Requires `usbguard` installed and configured; IPC access control must be locked down tightly.

### Option B: Direct Kernel `sysfs` + `udev` Netlink Backend

- **How:**
  1. Privileged `usb-guardian-daemon` sets `authorized_default=0` on external USB root hubs **only after** generating and verifying an allowlist of internal/boot devices (root hubs, internal keyboard/touchpad, camera, Bluetooth).
  2. Daemon listens to kernel `udev` netlink `add`/`remove` events.
  3. For each new device, reads descriptors from `sysfs`, evaluates `usb-guardian-core`, and writes `1` (allow) or `0` (block) to `authorized` (or per-interface `usb_interface/authorized` for `AllowSelectedFunctions`).
- **Risks:**
  - Lockout if boot/internal devices aren't allowlisted first.
  - Race conditions if `authorized_default` is left at `1` during startup.
  - Must never write directly to `sysfs` using untrusted strings or unvalidated paths (validate canonical path starts with `/sys/bus/usb/devices/`).

## 3. Storage Mount Prevention & "Charge Only"

- **File Transfer (`AllowFileTransfer`):** On Linux, even authorizing a device shouldn't silently auto-mount filesystems unless approved. Stage 3 should coordinate interface authorization (`08:xx:xx` Mass Storage, `06:01:01` PTP, MTP/ADB) and optionally policy rules for `udisks2`.
- **Charge Only (`ChargeOnly`):**
  - Writing `0` to `authorized` prevents data driver binding and enumeration use while keeping standard 5V power supplied on most ports.
  - Cutting *electrical* VBUS power requires hardware per-port power switching (PPPS) via USB hubs/USB-C PD controllers (e.g., `uhubctl`-compatible hubs), which **most laptop internal ports do not support**. USB Guardian must never promise universal electrical charging cutoff.

## 4. Safe Experimental Verification Plan (Future Stage 3)

Before claiming real enforcement works:
1. Obtain explicit user approval.
2. Back up existing USBGuard / sysfs state and document TTY/recovery steps.
3. Generate and verify an allowlist containing all internal hubs and critical input devices.
4. Test with a disposable USB flash drive (not the user's primary drive or keyboard/mouse).
5. Verify kernel logs (`dmesg` / `journalctl`) confirm the driver does **not** bind and no partition mounts while blocked.

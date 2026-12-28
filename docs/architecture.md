# USB Guardian — Architecture

## 1. Security Principle: UI ≠ Enforcement

A desktop window cannot stop a BadUSB keyboard from injecting keystrokes or a flash drive from mounting before the kernel binds its driver. USB Guardian separates **presentation**, **policy evaluation**, and **privileged enforcement** into distinct components:

1. **Desktop UI (`src/` + `src-tauri/`)** — Unprivileged. Displays device status, activity logs, settings, and permission prompts. Closing or crashing the UI must never drop enforcement.
2. **Core Security Engine (`crates/usb-guardian-core`)** — Pure, OS-independent Rust library (`unsafe_code = "deny"`). Owns the device model, deterministic classifier, Smart/Strict policy engine, permission validator, atomic JSON rule store, append-only audit log, and clearly tagged simulator.
3. **OS Integration Layer (`crates/usb-guardian-os`)** — Trait boundaries (`UsbObserver`, `UsbEnforcer`, `PlatformCapabilities`) separating platform specifics:
   - **Linux:** Stage 1/2 read-only `sysfs` enumeration (`sysfs_reader.rs`). Stage 3 will integrate USBGuard IPC / kernel `sysfs` authorization via the daemon.
   - **Windows:** Explicit `Unsupported` backend. Documents `SetupAPI` / PnP Device Installation Restrictions (pre-install block) and signed KMDF/UMDF filter driver requirements (runtime control).
   - **macOS:** Explicit `Unsupported` backend. Documents `IOKit` (enumeration), `Disk Arbitration` (mount interception), `EndpointSecurity` (`ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN` observability), and `USBDriverKit` VID/PID entitlement restrictions.
4. **Privileged Background Daemon (`crates/usb-guardian-daemon`)** — Stage 3/4. Runs independently of the UI, receives kernel/USBGuard events, evaluates `usb-guardian-core` policy, and applies OS authorization decisions. Communicates with `src-tauri` over a permission-restricted Unix domain socket with typed versioned JSON messages (`ipc.rs`).

## 2. Trust Boundaries

```text
[USB Hardware / Kernel]
        │  (Stage 3: authorized_default=0, netlink/udev, or USBGuard IPC)
        ▼
[usb-guardian-daemon (root / usbguard)]  ◄── Trust Boundary 1: OS privilege boundary
        │  (Unix domain socket + SO_PEERCRED + Polkit on policy writes)
        ▼
[src-tauri desktop shell (user)]         ◄── Trust Boundary 2: Tauri IPC capability boundary
        │  (strict CSP, typed invoke commands, no shell/fs plugin)
        ▼
[React + TypeScript WebView (untrusted UI context)]
```

In **Stage 1 & Stage 2**, `usb-guardian-daemon` is an unprivileged IPC/protocol skeleton and `src-tauri` runs `usb-guardian-core` in-process purely for **Simulation Mode** and **read-only** `sysfs` listing.

## 3. Policy Engine (`Smart` vs `Strict`)

Evaluation order is deterministic and deny-biased on ambiguity:

1. **Explicitly blocked fingerprint** → `Blocked` (always wins, even in Smart Mode).
2. **Active session `AllowOnce` grant** → `AllowedOnce` (not persisted across disconnects/restarts).
3. **Persisted rule match** (`TrustRule` keyed by `compute_fingerprint` digest):
   - If the device exposes **new** interface classes not covered by its saved `approved_signatures` (e.g., a previously trusted keyboard suddenly presents Mass Storage — classic BadUSB drift), escalate to `PendingApproval` with a `CompositeInterfaceDrift` warning.
   - `AlwaysTrust`: allows all approved interfaces.
   - `AllowFileTransfer`: allows **only** storage/PTP file-transfer interfaces (`08:*:*` Mass Storage or `06:01:01` PTP). Unrelated interfaces such as ADB (`ff:42:01`) remain blocked unless explicitly enabled via `AllowSelectedFunctions` or `AlwaysTrust`.
   - `AllowSelectedFunctions`: allows only the deduplicated user-selected interface numbers.
4. **Persisted `ChargeOnly` rule** → `ChargeOnly` (data blocked where OS supports it; UI carries hardware power caveat).
5. **Mode default:**
   - **Strict Mode:** Everything else → `PendingApproval` (must be denied until explicitly approved).
   - **Smart Mode:**
     - `MassStorage` (or any composite device containing Mass Storage) → `PendingApproval` (never silently allowed).
     - `AndroidDevice` (MTP/PTP/ADB/AOA) → `PendingApproval`.
     - `Hub` → `PendingApproval` with topology risk warning (downstream devices are evaluated independently).
     - `Keyboard` / `Mouse` (pure single-interface HID, non-composite) → `AllowedAuto` **only** if the user explicitly enabled `auto_approve_keyboards` / `auto_approve_mice` in Settings; otherwise `PendingApproval` (safer default against BadUSB).
     - `Unknown` / `Camera` / `Audio` / `Network` / `Composite` → `PendingApproval`.

## 4. Device Fingerprinting & Privacy

- USB serial numbers can be missing, generic (`0000`, `1234567890`), or spoofed.
- `compute_fingerprint` computes a deterministic SHA-256 digest (truncated to 16 bytes / 32 hex chars) over:
  - `vid` and `pid`
  - `device_class`, `device_subclass`, `device_protocol`
  - Sorted unique interface tuples `(class, subclass, protocol)`
  - Domain-separated SHA-256 serial hash (or `"no-serial"` when absent; raw serial is never persisted)
  - Intentionally **excludes** `port_path` so saved rules stay valid if a trusted device is plugged into a different USB port.
- Devices with missing or generic serial numbers are flagged (`weak_identity = true`) so the UI warns before clicking **Always trust**.
- Standalone browser preview (`src/simulation/engine.ts`) uses a deterministic non-cryptographic hash solely for in-memory simulation matching.

## 5. Persistence & Audit Log

- **Rule & settings store (`store.rs`):** Writes via sibling temporary file (`0600` on Unix) + `sync_all` + atomic rename to prevent corruption on crash/power loss. Stored under XDG config path (`~/.config/usb-guardian/state.json`). Updates in `src-tauri/src/state.rs` are **transactional**: staged state is persisted to disk *before* committing in-memory state or re-evaluating devices. If `state.json` fails JSON parsing, `load_with_recovery` renames it to `state.json.corrupt.<timestamp>-<uuid8>` (collision-safe) instead of silently overwriting it and logs a `Critical` `state_corrupt_recovered` event.
- **Audit log (`audit.rs`):** Append-only JSON Lines (`audit.jsonl`, `0600` on Unix) with 2 MiB single-generation rotation (`.jsonl.1`). Every launch logs `session_started` before seeding simulated devices. Every record tags `source` (`simulation` vs `host_readonly` vs `host_enforced`) so simulated events can never be confused with real hardware decisions.
  - **Known limitations:** Single-generation rotation drops older history past ~4 MiB total; entries are not yet cryptographically hash-chained or root-owned (tamper-resistance requires the Stage 3/4 privileged daemon); `read_recent` reads the active file into memory (bounded by the 2 MiB rotation threshold).

## 6. Security Review Notes (Stage 2 Hardening)

- **`AllowFileTransfer` least privilege:** Scoped strictly to Mass Storage (`08:*:*`) and PTP (`06:01:01`) interfaces. ADB (`ff:42:01`) and unrelated interfaces stay disabled unless explicitly authorized.
- **Transactional state updates:** `apply_permission`, `revoke_rule`, and `update_settings` persist staged `GuardianState` before mutating live memory or re-evaluating devices; failed saves never leave memory out of sync with disk.
- **`AllowOnce` guardrails:** Rejected for both `Blocked` and already-`Trusted` devices (requires explicit removal/revocation first) in both Rust and the permission dialog UI.
- **Dialog error handling & accessibility:** `PermissionDialog` stays open and displays backend errors inline if an action fails, supports `Escape` / backdrop close, and highlights weak-identity / critical-profile risks near **Always trust**.
- **Classification hardening:** Vendor-specific interface `(ff:ff:00)` is no longer blindly labeled `AndroidDevice`; composite devices containing a keyboard interface alongside audio/video keep the keystroke-injection warning even when they do not match the HID+Storage BadUSB profile.
- **Tauri shell posture:** Strict CSP (`default-src 'self'; script-src 'self'`), least-privilege `capabilities/default.json` (`core:default` only, no `shell` or broad `fs` plugins), and `host-*` device IDs are explicitly rejected for mutating commands.

## 7. Unfinished / Planned Components

- Privileged daemon execution & systemd unit (Stage 3/4).
- Real USBGuard IPC client & `udev` netlink watcher (Stage 3).
- Interface-level authorization & `udisks2` mount prevention (Stage 3).
- System tray integration & opt-in login autostart (Stage 4).
- Windows and macOS native backends (Stage 5).

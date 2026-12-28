/**
 * Browser-only simulation adapter used strictly when running outside the Tauri 2 shell
 * (e.g., `npm run dev` in a web browser). It mirrors `crates/usb-guardian-core` policy
 * rules so the Stage 2 prototype can be explored honestly without claiming host control.
 */

import type {
  AppSnapshot,
  AuditEvent,
  AuditSeverity,
  DeviceCategory,
  DeviceStatus,
  PermissionRequest,
  RiskLevel,
  SecuritySettings,
  SimulationScenario,
  TrustRule,
  UsbDevice,
  UsbInterface,
} from "../types/usb";
import { deviceDisplayName, formatHex4, interfaceTuple } from "../types/usb";

interface ScenarioSpec {
  vid: number;
  pid: number;
  deviceClass: number;
  manufacturer: string;
  product: string;
  weakIdentity: boolean;
  serialTag: string;
  category: DeviceCategory;
  risk: RiskLevel;
  warnings: string[];
  interfaces: Array<{
    number: number;
    class_code: number;
    subclass_code: number;
    protocol_code: number;
    label: string;
    category: DeviceCategory;
  }>;
}

const SCENARIOS: Record<SimulationScenario, ScenarioSpec> = {
  flash_drive: {
    vid: 0x0781,
    pid: 0x5581,
    deviceClass: 0x00,
    manufacturer: "SanDisk (Sim)",
    product: "Ultra USB 3.2 Flash Drive",
    weakIdentity: false,
    serialTag: "sim-flash-88219a",
    category: "mass_storage",
    risk: "high",
    warnings: ["Storage devices are always blocked until explicitly approved."],
    interfaces: [
      { number: 0, class_code: 0x08, subclass_code: 0x06, protocol_code: 0x50, label: "USB Mass Storage", category: "mass_storage" },
    ],
  },
  bad_usb_keystroke_injector: {
    vid: 0xdead,
    pid: 0xbeef,
    deviceClass: 0x00,
    manufacturer: "Generic (Sim)",
    product: "PocketDrive HID+Storage",
    weakIdentity: true,
    serialTag: "sim-badusb-0000",
    category: "composite",
    risk: "critical",
    warnings: [
      "Missing or generic serial number: this device cannot be reliably distinguished from clones.",
      "Composite HID + Storage/Network detected: matches common BadUSB keystroke-injection profile.",
    ],
    interfaces: [
      { number: 0, class_code: 0x03, subclass_code: 0x01, protocol_code: 0x01, label: "HID Keyboard (Boot)", category: "keyboard" },
      { number: 1, class_code: 0x08, subclass_code: 0x06, protocol_code: 0x50, label: "USB Mass Storage", category: "mass_storage" },
    ],
  },
  android_phone: {
    vid: 0x18d1,
    pid: 0x4ee7,
    deviceClass: 0x00,
    manufacturer: "Google (Sim)",
    product: "Pixel Android Device",
    weakIdentity: false,
    serialTag: "sim-pixel-44f2b1",
    category: "android_device",
    risk: "high",
    warnings: ["Mobile device may expose personal files, debugging (ADB), or network tethering."],
    interfaces: [
      { number: 0, class_code: 0x06, subclass_code: 0x01, protocol_code: 0x01, label: "PTP / Image Transfer", category: "android_device" },
      { number: 1, class_code: 0xff, subclass_code: 0x42, protocol_code: 0x01, label: "Android Debug Bridge (ADB)", category: "android_device" },
    ],
  },
  keyboard: {
    vid: 0x046d,
    pid: 0xc31c,
    deviceClass: 0x00,
    manufacturer: "Logitech (Sim)",
    product: "USB Mechanical Keyboard",
    weakIdentity: false,
    serialTag: "sim-kb-7710cc",
    category: "keyboard",
    risk: "medium",
    warnings: ["Keyboards can inject arbitrary keystrokes. Only approve hardware you physically recognize."],
    interfaces: [
      { number: 0, class_code: 0x03, subclass_code: 0x01, protocol_code: 0x01, label: "HID Keyboard (Boot)", category: "keyboard" },
    ],
  },
  mouse: {
    vid: 0x046d,
    pid: 0xc53f,
    deviceClass: 0x00,
    manufacturer: "Logitech (Sim)",
    product: "USB Wireless Mouse",
    weakIdentity: true,
    serialTag: "no-serial",
    category: "mouse",
    risk: "medium",
    warnings: ["Missing or generic serial number: this device cannot be reliably distinguished from clones."],
    interfaces: [
      { number: 0, class_code: 0x03, subclass_code: 0x01, protocol_code: 0x02, label: "HID Mouse (Boot)", category: "mouse" },
    ],
  },
  usb_hub: {
    vid: 0x2109,
    pid: 0x0817,
    deviceClass: 0x09,
    manufacturer: "VIA Labs (Sim)",
    product: "4-Port USB 3.0 Hub",
    weakIdentity: false,
    serialTag: "sim-hub-3004",
    category: "hub",
    risk: "medium",
    warnings: ["USB hubs expose downstream ports. Approving a hub does not trust child devices plugged into it."],
    interfaces: [
      { number: 0, class_code: 0x09, subclass_code: 0x00, protocol_code: 0x00, label: "USB Hub", category: "hub" },
    ],
  },
  unknown_device: {
    vid: 0x16c0,
    pid: 0x05dc,
    deviceClass: 0xff,
    manufacturer: "Unknown Vendor (Sim)",
    product: "Custom Serial Interface",
    weakIdentity: true,
    serialTag: "sim-unk-1234",
    category: "unknown",
    risk: "high",
    warnings: [
      "Missing or generic serial number: this device cannot be reliably distinguished from clones.",
      "Unrecognized device class requires manual verification.",
    ],
    interfaces: [
      { number: 0, class_code: 0xff, subclass_code: 0x00, protocol_code: 0x00, label: "Vendor / Other (ff:00:00)", category: "unknown" },
    ],
  },
  webcam: {
    vid: 0x046d,
    pid: 0x082d,
    deviceClass: 0xef,
    manufacturer: "Logitech (Sim)",
    product: "HD Pro Webcam",
    weakIdentity: false,
    serialTag: "sim-cam-5591",
    category: "composite",
    risk: "medium",
    warnings: ["Composite device exposes multiple functions; consider allowing only needed interfaces."],
    interfaces: [
      { number: 0, class_code: 0x0e, subclass_code: 0x01, protocol_code: 0x00, label: "USB Video / Camera", category: "camera" },
      { number: 1, class_code: 0x01, subclass_code: 0x01, protocol_code: 0x00, label: "USB Audio", category: "audio" },
    ],
  },
};

function makeId(prefix: string): string {
  const rand = Math.random().toString(16).slice(2, 10);
  return `${prefix}-${Date.now().toString(16)}-${rand}`;
}

function simpleStableHash(input: string): string {
  // Non-cryptographic deterministic ID solely for browser-preview simulation matching.
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0");
}

function isFileTransferInterface(iface: UsbInterface): boolean {
  return (
    iface.class_code === 0x08 ||
    (iface.class_code === 0x06 && iface.subclass_code === 0x01 && iface.protocol_code === 0x01)
  );
}

function deviceSignatures(device: UsbDevice): string[] {
  return Array.from(new Set(device.interfaces.map(interfaceTuple))).sort();
}

export function evaluateBrowserPolicy(
  device: UsbDevice,
  settings: SecuritySettings,
  rules: TrustRule[],
  sessionAllowOnce: Set<string>,
): { status: DeviceStatus; allowedInterfaces: number[]; message: string } {
  const blocked = rules.find((r) => r.fingerprint === device.fingerprint && r.disposition === "blocked");
  if (blocked) {
    return {
      status: "blocked",
      allowedInterfaces: [],
      message: `Blocked by persisted rule (${blocked.label}).`,
    };
  }
  if (sessionAllowOnce.has(device.id)) {
    return {
      status: "allowed_once",
      allowedInterfaces: device.interfaces.map((i) => i.number),
      message: "Temporarily allowed for this connection only (Allow once).",
    };
  }
  const rule = rules.find((r) => r.fingerprint === device.fingerprint);
  if (rule) {
    const currentSigs = deviceSignatures(device);
    const drift = currentSigs.some((s) => !rule.approved_signatures.includes(s));
    if (drift) {
      return {
        status: "pending_approval",
        allowedInterfaces: [],
        message: "Device presented unexpected new USB interfaces compared to its saved rule.",
      };
    }
    switch (rule.disposition) {
      case "trusted":
        return {
          status: "trusted",
          allowedInterfaces: device.interfaces.map((i) => i.number),
          message: `Matched saved trust rule (${rule.label}).`,
        };
      case "file_transfer_allowed": {
        const ftInterfaces = device.interfaces
          .filter(isFileTransferInterface)
          .map((i) => i.number);
        if (ftInterfaces.length === 0) {
          return {
            status: "pending_approval",
            allowedInterfaces: [],
            message:
              "Saved file-transfer rule matched, but this device exposes no storage/PTP file-transfer interface.",
          };
        }
        return {
          status: "partial_functions",
          allowedInterfaces: ftInterfaces,
          message: `File transfer allowed on ${ftInterfaces.length} storage/PTP interface(s) (${rule.label}); unrelated interfaces (e.g. ADB) remain blocked.`,
        };
      }
      case "selected_functions":
        return {
          status: "partial_functions",
          allowedInterfaces: [...rule.allowed_interfaces],
          message: `Allowed ${rule.allowed_interfaces.length} selected interface(s) per saved rule.`,
        };
      case "charge_only":
        return {
          status: "charge_only",
          allowedInterfaces: [],
          message: "Data interfaces blocked (Charge only; hardware charging power depends on port hardware).",
        };
      case "blocked":
        return {
          status: "blocked",
          allowedInterfaces: [],
          message: `Blocked by persisted rule (${rule.label}).`,
        };
    }
  }
  if (settings.mode === "strict") {
    return {
      status: "pending_approval",
      allowedInterfaces: [],
      message: "Strict Mode: all newly connected USB devices require explicit approval.",
    };
  }
  const pureSingle = device.interfaces.length === 1;
  if (device.category === "keyboard" && pureSingle && settings.auto_approve_keyboards) {
    return {
      status: "allowed_auto",
      allowedInterfaces: [device.interfaces[0].number],
      message: "Smart Mode auto-approved pure HID keyboard (enabled in Settings).",
    };
  }
  if (device.category === "mouse" && pureSingle && settings.auto_approve_mice) {
    return {
      status: "allowed_auto",
      allowedInterfaces: [device.interfaces[0].number],
      message: "Smart Mode auto-approved pure HID mouse (enabled in Settings).",
    };
  }
  if (device.category === "mass_storage") {
    return {
      status: "pending_approval",
      allowedInterfaces: [],
      message: "USB storage is blocked until explicitly approved.",
    };
  }
  if (device.category === "android_device") {
    return {
      status: "pending_approval",
      allowedInterfaces: [],
      message: "Android device requires explicit permission for data access.",
    };
  }
  if (device.category === "hub") {
    return {
      status: "pending_approval",
      allowedInterfaces: [],
      message: "USB hub detected: verify hardware before allowing downstream enumeration.",
    };
  }
  return {
    status: "pending_approval",
    allowedInterfaces: [],
    message: "Explicit approval required before this device can access the system.",
  };
}

function applyEval(device: UsbDevice, status: DeviceStatus, allowed: number[]): UsbDevice {
  return {
    ...device,
    status,
    interfaces: device.interfaces.map((iface) => ({
      ...iface,
      allowed:
        status === "allowed_auto" || status === "allowed_once" || status === "trusted"
          ? true
          : status === "partial_functions"
            ? allowed.includes(iface.number)
            : false,
    })),
  };
}

export class BrowserSimulationEngine {
  private settings: SecuritySettings = {
    mode: "smart",
    auto_approve_keyboards: false,
    auto_approve_mice: false,
    show_readonly_host_devices: true,
    start_minimized_to_tray: false,
  };
  private simulatedDevices: UsbDevice[] = [];
  private rules: TrustRule[] = [];
  private sessionAllowOnce = new Set<string>();
  private auditEvents: AuditEvent[] = [];
  private nextPort = 1;

  constructor() {
    this.logEvent(
      "info",
      "session_started",
      undefined,
      "Browser preview simulation active (in-memory only, resets on reload). Run inside Tauri 2 for Rust backend + read-only Linux sysfs detection.",
    );
    this.simulateConnect("flash_drive");
    this.simulateConnect("android_phone");
  }

  snapshot(): AppSnapshot {
    return {
      capabilities: {
        platform: "browser-preview",
        backend_name: "browser-simulation-adapter",
        supports_readonly_enumeration: false,
        enforcement_active: false,
        supports_interface_control: false,
        usbguard_available: false,
        guarantees_power_cutoff: false,
        status_summary:
          "Standalone browser preview — simulation only. Host USB detection requires the Tauri 2 desktop app; real blocking requires the Stage 3 daemon.",
      },
      settings: { ...this.settings },
      simulated_devices: this.simulatedDevices.map((d) => ({
        ...d,
        interfaces: d.interfaces.map((i) => ({ ...i })),
      })),
      host_devices: [],
      rules: this.rules.map((r) => ({ ...r })),
      audit_events: [...this.auditEvents],
      runtime_mode: "browser_simulation",
    };
  }

  simulateConnect(scenario: SimulationScenario): AppSnapshot {
    const spec = SCENARIOS[scenario];
    const port = this.nextPort++;
    const interfaces: UsbInterface[] = spec.interfaces.map((i) => ({ ...i, allowed: false }));
    const sigs = Array.from(new Set(interfaces.map(interfaceTuple))).sort();
    const fp = simpleStableHash(
      `${formatHex4(spec.vid)}:${formatHex4(spec.pid)}:${spec.deviceClass}:${spec.serialTag}:${sigs.join(",")}`,
    );
    const baseDevice: UsbDevice = {
      id: makeId("sim"),
      source: "simulation",
      vendor_id: spec.vid,
      product_id: spec.pid,
      device_class: spec.deviceClass,
      device_subclass: 0,
      device_protocol: 0,
      manufacturer: spec.manufacturer,
      product: spec.product,
      serial_hash: spec.serialTag === "no-serial" ? null : simpleStableHash(`serial:${spec.serialTag}`),
      weak_identity: spec.weakIdentity,
      port_path: `sim-bus1-p${port}`,
      fingerprint: fp,
      category: spec.category,
      risk_level: spec.risk,
      status: "pending_approval",
      warnings: [...spec.warnings],
      interfaces,
      connected_at: new Date().toISOString(),
      os_authorized: null,
    };

    const evalRes = evaluateBrowserPolicy(baseDevice, this.settings, this.rules, this.sessionAllowOnce);
    const finalDev = applyEval(baseDevice, evalRes.status, evalRes.allowedInterfaces);
    this.simulatedDevices.unshift(finalDev);
    const severity: AuditSeverity =
      finalDev.status === "blocked" || (finalDev.status === "pending_approval" && finalDev.risk_level === "critical")
        ? "critical"
        : finalDev.status === "pending_approval"
          ? "warning"
          : "info";
    this.logEvent(severity, "device_connected", finalDev, `[SIMULATION] Connected: ${evalRes.message}`);
    return this.snapshot();
  }

  simulateDisconnect(deviceId: string): AppSnapshot {
    const idx = this.simulatedDevices.findIndex((d) => d.id === deviceId);
    if (idx === -1) {
      throw new Error(`Device not found: ${deviceId}`);
    }
    const [removed] = this.simulatedDevices.splice(idx, 1);
    this.sessionAllowOnce.delete(deviceId);
    this.logEvent("info", "device_disconnected", removed, "[SIMULATION] Device disconnected; session-only grants cleared.");
    return this.snapshot();
  }

  applyPermission(req: PermissionRequest): AppSnapshot {
    const device = this.simulatedDevices.find((d) => d.id === req.device_id);
    if (!device) {
      throw new Error(`Device not found: ${req.device_id}`);
    }
    const now = new Date().toISOString();
    const sigs = deviceSignatures(device);

    const upsert = (rule: TrustRule) => {
      const existing = this.rules.findIndex((r) => r.fingerprint === rule.fingerprint);
      if (existing >= 0) {
        this.rules[existing] = rule;
      } else {
        this.rules.push(rule);
      }
    };

    switch (req.action) {
      case "allow_once": {
        const existing = this.rules.find((r) => r.fingerprint === device.fingerprint);
        if (existing?.disposition === "blocked") {
          throw new Error(
            "Device is explicitly blocked; remove the block rule first before using Allow once.",
          );
        }
        if (existing?.disposition === "trusted") {
          throw new Error(
            "Device already has an Always Trust rule; revoke it first before using Allow once.",
          );
        }
        this.sessionAllowOnce.add(device.id);
        this.logEvent("info", "permission_allow_once", device, "[SIMULATION] Allowed once for this session (not persisted).");
        break;
      }
      case "always_trust":
        this.sessionAllowOnce.delete(device.id);
        upsert({
          id: makeId("rule"),
          fingerprint: device.fingerprint,
          label: deviceDisplayName(device),
          vendor_id: device.vendor_id,
          product_id: device.product_id,
          category: device.category,
          disposition: "trusted",
          approved_signatures: sigs,
          allowed_interfaces: device.interfaces.map((i) => i.number),
          weak_identity: device.weak_identity,
          note: req.note ?? null,
          created_at: now,
          updated_at: now,
        });
        this.logEvent("info", "permission_always_trust", device, "[SIMULATION] Saved Always Trust rule for device fingerprint.");
        break;
      case "allow_file_transfer": {
        const ftIfaces = device.interfaces
          .filter(isFileTransferInterface)
          .map((i) => i.number);
        if (ftIfaces.length === 0) {
          throw new Error("Device exposes no storage or PTP file-transfer interface.");
        }
        this.sessionAllowOnce.delete(device.id);
        upsert({
          id: makeId("rule"),
          fingerprint: device.fingerprint,
          label: deviceDisplayName(device),
          vendor_id: device.vendor_id,
          product_id: device.product_id,
          category: device.category,
          disposition: "file_transfer_allowed",
          approved_signatures: sigs,
          allowed_interfaces: ftIfaces,
          weak_identity: device.weak_identity,
          note: req.note ?? null,
          created_at: now,
          updated_at: now,
        });
        this.logEvent(
          "info",
          "permission_file_transfer",
          device,
          `[SIMULATION] File transfer approved for interface(s) [${ftIfaces.join(", ")}]; unrelated interfaces (e.g. ADB) remain blocked.`,
        );
        break;
      }
      case "allow_selected_functions": {
        const valid = Array.from(
          new Set(
            req.selected_interfaces.filter((n) =>
              device.interfaces.some((i) => i.number === n),
            ),
          ),
        ).sort((a, b) => a - b);
        if (valid.length === 0) {
          throw new Error("Select at least one interface for Allow selected functions.");
        }
        this.sessionAllowOnce.delete(device.id);
        upsert({
          id: makeId("rule"),
          fingerprint: device.fingerprint,
          label: deviceDisplayName(device),
          vendor_id: device.vendor_id,
          product_id: device.product_id,
          category: device.category,
          disposition: "selected_functions",
          approved_signatures: sigs,
          allowed_interfaces: valid,
          weak_identity: device.weak_identity,
          note: req.note ?? null,
          created_at: now,
          updated_at: now,
        });
        this.logEvent("info", "permission_selected_functions", device, `[SIMULATION] Allowed selected interface(s): ${valid.join(", ")}.`);
        break;
      }
      case "charge_only":
        this.sessionAllowOnce.delete(device.id);
        upsert({
          id: makeId("rule"),
          fingerprint: device.fingerprint,
          label: deviceDisplayName(device),
          vendor_id: device.vendor_id,
          product_id: device.product_id,
          category: device.category,
          disposition: "charge_only",
          approved_signatures: sigs,
          allowed_interfaces: [],
          weak_identity: device.weak_identity,
          note: req.note ?? null,
          created_at: now,
          updated_at: now,
        });
        this.logEvent(
          "warning",
          "permission_charge_only",
          device,
          "[SIMULATION] Set to Charge Only (data blocked; electrical charging cutoff depends on hardware).",
        );
        break;
      case "block_device":
        this.sessionAllowOnce.delete(device.id);
        upsert({
          id: makeId("rule"),
          fingerprint: device.fingerprint,
          label: deviceDisplayName(device),
          vendor_id: device.vendor_id,
          product_id: device.product_id,
          category: device.category,
          disposition: "blocked",
          approved_signatures: sigs,
          allowed_interfaces: [],
          weak_identity: device.weak_identity,
          note: req.note ?? null,
          created_at: now,
          updated_at: now,
        });
        this.logEvent("critical", "permission_blocked", device, "[SIMULATION] Device blocked and added to block list.");
        break;
      case "revoke_permission":
        this.sessionAllowOnce.delete(device.id);
        this.rules = this.rules.filter((r) => r.fingerprint !== device.fingerprint);
        this.logEvent("warning", "permission_revoked", device, "[SIMULATION] Permission revoked; device returned to policy evaluation.");
        break;
    }

    this.reevaluateAll();
    return this.snapshot();
  }

  revokeRule(ruleId: string): AppSnapshot {
    const idx = this.rules.findIndex((r) => r.id === ruleId);
    if (idx === -1) {
      throw new Error(`Rule not found: ${ruleId}`);
    }
    const [removed] = this.rules.splice(idx, 1);
    this.reevaluateAll();
    this.auditEvents.unshift({
      id: makeId("evt"),
      timestamp: new Date().toISOString(),
      source: "simulation",
      severity: "warning",
      event_type: "rule_removed",
      vid_pid: `${formatHex4(removed.vendor_id)}:${formatHex4(removed.product_id)}`,
      device_name: removed.label,
      message: "Removed saved device rule and re-evaluated simulated devices.",
    });
    return this.snapshot();
  }

  updateSettings(settings: SecuritySettings): AppSnapshot {
    const modeChanged = settings.mode !== this.settings.mode;
    this.settings = { ...settings };
    this.reevaluateAll();
    this.logEvent(
      "info",
      "settings_updated",
      undefined,
      modeChanged ? `Security mode switched to ${settings.mode.toUpperCase()}.` : "Security settings updated.",
    );
    return this.snapshot();
  }

  private reevaluateAll(): void {
    this.simulatedDevices = this.simulatedDevices.map((dev) => {
      const ev = evaluateBrowserPolicy(dev, this.settings, this.rules, this.sessionAllowOnce);
      return applyEval(dev, ev.status, ev.allowedInterfaces);
    });
  }

  private logEvent(
    severity: AuditSeverity,
    eventType: string,
    device: UsbDevice | undefined,
    message: string,
  ): void {
    this.auditEvents.unshift({
      id: makeId("evt"),
      timestamp: new Date().toISOString(),
      source: "simulation",
      severity,
      event_type: eventType,
      device_id: device?.id ?? null,
      vid_pid: device ? `${formatHex4(device.vendor_id)}:${formatHex4(device.product_id)}` : null,
      device_name: device ? deviceDisplayName(device) : null,
      message,
    });
    if (this.auditEvents.length > 200) {
      this.auditEvents.length = 200;
    }
  }
}

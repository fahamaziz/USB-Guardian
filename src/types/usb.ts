export type DeviceSource = "simulation" | "host_readonly" | "host_enforced";

export type DeviceCategory =
  | "keyboard"
  | "mouse"
  | "hid_other"
  | "mass_storage"
  | "android_device"
  | "hub"
  | "camera"
  | "audio"
  | "network"
  | "bluetooth"
  | "composite"
  | "unknown";

export type RiskLevel = "low" | "medium" | "high" | "critical";

export type DeviceStatus =
  | "pending_approval"
  | "allowed_auto"
  | "allowed_once"
  | "trusted"
  | "partial_functions"
  | "charge_only"
  | "blocked"
  | "observed_readonly";

export type SecurityMode = "smart" | "strict";

export type PermissionAction =
  | "allow_once"
  | "always_trust"
  | "charge_only"
  | "allow_file_transfer"
  | "allow_selected_functions"
  | "block_device"
  | "revoke_permission";

export type RuleDisposition =
  | "trusted"
  | "file_transfer_allowed"
  | "selected_functions"
  | "charge_only"
  | "blocked";

export type AuditSeverity = "info" | "warning" | "critical";

export type SimulationScenario =
  | "flash_drive"
  | "bad_usb_keystroke_injector"
  | "android_phone"
  | "keyboard"
  | "mouse"
  | "usb_hub"
  | "unknown_device"
  | "webcam";

export interface UsbInterface {
  number: number;
  class_code: number;
  subclass_code: number;
  protocol_code: number;
  label: string;
  category: DeviceCategory;
  allowed: boolean;
}

export interface UsbDevice {
  id: string;
  source: DeviceSource;
  vendor_id: number;
  product_id: number;
  device_class: number;
  device_subclass: number;
  device_protocol: number;
  manufacturer: string | null;
  product: string;
  serial_hash: string | null;
  weak_identity: boolean;
  port_path: string;
  fingerprint: string;
  category: DeviceCategory;
  risk_level: RiskLevel;
  status: DeviceStatus;
  warnings: string[];
  interfaces: UsbInterface[];
  connected_at: string;
  os_authorized: boolean | null;
}

export interface TrustRule {
  id: string;
  fingerprint: string;
  label: string;
  vendor_id: number;
  product_id: number;
  category: DeviceCategory;
  disposition: RuleDisposition;
  approved_signatures: string[];
  allowed_interfaces: number[];
  weak_identity: boolean;
  note: string | null;
  created_at: string;
  updated_at: string;
}

export interface SecuritySettings {
  mode: SecurityMode;
  auto_approve_keyboards: boolean;
  auto_approve_mice: boolean;
  show_readonly_host_devices: boolean;
  start_minimized_to_tray: boolean;
}

export interface PermissionRequest {
  device_id: string;
  action: PermissionAction;
  selected_interfaces: number[];
  note?: string | null;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  source: DeviceSource;
  severity: AuditSeverity;
  event_type: string;
  device_id?: string | null;
  vid_pid?: string | null;
  device_name?: string | null;
  message: string;
}

export interface PlatformCapabilities {
  platform: string;
  backend_name: string;
  supports_readonly_enumeration: boolean;
  enforcement_active: boolean;
  supports_interface_control: boolean;
  usbguard_available: boolean;
  guarantees_power_cutoff: boolean;
  status_summary: string;
}

export interface AppSnapshot {
  capabilities: PlatformCapabilities;
  settings: SecuritySettings;
  simulated_devices: UsbDevice[];
  host_devices: UsbDevice[];
  rules: TrustRule[];
  audit_events: AuditEvent[];
  runtime_mode: "tauri_simulation" | "browser_simulation";
}

export type NavSection =
  | "dashboard"
  | "connected"
  | "trusted"
  | "blocked"
  | "logs"
  | "settings";

export const SIMULATION_SCENARIOS: Array<{
  id: SimulationScenario;
  label: string;
  subtitle: string;
  risk: RiskLevel;
}> = [
  { id: "flash_drive", label: "USB Flash Drive", subtitle: "Mass Storage (always prompted)", risk: "high" },
  { id: "bad_usb_keystroke_injector", label: "BadUSB Composite", subtitle: "HID Keyboard + Mass Storage", risk: "critical" },
  { id: "android_phone", label: "Android Phone", subtitle: "PTP + ADB data interfaces", risk: "high" },
  { id: "keyboard", label: "USB Keyboard", subtitle: "Pure HID boot keyboard", risk: "medium" },
  { id: "mouse", label: "Wireless Mouse", subtitle: "HID mouse (missing serial)", risk: "medium" },
  { id: "usb_hub", label: "4-Port USB Hub", subtitle: "Exposes downstream ports", risk: "medium" },
  { id: "unknown_device", label: "Unknown Device", subtitle: "Vendor-specific interface", risk: "high" },
  { id: "webcam", label: "HD Webcam", subtitle: "Video + Audio composite", risk: "low" },
];

export function formatHex4(value: number): string {
  return value.toString(16).padStart(4, "0");
}

export function formatHex2(value: number): string {
  return value.toString(16).padStart(2, "0");
}

export function interfaceTuple(iface: UsbInterface): string {
  return `${formatHex2(iface.class_code)}:${formatHex2(iface.subclass_code)}:${formatHex2(iface.protocol_code)}`;
}

export function deviceDisplayName(device: UsbDevice): string {
  const m = device.manufacturer?.trim();
  const p = device.product.trim();
  if (m && !p.startsWith(m)) {
    return `${m} ${p}`;
  }
  return p;
}

export function categoryLabel(category: DeviceCategory): string {
  switch (category) {
    case "keyboard": return "Keyboard";
    case "mouse": return "Mouse";
    case "hid_other": return "HID Device";
    case "mass_storage": return "USB Storage";
    case "android_device": return "Android Phone";
    case "hub": return "USB Hub";
    case "camera": return "Camera";
    case "audio": return "Audio";
    case "network": return "Network Adapter";
    case "bluetooth": return "Bluetooth";
    case "composite": return "Composite";
    case "unknown": return "Unknown";
  }
}

export function statusLabel(status: DeviceStatus): string {
  switch (status) {
    case "pending_approval": return "Pending Approval";
    case "allowed_auto": return "Allowed (Auto)";
    case "allowed_once": return "Allowed Once";
    case "trusted": return "Trusted";
    case "partial_functions": return "Selected Functions";
    case "charge_only": return "Charge Only";
    case "blocked": return "Blocked";
    case "observed_readonly": return "Read-Only";
  }
}

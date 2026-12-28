import { invoke } from "@tauri-apps/api/core";
import { BrowserSimulationEngine } from "../simulation/engine";
import type {
  AppSnapshot,
  PermissionRequest,
  SecuritySettings,
  SimulationScenario,
} from "../types/usb";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

let fallbackEngine: BrowserSimulationEngine | null = null;
function browserEngine(): BrowserSimulationEngine {
  if (!fallbackEngine) {
    fallbackEngine = new BrowserSimulationEngine();
  }
  return fallbackEngine;
}

export async function getSnapshot(): Promise<AppSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AppSnapshot>("get_snapshot");
  }
  return browserEngine().snapshot();
}

export async function refreshHostDevices(): Promise<AppSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AppSnapshot>("refresh_host_devices");
  }
  return browserEngine().snapshot();
}

export async function simulateConnect(scenario: SimulationScenario): Promise<AppSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AppSnapshot>("simulate_connect", { scenario });
  }
  return browserEngine().simulateConnect(scenario);
}

export async function simulateDisconnect(deviceId: string): Promise<AppSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AppSnapshot>("simulate_disconnect", { deviceId });
  }
  return browserEngine().simulateDisconnect(deviceId);
}

export async function applyPermission(request: PermissionRequest): Promise<AppSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AppSnapshot>("apply_permission", { request });
  }
  return browserEngine().applyPermission(request);
}

export async function revokeRule(ruleId: string): Promise<AppSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AppSnapshot>("revoke_rule", { ruleId });
  }
  return browserEngine().revokeRule(ruleId);
}

export async function updateSettings(settings: SecuritySettings): Promise<AppSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AppSnapshot>("update_settings", { settings });
  }
  return browserEngine().updateSettings(settings);
}

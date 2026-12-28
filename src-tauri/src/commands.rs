//! Typed Tauri IPC commands delegating to [`AppState`].

#![allow(missing_docs)]

use tauri::State;
use usb_guardian_core::{PermissionRequest, SecuritySettings, SimulationScenario};

use crate::state::{AppSnapshot, AppState};

fn lock_err() -> String {
    "internal state lock poisoned".to_string()
}

/// Returns the complete current application snapshot.
#[tauri::command]
pub fn get_snapshot(state: State<'_, AppState>) -> Result<AppSnapshot, String> {
    let guard = state.inner.lock().map_err(|_| lock_err())?;
    Ok(guard.snapshot())
}

/// Refreshes read-only host USB device metadata without modifying any OS state.
#[tauri::command]
pub fn refresh_host_devices(state: State<'_, AppState>) -> Result<AppSnapshot, String> {
    let mut guard = state.inner.lock().map_err(|_| lock_err())?;
    guard.refresh_host_devices();
    Ok(guard.snapshot())
}

/// Spawns a clearly labeled simulated USB device event.
#[tauri::command]
pub fn simulate_connect(
    state: State<'_, AppState>,
    scenario: SimulationScenario,
) -> Result<AppSnapshot, String> {
    let mut guard = state.inner.lock().map_err(|_| lock_err())?;
    guard.spawn_simulated(scenario);
    Ok(guard.snapshot())
}

/// Disconnects a simulated USB device and clears session-only grants.
#[tauri::command]
pub fn simulate_disconnect(
    state: State<'_, AppState>,
    device_id: String,
) -> Result<AppSnapshot, String> {
    let mut guard = state.inner.lock().map_err(|_| lock_err())?;
    guard
        .disconnect_simulated(&device_id)
        .map_err(|e| e.to_string())?;
    Ok(guard.snapshot())
}

/// Applies a user permission decision to a simulated device (host read-only devices are rejected).
#[tauri::command]
pub fn apply_permission(
    state: State<'_, AppState>,
    request: PermissionRequest,
) -> Result<AppSnapshot, String> {
    let mut guard = state.inner.lock().map_err(|_| lock_err())?;
    guard.apply_permission(request).map_err(|e| e.to_string())?;
    Ok(guard.snapshot())
}

/// Removes a saved trust/block rule by ID.
#[tauri::command]
pub fn revoke_rule(state: State<'_, AppState>, rule_id: String) -> Result<AppSnapshot, String> {
    let mut guard = state.inner.lock().map_err(|_| lock_err())?;
    guard.revoke_rule(&rule_id).map_err(|e| e.to_string())?;
    Ok(guard.snapshot())
}

/// Updates security settings (`Smart`/`Strict` mode and preferences).
#[tauri::command]
pub fn update_settings(
    state: State<'_, AppState>,
    settings: SecuritySettings,
) -> Result<AppSnapshot, String> {
    let mut guard = state.inner.lock().map_err(|_| lock_err())?;
    guard.update_settings(settings).map_err(|e| e.to_string())?;
    Ok(guard.snapshot())
}

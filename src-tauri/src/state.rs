//! Managed Tauri application state wrapping `usb-guardian-core` and read-only OS inspection.

use std::collections::HashSet;
use std::sync::Mutex;

use chrono::Utc;
use serde::Serialize;
use usb_guardian_core::{
    evaluate_policy, AuditEvent, AuditLog, AuditSeverity, DeviceSource, DeviceStatus,
    GuardianError, GuardianState, PermissionAction, PermissionRequest, Result, RuleDisposition,
    RuleStore, SecuritySettings, SimulationScenario, Simulator, TrustRule, UsbDevice,
};
use usb_guardian_os::{
    current_platform_capabilities, read_host_devices_readonly, PlatformCapabilities,
};
use uuid::Uuid;

/// Complete state snapshot sent to the React frontend.
#[derive(Debug, Clone, Serialize)]
pub struct AppSnapshot {
    /// Truthful OS backend capabilities (never claims unimplemented enforcement).
    pub capabilities: PlatformCapabilities,
    /// Current security settings (`Smart` vs `Strict`, HID opt-ins, etc.).
    pub settings: SecuritySettings,
    /// Active simulated devices.
    pub simulated_devices: Vec<UsbDevice>,
    /// Optional read-only host devices (no controls active).
    pub host_devices: Vec<UsbDevice>,
    /// Persisted trust, scoped, charge-only, and block rules.
    pub rules: Vec<TrustRule>,
    /// Recent audit trail events (newest first).
    pub audit_events: Vec<AuditEvent>,
    /// Runtime label confirming Stage 2 status.
    pub runtime_mode: String,
}

/// Thread-safe inner state guarded by a mutex.
pub struct InnerState {
    store: RuleStore,
    audit_log: AuditLog,
    persisted: GuardianState,
    simulated_devices: Vec<UsbDevice>,
    host_devices: Vec<UsbDevice>,
    session_allow_once: HashSet<String>,
    simulator: Simulator,
    next_sim_port: usize,
    recent_events: Vec<AuditEvent>,
}

/// Tauri managed state handle.
pub struct AppState {
    /// Synchronized engine state.
    pub inner: Mutex<InnerState>,
}

impl AppState {
    /// Initializes persistent store, audit log, optional read-only host snapshot, and initial simulated devices.
    pub fn initialize() -> Self {
        let store = RuleStore::default_user_store().unwrap_or_else(|_| {
            RuleStore::with_path(std::env::temp_dir().join("usb-guardian-state.json"))
        });
        let audit_log = AuditLog::default_user_log().unwrap_or_else(|_| {
            AuditLog::with_path(std::env::temp_dir().join("usb-guardian-audit.jsonl"))
        });
        let inner = InnerState::with_stores(store, audit_log, true);
        Self {
            inner: Mutex::new(inner),
        }
    }
}

impl InnerState {
    /// Builds an `InnerState` with explicit store and audit log paths (also used by unit tests).
    pub fn with_stores(store: RuleStore, audit_log: AuditLog, load_host: bool) -> Self {
        let (persisted, recovered_corrupt) = match store.load_with_recovery() {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("USB Guardian failed to load persisted state: {err}");
                (GuardianState::default(), None)
            }
        };
        let mut historical_events = audit_log.read_recent(150).unwrap_or_default();
        let host_devices = if load_host {
            read_host_devices_readonly().unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut inner = Self {
            store,
            audit_log,
            persisted,
            simulated_devices: Vec::new(),
            host_devices,
            session_allow_once: HashSet::new(),
            simulator: Simulator::new(),
            next_sim_port: 1,
            recent_events: Vec::new(),
        };

        // Always record session_started first on every launch (before seeded device events).
        inner.record_event(
            DeviceSource::Simulation,
            AuditSeverity::Info,
            "session_started",
            None,
            None,
            None,
            "USB Guardian started in Stage 2 Simulation Mode (host devices are read-only).",
        );

        if let Some(backup_path) = recovered_corrupt {
            inner.record_event(
                DeviceSource::Simulation,
                AuditSeverity::Critical,
                "state_corrupt_recovered",
                None,
                None,
                None,
                format!(
                    "Corrupt state.json detected and moved to {} before resetting to safe defaults (no auto-approval).",
                    backup_path.display()
                ),
            );
        }

        // Pre-seed two clearly tagged simulated devices so the Stage 2 dashboard is immediately useful.
        let _ = inner.spawn_simulated(SimulationScenario::FlashDrive);
        let _ = inner.spawn_simulated(SimulationScenario::AndroidPhone);

        // Place prior-session audit events after this launch's events (newest first).
        if !historical_events.is_empty() {
            inner.recent_events.append(&mut historical_events);
            inner.recent_events.truncate(200);
        }

        inner
    }

    /// Builds a consistent snapshot for the frontend.
    pub fn snapshot(&self) -> AppSnapshot {
        AppSnapshot {
            capabilities: current_platform_capabilities(),
            settings: self.persisted.settings.clone(),
            simulated_devices: self.simulated_devices.clone(),
            host_devices: if self.persisted.settings.show_readonly_host_devices {
                self.host_devices.clone()
            } else {
                Vec::new()
            },
            rules: self.persisted.rules.clone(),
            audit_events: self.recent_events.clone(),
            runtime_mode: "tauri_simulation".into(),
        }
    }

    /// Refreshes read-only host USB devices via `usb-guardian-os`.
    pub fn refresh_host_devices(&mut self) {
        if let Ok(devs) = read_host_devices_readonly() {
            self.host_devices = devs;
        }
    }

    /// Spawns a new clearly tagged simulated device and evaluates policy immediately.
    pub fn spawn_simulated(&mut self, scenario: SimulationScenario) -> UsbDevice {
        let port_index = self.next_sim_port;
        self.next_sim_port += 1;
        let mut device = self.simulator.spawn(scenario, port_index);
        let eval = evaluate_policy(
            &device,
            &self.persisted.settings,
            &self.persisted.rules,
            &self.session_allow_once,
        );
        apply_evaluation(&mut device, &eval.status, &eval.allowed_interfaces);

        let severity = match eval.status {
            DeviceStatus::Blocked => AuditSeverity::Critical,
            DeviceStatus::PendingApproval => {
                if device.risk_level == usb_guardian_core::RiskLevel::Critical {
                    AuditSeverity::Critical
                } else {
                    AuditSeverity::Warning
                }
            }
            _ => AuditSeverity::Info,
        };

        self.record_event(
            DeviceSource::Simulation,
            severity,
            "device_connected",
            Some(device.id.clone()),
            Some(device.vid_pid()),
            Some(device.display_name()),
            format!("[SIMULATION] Connected: {}", eval.message),
        );
        self.simulated_devices.insert(0, device.clone());
        device
    }

    /// Removes a simulated device and clears any ephemeral `AllowOnce` grant for it.
    pub fn disconnect_simulated(&mut self, device_id: &str) -> Result<()> {
        let idx = self
            .simulated_devices
            .iter()
            .position(|d| d.id == device_id)
            .ok_or_else(|| GuardianError::DeviceNotFound(device_id.to_string()))?;
        let removed = self.simulated_devices.remove(idx);
        self.session_allow_once.remove(device_id);
        self.record_event(
            DeviceSource::Simulation,
            AuditSeverity::Info,
            "device_disconnected",
            Some(removed.id.clone()),
            Some(removed.vid_pid()),
            Some(removed.display_name()),
            "[SIMULATION] Device disconnected; session-only grants cleared.",
        );
        Ok(())
    }

    /// Applies a validated permission decision strictly to simulated devices in Stage 2.
    ///
    /// Changes are staged and persisted to disk **before** committing in-memory state or
    /// re-evaluating devices, so a failed save never causes UI/disk divergence.
    pub fn apply_permission(&mut self, request: PermissionRequest) -> Result<()> {
        request.validate()?;

        if request.device_id.starts_with("host-") {
            return Err(GuardianError::ReadOnlyHostDevice);
        }

        let idx = self
            .simulated_devices
            .iter()
            .position(|d| d.id == request.device_id)
            .ok_or_else(|| GuardianError::DeviceNotFound(request.device_id.clone()))?;

        let device_snapshot = self.simulated_devices[idx].clone();
        let now = Utc::now();

        let mut next_state = self.persisted.clone();
        let mut next_allow_once = self.session_allow_once.clone();
        let mut requires_disk_save = true;

        let (event_type, severity, msg) = match request.action {
            PermissionAction::AllowOnce => {
                if let Some(existing) = next_state
                    .rules
                    .iter()
                    .find(|r| r.fingerprint == device_snapshot.fingerprint)
                {
                    if existing.disposition == RuleDisposition::Blocked {
                        return Err(GuardianError::InvalidPermission(
                            "device is explicitly blocked; remove the block rule first before using Allow once".into(),
                        ));
                    }
                    if existing.disposition == RuleDisposition::Trusted {
                        return Err(GuardianError::InvalidPermission(
                            "device already has an Always Trust rule; revoke it first before using Allow once".into(),
                        ));
                    }
                }
                requires_disk_save = false;
                next_allow_once.insert(device_snapshot.id.clone());
                (
                    "permission_allow_once",
                    AuditSeverity::Info,
                    "[SIMULATION] Allowed once for this session (not persisted).".to_string(),
                )
            }
            PermissionAction::AlwaysTrust => {
                next_allow_once.remove(&device_snapshot.id);
                next_state.upsert_rule(TrustRule {
                    id: Uuid::new_v4().to_string(),
                    fingerprint: device_snapshot.fingerprint.clone(),
                    label: device_snapshot.display_name(),
                    vendor_id: device_snapshot.vendor_id,
                    product_id: device_snapshot.product_id,
                    category: device_snapshot.category,
                    disposition: RuleDisposition::Trusted,
                    approved_signatures: device_snapshot.interface_signatures(),
                    allowed_interfaces: device_snapshot
                        .interfaces
                        .iter()
                        .map(|i| i.number)
                        .collect(),
                    weak_identity: device_snapshot.weak_identity,
                    note: request.note.clone(),
                    created_at: now,
                    updated_at: now,
                });
                (
                    "permission_always_trust",
                    AuditSeverity::Info,
                    "[SIMULATION] Saved Always Trust rule for device fingerprint.".to_string(),
                )
            }
            PermissionAction::AllowFileTransfer => {
                let ft_ifaces: Vec<u8> = device_snapshot
                    .interfaces
                    .iter()
                    .filter(|i| i.is_file_transfer_interface())
                    .map(|i| i.number)
                    .collect();
                if ft_ifaces.is_empty() {
                    return Err(GuardianError::InvalidPermission(
                        "device exposes no storage or PTP file-transfer interface".into(),
                    ));
                }
                next_allow_once.remove(&device_snapshot.id);
                next_state.upsert_rule(TrustRule {
                    id: Uuid::new_v4().to_string(),
                    fingerprint: device_snapshot.fingerprint.clone(),
                    label: device_snapshot.display_name(),
                    vendor_id: device_snapshot.vendor_id,
                    product_id: device_snapshot.product_id,
                    category: device_snapshot.category,
                    disposition: RuleDisposition::FileTransferAllowed,
                    approved_signatures: device_snapshot.interface_signatures(),
                    allowed_interfaces: ft_ifaces.clone(),
                    weak_identity: device_snapshot.weak_identity,
                    note: request.note.clone(),
                    created_at: now,
                    updated_at: now,
                });
                (
                    "permission_file_transfer",
                    AuditSeverity::Info,
                    format!(
                        "[SIMULATION] File transfer approved for interface(s) {ft_ifaces:?}; unrelated interfaces (e.g. ADB) remain blocked."
                    ),
                )
            }
            PermissionAction::AllowSelectedFunctions => {
                let mut allowed_ifaces: Vec<u8> = request
                    .selected_interfaces
                    .iter()
                    .copied()
                    .filter(|n| device_snapshot.interfaces.iter().any(|i| i.number == *n))
                    .collect();
                allowed_ifaces.sort_unstable();
                allowed_ifaces.dedup();
                if allowed_ifaces.is_empty() {
                    return Err(GuardianError::InvalidPermission(
                        "no valid interface numbers matched this device".into(),
                    ));
                }
                next_allow_once.remove(&device_snapshot.id);
                next_state.upsert_rule(TrustRule {
                    id: Uuid::new_v4().to_string(),
                    fingerprint: device_snapshot.fingerprint.clone(),
                    label: device_snapshot.display_name(),
                    vendor_id: device_snapshot.vendor_id,
                    product_id: device_snapshot.product_id,
                    category: device_snapshot.category,
                    disposition: RuleDisposition::SelectedFunctions,
                    approved_signatures: device_snapshot.interface_signatures(),
                    allowed_interfaces: allowed_ifaces.clone(),
                    weak_identity: device_snapshot.weak_identity,
                    note: request.note.clone(),
                    created_at: now,
                    updated_at: now,
                });
                (
                    "permission_selected_functions",
                    AuditSeverity::Info,
                    format!("[SIMULATION] Allowed selected interface(s): {allowed_ifaces:?}."),
                )
            }
            PermissionAction::ChargeOnly => {
                next_allow_once.remove(&device_snapshot.id);
                next_state.upsert_rule(TrustRule {
                    id: Uuid::new_v4().to_string(),
                    fingerprint: device_snapshot.fingerprint.clone(),
                    label: device_snapshot.display_name(),
                    vendor_id: device_snapshot.vendor_id,
                    product_id: device_snapshot.product_id,
                    category: device_snapshot.category,
                    disposition: RuleDisposition::ChargeOnly,
                    approved_signatures: device_snapshot.interface_signatures(),
                    allowed_interfaces: Vec::new(),
                    weak_identity: device_snapshot.weak_identity,
                    note: request.note.clone(),
                    created_at: now,
                    updated_at: now,
                });
                (
                    "permission_charge_only",
                    AuditSeverity::Warning,
                    "[SIMULATION] Set to Charge Only (data blocked; electrical power cutoff depends on hardware)."
                        .to_string(),
                )
            }
            PermissionAction::BlockDevice => {
                next_allow_once.remove(&device_snapshot.id);
                next_state.upsert_rule(TrustRule {
                    id: Uuid::new_v4().to_string(),
                    fingerprint: device_snapshot.fingerprint.clone(),
                    label: device_snapshot.display_name(),
                    vendor_id: device_snapshot.vendor_id,
                    product_id: device_snapshot.product_id,
                    category: device_snapshot.category,
                    disposition: RuleDisposition::Blocked,
                    approved_signatures: device_snapshot.interface_signatures(),
                    allowed_interfaces: Vec::new(),
                    weak_identity: device_snapshot.weak_identity,
                    note: request.note.clone(),
                    created_at: now,
                    updated_at: now,
                });
                (
                    "permission_blocked",
                    AuditSeverity::Critical,
                    "[SIMULATION] Device blocked and added to persisted block list.".to_string(),
                )
            }
            PermissionAction::RevokePermission => {
                next_allow_once.remove(&device_snapshot.id);
                next_state.remove_rule_by_fingerprint(&device_snapshot.fingerprint);
                (
                    "permission_revoked",
                    AuditSeverity::Warning,
                    "[SIMULATION] Permission revoked; device returned to policy evaluation."
                        .to_string(),
                )
            }
        };

        // Transactional commit: persist staged state to disk before mutating live memory.
        if requires_disk_save {
            self.store.save(&next_state)?;
        }
        self.persisted = next_state;
        self.session_allow_once = next_allow_once;
        self.reevaluate_all_simulated();

        let dev_vid_pid = device_snapshot.vid_pid();
        let dev_name = device_snapshot.display_name();
        self.record_event(
            DeviceSource::Simulation,
            severity,
            event_type,
            Some(device_snapshot.id),
            Some(dev_vid_pid),
            Some(dev_name),
            msg,
        );
        Ok(())
    }

    /// Removes a persisted rule by UUID and re-evaluates active simulated devices transactionally.
    pub fn revoke_rule(&mut self, rule_id: &str) -> Result<()> {
        let mut next_state = self.persisted.clone();
        let removed = next_state
            .remove_rule_by_id(rule_id)
            .ok_or_else(|| GuardianError::RuleNotFound(rule_id.to_string()))?;
        self.store.save(&next_state)?;
        self.persisted = next_state;
        self.reevaluate_all_simulated();
        self.record_event(
            DeviceSource::Simulation,
            AuditSeverity::Warning,
            "rule_removed",
            None,
            Some(format!(
                "{:04x}:{:04x}",
                removed.vendor_id, removed.product_id
            )),
            Some(removed.label),
            "Removed saved device rule and re-evaluated simulated devices.",
        );
        Ok(())
    }

    /// Updates security settings transactionally and re-evaluates active simulated devices.
    pub fn update_settings(&mut self, settings: SecuritySettings) -> Result<()> {
        let mode_changed = settings.mode != self.persisted.settings.mode;
        let mut next_state = self.persisted.clone();
        next_state.settings = settings.clone();
        self.store.save(&next_state)?;
        self.persisted = next_state;
        self.reevaluate_all_simulated();

        let msg = if mode_changed {
            format!("Security mode switched to {:?}.", settings.mode)
        } else {
            "Security settings updated.".to_string()
        };
        self.record_event(
            DeviceSource::Simulation,
            AuditSeverity::Info,
            "settings_updated",
            None,
            None,
            None,
            msg,
        );
        Ok(())
    }

    fn reevaluate_all_simulated(&mut self) {
        for dev in &mut self.simulated_devices {
            let eval = evaluate_policy(
                dev,
                &self.persisted.settings,
                &self.persisted.rules,
                &self.session_allow_once,
            );
            apply_evaluation(dev, &eval.status, &eval.allowed_interfaces);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_event(
        &mut self,
        source: DeviceSource,
        severity: AuditSeverity,
        event_type: &str,
        device_id: Option<String>,
        vid_pid: Option<String>,
        device_name: Option<String>,
        message: impl Into<String>,
    ) {
        let event = AuditEvent::new(
            source,
            severity,
            event_type,
            device_id,
            vid_pid,
            device_name,
            message,
        );
        if let Err(err) = self.audit_log.append(&event) {
            eprintln!("USB Guardian failed to append audit event: {err}");
        }
        self.recent_events.insert(0, event);
        self.recent_events.truncate(200);
    }
}

fn apply_evaluation(device: &mut UsbDevice, status: &DeviceStatus, allowed_interfaces: &[u8]) {
    device.status = *status;
    for iface in &mut device.interfaces {
        iface.allowed = match status {
            DeviceStatus::AllowedAuto | DeviceStatus::AllowedOnce | DeviceStatus::Trusted => true,
            DeviceStatus::PartialFunctions => allowed_interfaces.contains(&iface.number),
            DeviceStatus::PendingApproval
            | DeviceStatus::ChargeOnly
            | DeviceStatus::Blocked
            | DeviceStatus::ObservedReadOnly => false,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use usb_guardian_core::{DeviceCategory, SecurityMode};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("usb-guardian-state-{tag}-{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn new_state(dir: &std::path::Path) -> InnerState {
        InnerState::with_stores(
            RuleStore::with_path(dir.join("state.json")),
            AuditLog::with_path(dir.join("audit.jsonl")),
            false,
        )
    }

    #[test]
    fn session_started_is_logged_first_and_on_every_launch() {
        let dir = temp_dir("session");
        let _first = new_state(&dir);
        let second = new_state(&dir);
        let events = second.snapshot().audit_events;
        let session_events: Vec<&AuditEvent> = events
            .iter()
            .filter(|e| e.event_type == "session_started")
            .collect();
        assert_eq!(session_events.len(), 2);
        // Chronologically newest launch's session_started precedes its two seeded devices
        // (i.e. appears at index 2 in newest-first order: [android, flash, session_started]).
        assert_eq!(events[2].event_type, "session_started");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_file_transfer_enables_ptp_only_and_keeps_adb_blocked() -> Result<()> {
        let dir = temp_dir("ft-android");
        let mut state = new_state(&dir);
        let phone = state
            .snapshot()
            .simulated_devices
            .into_iter()
            .find(|d| d.category == DeviceCategory::AndroidDevice)
            .ok_or_else(|| GuardianError::DeviceNotFound("android".into()))?;

        state.apply_permission(PermissionRequest {
            device_id: phone.id.clone(),
            action: PermissionAction::AllowFileTransfer,
            selected_interfaces: Vec::new(),
            note: Some("photos only".into()),
        })?;

        let updated = state
            .snapshot()
            .simulated_devices
            .into_iter()
            .find(|d| d.id == phone.id)
            .ok_or_else(|| GuardianError::DeviceNotFound("android".into()))?;
        assert_eq!(updated.status, DeviceStatus::PartialFunctions);
        assert!(updated
            .interfaces
            .iter()
            .any(|i| i.number == 0 && i.allowed));
        assert!(updated
            .interfaces
            .iter()
            .any(|i| i.number == 1 && !i.allowed));

        // Keyboard exposes no storage/PTP interface, so AllowFileTransfer must fail.
        let kb = state.spawn_simulated(SimulationScenario::Keyboard);
        let err = state.apply_permission(PermissionRequest {
            device_id: kb.id,
            action: PermissionAction::AllowFileTransfer,
            selected_interfaces: Vec::new(),
            note: None,
        });
        assert!(matches!(err, Err(GuardianError::InvalidPermission(_))));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn allow_once_rejects_blocked_and_already_trusted_devices() -> Result<()> {
        let dir = temp_dir("allow-once");
        let mut state = new_state(&dir);
        let flash = state
            .snapshot()
            .simulated_devices
            .into_iter()
            .find(|d| d.category == DeviceCategory::MassStorage)
            .ok_or_else(|| GuardianError::DeviceNotFound("flash".into()))?;

        state.apply_permission(PermissionRequest {
            device_id: flash.id.clone(),
            action: PermissionAction::BlockDevice,
            selected_interfaces: Vec::new(),
            note: None,
        })?;
        assert!(state
            .apply_permission(PermissionRequest {
                device_id: flash.id.clone(),
                action: PermissionAction::AllowOnce,
                selected_interfaces: Vec::new(),
                note: None,
            })
            .is_err());
        assert_eq!(state.snapshot().rules.len(), 1);
        assert_eq!(
            state.snapshot().rules[0].disposition,
            RuleDisposition::Blocked
        );

        state.apply_permission(PermissionRequest {
            device_id: flash.id.clone(),
            action: PermissionAction::AlwaysTrust,
            selected_interfaces: Vec::new(),
            note: None,
        })?;
        assert!(state
            .apply_permission(PermissionRequest {
                device_id: flash.id,
                action: PermissionAction::AllowOnce,
                selected_interfaces: Vec::new(),
                note: None,
            })
            .is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn allow_selected_functions_deduplicates_interfaces() -> Result<()> {
        let dir = temp_dir("dedup");
        let mut state = new_state(&dir);
        let bad = state.spawn_simulated(SimulationScenario::BadUsbKeystrokeInjector);
        state.apply_permission(PermissionRequest {
            device_id: bad.id,
            action: PermissionAction::AllowSelectedFunctions,
            selected_interfaces: vec![0, 0],
            note: None,
        })?;
        assert_eq!(state.snapshot().rules[0].allowed_interfaces, vec![0]);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rejects_mutations_on_readonly_host_devices() {
        let dir = temp_dir("host-ro");
        let mut state = new_state(&dir);
        let err = state.apply_permission(PermissionRequest {
            device_id: "host-linux-3-8".into(),
            action: PermissionAction::BlockDevice,
            selected_interfaces: Vec::new(),
            note: None,
        });
        assert!(matches!(err, Err(GuardianError::ReadOnlyHostDevice)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transactional_save_failure_leaves_memory_unchanged() {
        let dir = temp_dir("tx-fail");
        // Put a regular file where the store's parent directory must be created.
        let blocker_file = dir.join("not-a-dir");
        let _ = fs::write(&blocker_file, b"x");
        let bad_store_path = blocker_file.join("state.json");
        let mut state = InnerState::with_stores(
            RuleStore::with_path(bad_store_path),
            AuditLog::with_path(dir.join("audit.jsonl")),
            false,
        );
        let flash_id = state.snapshot().simulated_devices[1].id.clone();

        let err = state.apply_permission(PermissionRequest {
            device_id: flash_id,
            action: PermissionAction::BlockDevice,
            selected_interfaces: Vec::new(),
            note: None,
        });
        assert!(err.is_err());
        assert!(state.snapshot().rules.is_empty());

        let mut next_settings = state.snapshot().settings;
        next_settings.mode = SecurityMode::Strict;
        assert!(state.update_settings(next_settings).is_err());
        assert_eq!(state.snapshot().settings.mode, SecurityMode::Smart);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovers_from_corrupt_state_file_and_logs_critical_event() {
        let dir = temp_dir("corrupt-recovery");
        let state_path = dir.join("state.json");
        let _ = fs::write(&state_path, "{broken");
        let state = new_state(&dir);
        let snap = state.snapshot();
        assert!(snap
            .audit_events
            .iter()
            .any(|e| e.event_type == "state_corrupt_recovered"
                && e.severity == AuditSeverity::Critical));
        let _ = fs::remove_dir_all(&dir);
    }
}

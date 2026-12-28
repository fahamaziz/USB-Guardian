//! Permission actions, saved trust/block rules, and security settings.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::device::DeviceCategory;
use crate::error::{GuardianError, Result};

/// Operating security mode for USB Guardian.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    /// Smart Mode (default): applies category rules; never silently grants storage or unknown devices.
    #[default]
    Smart,
    /// Strict Mode: denies every newly connected device until explicitly approved.
    Strict,
}

/// User-selectable permission decision for a USB device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionAction {
    /// Allow only for the current connection/session (not persisted).
    AllowOnce,
    /// Persist a trust rule matching this device fingerprint.
    AlwaysTrust,
    /// Block data interfaces where supported (cannot universally cut electrical USB power).
    ChargeOnly,
    /// Explicitly authorize data/file-transfer interfaces (MTP/PTP/Mass Storage).
    AllowFileTransfer,
    /// Authorize only the user-selected interface numbers.
    AllowSelectedFunctions,
    /// Block the device and persist a block rule.
    BlockDevice,
    /// Remove an existing trust or block rule and re-evaluate.
    RevokePermission,
}

/// Incoming permission command submitted by the UI or IPC client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionRequest {
    /// Target runtime device ID.
    pub device_id: String,
    /// Chosen action.
    pub action: PermissionAction,
    /// Interface numbers allowed when `action == AllowSelectedFunctions`.
    #[serde(default)]
    pub selected_interfaces: Vec<u8>,
    /// Optional user note stored alongside persisted rules.
    #[serde(default)]
    pub note: Option<String>,
}

impl PermissionRequest {
    /// Validates semantic constraints before applying a permission decision.
    pub fn validate(&self) -> Result<()> {
        if self.device_id.trim().is_empty() {
            return Err(GuardianError::InvalidPermission(
                "device_id cannot be empty".into(),
            ));
        }
        if self.action == PermissionAction::AllowSelectedFunctions
            && self.selected_interfaces.is_empty()
        {
            return Err(GuardianError::InvalidPermission(
                "select at least one interface for AllowSelectedFunctions".into(),
            ));
        }
        if let Some(note) = &self.note {
            if note.len() > 240 {
                return Err(GuardianError::InvalidPermission(
                    "note must be 240 characters or fewer".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Rule type persisted in the rule store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDisposition {
    /// Trusted device (full or scoped interfaces).
    Trusted,
    /// File transfer explicitly approved.
    FileTransferAllowed,
    /// Scoped to selected interface numbers.
    SelectedFunctions,
    /// Data blocked (charge-only where hardware/OS supports it).
    ChargeOnly,
    /// Explicitly blocked regardless of mode.
    Blocked,
}

/// Persisted trust or block rule keyed by privacy-preserving device fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRule {
    /// Unique rule identifier (UUID v4).
    pub id: String,
    /// Privacy-preserving fingerprint computed by `compute_fingerprint`.
    pub fingerprint: String,
    /// Display name recorded at decision time.
    pub label: String,
    /// Vendor ID (`idVendor`).
    pub vendor_id: u16,
    /// Product ID (`idProduct`).
    pub product_id: u16,
    /// Category recorded at decision time.
    pub category: DeviceCategory,
    /// Disposition applied when this fingerprint matches.
    pub disposition: RuleDisposition,
    /// Interface class tuples seen when the rule was approved (used for BadUSB drift detection).
    pub approved_signatures: Vec<String>,
    /// Allowed interface numbers when `disposition == SelectedFunctions`.
    #[serde(default)]
    pub allowed_interfaces: Vec<u8>,
    /// Whether the device had a missing/generic serial number when saved.
    pub weak_identity: bool,
    /// Optional user note.
    #[serde(default)]
    pub note: Option<String>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// User-configurable security policy preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySettings {
    /// Active security mode (`Smart` by default).
    pub mode: SecurityMode,
    /// Smart Mode option: automatically approve pure non-composite keyboards.
    /// Defaults to `false` (prompt) to protect against BadUSB spoofing unless explicitly opted in.
    pub auto_approve_keyboards: bool,
    /// Smart Mode option: automatically approve pure non-composite mice.
    /// Defaults to `false` (prompt) unless explicitly opted in.
    pub auto_approve_mice: bool,
    /// Show read-only host USB devices alongside simulated devices.
    pub show_readonly_host_devices: bool,
    /// Stage 4 placeholder: start minimized to tray (not enabled automatically).
    pub start_minimized_to_tray: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            mode: SecurityMode::Smart,
            auto_approve_keyboards: false,
            auto_approve_mice: false,
            show_readonly_host_devices: true,
            start_minimized_to_tray: false,
        }
    }
}

//! Versioned IPC contract between the unprivileged desktop UI and the future
//! privileged `usb-guardian-daemon` (Stage 3/4).
//!
//! Transport design (Linux):
//! - Unix domain socket with restrictive group/user permissions.
//! - Caller identity verified with `SO_PEERCRED`.
//! - Policy-mutating requests gated by Polkit before touching kernel state.
//! - No shell commands are ever constructed from device metadata.

#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use usb_guardian_core::{PermissionRequest, SecuritySettings, TrustRule, UsbDevice};
use usb_guardian_os::PlatformCapabilities;

/// Protocol version checked on every IPC handshake.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Request envelope sent from desktop shell to daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    /// Protocol version (`IPC_PROTOCOL_VERSION`).
    pub version: u32,
    /// Caller-assigned correlation ID.
    pub request_id: String,
    /// Operation payload.
    pub payload: IpcCommand,
}

/// Supported daemon IPC commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcCommand {
    /// Query daemon status and honest platform capabilities.
    GetStatus,
    /// List currently tracked devices.
    ListDevices,
    /// Submit a permission decision for a device.
    ApplyPermission {
        /// Validated permission decision.
        request: PermissionRequest,
    },
    /// Update security policy settings.
    UpdateSettings {
        /// New settings snapshot.
        settings: SecuritySettings,
    },
    /// Remove a saved trust/block rule by ID.
    RevokeRule {
        /// Rule UUID.
        rule_id: String,
    },
}

/// Response envelope returned from daemon to desktop shell.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    /// Status and capabilities payload.
    Status {
        /// Reported platform capabilities.
        capabilities: PlatformCapabilities,
        /// Active daemon enforcement state (always `false` in Stage 1/2).
        enforcement_active: bool,
    },
    /// Device listing payload.
    Devices {
        /// Tracked devices.
        devices: Vec<UsbDevice>,
    },
    /// Saved rule listing payload.
    Rules {
        /// Saved rules.
        rules: Vec<TrustRule>,
    },
    /// Simple acknowledgement.
    Ok,
    /// Explicit error response.
    Error {
        /// Human-readable error message.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use usb_guardian_core::{PermissionAction, PermissionRequest};

    #[test]
    fn ipc_request_and_response_round_trip_json() {
        let req = IpcRequest {
            version: IPC_PROTOCOL_VERSION,
            request_id: "req-42".into(),
            payload: IpcCommand::ApplyPermission {
                request: PermissionRequest {
                    device_id: "sim-1".into(),
                    action: PermissionAction::AllowSelectedFunctions,
                    selected_interfaces: vec![0],
                    note: Some("keyboard only".into()),
                },
            },
        };
        let encoded = serde_json::to_string(&req).unwrap_or_default();
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap_or_else(|_| {
            panic!("failed to deserialize IpcRequest: {encoded}");
        });
        assert_eq!(decoded.version, IPC_PROTOCOL_VERSION);
        assert_eq!(decoded.request_id, "req-42");

        let resp = IpcResponse::Error {
            message: "permission denied".into(),
        };
        let resp_json = serde_json::to_string(&resp).unwrap_or_default();
        assert!(resp_json.contains("\"status\":\"error\""));
        let decoded_resp: IpcResponse = serde_json::from_str(&resp_json).unwrap_or_else(|_| {
            panic!("failed to deserialize IpcResponse: {resp_json}");
        });
        assert!(matches!(decoded_resp, IpcResponse::Error { .. }));
    }
}

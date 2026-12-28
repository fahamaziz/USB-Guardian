//! Windows OS integration boundary (Stage 5 — explicitly unimplemented).
//!
//! Planned native mechanisms:
//! - Read-only enumeration via `SetupAPI` / `CfgMgr32` (`CM_Get_Device_ID_List`).
//! - Pre-install blocking via Windows PnP Device Installation Restrictions.
//! - Runtime blocking / granular interface control requires a WHQL/EV-signed
//!   KMDF/UMDF filter driver. Never fake enforcement in user space.

use usb_guardian_core::UsbDevice;

use crate::{OsError, PlatformCapabilities, UsbEnforcer, UsbObserver};

/// Reports honest Windows backend capabilities.
pub fn capabilities() -> PlatformCapabilities {
    PlatformCapabilities {
        platform: "windows".into(),
        backend_name: "windows-unsupported-stub".into(),
        supports_readonly_enumeration: false,
        enforcement_active: false,
        supports_interface_control: false,
        usbguard_available: false,
        guarantees_power_cutoff: false,
        status_summary:
            "Windows backend is not implemented yet (Stage 5: SetupAPI/PnP + signed filter driver)."
                .into(),
    }
}

/// Placeholder Windows observer returning `Unsupported`.
#[derive(Debug, Default)]
pub struct WindowsObserver;

impl UsbObserver for WindowsObserver {
    fn list_devices_readonly(&self) -> Result<Vec<UsbDevice>, OsError> {
        Err(OsError::Unsupported(
            "Windows SetupAPI/CfgMgr32 enumeration is planned for Stage 5".into(),
        ))
    }
}

/// Placeholder Windows enforcer returning `Unsupported`.
#[derive(Debug, Default)]
pub struct WindowsEnforcerStub;

impl UsbEnforcer for WindowsEnforcerStub {
    fn authorize_device(&self, _port_path: &str) -> Result<(), OsError> {
        Err(OsError::Unsupported(
            "Windows USB authorization requires Stage 5 PnP policy / signed driver integration"
                .into(),
        ))
    }

    fn deauthorize_device(&self, _port_path: &str) -> Result<(), OsError> {
        Err(OsError::Unsupported(
            "Windows USB blocking requires Stage 5 PnP policy / signed driver integration".into(),
        ))
    }

    fn set_interface_authorized(
        &self,
        _interface_path: &str,
        _authorized: bool,
    ) -> Result<(), OsError> {
        Err(OsError::Unsupported(
            "Windows per-interface control is not implemented (Stage 5)".into(),
        ))
    }
}

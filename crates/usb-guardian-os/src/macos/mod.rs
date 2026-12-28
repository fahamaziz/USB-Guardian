//! macOS OS integration boundary (Stage 5 — explicitly unimplemented).
//!
//! Planned native mechanisms:
//! - Read-only enumeration via `IOKit` (`IOServiceMatching(kIOUSBDeviceClassName)`).
//! - Storage mount interception via `Disk Arbitration`.
//! - IOKit access observability via `EndpointSecurity` (`ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN`).
//! - Note: Apple gates `USBDriverKit` entitlements strictly by VID/PID and does
//!   not generally grant wildcard global USB blocking entitlements to third-party apps.

use usb_guardian_core::UsbDevice;

use crate::{OsError, PlatformCapabilities, UsbEnforcer, UsbObserver};

/// Reports honest macOS backend capabilities.
pub fn capabilities() -> PlatformCapabilities {
    PlatformCapabilities {
        platform: "macos".into(),
        backend_name: "macos-unsupported-stub".into(),
        supports_readonly_enumeration: false,
        enforcement_active: false,
        supports_interface_control: false,
        usbguard_available: false,
        guarantees_power_cutoff: false,
        status_summary:
            "macOS backend is not implemented yet (Stage 5: IOKit, Disk Arbitration, EndpointSecurity)."
                .into(),
    }
}

/// Placeholder macOS observer returning `Unsupported`.
#[derive(Debug, Default)]
pub struct MacOsObserver;

impl UsbObserver for MacOsObserver {
    fn list_devices_readonly(&self) -> Result<Vec<UsbDevice>, OsError> {
        Err(OsError::Unsupported(
            "macOS IOKit enumeration is planned for Stage 5".into(),
        ))
    }
}

/// Placeholder macOS enforcer returning `Unsupported`.
#[derive(Debug, Default)]
pub struct MacOsEnforcerStub;

impl UsbEnforcer for MacOsEnforcerStub {
    fn authorize_device(&self, _port_path: &str) -> Result<(), OsError> {
        Err(OsError::Unsupported(
            "macOS USB authorization requires Stage 5 Disk Arbitration / System Extension integration"
                .into(),
        ))
    }

    fn deauthorize_device(&self, _port_path: &str) -> Result<(), OsError> {
        Err(OsError::Unsupported(
            "macOS USB blocking requires Stage 5 Disk Arbitration / System Extension integration"
                .into(),
        ))
    }

    fn set_interface_authorized(
        &self,
        _interface_path: &str,
        _authorized: bool,
    ) -> Result<(), OsError> {
        Err(OsError::Unsupported(
            "macOS per-interface control is not implemented (Stage 5)".into(),
        ))
    }
}

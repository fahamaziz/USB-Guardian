//! Stage 3 Linux enforcement placeholder (USBGuard IPC / `sysfs` authorization).
//!
//! Intentionally returns [`OsError::RequiresPrivilegedDaemon`] until Stage 3 is
//! approved, implemented in `usb-guardian-daemon`, and experimentally verified.

use crate::{OsError, UsbEnforcer};

/// Unimplemented Stage 3 USBGuard enforcer stub.
#[derive(Debug, Default)]
pub struct UsbGuardEnforcerStub;

impl UsbEnforcer for UsbGuardEnforcerStub {
    fn authorize_device(&self, port_path: &str) -> Result<(), OsError> {
        Err(OsError::RequiresPrivilegedDaemon(format!(
            "cannot authorize Linux device '{port_path}': USBGuard/sysfs daemon integration is pending (Stage 3)"
        )))
    }

    fn deauthorize_device(&self, port_path: &str) -> Result<(), OsError> {
        Err(OsError::RequiresPrivilegedDaemon(format!(
            "cannot block Linux device '{port_path}': USBGuard/sysfs daemon integration is pending (Stage 3)"
        )))
    }

    fn set_interface_authorized(
        &self,
        interface_path: &str,
        _authorized: bool,
    ) -> Result<(), OsError> {
        Err(OsError::RequiresPrivilegedDaemon(format!(
            "cannot change interface '{interface_path}': Stage 3 per-interface control is not implemented"
        )))
    }
}

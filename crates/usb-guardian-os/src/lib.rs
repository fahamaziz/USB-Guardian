//! Cross-platform OS integration boundaries for **USB Guardian**.
//!
//! Only **read-only** Linux `sysfs` enumeration is active in Stage 1 & Stage 2.
//! Privileged enforcement (Linux USBGuard / `sysfs` authorization), Windows, and
//! macOS backends intentionally report honest capability flags and never fake
//! protection.

pub mod linux;
pub mod macos;
pub mod windows;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use usb_guardian_core::UsbDevice;

/// Errors returned by OS observation or enforcement adapters.
#[derive(Debug, Error)]
pub enum OsError {
    /// I/O error while reading OS metadata.
    #[error("OS I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Feature is not implemented or not supported on this platform/stage.
    #[error("unsupported operation: {0}")]
    Unsupported(String),

    /// Operation requires the privileged Stage 3/4 daemon.
    #[error("privileged enforcement daemon is not active: {0}")]
    RequiresPrivilegedDaemon(String),
}

/// Truthful summary of what the current OS backend actually supports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    /// Operating system identifier (`linux`, `windows`, `macos`, etc.).
    pub platform: String,
    /// Current enforcement backend name or status.
    pub backend_name: String,
    /// True if unprivileged read-only USB enumeration works on this host.
    pub supports_readonly_enumeration: bool,
    /// True if real pre-driver USB blocking is currently active and verified.
    pub enforcement_active: bool,
    /// True if per-interface authorization is currently active.
    pub supports_interface_control: bool,
    /// True if USBGuard CLI/service appears available on the host (Linux only).
    pub usbguard_available: bool,
    /// True if software can guarantee cutting electrical charging power (false on generic PCs).
    pub guarantees_power_cutoff: bool,
    /// Short honest explanation shown in Settings and Diagnostics.
    pub status_summary: String,
}

/// Read-only USB device enumeration interface.
pub trait UsbObserver {
    /// Lists currently attached USB devices without altering any OS state.
    fn list_devices_readonly(&self) -> Result<Vec<UsbDevice>, OsError>;
}

/// Privileged USB authorization interface (implemented only in Stage 3+ daemon).
pub trait UsbEnforcer {
    /// Authorizes a USB device by runtime bus/port path.
    fn authorize_device(&self, port_path: &str) -> Result<(), OsError>;

    /// Deauthorizes (blocks data access for) a USB device by runtime bus/port path.
    fn deauthorize_device(&self, port_path: &str) -> Result<(), OsError>;

    /// Authorizes or blocks a specific interface on a composite device.
    fn set_interface_authorized(
        &self,
        interface_path: &str,
        authorized: bool,
    ) -> Result<(), OsError>;
}

/// Returns truthful capabilities for the host OS running this binary.
pub fn current_platform_capabilities() -> PlatformCapabilities {
    #[cfg(target_os = "linux")]
    {
        linux::capabilities()
    }
    #[cfg(target_os = "windows")]
    {
        windows::capabilities()
    }
    #[cfg(target_os = "macos")]
    {
        macos::capabilities()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        PlatformCapabilities {
            platform: std::env::consts::OS.to_string(),
            backend_name: "unsupported".into(),
            supports_readonly_enumeration: false,
            enforcement_active: false,
            supports_interface_control: false,
            usbguard_available: false,
            guarantees_power_cutoff: false,
            status_summary: "No native USB backend implemented for this operating system.".into(),
        }
    }
}

/// Performs safe, unprivileged read-only host USB enumeration when supported.
pub fn read_host_devices_readonly() -> Result<Vec<UsbDevice>, OsError> {
    #[cfg(target_os = "linux")]
    {
        linux::sysfs_reader::SysfsObserver::default().list_devices_readonly()
    }
    #[cfg(target_os = "windows")]
    {
        windows::WindowsObserver.list_devices_readonly()
    }
    #[cfg(target_os = "macos")]
    {
        macos::MacOsObserver.list_devices_readonly()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err(OsError::Unsupported(
            "read-only USB enumeration is not implemented on this OS".into(),
        ))
    }
}

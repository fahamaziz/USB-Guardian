//! Linux USB integration layer.
//!
//! - `sysfs_reader`: **Active (read-only).** Safely enumerates `/sys/bus/usb/devices`.
//! - `usbguard`: **Stage 3 stub.** Real enforcement is not active yet.

pub mod sysfs_reader;
pub mod usbguard;

use std::path::Path;

use crate::PlatformCapabilities;

/// Reports truthful Linux backend capabilities without modifying system state.
pub fn capabilities() -> PlatformCapabilities {
    let sysfs_readable = Path::new("/sys/bus/usb/devices").is_dir();
    let usbguard_present =
        Path::new("/usr/bin/usbguard").exists() || Path::new("/usr/sbin/usbguard-daemon").exists();

    let status_summary = if usbguard_present {
        "Read-only sysfs enumeration active. USBGuard binary detected, but Stage 3 IPC enforcement is not enabled."
    } else {
        "Read-only sysfs enumeration active. USBGuard not detected; real blocking requires Stage 3 privileged daemon."
    };

    PlatformCapabilities {
        platform: "linux".into(),
        backend_name: "linux-sysfs-readonly".into(),
        supports_readonly_enumeration: sysfs_readable,
        enforcement_active: false,
        supports_interface_control: false,
        usbguard_available: usbguard_present,
        guarantees_power_cutoff: false,
        status_summary: status_summary.into(),
    }
}

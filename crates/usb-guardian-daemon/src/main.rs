//! Stage 1/2 background daemon skeleton for **USB Guardian**.
//!
//! This binary does **not** install itself, does **not** modify USB policies,
//! and does **not** run as a privileged enforcer yet. It exists to establish
//! the architectural boundary and verify read-only platform reporting.

mod ipc;

use usb_guardian_os::{current_platform_capabilities, read_host_devices_readonly};

fn main() {
    let caps = current_platform_capabilities();
    println!("USB Guardian Daemon (Stage 1/2 skeleton — NOT enforcing USB policies)");
    println!("IPC protocol version : v{}", ipc::IPC_PROTOCOL_VERSION);
    println!("Platform             : {}", caps.platform);
    println!("Backend              : {}", caps.backend_name);
    println!("Enforcement active   : {}", caps.enforcement_active);
    println!("USBGuard detected    : {}", caps.usbguard_available);
    println!("Summary              : {}", caps.status_summary);

    if caps.supports_readonly_enumeration {
        match read_host_devices_readonly() {
            Ok(devices) => {
                println!("Read-only host USB devices detected: {}", devices.len());
                for dev in devices {
                    println!(
                        "  - [{}] {} ({}) auth={:?}",
                        dev.port_path,
                        dev.display_name(),
                        dev.vid_pid(),
                        dev.os_authorized
                    );
                }
            }
            Err(err) => eprintln!("Read-only enumeration error: {err}"),
        }
    }
}

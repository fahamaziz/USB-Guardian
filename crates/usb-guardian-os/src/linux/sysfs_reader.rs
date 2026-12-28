//! Safe, unprivileged, strictly read-only Linux `sysfs` USB enumerator.
//!
//! This module **never** opens any `sysfs` file for writing and **never**
//! touches `authorized`, `authorized_default`, or `udev` rules.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use usb_guardian_core::classifier::{classify_device, classify_interface};
use usb_guardian_core::device::{
    compute_fingerprint, hash_serial, is_weak_serial, DeviceSource, DeviceStatus, UsbDevice,
    UsbInterface,
};

use crate::{OsError, UsbObserver};

const DEFAULT_SYSFS_USB_DIR: &str = "/sys/bus/usb/devices";

/// Read-only USB observer backed by Linux `sysfs`.
#[derive(Debug, Clone)]
pub struct SysfsObserver {
    root: PathBuf,
}

impl Default for SysfsObserver {
    fn default() -> Self {
        Self {
            root: PathBuf::from(DEFAULT_SYSFS_USB_DIR),
        }
    }
}

impl SysfsObserver {
    /// Creates an observer pointing at a custom directory (used in unit tests with fixture trees).
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl UsbObserver for SysfsObserver {
    fn list_devices_readonly(&self) -> Result<Vec<UsbDevice>, OsError> {
        if !self.root.is_dir() {
            return Err(OsError::Unsupported(format!(
                "sysfs USB path not available: {}",
                self.root.display()
            )));
        }

        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // Interface directories contain `:` (e.g. `3-8:1.0`); top-level devices do not.
            if name.contains(':') {
                continue;
            }
            let path = entry.path();
            if path.join("idVendor").is_file() && path.join("idProduct").is_file() {
                entries.push((name, path));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut devices = Vec::with_capacity(entries.len());
        for (port_name, dev_path) in entries {
            if let Some(dev) = read_single_device(&self.root, &port_name, &dev_path) {
                devices.push(dev);
            }
        }
        Ok(devices)
    }
}

fn read_single_device(root: &Path, port_name: &str, path: &Path) -> Option<UsbDevice> {
    let vendor_id = read_hex_u16(&path.join("idVendor"))?;
    let product_id = read_hex_u16(&path.join("idProduct"))?;
    let device_class = read_hex_u8(&path.join("bDeviceClass")).unwrap_or(0);
    let device_subclass = read_hex_u8(&path.join("bDeviceSubClass")).unwrap_or(0);
    let device_protocol = read_hex_u8(&path.join("bDeviceProtocol")).unwrap_or(0);
    let manufacturer = read_trimmed(&path.join("manufacturer"));
    let product = read_trimmed(&path.join("product"))
        .unwrap_or_else(|| format!("USB Device {vendor_id:04x}:{product_id:04x}"));
    // Serial is immediately hashed and never stored raw.
    let raw_serial = read_trimmed(&path.join("serial"));
    let weak_identity = is_weak_serial(raw_serial.as_deref());
    let serial_hash = hash_serial(raw_serial.as_deref());
    drop(raw_serial);

    let os_authorized = read_trimmed(&path.join("authorized")).and_then(|v| match v.as_str() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    });

    let interfaces = read_interfaces(root, port_name, os_authorized.unwrap_or(false));
    let fingerprint = compute_fingerprint(
        vendor_id,
        product_id,
        device_class,
        device_subclass,
        device_protocol,
        serial_hash.as_deref(),
        &interfaces,
    );
    let classification = classify_device(
        vendor_id,
        device_class,
        &product,
        &interfaces,
        weak_identity,
    );

    Some(UsbDevice {
        id: format!("host-linux-{port_name}"),
        source: DeviceSource::HostReadOnly,
        vendor_id,
        product_id,
        device_class,
        device_subclass,
        device_protocol,
        manufacturer,
        product,
        serial_hash,
        weak_identity,
        port_path: port_name.to_string(),
        fingerprint,
        category: classification.category,
        risk_level: classification.risk_level,
        status: DeviceStatus::ObservedReadOnly,
        warnings: classification.warnings,
        interfaces,
        connected_at: Utc::now(),
        os_authorized,
    })
}

fn read_interfaces(root: &Path, port_name: &str, default_allowed: bool) -> Vec<UsbInterface> {
    let prefix = format!("{port_name}:");
    let Ok(dir) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut interfaces = Vec::new();
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) {
            continue;
        }
        let ipath = entry.path();
        let class_code = read_hex_u8(&ipath.join("bInterfaceClass")).unwrap_or(0);
        let subclass_code = read_hex_u8(&ipath.join("bInterfaceSubClass")).unwrap_or(0);
        let protocol_code = read_hex_u8(&ipath.join("bInterfaceProtocol")).unwrap_or(0);
        let number = read_hex_u8(&ipath.join("bInterfaceNumber")).unwrap_or(0);
        let allowed = read_trimmed(&ipath.join("authorized"))
            .map(|v| v == "1")
            .unwrap_or(default_allowed);
        let (category, label) = classify_interface(class_code, subclass_code, protocol_code);
        interfaces.push(UsbInterface {
            number,
            class_code,
            subclass_code,
            protocol_code,
            label,
            category,
            allowed,
        });
    }
    interfaces.sort_by_key(|i| i.number);
    interfaces
}

fn read_trimmed(path: &Path) -> Option<String> {
    let s = fs::read_to_string(path).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_hex_u16(path: &Path) -> Option<u16> {
    u16::from_str_radix(&read_trimmed(path)?, 16).ok()
}

fn read_hex_u8(path: &Path) -> Option<u8> {
    u8::from_str_radix(&read_trimmed(path)?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use usb_guardian_core::DeviceCategory;

    #[test]
    fn reads_fixture_sysfs_tree_without_storing_raw_serial() -> Result<(), OsError> {
        let base = std::env::temp_dir().join(format!(
            "usb-guardian-sysfs-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let dev = base.join("3-8");
        let iface = base.join("3-8:1.0");
        fs::create_dir_all(&dev)?;
        fs::create_dir_all(&iface)?;
        fs::write(dev.join("idVendor"), "13d3\n")?;
        fs::write(dev.join("idProduct"), "540a\n")?;
        fs::write(dev.join("bDeviceClass"), "ef\n")?;
        fs::write(dev.join("manufacturer"), "IMC Networks\n")?;
        fs::write(dev.join("product"), "Integrated Camera\n")?;
        fs::write(dev.join("serial"), "SECRET-RAW-SERIAL-99\n")?;
        fs::write(dev.join("authorized"), "1\n")?;
        fs::write(iface.join("bInterfaceNumber"), "00\n")?;
        fs::write(iface.join("bInterfaceClass"), "0e\n")?;
        fs::write(iface.join("bInterfaceSubClass"), "01\n")?;
        fs::write(iface.join("bInterfaceProtocol"), "00\n")?;

        let observer = SysfsObserver::with_root(&base);
        let list = observer.list_devices_readonly()?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].source, DeviceSource::HostReadOnly);
        assert_eq!(list[0].status, DeviceStatus::ObservedReadOnly);
        assert_eq!(list[0].category, DeviceCategory::Camera);
        assert_eq!(list[0].os_authorized, Some(true));
        let debug_repr = format!("{:?}", list[0]);
        assert!(!debug_repr.contains("SECRET-RAW-SERIAL-99"));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}

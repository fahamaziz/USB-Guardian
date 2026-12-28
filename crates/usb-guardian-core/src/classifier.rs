//! Deterministic USB device classifier with composite/BadUSB risk flagging.

use crate::device::{DeviceCategory, RiskLevel, UsbInterface};

/// Output of classifying a USB device's descriptors and interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassificationResult {
    /// Assigned high-level category.
    pub category: DeviceCategory,
    /// Risk estimate shown in prompts and logs.
    pub risk_level: RiskLevel,
    /// Human-readable security warnings.
    pub warnings: Vec<String>,
    /// True when the device mixes HID with storage or network interfaces (classic BadUSB pattern).
    pub badusb_profile: bool,
}

/// Known Android USB Vendor IDs (used solely as a hint alongside MTP/PTP/ADB descriptors).
const ANDROID_VENDOR_IDS: &[u16] = &[
    0x18d1, // Google
    0x04e8, // Samsung
    0x2717, // Xiaomi
    0x22b8, // Motorola
    0x2a70, // OnePlus
    0x12d1, // Huawei
    0x0bb4, // HTC
    0x1004, // LG
    0x0fce, // Sony
    0x22d9, // OPPO
    0x19d2, // ZTE
];

/// Classifies a single USB interface `(class, subclass, protocol)` into a category and label.
pub fn classify_interface(
    class_code: u8,
    subclass_code: u8,
    protocol_code: u8,
) -> (DeviceCategory, String) {
    match (class_code, subclass_code, protocol_code) {
        (0x03, 0x01, 0x01) => (DeviceCategory::Keyboard, "HID Keyboard (Boot)".into()),
        (0x03, 0x01, 0x02) => (DeviceCategory::Mouse, "HID Mouse (Boot)".into()),
        (0x03, _, _) => (
            DeviceCategory::HidOther,
            "Human Interface Device (HID)".into(),
        ),
        (0x08, _, _) => (DeviceCategory::MassStorage, "USB Mass Storage".into()),
        (0x09, _, _) => (DeviceCategory::Hub, "USB Hub".into()),
        (0x0e, _, _) => (DeviceCategory::Camera, "USB Video / Camera".into()),
        (0x01, _, _) => (DeviceCategory::Audio, "USB Audio".into()),
        (0x06, 0x01, 0x01) => (DeviceCategory::AndroidDevice, "PTP / Image Transfer".into()),
        (0xff, 0x42, 0x01) => (
            DeviceCategory::AndroidDevice,
            "Android Debug Bridge (ADB)".into(),
        ),
        (0xff, 0xff, 0x00) => (DeviceCategory::Unknown, "MTP / Vendor-Specific".into()),
        (0x02, _, _) | (0x0a, _, _) => (DeviceCategory::Network, "CDC / USB Network".into()),
        (0xe0, 0x01, 0x01) => (DeviceCategory::Bluetooth, "Bluetooth Radio".into()),
        (0xe0, 0x01, 0x03) => (DeviceCategory::Network, "RNDIS / Wireless Network".into()),
        _ => (
            DeviceCategory::Unknown,
            format!("Vendor / Other ({class_code:02x}:{subclass_code:02x}:{protocol_code:02x})"),
        ),
    }
}

/// Classifies a full USB device using VID/PID, device-level class, product string, and interfaces.
pub fn classify_device(
    vendor_id: u16,
    device_class: u8,
    product: &str,
    interfaces: &[UsbInterface],
    weak_identity: bool,
) -> ClassificationResult {
    let mut warnings = Vec::new();
    let lower_product = product.to_ascii_lowercase();

    if weak_identity {
        warnings.push(
            "Missing or generic serial number: this device cannot be reliably distinguished from clones."
                .into(),
        );
    }

    let mut categories: Vec<DeviceCategory> = interfaces.iter().map(|i| i.category).collect();
    categories.sort();
    categories.dedup();

    let has_keyboard = categories.contains(&DeviceCategory::Keyboard);
    let has_hid = has_keyboard
        || categories.contains(&DeviceCategory::Mouse)
        || categories.contains(&DeviceCategory::HidOther);
    let has_storage = categories.contains(&DeviceCategory::MassStorage);
    let has_network = categories.contains(&DeviceCategory::Network);
    let has_android_iface = categories.contains(&DeviceCategory::AndroidDevice);

    let is_android_vendor = ANDROID_VENDOR_IDS.contains(&vendor_id);
    let mentions_android = lower_product.contains("android")
        || lower_product.contains("pixel")
        || lower_product.contains("galaxy")
        || lower_product.contains("mtp")
        || lower_product.contains("adb");

    // Hub takes precedence when device class is 0x09 or sole interface is Hub.
    if device_class == 0x09 || categories == [DeviceCategory::Hub] {
        warnings.push(
            "USB hubs expose downstream ports. Approving a hub does not trust child devices plugged into it."
                .into(),
        );
        return ClassificationResult {
            category: DeviceCategory::Hub,
            risk_level: RiskLevel::Medium,
            warnings,
            badusb_profile: false,
        };
    }

    // BadUSB profile: HID combined with mass storage or network interface.
    let badusb_profile = has_hid && (has_storage || has_network);
    if badusb_profile {
        warnings.push(
            "Composite HID + Storage/Network detected: matches common BadUSB keystroke-injection profile."
                .into(),
        );
        return ClassificationResult {
            category: DeviceCategory::Composite,
            risk_level: RiskLevel::Critical,
            warnings,
            badusb_profile: true,
        };
    }

    // Android phone detection (MTP/PTP/ADB or known vendor with relevant interface).
    if has_android_iface || (is_android_vendor && (mentions_android || has_storage || has_network))
    {
        warnings.push(
            "Mobile device may expose personal files, debugging (ADB), or network tethering."
                .into(),
        );
        return ClassificationResult {
            category: DeviceCategory::AndroidDevice,
            risk_level: RiskLevel::High,
            warnings,
            badusb_profile: false,
        };
    }

    // Pure single-category devices (or HID + generic auxiliary HID).
    if categories.len() == 1 {
        let cat = categories[0];
        let risk = match cat {
            DeviceCategory::MassStorage => {
                warnings
                    .push("Storage devices are always blocked until explicitly approved.".into());
                RiskLevel::High
            }
            DeviceCategory::Keyboard => {
                warnings.push(
                    "Keyboards can inject arbitrary keystrokes. Only approve hardware you physically recognize."
                        .into(),
                );
                RiskLevel::Medium
            }
            DeviceCategory::Mouse | DeviceCategory::HidOther => RiskLevel::Medium,
            DeviceCategory::Network => {
                warnings.push("USB network adapters can hijack routing or DNS traffic.".into());
                RiskLevel::High
            }
            DeviceCategory::Unknown => {
                warnings.push("Unrecognized device class requires manual verification.".into());
                RiskLevel::High
            }
            DeviceCategory::Camera | DeviceCategory::Audio | DeviceCategory::Bluetooth => {
                RiskLevel::Low
            }
            DeviceCategory::Hub | DeviceCategory::AndroidDevice | DeviceCategory::Composite => {
                RiskLevel::High
            }
        };
        return ClassificationResult {
            category: cat,
            risk_level: risk,
            warnings,
            badusb_profile: false,
        };
    }

    // Multiple distinct categories (composite device).
    if categories.len() > 1 {
        let risk = if has_storage || has_network {
            RiskLevel::High
        } else {
            RiskLevel::Medium
        };
        if has_storage {
            warnings.push("Composite device includes Mass Storage; storage access requires explicit approval.".into());
        } else {
            warnings.push("Composite device exposes multiple functions; consider allowing only needed interfaces.".into());
        }
        if has_keyboard {
            warnings.push(
                "Composite device includes a keyboard interface capable of injecting keystrokes."
                    .into(),
            );
        }
        return ClassificationResult {
            category: DeviceCategory::Composite,
            risk_level: risk,
            warnings,
            badusb_profile: false,
        };
    }

    // No interface descriptors available — fall back to device_class.
    let (category, risk_level) = match device_class {
        0x08 => (DeviceCategory::MassStorage, RiskLevel::High),
        0x0e => (DeviceCategory::Camera, RiskLevel::Low),
        0x01 => (DeviceCategory::Audio, RiskLevel::Low),
        0xe0 => (DeviceCategory::Bluetooth, RiskLevel::Low),
        _ => {
            warnings.push("Device reported no interface descriptors; treat as unknown.".into());
            (DeviceCategory::Unknown, RiskLevel::High)
        }
    };

    ClassificationResult {
        category,
        risk_level,
        warnings,
        badusb_profile: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(number: u8, c: u8, s: u8, p: u8) -> UsbInterface {
        let (category, label) = classify_interface(c, s, p);
        UsbInterface {
            number,
            class_code: c,
            subclass_code: s,
            protocol_code: p,
            label,
            category,
            allowed: false,
        }
    }

    #[test]
    fn flags_composite_hid_plus_storage_as_critical_badusb() {
        let res = classify_device(
            0xdead,
            0x00,
            "Generic Flash Drive",
            &[iface(0, 0x03, 0x01, 0x01), iface(1, 0x08, 0x06, 0x50)],
            true,
        );
        assert_eq!(res.category, DeviceCategory::Composite);
        assert_eq!(res.risk_level, RiskLevel::Critical);
        assert!(res.badusb_profile);
    }

    #[test]
    fn detects_android_adb_device() {
        let res = classify_device(
            0x18d1,
            0x00,
            "Pixel 9",
            &[iface(0, 0xff, 0x42, 0x01), iface(1, 0x06, 0x01, 0x01)],
            false,
        );
        assert_eq!(res.category, DeviceCategory::AndroidDevice);
        assert_eq!(res.risk_level, RiskLevel::High);
    }

    #[test]
    fn detects_usb_hub_with_warning() {
        let res = classify_device(
            0x1d6b,
            0x09,
            "Linux Root Hub",
            &[iface(0, 0x09, 0x00, 0x00)],
            false,
        );
        assert_eq!(res.category, DeviceCategory::Hub);
        assert_eq!(res.risk_level, RiskLevel::Medium);
        assert!(res.warnings.iter().any(|w| w.contains("downstream")));
    }

    #[test]
    fn does_not_misclassify_generic_vendor_device_as_android() {
        let res = classify_device(
            0x16c0,
            0xff,
            "Custom MCU",
            &[iface(0, 0xff, 0xff, 0x00)],
            true,
        );
        assert_eq!(res.category, DeviceCategory::Unknown);
        assert_eq!(res.risk_level, RiskLevel::High);
    }

    #[test]
    fn keeps_keyboard_warning_on_composite_keyboard_audio_device() {
        let res = classify_device(
            0x046d,
            0x00,
            "Headset Keyboard",
            &[iface(0, 0x03, 0x01, 0x01), iface(1, 0x01, 0x01, 0x00)],
            false,
        );
        assert_eq!(res.category, DeviceCategory::Composite);
        assert!(!res.badusb_profile);
        assert!(res
            .warnings
            .iter()
            .any(|w| w.contains("keyboard interface")));
    }
}

//! Stage 2 simulation generator producing clearly tagged synthetic USB devices.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::classifier::{classify_device, classify_interface};
use crate::device::{
    compute_fingerprint, hash_serial, is_weak_serial, DeviceSource, DeviceStatus, UsbDevice,
    UsbInterface,
};

/// Built-in simulation scenarios exercising every policy branch safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulationScenario {
    /// USB 3.2 flash drive (must always prompt before mounting).
    FlashDrive,
    /// Composite HID keyboard + Mass Storage (BadUSB profile).
    BadUsbKeystrokeInjector,
    /// Android smartphone with MTP + ADB interfaces.
    AndroidPhone,
    /// Pure USB mechanical keyboard (HID Boot).
    Keyboard,
    /// Pure wireless mouse receiver (HID Boot).
    Mouse,
    /// External 4-port USB 3.0 hub.
    UsbHub,
    /// Unclassified vendor-specific microcontroller.
    UnknownDevice,
    /// USB webcam.
    Webcam,
}

impl SimulationScenario {
    /// All supported simulation scenarios in deterministic menu order.
    pub const ALL: &'static [SimulationScenario] = &[
        SimulationScenario::FlashDrive,
        SimulationScenario::BadUsbKeystrokeInjector,
        SimulationScenario::AndroidPhone,
        SimulationScenario::Keyboard,
        SimulationScenario::Mouse,
        SimulationScenario::UsbHub,
        SimulationScenario::UnknownDevice,
        SimulationScenario::Webcam,
    ];
}

/// Deterministic factory for clearly tagged simulated USB devices.
#[derive(Debug, Default)]
pub struct Simulator;

struct ScenarioSpec {
    vid: u16,
    pid: u16,
    dev_class: u8,
    mfr: &'static str,
    prod: &'static str,
    serial: Option<&'static str>,
    raw_ifaces: &'static [(u8, u8, u8, u8)],
}

impl Simulator {
    /// Creates a new simulator instance.
    pub fn new() -> Self {
        Self
    }

    /// Instantiates a simulated [`UsbDevice`] for the given scenario.
    pub fn spawn(&self, scenario: SimulationScenario, port_index: usize) -> UsbDevice {
        let spec = match scenario {
            SimulationScenario::FlashDrive => ScenarioSpec {
                vid: 0x0781,
                pid: 0x5581,
                dev_class: 0x00,
                mfr: "SanDisk (Sim)",
                prod: "Ultra USB 3.2 Flash Drive",
                serial: Some("SIM-FLASH-88219A"),
                raw_ifaces: &[(0, 0x08, 0x06, 0x50)],
            },
            SimulationScenario::BadUsbKeystrokeInjector => ScenarioSpec {
                vid: 0xdead,
                pid: 0xbeef,
                dev_class: 0x00,
                mfr: "Generic (Sim)",
                prod: "PocketDrive HID+Storage",
                serial: Some("000000000000"),
                raw_ifaces: &[(0, 0x03, 0x01, 0x01), (1, 0x08, 0x06, 0x50)],
            },
            SimulationScenario::AndroidPhone => ScenarioSpec {
                vid: 0x18d1,
                pid: 0x4ee7,
                dev_class: 0x00,
                mfr: "Google (Sim)",
                prod: "Pixel Android Device",
                serial: Some("SIM-PIXEL-44F2B1"),
                raw_ifaces: &[(0, 0x06, 0x01, 0x01), (1, 0xff, 0x42, 0x01)],
            },
            SimulationScenario::Keyboard => ScenarioSpec {
                vid: 0x046d,
                pid: 0xc31c,
                dev_class: 0x00,
                mfr: "Logitech (Sim)",
                prod: "USB Mechanical Keyboard",
                serial: Some("SIM-KB-7710CC"),
                raw_ifaces: &[(0, 0x03, 0x01, 0x01)],
            },
            SimulationScenario::Mouse => ScenarioSpec {
                vid: 0x046d,
                pid: 0xc53f,
                dev_class: 0x00,
                mfr: "Logitech (Sim)",
                prod: "USB Wireless Mouse",
                serial: None,
                raw_ifaces: &[(0, 0x03, 0x01, 0x02)],
            },
            SimulationScenario::UsbHub => ScenarioSpec {
                vid: 0x2109,
                pid: 0x0817,
                dev_class: 0x09,
                mfr: "VIA Labs (Sim)",
                prod: "4-Port USB 3.0 Hub",
                serial: Some("SIM-HUB-3004"),
                raw_ifaces: &[(0, 0x09, 0x00, 0x00)],
            },
            SimulationScenario::UnknownDevice => ScenarioSpec {
                vid: 0x16c0,
                pid: 0x05dc,
                dev_class: 0xff,
                mfr: "Unknown Vendor (Sim)",
                prod: "Custom Serial Interface",
                serial: Some("1234"),
                raw_ifaces: &[(0, 0xff, 0x00, 0x00)],
            },
            SimulationScenario::Webcam => ScenarioSpec {
                vid: 0x046d,
                pid: 0x082d,
                dev_class: 0xef,
                mfr: "Logitech (Sim)",
                prod: "HD Pro Webcam",
                serial: Some("SIM-CAM-5591"),
                raw_ifaces: &[(0, 0x0e, 0x01, 0x00), (1, 0x01, 0x01, 0x00)],
            },
        };

        let ScenarioSpec {
            vid,
            pid,
            dev_class,
            mfr,
            prod,
            serial,
            raw_ifaces,
        } = spec;

        let interfaces: Vec<UsbInterface> = raw_ifaces
            .iter()
            .copied()
            .map(|(num, c, s, p)| {
                let (category, label) = classify_interface(c, s, p);
                UsbInterface {
                    number: num,
                    class_code: c,
                    subclass_code: s,
                    protocol_code: p,
                    label,
                    category,
                    allowed: false,
                }
            })
            .collect();

        let weak_identity = is_weak_serial(serial);
        let serial_hash = hash_serial(serial);
        let fingerprint = compute_fingerprint(
            vid,
            pid,
            dev_class,
            0,
            0,
            serial_hash.as_deref(),
            &interfaces,
        );
        let classification = classify_device(vid, dev_class, prod, &interfaces, weak_identity);

        UsbDevice {
            id: format!("sim-{}", Uuid::new_v4()),
            source: DeviceSource::Simulation,
            vendor_id: vid,
            product_id: pid,
            device_class: dev_class,
            device_subclass: 0,
            device_protocol: 0,
            manufacturer: Some(mfr.to_string()),
            product: prod.to_string(),
            serial_hash,
            weak_identity,
            port_path: format!("sim-bus1-p{port_index}"),
            fingerprint,
            category: classification.category,
            risk_level: classification.risk_level,
            status: DeviceStatus::PendingApproval,
            warnings: classification.warnings,
            interfaces,
            connected_at: Utc::now(),
            os_authorized: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{DeviceCategory, RiskLevel};

    #[test]
    fn all_scenarios_are_tagged_as_simulation() {
        let sim = Simulator::new();
        for (idx, scenario) in SimulationScenario::ALL.iter().enumerate() {
            let dev = sim.spawn(*scenario, idx + 1);
            assert_eq!(dev.source, DeviceSource::Simulation);
            assert!(dev.id.starts_with("sim-"));
        }
        let bad = sim.spawn(SimulationScenario::BadUsbKeystrokeInjector, 9);
        assert_eq!(bad.risk_level, RiskLevel::Critical);
        assert_eq!(bad.category, DeviceCategory::Composite);
        assert!(bad.weak_identity);
    }
}

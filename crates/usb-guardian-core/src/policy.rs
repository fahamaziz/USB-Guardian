//! Deterministic Smart Mode / Strict Mode policy evaluation engine.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::device::{DeviceCategory, DeviceSource, DeviceStatus, UsbDevice};
use crate::permission::{RuleDisposition, SecurityMode, SecuritySettings, TrustRule};

/// High-level policy verdict returned by [`evaluate_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Allow the device immediately under policy.
    Allow,
    /// Allow only the interface numbers listed in `allowed_interfaces`.
    AllowSelected,
    /// Block data interfaces (charge-only caveat applies).
    ChargeOnly,
    /// Prompt the user before allowing access.
    Prompt,
    /// Deny access immediately based on an explicit block rule.
    Block,
    /// Device is read-only host metadata; USB Guardian does not enforce it.
    ObserveOnly,
}

/// Reason explaining why the policy engine chose its decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReason {
    /// Host device is inspected in read-only mode (no enforcement daemon active).
    ReadOnlyObservation,
    /// Matched a persisted block rule (takes precedence over everything).
    PreviouslyBlocked,
    /// Matched an active ephemeral `AllowOnce` grant.
    SessionAllowOnce,
    /// Matched a persisted trust rule with unchanged interface signatures.
    TrustedRuleMatch,
    /// Matched a persisted file-transfer rule.
    FileTransferRuleMatch,
    /// Matched a persisted per-interface rule.
    SelectedFunctionsRuleMatch,
    /// Matched a persisted charge-only rule.
    ChargeOnlyRuleMatch,
    /// Previously trusted fingerprint presented unexpected new interfaces (possible BadUSB).
    CompositeInterfaceDrift,
    /// Strict Mode denies all newly connected devices until explicitly approved.
    StrictModeDefault,
    /// Smart Mode auto-approved a pure keyboard because user opted in.
    SmartHidKeyboardAuto,
    /// Smart Mode auto-approved a pure mouse because user opted in.
    SmartHidMouseAuto,
    /// USB Mass Storage is never silently allowed.
    StorageRequiresApproval,
    /// Android devices require explicit permission for data access.
    AndroidRequiresApproval,
    /// USB hubs require careful manual approval.
    HubRequiresApproval,
    /// Unknown, composite, or non-auto-approved device requires permission.
    UnknownOrUnapprovedRequiresPrompt,
}

/// Full result of evaluating a device against settings, rules, and session grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    /// Policy verdict.
    pub decision: PolicyDecision,
    /// Resulting status for the device record.
    pub status: DeviceStatus,
    /// Structured reason code.
    pub reason: PolicyReason,
    /// Human-readable explanation for logs and UI tooltips.
    pub message: String,
    /// Interface numbers authorized when `decision == AllowSelected`.
    pub allowed_interfaces: Vec<u8>,
}

/// Evaluates a single USB device against current settings, persisted rules, and session grants.
pub fn evaluate_policy(
    device: &UsbDevice,
    settings: &SecuritySettings,
    rules: &[TrustRule],
    session_allow_once: &HashSet<String>,
) -> PolicyEvaluation {
    if device.source == DeviceSource::HostReadOnly {
        return PolicyEvaluation {
            decision: PolicyDecision::ObserveOnly,
            status: DeviceStatus::ObservedReadOnly,
            reason: PolicyReason::ReadOnlyObservation,
            message: "Read-only host observation: no privileged daemon is enforcing this device."
                .into(),
            allowed_interfaces: Vec::new(),
        };
    }

    // 1. Persisted block rule always wins regardless of mode.
    if let Some(rule) = rules
        .iter()
        .find(|r| r.fingerprint == device.fingerprint && r.disposition == RuleDisposition::Blocked)
    {
        return PolicyEvaluation {
            decision: PolicyDecision::Block,
            status: DeviceStatus::Blocked,
            reason: PolicyReason::PreviouslyBlocked,
            message: format!("Blocked by persisted rule ({}).", rule.label),
            allowed_interfaces: Vec::new(),
        };
    }

    // 2. Session-scoped Allow Once grant.
    if session_allow_once.contains(&device.id) {
        return PolicyEvaluation {
            decision: PolicyDecision::Allow,
            status: DeviceStatus::AllowedOnce,
            reason: PolicyReason::SessionAllowOnce,
            message: "Temporarily allowed for this connection only (Allow once).".into(),
            allowed_interfaces: device.interfaces.iter().map(|i| i.number).collect(),
        };
    }

    // 3. Matching persisted non-block rule with interface drift protection.
    if let Some(rule) = rules.iter().find(|r| r.fingerprint == device.fingerprint) {
        let current_sigs = device.interface_signatures();
        let has_drift = current_sigs
            .iter()
            .any(|sig| !rule.approved_signatures.contains(sig));

        if has_drift {
            return PolicyEvaluation {
                decision: PolicyDecision::Prompt,
                status: DeviceStatus::PendingApproval,
                reason: PolicyReason::CompositeInterfaceDrift,
                message: "Device presented unexpected new USB interfaces compared to its saved rule. Re-approval required.".into(),
                allowed_interfaces: Vec::new(),
            };
        }

        return match rule.disposition {
            RuleDisposition::Trusted => PolicyEvaluation {
                decision: PolicyDecision::Allow,
                status: DeviceStatus::Trusted,
                reason: PolicyReason::TrustedRuleMatch,
                message: format!("Matched saved trust rule ({}).", rule.label),
                allowed_interfaces: device.interfaces.iter().map(|i| i.number).collect(),
            },
            RuleDisposition::FileTransferAllowed => {
                let ft_interfaces: Vec<u8> = device
                    .interfaces
                    .iter()
                    .filter(|i| i.is_file_transfer_interface())
                    .map(|i| i.number)
                    .collect();
                if ft_interfaces.is_empty() {
                    PolicyEvaluation {
                        decision: PolicyDecision::Prompt,
                        status: DeviceStatus::PendingApproval,
                        reason: PolicyReason::UnknownOrUnapprovedRequiresPrompt,
                        message: "Saved file-transfer rule matched, but this device exposes no storage/PTP file-transfer interface.".into(),
                        allowed_interfaces: Vec::new(),
                    }
                } else {
                    PolicyEvaluation {
                        decision: PolicyDecision::AllowSelected,
                        status: DeviceStatus::PartialFunctions,
                        reason: PolicyReason::FileTransferRuleMatch,
                        message: format!(
                            "File transfer allowed on {} storage/PTP interface(s) ({}); unrelated interfaces (e.g. ADB) remain blocked.",
                            ft_interfaces.len(),
                            rule.label
                        ),
                        allowed_interfaces: ft_interfaces,
                    }
                }
            }
            RuleDisposition::SelectedFunctions => PolicyEvaluation {
                decision: PolicyDecision::AllowSelected,
                status: DeviceStatus::PartialFunctions,
                reason: PolicyReason::SelectedFunctionsRuleMatch,
                message: format!(
                    "Allowed {} selected interface(s) per saved rule.",
                    rule.allowed_interfaces.len()
                ),
                allowed_interfaces: rule.allowed_interfaces.clone(),
            },
            RuleDisposition::ChargeOnly => PolicyEvaluation {
                decision: PolicyDecision::ChargeOnly,
                status: DeviceStatus::ChargeOnly,
                reason: PolicyReason::ChargeOnlyRuleMatch,
                message: "Data interfaces blocked (Charge only; hardware charging power depends on port hardware).".into(),
                allowed_interfaces: Vec::new(),
            },
            RuleDisposition::Blocked => unreachable!("block rules handled before allow rules"),
        };
    }

    // 4. Strict Mode denies every new device until explicitly approved.
    if settings.mode == SecurityMode::Strict {
        return PolicyEvaluation {
            decision: PolicyDecision::Prompt,
            status: DeviceStatus::PendingApproval,
            reason: PolicyReason::StrictModeDefault,
            message: "Strict Mode: all newly connected USB devices require explicit approval."
                .into(),
            allowed_interfaces: Vec::new(),
        };
    }

    // 5. Smart Mode defaults for unknown/new devices.
    let is_pure_single_iface = device.interfaces.len() == 1;
    match device.category {
        DeviceCategory::Keyboard if is_pure_single_iface && settings.auto_approve_keyboards => {
            PolicyEvaluation {
                decision: PolicyDecision::Allow,
                status: DeviceStatus::AllowedAuto,
                reason: PolicyReason::SmartHidKeyboardAuto,
                message:
                    "Smart Mode auto-approved pure HID keyboard (explicitly enabled in Settings)."
                        .into(),
                allowed_interfaces: device.interfaces.iter().map(|i| i.number).collect(),
            }
        }
        DeviceCategory::Mouse if is_pure_single_iface && settings.auto_approve_mice => {
            PolicyEvaluation {
                decision: PolicyDecision::Allow,
                status: DeviceStatus::AllowedAuto,
                reason: PolicyReason::SmartHidMouseAuto,
                message:
                    "Smart Mode auto-approved pure HID mouse (explicitly enabled in Settings)."
                        .into(),
                allowed_interfaces: device.interfaces.iter().map(|i| i.number).collect(),
            }
        }
        DeviceCategory::MassStorage => PolicyEvaluation {
            decision: PolicyDecision::Prompt,
            status: DeviceStatus::PendingApproval,
            reason: PolicyReason::StorageRequiresApproval,
            message: "USB storage is blocked until explicitly approved.".into(),
            allowed_interfaces: Vec::new(),
        },
        DeviceCategory::AndroidDevice => PolicyEvaluation {
            decision: PolicyDecision::Prompt,
            status: DeviceStatus::PendingApproval,
            reason: PolicyReason::AndroidRequiresApproval,
            message: "Android device requires explicit permission for data access.".into(),
            allowed_interfaces: Vec::new(),
        },
        DeviceCategory::Hub => PolicyEvaluation {
            decision: PolicyDecision::Prompt,
            status: DeviceStatus::PendingApproval,
            reason: PolicyReason::HubRequiresApproval,
            message: "USB hub detected: verify hardware before allowing downstream enumeration."
                .into(),
            allowed_interfaces: Vec::new(),
        },
        _ => PolicyEvaluation {
            decision: PolicyDecision::Prompt,
            status: DeviceStatus::PendingApproval,
            reason: PolicyReason::UnknownOrUnapprovedRequiresPrompt,
            message: "Explicit approval required before this device can access the system.".into(),
            allowed_interfaces: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::classify_interface;
    use crate::device::{compute_fingerprint, UsbInterface};
    use chrono::Utc;

    fn sample_device(category: DeviceCategory, c: u8, s: u8, p: u8) -> UsbDevice {
        let (_, label) = classify_interface(c, s, p);
        let iface = UsbInterface {
            number: 0,
            class_code: c,
            subclass_code: s,
            protocol_code: p,
            label,
            category,
            allowed: false,
        };
        let fp = compute_fingerprint(0x1234, 0x5678, 0, 0, 0, None, std::slice::from_ref(&iface));
        UsbDevice {
            id: "dev-1".into(),
            source: DeviceSource::Simulation,
            vendor_id: 0x1234,
            product_id: 0x5678,
            device_class: 0,
            device_subclass: 0,
            device_protocol: 0,
            manufacturer: Some("Acme".into()),
            product: "Sample".into(),
            serial_hash: None,
            weak_identity: true,
            port_path: "sim-1".into(),
            fingerprint: fp,
            category,
            risk_level: crate::device::RiskLevel::High,
            status: DeviceStatus::PendingApproval,
            warnings: Vec::new(),
            interfaces: vec![iface],
            connected_at: Utc::now(),
            os_authorized: None,
        }
    }

    #[test]
    fn smart_mode_prompts_storage_and_respects_hid_opt_in() {
        let storage = sample_device(DeviceCategory::MassStorage, 0x08, 0x06, 0x50);
        let keyboard = sample_device(DeviceCategory::Keyboard, 0x03, 0x01, 0x01);
        let mut settings = SecuritySettings::default();
        let eval_s = evaluate_policy(&storage, &settings, &[], &HashSet::new());
        assert_eq!(eval_s.decision, PolicyDecision::Prompt);
        assert_eq!(eval_s.reason, PolicyReason::StorageRequiresApproval);

        // Default is prompt (safer against BadUSB).
        let eval_k_default = evaluate_policy(&keyboard, &settings, &[], &HashSet::new());
        assert_eq!(eval_k_default.decision, PolicyDecision::Prompt);

        // Opt-in auto-approval works in Smart Mode...
        settings.auto_approve_keyboards = true;
        let eval_k_auto = evaluate_policy(&keyboard, &settings, &[], &HashSet::new());
        assert_eq!(eval_k_auto.decision, PolicyDecision::Allow);
        assert_eq!(eval_k_auto.status, DeviceStatus::AllowedAuto);

        // ...but Strict Mode overrides it and prompts.
        settings.mode = SecurityMode::Strict;
        let eval_k_strict = evaluate_policy(&keyboard, &settings, &[], &HashSet::new());
        assert_eq!(eval_k_strict.decision, PolicyDecision::Prompt);
        assert_eq!(eval_k_strict.reason, PolicyReason::StrictModeDefault);
    }

    #[test]
    fn block_rule_overrides_smart_mode_and_allow_once() {
        let keyboard = sample_device(DeviceCategory::Keyboard, 0x03, 0x01, 0x01);
        let settings = SecuritySettings {
            auto_approve_keyboards: true,
            ..SecuritySettings::default()
        };
        let rule = TrustRule {
            id: "r1".into(),
            fingerprint: keyboard.fingerprint.clone(),
            label: "Blocked KB".into(),
            vendor_id: keyboard.vendor_id,
            product_id: keyboard.product_id,
            category: keyboard.category,
            disposition: RuleDisposition::Blocked,
            approved_signatures: keyboard.interface_signatures(),
            allowed_interfaces: Vec::new(),
            weak_identity: true,
            note: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let mut once = HashSet::new();
        once.insert(keyboard.id.clone());
        let eval = evaluate_policy(&keyboard, &settings, &[rule], &once);
        assert_eq!(eval.decision, PolicyDecision::Block);
        assert_eq!(eval.reason, PolicyReason::PreviouslyBlocked);
    }

    #[test]
    fn detects_interface_drift_on_trusted_device() {
        let mut dev = sample_device(DeviceCategory::Keyboard, 0x03, 0x01, 0x01);
        let original_sigs = dev.interface_signatures();
        let rule = TrustRule {
            id: "r1".into(),
            fingerprint: dev.fingerprint.clone(),
            label: "Trusted KB".into(),
            vendor_id: dev.vendor_id,
            product_id: dev.product_id,
            category: DeviceCategory::Keyboard,
            disposition: RuleDisposition::Trusted,
            approved_signatures: original_sigs,
            allowed_interfaces: Vec::new(),
            weak_identity: false,
            note: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        // Spoofed/drifted mass storage interface appears on the same fingerprint.
        dev.interfaces.push(UsbInterface {
            number: 1,
            class_code: 0x08,
            subclass_code: 0x06,
            protocol_code: 0x50,
            label: "Mass Storage".into(),
            category: DeviceCategory::MassStorage,
            allowed: false,
        });
        let eval = evaluate_policy(&dev, &SecuritySettings::default(), &[rule], &HashSet::new());
        assert_eq!(eval.decision, PolicyDecision::Prompt);
        assert_eq!(eval.reason, PolicyReason::CompositeInterfaceDrift);
    }

    #[test]
    fn file_transfer_rule_excludes_adb_and_unrelated_interfaces() {
        let mut phone = sample_device(DeviceCategory::AndroidDevice, 0x06, 0x01, 0x01);
        phone.interfaces.push(UsbInterface {
            number: 1,
            class_code: 0xff,
            subclass_code: 0x42,
            protocol_code: 0x01,
            label: "Android Debug Bridge (ADB)".into(),
            category: DeviceCategory::AndroidDevice,
            allowed: false,
        });
        let rule = TrustRule {
            id: "r-ft".into(),
            fingerprint: phone.fingerprint.clone(),
            label: "Phone".into(),
            vendor_id: phone.vendor_id,
            product_id: phone.product_id,
            category: DeviceCategory::AndroidDevice,
            disposition: RuleDisposition::FileTransferAllowed,
            approved_signatures: phone.interface_signatures(),
            allowed_interfaces: vec![0],
            weak_identity: false,
            note: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let eval = evaluate_policy(
            &phone,
            &SecuritySettings::default(),
            &[rule],
            &HashSet::new(),
        );
        assert_eq!(eval.decision, PolicyDecision::AllowSelected);
        assert_eq!(eval.status, DeviceStatus::PartialFunctions);
        assert_eq!(eval.reason, PolicyReason::FileTransferRuleMatch);
        assert_eq!(eval.allowed_interfaces, vec![0]);
    }
}

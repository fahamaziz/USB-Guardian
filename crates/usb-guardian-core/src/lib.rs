//! Pure, OS-independent core security engine for **USB Guardian**.
//!
//! This crate intentionally performs **no** privileged OS operations and
//! enforces `#![deny(unsafe_code)]`. It owns:
//! - Device descriptors, categories, and privacy-preserving trust fingerprints.
//! - Deterministic USB device classification (including composite & BadUSB detection).
//! - Smart Mode and Strict Mode policy evaluation.
//! - Permission actions, rules, and atomic JSON persistence.
//! - Append-only JSONL security event audit logging with source tagging.
//! - A clearly labeled simulation generator for Stage 2 prototyping.

pub mod audit;
pub mod classifier;
pub mod device;
pub mod error;
pub mod permission;
pub mod policy;
pub mod simulator;
pub mod store;

pub use audit::{AuditEvent, AuditLog, AuditSeverity};
pub use classifier::{classify_device, ClassificationResult};
pub use device::{DeviceCategory, DeviceSource, DeviceStatus, RiskLevel, UsbDevice, UsbInterface};
pub use error::{GuardianError, Result};
pub use permission::{
    PermissionAction, PermissionRequest, RuleDisposition, SecurityMode, SecuritySettings, TrustRule,
};
pub use policy::{evaluate_policy, PolicyDecision, PolicyEvaluation, PolicyReason};
pub use simulator::{SimulationScenario, Simulator};
pub use store::{GuardianState, RuleStore};

//! Append-only JSON Lines security audit logger with source tagging and size rotation.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::device::DeviceSource;
use crate::error::{GuardianError, Result};

const AUDIT_FILE_NAME: &str = "audit.jsonl";
const DEFAULT_MAX_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB before rotation.

/// Severity classification for security events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    /// Routine event (device connected, simulation started, setting changed).
    Info,
    /// Attention needed (unknown device prompt, weak serial, hub detected).
    Warning,
    /// Security-relevant block or BadUSB/drift detection.
    Critical,
}

/// Immutable security event record persisted in `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unique event identifier.
    pub id: String,
    /// UTC timestamp.
    pub timestamp: DateTime<Utc>,
    /// Origin tag so simulated entries can never be confused with hardware events.
    pub source: DeviceSource,
    /// Event severity.
    pub severity: AuditSeverity,
    /// Compact machine-readable event kind (e.g. `device_connected`, `permission_granted`).
    pub event_type: String,
    /// Associated device ID if applicable.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Associated device `VID:PID` if applicable.
    #[serde(default)]
    pub vid_pid: Option<String>,
    /// Device display label if applicable.
    #[serde(default)]
    pub device_name: Option<String>,
    /// Human-readable description.
    pub message: String,
}

impl AuditEvent {
    /// Constructs a new timestamped audit event.
    pub fn new(
        source: DeviceSource,
        severity: AuditSeverity,
        event_type: impl Into<String>,
        device_id: Option<String>,
        vid_pid: Option<String>,
        device_name: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            source,
            severity,
            event_type: event_type.into(),
            device_id,
            vid_pid,
            device_name,
            message: message.into(),
        }
    }
}

/// Append-only JSONL audit log with basic single-generation rotation.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
}

impl AuditLog {
    /// Opens an audit log at an explicit path (with default 2 MiB rotation threshold).
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }

    /// Opens an audit log in the standard user data directory (`~/.local/share/usb-guardian/audit.jsonl`).
    pub fn default_user_log() -> Result<Self> {
        let dirs = ProjectDirs::from("org", "usb-guardian", "usb-guardian")
            .ok_or(GuardianError::MissingDataDirectory)?;
        Ok(Self {
            path: dirs.data_dir().join(AUDIT_FILE_NAME),
            max_bytes: DEFAULT_MAX_BYTES,
        })
    }

    /// Returns the filesystem path of the active audit log.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a single event to `audit.jsonl`, rotating to `.1` if the file exceeds `max_bytes`.
    pub fn append(&self, event: &AuditEvent) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() >= self.max_bytes {
                let rotated = self.path.with_extension("jsonl.1");
                let _ = fs::rename(&self.path, rotated);
            }
        }
        let mut line = serde_json::to_string(event)?;
        line.push('\n');
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&self.path)?
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        Ok(())
    }

    /// Reads up to the most recent `limit` events (newest first).
    pub fn read_recent(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.path)?;
        let reader = BufReader::new(file);
        let mut events = Vec::new();
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(evt) = serde_json::from_str::<AuditEvent>(&line) {
                events.push(evt);
            }
        }
        events.reverse();
        events.truncate(limit);
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_reads_recent_newest_first() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("usb-guardian-audit-{}", Uuid::new_v4()));
        let log = AuditLog::with_path(dir.join("audit.jsonl"));
        log.append(&AuditEvent::new(
            DeviceSource::Simulation,
            AuditSeverity::Info,
            "first",
            None,
            None,
            None,
            "first event",
        ))?;
        log.append(&AuditEvent::new(
            DeviceSource::Simulation,
            AuditSeverity::Critical,
            "second",
            None,
            None,
            None,
            "second event",
        ))?;
        let recent = log.read_recent(10)?;
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].event_type, "second");
        assert_eq!(recent[1].event_type, "first");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

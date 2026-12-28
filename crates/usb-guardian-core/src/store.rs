//! Atomic JSON persistence for security settings and trusted/blocked device rules.

use std::fs;
#[cfg(not(unix))]
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::error::{GuardianError, Result};
use crate::permission::{RuleDisposition, SecuritySettings, TrustRule};

const STATE_FILE_NAME: &str = "state.json";
const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Persisted snapshot of settings and device rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianState {
    /// Schema version for future safe migrations.
    pub schema_version: u32,
    /// Security mode and policy settings.
    pub settings: SecuritySettings,
    /// Persisted trust, scoped, charge-only, and block rules.
    pub rules: Vec<TrustRule>,
}

impl Default for GuardianState {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            settings: SecuritySettings::default(),
            rules: Vec::new(),
        }
    }
}

impl GuardianState {
    /// Upserts a rule keyed by device fingerprint.
    pub fn upsert_rule(&mut self, rule: TrustRule) {
        if let Some(existing) = self
            .rules
            .iter_mut()
            .find(|r| r.fingerprint == rule.fingerprint)
        {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
    }

    /// Removes a rule by rule ID. Returns the removed rule if found.
    pub fn remove_rule_by_id(&mut self, rule_id: &str) -> Option<TrustRule> {
        let idx = self.rules.iter().position(|r| r.id == rule_id)?;
        Some(self.rules.remove(idx))
    }

    /// Removes a rule by device fingerprint.
    pub fn remove_rule_by_fingerprint(&mut self, fingerprint: &str) -> Option<TrustRule> {
        let idx = self
            .rules
            .iter()
            .position(|r| r.fingerprint == fingerprint)?;
        Some(self.rules.remove(idx))
    }

    /// Returns all non-block rules (trusted, file-transfer, selected-functions, charge-only).
    pub fn trusted_rules(&self) -> Vec<&TrustRule> {
        self.rules
            .iter()
            .filter(|r| r.disposition != RuleDisposition::Blocked)
            .collect()
    }

    /// Returns all explicit block rules.
    pub fn blocked_rules(&self) -> Vec<&TrustRule> {
        self.rules
            .iter()
            .filter(|r| r.disposition == RuleDisposition::Blocked)
            .collect()
    }
}

/// Manages atomic loading and saving of [`GuardianState`].
#[derive(Debug, Clone)]
pub struct RuleStore {
    path: PathBuf,
}

impl RuleStore {
    /// Creates a store backed by an explicit file path (useful for tests and daemon configs).
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Creates a store in the standard user config directory (`~/.config/usb-guardian/state.json` on Linux).
    pub fn default_user_store() -> Result<Self> {
        let dirs = ProjectDirs::from("org", "usb-guardian", "usb-guardian")
            .ok_or(GuardianError::MissingDataDirectory)?;
        Ok(Self {
            path: dirs.config_dir().join(STATE_FILE_NAME),
        })
    }

    /// Returns the filesystem path used by this store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads state from disk, returning [`GuardianState::default`] if the file does not exist yet.
    pub fn load(&self) -> Result<GuardianState> {
        if !self.path.exists() {
            return Ok(GuardianState::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        let state: GuardianState = serde_json::from_str(&raw)?;
        Ok(state)
    }

    /// Atomically persists state via a sibling temporary file, `sync_all`, and rename.
    pub fn save(&self, state: &GuardianState) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let serialized = serde_json::to_vec_pretty(state)?;
        let tmp_path = self.path.with_extension("json.tmp");
        {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp_path)?
            };
            #[cfg(not(unix))]
            let mut file = File::create(&tmp_path)?;
            file.write_all(&serialized)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    /// Loads state from disk; if JSON is corrupt, backs up the corrupt file instead of
    /// silently overwriting it and returns `(GuardianState::default(), Some(backup_path))`.
    pub fn load_with_recovery(&self) -> Result<(GuardianState, Option<PathBuf>)> {
        if !self.path.exists() {
            return Ok((GuardianState::default(), None));
        }
        let raw = fs::read_to_string(&self.path)?;
        match serde_json::from_str::<GuardianState>(&raw) {
            Ok(state) => Ok((state, None)),
            Err(_) => {
                let ts = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
                let nonce = uuid::Uuid::new_v4().simple().to_string();
                let short_nonce = &nonce[..8];
                let backup = self
                    .path
                    .with_extension(format!("json.corrupt.{ts}-{short_nonce}"));
                fs::rename(&self.path, &backup)?;
                Ok((GuardianState::default(), Some(backup)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceCategory;
    use chrono::Utc;

    #[test]
    fn saves_and_loads_state_atomically() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("usb-guardian-test-{}", uuid::Uuid::new_v4()));
        let store = RuleStore::with_path(dir.join("state.json"));
        let mut state = GuardianState::default();
        state.upsert_rule(TrustRule {
            id: "r-1".into(),
            fingerprint: "abcd".into(),
            label: "Test Key".into(),
            vendor_id: 0x1050,
            product_id: 0x0407,
            category: DeviceCategory::HidOther,
            disposition: RuleDisposition::Trusted,
            approved_signatures: vec!["03:00:00".into()],
            allowed_interfaces: vec![0],
            weak_identity: false,
            note: Some("work key".into()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        });
        store.save(&state)?;
        let loaded = store.load()?;
        assert_eq!(loaded.rules.len(), 1);
        assert_eq!(loaded.rules[0].label, "Test Key");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn backs_up_corrupt_state_file_instead_of_overwriting() -> Result<()> {
        let dir =
            std::env::temp_dir().join(format!("usb-guardian-corrupt-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir)?;
        let path = dir.join("state.json");
        fs::write(&path, "{ not valid json")?;

        let store = RuleStore::with_path(&path);
        let (state, backup) = store.load_with_recovery()?;
        assert!(state.rules.is_empty());
        let backup_path =
            backup.ok_or_else(|| GuardianError::InvalidPermission("expected backup".into()))?;
        assert!(backup_path.exists());
        assert!(!path.exists());

        // Second corrupt state within the same second must produce a distinct backup file.
        fs::write(&path, "{ still broken")?;
        let (_, backup2) = store.load_with_recovery()?;
        let backup_path2 = backup2
            .ok_or_else(|| GuardianError::InvalidPermission("expected second backup".into()))?;
        assert!(backup_path2.exists());
        assert_ne!(backup_path, backup_path2);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn saved_state_file_uses_owner_only_permissions() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("usb-guardian-mode-{}", uuid::Uuid::new_v4()));
        let path = dir.join("state.json");
        let store = RuleStore::with_path(&path);
        store.save(&GuardianState::default())?;
        let mode = fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

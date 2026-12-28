import type { AppSnapshot, SecuritySettings } from "../types/usb";

interface Props {
  snapshot: AppSnapshot;
  onUpdateSettings: (settings: SecuritySettings) => void;
}

export function SettingsPage({ snapshot, onUpdateSettings }: Props) {
  const { settings, capabilities } = snapshot;
  const patch = (next: Partial<SecuritySettings>) => {
    onUpdateSettings({ ...settings, ...next });
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Security Settings</h1>
          <p>Configure Smart Mode and Strict Mode policy behavior and inspect platform enforcement readiness.</p>
        </div>
      </div>

      <section className="panel">
        <h2 className="panel-title">Policy Mode</h2>
        <div className="setting-row">
          <div>
            <div className="setting-title">Active Security Mode</div>
            <div className="setting-desc">
              <strong>Smart Mode:</strong> Applies category rules; storage, Android data access, hubs, and unknown devices still require approval.
              <br />
              <strong>Strict Mode:</strong> Every newly connected device is denied until explicitly approved.
            </div>
          </div>
          <div className="mode-segmented" style={{ minWidth: 170 }}>
            <button
              type="button"
              className={`mode-btn smart ${settings.mode === "smart" ? "active" : ""}`}
              onClick={() => patch({ mode: "smart" })}
            >
              Smart Mode
            </button>
            <button
              type="button"
              className={`mode-btn strict ${settings.mode === "strict" ? "active" : ""}`}
              onClick={() => patch({ mode: "strict" })}
            >
              Strict Mode
            </button>
          </div>
        </div>

        <div className="setting-row">
          <div>
            <div className="setting-title">Auto-approve new pure USB keyboards (Smart Mode only)</div>
            <div className="setting-desc">
              Disabled by default. Only applies to single-interface HID boot keyboards; composite HID + Storage devices are always prompted.
            </div>
            <div className="setting-warn">
              BadUSB warning: malicious devices can spoof a keyboard identity and inject keystrokes.
            </div>
          </div>
          <label className="toggle">
            <input
              type="checkbox"
              checked={settings.auto_approve_keyboards}
              onChange={(e) => patch({ auto_approve_keyboards: e.target.checked })}
            />
            <span>{settings.auto_approve_keyboards ? "Enabled" : "Prompt"}</span>
          </label>
        </div>

        <div className="setting-row">
          <div>
            <div className="setting-title">Auto-approve new pure USB mice (Smart Mode only)</div>
            <div className="setting-desc">
              Disabled by default. Only applies to single-interface HID boot mice; Strict Mode overrides this setting.
            </div>
          </div>
          <label className="toggle">
            <input
              type="checkbox"
              checked={settings.auto_approve_mice}
              onChange={(e) => patch({ auto_approve_mice: e.target.checked })}
            />
            <span>{settings.auto_approve_mice ? "Enabled" : "Prompt"}</span>
          </label>
        </div>

        <div className="setting-row">
          <div>
            <div className="setting-title">Display read-only host USB devices</div>
            <div className="setting-desc">
              When running inside Tauri on Linux, shows real hardware discovered from <code className="mono">/sys/bus/usb/devices</code> without modifying any policy.
            </div>
          </div>
          <label className="toggle">
            <input
              type="checkbox"
              checked={settings.show_readonly_host_devices}
              onChange={(e) => patch({ show_readonly_host_devices: e.target.checked })}
            />
            <span>{settings.show_readonly_host_devices ? "Shown" : "Hidden"}</span>
          </label>
        </div>

        <div className="setting-row">
          <div>
            <div className="setting-title">Start minimized to system tray (Stage 4 planned)</div>
            <div className="setting-desc">
              {snapshot.runtime_mode === "browser_simulation"
                ? "In-memory preference only in browser preview (resets on reload). "
                : "Saved as a preference only. "}
              Autostart entries and background services are NOT enabled automatically.
            </div>
          </div>
          <label className="toggle">
            <input
              type="checkbox"
              checked={settings.start_minimized_to_tray}
              onChange={(e) => patch({ start_minimized_to_tray: e.target.checked })}
            />
            <span>{settings.start_minimized_to_tray ? "Preferred" : "Off"}</span>
          </label>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Platform Enforcement Diagnostics</h2>
          <span className={`badge ${capabilities.enforcement_active ? "badge-ok" : "badge-warn"}`}>
            {capabilities.enforcement_active ? "Active" : "Stage 2 Simulation Only"}
          </span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <tbody>
              <tr>
                <td style={{ color: "var(--text-secondary)", width: 260 }}>Platform / Backend</td>
                <td className="mono">
                  {capabilities.platform} / {capabilities.backend_name}
                </td>
              </tr>
              <tr>
                <td style={{ color: "var(--text-secondary)" }}>Read-only host enumeration</td>
                <td>{capabilities.supports_readonly_enumeration ? "Supported" : "Not available in this runtime"}</td>
              </tr>
              <tr>
                <td style={{ color: "var(--text-secondary)" }}>Kernel / daemon enforcement active</td>
                <td style={{ color: capabilities.enforcement_active ? "var(--ok)" : "var(--warn)" }}>
                  {capabilities.enforcement_active ? "Yes" : "No (pending Stage 3)"}
                </td>
              </tr>
              <tr>
                <td style={{ color: "var(--text-secondary)" }}>USBGuard detected on host</td>
                <td>{capabilities.usbguard_available ? "Yes (IPC not yet enabled)" : "Not detected"}</td>
              </tr>
              <tr>
                <td style={{ color: "var(--text-secondary)" }}>Guaranteed electrical power cutoff</td>
                <td>No — hardware/port dependent (software can only block data lines where supported)</td>
              </tr>
              <tr>
                <td style={{ color: "var(--text-secondary)" }}>Summary</td>
                <td>{capabilities.status_summary}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <h2 className="panel-title">Cross-Platform Roadmap Status</h2>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Platform</th>
                <th>Status</th>
                <th>Planned Mechanism</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Linux (Ubuntu)</td>
                <td><span className="badge badge-readonly">Read-only sysfs</span></td>
                <td>USBGuard IPC and/or kernel <code className="mono">authorized</code> + <code className="mono">udev</code> netlink daemon (Stage 3).</td>
              </tr>
              <tr>
                <td>Windows</td>
                <td><span className="badge badge-neutral">Stub (Stage 5)</span></td>
                <td><code className="mono">SetupAPI</code> / PnP Device Installation Restrictions + WHQL-signed filter driver for runtime control.</td>
              </tr>
              <tr>
                <td>macOS</td>
                <td><span className="badge badge-neutral">Stub (Stage 5)</span></td>
                <td><code className="mono">IOKit</code>, Disk Arbitration (storage mounts), <code className="mono">EndpointSecurity</code>, <code className="mono">DriverKit</code> (VID/PID gated).</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

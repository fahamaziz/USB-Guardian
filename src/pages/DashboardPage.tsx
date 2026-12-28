import type { AppSnapshot, NavSection, SimulationScenario, UsbDevice } from "../types/usb";
import { SIMULATION_SCENARIOS } from "../types/usb";
import { DeviceCard } from "../components/DeviceCard";

interface Props {
  snapshot: AppSnapshot;
  onSimulateConnect: (scenario: SimulationScenario) => void;
  onManageDevice: (device: UsbDevice) => void;
  onDisconnect: (deviceId: string) => void;
  onNavigate: (section: NavSection) => void;
}

export function DashboardPage({
  snapshot,
  onSimulateConnect,
  onManageDevice,
  onDisconnect,
  onNavigate,
}: Props) {
  const pending = snapshot.simulated_devices.filter((d) => d.status === "pending_approval");
  const trustedRules = snapshot.rules.filter((r) => r.disposition !== "blocked");
  const blockedRules = snapshot.rules.filter((r) => r.disposition === "blocked");

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Security Dashboard</h1>
          <p>
            Active policy: <strong>{snapshot.settings.mode === "smart" ? "Smart Mode" : "Strict Mode"}</strong>
            {" · "}Backend: <span className="mono">{snapshot.capabilities.backend_name}</span>
          </p>
        </div>
        <button type="button" className="btn" onClick={() => onNavigate("logs")}>
          View Activity Logs
        </button>
      </div>

      <section className="stats-grid" aria-label="Security overview metrics">
        <div className="stat-card">
          <span className="stat-label">Awaiting Approval (Sim)</span>
          <span className={`stat-value ${pending.length > 0 ? "warn" : "ok"}`}>
            {pending.length}
          </span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Simulated Devices</span>
          <span className="stat-value accent">{snapshot.simulated_devices.length}</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Host Devices (Read-Only)</span>
          <span className="stat-value readonly">{snapshot.host_devices.length}</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Saved Trust Rules</span>
          <span className="stat-value ok">{trustedRules.length}</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Blocked Devices</span>
          <span className="stat-value danger">{blockedRules.length}</span>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Pending Permission Prompts (Simulation)</h2>
            <p className="panel-sub">
              Storage, Android data, hubs, and unrecognized devices require explicit review.
            </p>
          </div>
          <span className="badge badge-sim">SIMULATION</span>
        </div>
        {pending.length === 0 ? (
          <div className="empty-state">
            No simulated devices are currently awaiting approval. Trigger one below to test policy prompts.
          </div>
        ) : (
          <div className="device-list">
            {pending.map((dev) => (
              <DeviceCard
                key={dev.id}
                device={dev}
                onManage={onManageDevice}
                onDisconnect={onDisconnect}
              />
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Simulate USB Plug-In</h2>
            <p className="panel-sub">
              Test Smart Mode, Strict Mode, BadUSB warnings, and interface selection safely without real hardware.
            </p>
          </div>
          <span className="badge badge-sim">SIMULATION</span>
        </div>
        <div className="sim-grid">
          {SIMULATION_SCENARIOS.map((sc) => (
            <button
              key={sc.id}
              type="button"
              className="sim-card"
              onClick={() => onSimulateConnect(sc.id)}
            >
              <span className="sim-card-title">{sc.label}</span>
              <span className="sim-card-sub">{sc.subtitle}</span>
            </button>
          ))}
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Recent Security Events</h2>
          <button type="button" className="btn btn-ghost" onClick={() => onNavigate("logs")}>
            Open Full Log
          </button>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Device</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.audit_events.slice(0, 6).map((evt) => (
                <tr key={evt.id}>
                  <td className="mono" style={{ whiteSpace: "nowrap", color: "var(--text-muted)" }}>
                    {new Date(evt.timestamp).toLocaleTimeString()}
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        evt.severity === "critical"
                          ? "badge-danger"
                          : evt.severity === "warning"
                            ? "badge-warn"
                            : "badge-neutral"
                      }`}
                    >
                      {evt.severity}
                    </span>
                  </td>
                  <td>{evt.device_name ?? "—"}</td>
                  <td>{evt.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

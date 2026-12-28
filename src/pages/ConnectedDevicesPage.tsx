import { useState } from "react";
import type { AppSnapshot, SimulationScenario, UsbDevice } from "../types/usb";
import { SIMULATION_SCENARIOS } from "../types/usb";
import { DeviceCard } from "../components/DeviceCard";

interface Props {
  snapshot: AppSnapshot;
  onSimulateConnect: (scenario: SimulationScenario) => void;
  onManageDevice: (device: UsbDevice) => void;
  onDisconnect: (deviceId: string) => void;
  onRefreshHost: () => void;
}

export function ConnectedDevicesPage({
  snapshot,
  onSimulateConnect,
  onManageDevice,
  onDisconnect,
  onRefreshHost,
}: Props) {
  const [sourceFilter, setSourceFilter] = useState<"all" | "simulation" | "host">("all");
  const [query, setQuery] = useState("");
  const [selectedScenario, setSelectedScenario] = useState<SimulationScenario>("flash_drive");

  const q = query.trim().toLowerCase();
  const matches = (d: UsbDevice) => {
    if (!q) return true;
    return (
      d.product.toLowerCase().includes(q) ||
      (d.manufacturer ?? "").toLowerCase().includes(q) ||
      d.category.toLowerCase().includes(q) ||
      d.port_path.toLowerCase().includes(q)
    );
  };

  const simList =
    sourceFilter === "host" ? [] : snapshot.simulated_devices.filter(matches);
  const hostList =
    sourceFilter === "simulation" ? [] : snapshot.host_devices.filter(matches);

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Connected Devices</h1>
          <p>
            Simulated devices are interactive. Host devices (inside Tauri on Linux) are strictly read-only.
          </p>
        </div>
        <div className="filter-row">
          <select
            className="select"
            aria-label="Simulation scenario"
            value={selectedScenario}
            onChange={(e) => setSelectedScenario(e.target.value as SimulationScenario)}
          >
            {SIMULATION_SCENARIOS.map((sc) => (
              <option key={sc.id} value={sc.id}>
                {sc.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => onSimulateConnect(selectedScenario)}
          >
            Plug In (Sim)
          </button>
          {snapshot.capabilities.supports_readonly_enumeration && (
            <button type="button" className="btn" onClick={onRefreshHost}>
              Refresh Host (Read-Only)
            </button>
          )}
        </div>
      </div>

      <div className="filter-row">
        <input
          className="input"
          placeholder="Search name, category, or port…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          style={{ minWidth: 240 }}
        />
        <select
          className="select"
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value as "all" | "simulation" | "host")}
          aria-label="Filter device source"
        >
          <option value="all">All sources</option>
          <option value="simulation">Simulation only</option>
          <option value="host">Host read-only only</option>
        </select>
      </div>

      {sourceFilter !== "host" && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Simulated USB Devices ({simList.length})</h2>
            <span className="badge badge-sim">SIMULATION</span>
          </div>
          {simList.length === 0 ? (
            <div className="empty-state">No simulated devices match your filter.</div>
          ) : (
            <div className="device-list">
              {simList.map((dev) => (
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
      )}

      {sourceFilter !== "simulation" && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Host USB Devices ({hostList.length})</h2>
              <p className="panel-sub">
                Read directly from Linux <code className="mono">/sys/bus/usb/devices</code> without modifying authorization.
              </p>
            </div>
            <span className="badge badge-readonly">HOST · READ-ONLY</span>
          </div>
          {!snapshot.capabilities.supports_readonly_enumeration ? (
            <div className="empty-state">
              {snapshot.runtime_mode === "browser_simulation"
                ? "Host enumeration is unavailable in standalone browser preview. Launch with `npm run tauri dev` on Linux to view real read-only USB devices."
                : "Read-only host USB enumeration is not implemented on this OS backend."}
            </div>
          ) : hostList.length === 0 ? (
            <div className="empty-state">No host devices shown (check Settings or filter).</div>
          ) : (
            <div className="device-list">
              {hostList.map((dev) => (
                <DeviceCard key={dev.id} device={dev} />
              ))}
            </div>
          )}
        </section>
      )}
    </>
  );
}

import type { UsbDevice } from "../types/usb";
import {
  categoryLabel,
  deviceDisplayName,
  formatHex4,
  interfaceTuple,
  statusLabel,
} from "../types/usb";
import { CategoryIcon } from "./CategoryIcon";

interface Props {
  device: UsbDevice;
  onManage?: (device: UsbDevice) => void;
  onDisconnect?: (deviceId: string) => void;
}

export function DeviceCard({ device, onManage, onDisconnect }: Props) {
  const isReadOnly = device.source === "host_readonly";
  const cardStateClass =
    device.status === "pending_approval"
      ? device.risk_level === "critical"
        ? "critical"
        : "pending"
      : "";

  const statusBadgeClass = (() => {
    switch (device.status) {
      case "trusted":
      case "allowed_auto":
      case "allowed_once":
        return "badge-ok";
      case "partial_functions":
      case "charge_only":
      case "pending_approval":
        return "badge-warn";
      case "blocked":
        return "badge-danger";
      case "observed_readonly":
        return "badge-readonly";
    }
  })();

  const riskBadgeClass = (() => {
    switch (device.risk_level) {
      case "critical":
        return "badge-danger";
      case "high":
        return "badge-warn";
      case "medium":
        return "badge-neutral";
      case "low":
        return "badge-ok";
    }
  })();

  return (
    <article className={`device-card ${cardStateClass}`}>
      <div className="device-main">
        <div className={`device-icon ${device.risk_level}`}>
          <CategoryIcon category={device.category} />
        </div>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="device-title-row">
            <span className="device-name">{deviceDisplayName(device)}</span>
            {device.source === "simulation" && (
              <span className="badge badge-sim">SIMULATION</span>
            )}
            {isReadOnly && (
              <span className="badge badge-readonly">HOST · READ-ONLY</span>
            )}
            <span className={`badge ${statusBadgeClass}`}>{statusLabel(device.status)}</span>
            <span className={`badge ${riskBadgeClass}`}>
              {device.risk_level.toUpperCase()} RISK
            </span>
          </div>

          <div className="device-meta">
            <span>{categoryLabel(device.category)}</span>
            <span className="mono">
              {formatHex4(device.vendor_id)}:{formatHex4(device.product_id)}
            </span>
            <span className="mono">port {device.port_path}</span>
            <span>
              {device.interfaces.length} interface{device.interfaces.length === 1 ? "" : "s"}
            </span>
            {device.weak_identity && <span style={{ color: "var(--warn)" }}>Weak/missing serial</span>}
            {isReadOnly && device.os_authorized !== null && (
              <span>OS authorized={device.os_authorized ? "1" : "0"}</span>
            )}
          </div>

          {device.interfaces.length > 0 && (
            <div className="device-meta" style={{ marginTop: 6 }}>
              {device.interfaces.map((iface) => (
                <span key={iface.number} className="badge badge-neutral">
                  #{iface.number} {iface.label} ({interfaceTuple(iface)})
                  {!isReadOnly && (iface.allowed ? " · ON" : " · OFF")}
                </span>
              ))}
            </div>
          )}

          {device.warnings.length > 0 && (
            <ul className="device-warnings">
              {device.warnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <div className="device-actions">
        {isReadOnly ? (
          <span className="badge badge-neutral" title="Host controls require Stage 3 privileged daemon">
            Read-only inspection
          </span>
        ) : (
          <div className="btn-row">
            {onManage && (
              <button
                type="button"
                className={`btn ${device.status === "pending_approval" ? "btn-primary" : ""}`}
                onClick={() => onManage(device)}
              >
                {device.status === "pending_approval" ? "Review Permission" : "Change Policy"}
              </button>
            )}
            {onDisconnect && (
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => onDisconnect(device.id)}
              >
                Unplug (Sim)
              </button>
            )}
          </div>
        )}
      </div>
    </article>
  );
}

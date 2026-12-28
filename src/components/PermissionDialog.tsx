import { useEffect, useState } from "react";
import type { PermissionAction, PermissionRequest, UsbDevice } from "../types/usb";
import {
  categoryLabel,
  deviceDisplayName,
  formatHex4,
  interfaceTuple,
  statusLabel,
} from "../types/usb";

interface Props {
  device: UsbDevice;
  runtimeMode: "tauri_simulation" | "browser_simulation";
  onClose: () => void;
  onSubmit: (request: PermissionRequest) => Promise<void>;
}

export function PermissionDialog({ device, runtimeMode, onClose, onSubmit }: Props) {
  const [selectedIfaces, setSelectedIfaces] = useState<number[]>(() =>
    device.interfaces.filter((i) => i.allowed).map((i) => i.number),
  );
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !submitting) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose, submitting]);

  const toggleIface = (num: number) => {
    setSelectedIfaces((prev) =>
      prev.includes(num) ? prev.filter((n) => n !== num) : [...prev, num],
    );
  };

  const trigger = async (action: PermissionAction) => {
    setError(null);
    if (action === "allow_selected_functions" && selectedIfaces.length === 0) {
      setError("Select at least one USB interface below before applying selected functions.");
      return;
    }
    setSubmitting(true);
    try {
      await onSubmit({
        device_id: device.id,
        action,
        selected_interfaces: action === "allow_selected_functions" ? selectedIfaces : [],
        note: note.trim() ? note.trim() : null,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const hasFileTransferInterface = device.interfaces.some(
    (i) =>
      i.class_code === 0x08 ||
      (i.class_code === 0x06 && i.subclass_code === 0x01 && i.protocol_code === 0x01),
  );

  const allowOnceDisabledReason =
    device.status === "blocked"
      ? "Remove the block rule first (Revoke permission) before using Allow once."
      : device.status === "trusted"
        ? "Already covered by an Always Trust rule; revoke it first to switch to session-only access."
        : null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="perm-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !submitting) {
          onClose();
        }
      }}
    >
      <div className="modal">
        <div className="modal-header">
          <div>
            <div style={{ display: "flex", gap: 6, marginBottom: 6, flexWrap: "wrap" }}>
              <span className="badge badge-sim">SIMULATION</span>
              <span
                className={`badge ${
                  device.risk_level === "critical"
                    ? "badge-danger"
                    : device.risk_level === "high"
                      ? "badge-warn"
                      : "badge-neutral"
                }`}
              >
                {device.risk_level.toUpperCase()} RISK
              </span>
              <span className="badge badge-neutral">{statusLabel(device.status)}</span>
            </div>
            <h2 id="perm-title">{deviceDisplayName(device)}</h2>
            <div className="device-meta">
              <span>{categoryLabel(device.category)}</span>
              <span className="mono">
                {formatHex4(device.vendor_id)}:{formatHex4(device.product_id)}
              </span>
              <span className="mono">fp:{device.fingerprint.slice(0, 12)}</span>
            </div>
          </div>
          <button type="button" className="btn btn-ghost" disabled={submitting} onClick={onClose}>
            Close
          </button>
        </div>

        {device.warnings.length > 0 && (
          <div className={`callout ${device.risk_level === "critical" ? "danger" : "warn"}`}>
            {device.warnings.map((w, i) => (
              <div key={i}>{w}</div>
            ))}
          </div>
        )}

        <div>
          <div className="panel-title" style={{ marginBottom: 6 }}>
            Exposed USB Interfaces ({device.interfaces.length})
          </div>
          <div className="iface-list">
            {device.interfaces.map((iface) => (
              <label key={iface.number} className="iface-item" style={{ cursor: "pointer" }}>
                <span className="toggle">
                  <input
                    type="checkbox"
                    checked={selectedIfaces.includes(iface.number)}
                    onChange={() => toggleIface(iface.number)}
                  />
                  <span>
                    <strong>#{iface.number}</strong> {iface.label}
                  </span>
                </span>
                <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {interfaceTuple(iface)}
                </span>
              </label>
            ))}
          </div>
        </div>

        <div>
          <label htmlFor="perm-note" className="stat-label" style={{ display: "block", marginBottom: 4 }}>
            Optional rule note{" "}
            {runtimeMode === "browser_simulation"
              ? "(in-memory browser preview — resets on reload)"
              : "(stored locally with persisted simulation rules)"}
          </label>
          <input
            id="perm-note"
            className="input"
            style={{ width: "100%" }}
            maxLength={240}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="e.g. Office backup drive or personal phone"
          />
        </div>

        {allowOnceDisabledReason && (
          <div className="callout">{allowOnceDisabledReason}</div>
        )}

        {error && (
          <div className="callout danger" role="alert">
            {error}
          </div>
        )}

        <div className="callout">
          <strong>Honesty notice:</strong> This decision updates the <strong>simulated</strong> device
          only. <strong>Allow file transfer</strong> enables only storage/PTP interfaces (never ADB).{" "}
          <strong>Charge only</strong> blocks data interfaces where the OS supports it; software
          cannot universally cut 5V electrical USB charging on every computer.
          {(device.weak_identity || device.risk_level === "critical") && (
            <>
              <br />
              <strong>Caution before Always trust:</strong> This device has a{" "}
              {device.risk_level === "critical"
                ? "critical BadUSB-like composite profile"
                : "missing or generic serial number"}
              .
            </>
          )}
        </div>

        <div className="action-grid">
          <button
            type="button"
            className="btn btn-primary"
            disabled={submitting || allowOnceDisabledReason !== null}
            title={allowOnceDisabledReason ?? "Temporarily allow for this connection only"}
            onClick={() => void trigger("allow_once")}
          >
            Allow once (session)
          </button>
          <button
            type="button"
            className="btn btn-ok"
            disabled={submitting}
            onClick={() => void trigger("always_trust")}
          >
            Always trust device
          </button>
          {hasFileTransferInterface && (
            <button
              type="button"
              className="btn btn-ok"
              disabled={submitting}
              onClick={() => void trigger("allow_file_transfer")}
            >
              Allow file transfer
            </button>
          )}
          <button
            type="button"
            className="btn"
            disabled={submitting}
            onClick={() => void trigger("allow_selected_functions")}
          >
            Allow selected functions
          </button>
          <button
            type="button"
            className="btn btn-warn"
            disabled={submitting}
            onClick={() => void trigger("charge_only")}
          >
            Charge only (data off)
          </button>
          <button
            type="button"
            className="btn btn-danger"
            disabled={submitting}
            onClick={() => void trigger("block_device")}
          >
            Block device
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={submitting}
            onClick={() => void trigger("revoke_permission")}
          >
            Revoke permission
          </button>
        </div>
      </div>
    </div>
  );
}

import { useState } from "react";
import type { AuditEvent, AuditSeverity } from "../types/usb";

interface Props {
  events: AuditEvent[];
}

export function ActivityLogsPage({ events }: Props) {
  const [severity, setSeverity] = useState<"all" | AuditSeverity>("all");
  const [query, setQuery] = useState("");

  const filtered = events.filter((evt) => {
    if (severity !== "all" && evt.severity !== severity) return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      evt.message.toLowerCase().includes(q) ||
      evt.event_type.toLowerCase().includes(q) ||
      (evt.device_name ?? "").toLowerCase().includes(q) ||
      (evt.vid_pid ?? "").toLowerCase().includes(q)
    );
  });

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Activity Logs</h1>
          <p>
            Append-only audit trail (newest first). Raw serial numbers and file contents are never recorded.
          </p>
        </div>
        <div className="filter-row">
          <input
            className="input"
            placeholder="Filter logs…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <select
            className="select"
            aria-label="Filter severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as "all" | AuditSeverity)}
          >
            <option value="all">All severities</option>
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="critical">Critical</option>
          </select>
        </div>
      </div>

      <section className="panel">
        {filtered.length === 0 ? (
          <div className="empty-state">No log entries match your filter.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source</th>
                  <th>Severity</th>
                  <th>Event</th>
                  <th>Device</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((evt) => (
                  <tr key={evt.id}>
                    <td className="mono" style={{ whiteSpace: "nowrap", fontSize: 11.5, color: "var(--text-muted)" }}>
                      {new Date(evt.timestamp).toLocaleString()}
                    </td>
                    <td>
                      <span className={`badge ${evt.source === "simulation" ? "badge-sim" : "badge-readonly"}`}>
                        {evt.source === "simulation" ? "SIM" : evt.source === "host_readonly" ? "HOST RO" : "ENFORCED"}
                      </span>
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
                    <td className="mono" style={{ fontSize: 11.5 }}>
                      {evt.event_type}
                    </td>
                    <td>
                      <div>{evt.device_name ?? "—"}</div>
                      {evt.vid_pid && (
                        <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {evt.vid_pid}
                        </div>
                      )}
                    </td>
                    <td>{evt.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

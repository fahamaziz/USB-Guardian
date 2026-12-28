import { useState } from "react";
import type { RuleDisposition, TrustRule } from "../types/usb";
import { categoryLabel, formatHex4 } from "../types/usb";

interface Props {
  kind: "trusted" | "blocked";
  rules: TrustRule[];
  runtimeMode: "tauri_simulation" | "browser_simulation";
  onRevokeRule: (ruleId: string) => void;
}

function dispositionLabel(d: RuleDisposition): string {
  switch (d) {
    case "trusted": return "Always Trust";
    case "file_transfer_allowed": return "File Transfer Allowed";
    case "selected_functions": return "Selected Functions";
    case "charge_only": return "Charge Only";
    case "blocked": return "Blocked";
  }
}

export function RulesPage({ kind, rules, runtimeMode, onRevokeRule }: Props) {
  const [query, setQuery] = useState("");
  const filtered = rules
    .filter((r) => (kind === "blocked" ? r.disposition === "blocked" : r.disposition !== "blocked"))
    .filter((r) => {
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return (
        r.label.toLowerCase().includes(q) ||
        r.fingerprint.toLowerCase().includes(q) ||
        (r.note ?? "").toLowerCase().includes(q)
      );
    });

  return (
    <>
      <div className="page-header">
        <div>
          <h1>{kind === "trusted" ? "Trusted Devices" : "Blocked Devices"}</h1>
          <p>
            {kind === "trusted"
              ? "Persisted allow, file-transfer, selected-interface, and charge-only rules keyed by hashed device fingerprint."
              : "Explicitly blocked devices remain denied in both Smart and Strict Mode until removed."}
          </p>
        </div>
        <input
          className="input"
          placeholder="Search label, fingerprint, note…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">
            {kind === "trusted" ? "Saved Allow / Scoped Rules" : "Saved Block Rules"} ({filtered.length})
          </h2>
          <span className="badge badge-sim">
            {runtimeMode === "browser_simulation"
              ? "SIMULATION · IN-MEMORY PREVIEW"
              : "SIMULATION POLICY STORE"}
          </span>
        </div>

        {filtered.length === 0 ? (
          <div className="empty-state">
            {kind === "trusted"
              ? "No trusted device rules saved yet. Approve a simulated device to see it listed here."
              : "No devices are explicitly blocked yet."}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>VID:PID / Fingerprint</th>
                  <th>Policy</th>
                  <th>Interfaces</th>
                  <th>Note</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((rule) => (
                  <tr key={rule.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{rule.label}</div>
                      <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {categoryLabel(rule.category)}
                        {rule.weak_identity ? " · weak serial" : ""}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: 11.5 }}>
                      <div>
                        {formatHex4(rule.vendor_id)}:{formatHex4(rule.product_id)}
                      </div>
                      <div style={{ color: "var(--text-muted)" }}>
                        {rule.fingerprint.slice(0, 12)}…
                      </div>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          rule.disposition === "blocked"
                            ? "badge-danger"
                            : rule.disposition === "charge_only"
                              ? "badge-warn"
                              : "badge-ok"
                        }`}
                      >
                        {dispositionLabel(rule.disposition)}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 11.5 }}>
                      {rule.disposition === "selected_functions"
                        ? `allowed: [${rule.allowed_interfaces.join(", ")}]`
                        : rule.approved_signatures.join(", ")}
                    </td>
                    <td style={{ color: "var(--text-secondary)" }}>{rule.note ?? "—"}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        onClick={() => onRevokeRule(rule.id)}
                      >
                        {kind === "trusted" ? "Revoke" : "Remove Block"}
                      </button>
                    </td>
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

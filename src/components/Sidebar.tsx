import type { NavSection, SecurityMode } from "../types/usb";

interface Props {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  mode: SecurityMode;
  onChangeMode: (mode: SecurityMode) => void;
  pendingCount: number;
  trustedCount: number;
  blockedCount: number;
}

const ITEMS: Array<{ id: NavSection; label: string }> = [
  { id: "dashboard", label: "Dashboard" },
  { id: "connected", label: "Connected Devices" },
  { id: "trusted", label: "Trusted Devices" },
  { id: "blocked", label: "Blocked Devices" },
  { id: "logs", label: "Activity Logs" },
  { id: "settings", label: "Security Settings" },
];

export function Sidebar({
  active,
  onSelect,
  mode,
  onChangeMode,
  pendingCount,
  trustedCount,
  blockedCount,
}: Props) {
  const badgeFor = (id: NavSection) => {
    if (id === "connected" && pendingCount > 0) {
      return <span className="nav-count warn">{pendingCount}</span>;
    }
    if (id === "trusted" && trustedCount > 0) {
      return <span className="nav-count">{trustedCount}</span>;
    }
    if (id === "blocked" && blockedCount > 0) {
      return <span className="nav-count danger">{blockedCount}</span>;
    }
    return null;
  };

  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark" aria-hidden="true">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z" />
            <path d="M12 8v6M12 8l-2 2M12 8l2 2" />
          </svg>
        </div>
        <div>
          <div className="brand-title">USB Guardian</div>
          <div className="brand-sub">Stage 2 Prototype</div>
        </div>
      </div>

      <nav className="nav-list" aria-label="Main navigation">
        {ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item ${active === item.id ? "active" : ""}`}
            onClick={() => onSelect(item.id)}
          >
            <span className="nav-item-left">{item.label}</span>
            {badgeFor(item.id)}
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="mode-pill-box">
          <span className="mode-label">Policy Mode</span>
          <div className="mode-segmented" role="group" aria-label="Security mode">
            <button
              type="button"
              className={`mode-btn smart ${mode === "smart" ? "active" : ""}`}
              onClick={() => onChangeMode("smart")}
            >
              Smart
            </button>
            <button
              type="button"
              className={`mode-btn strict ${mode === "strict" ? "active" : ""}`}
              onClick={() => onChangeMode("strict")}
            >
              Strict
            </button>
          </div>
        </div>
      </div>
    </aside>
  );
}

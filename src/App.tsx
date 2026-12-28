import { useEffect, useState } from "react";
import * as api from "./api/guardian";
import type {
  AppSnapshot,
  NavSection,
  PermissionRequest,
  SecurityMode,
  SecuritySettings,
  SimulationScenario,
  UsbDevice,
} from "./types/usb";
import { Sidebar } from "./components/Sidebar";
import { StatusBanner } from "./components/StatusBanner";
import { PermissionDialog } from "./components/PermissionDialog";
import { DashboardPage } from "./pages/DashboardPage";
import { ConnectedDevicesPage } from "./pages/ConnectedDevicesPage";
import { RulesPage } from "./pages/RulesPage";
import { ActivityLogsPage } from "./pages/ActivityLogsPage";
import { SettingsPage } from "./pages/SettingsPage";

export function App() {
  const [snapshot, setSnapshot] = useState<AppSnapshot | null>(null);
  const [section, setSection] = useState<NavSection>("dashboard");
  const [activeDevice, setActiveDevice] = useState<UsbDevice | null>(null);
  const [toast, setToast] = useState<{ text: string; isError: boolean } | null>(null);

  const showToast = (text: string, isError = false) => {
    setToast({ text, isError });
    window.setTimeout(() => {
      setToast((curr) => (curr?.text === text ? null : curr));
    }, 3600);
  };

  useEffect(() => {
    let mounted = true;
    api
      .getSnapshot()
      .then((snap) => {
        if (mounted) setSnapshot(snap);
      })
      .catch((err) => {
        if (mounted) showToast(String(err), true);
      });
    return () => {
      mounted = false;
    };
  }, []);

  if (!snapshot) {
    return (
      <div style={{ padding: 32, color: "var(--text-secondary)" }}>
        Loading USB Guardian…
      </div>
    );
  }

  const runAction = async (fn: () => Promise<AppSnapshot>, successMsg?: string) => {
    try {
      const next = await fn();
      setSnapshot(next);
      if (successMsg) showToast(successMsg);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    }
  };

  const isBrowserPreview = snapshot.runtime_mode === "browser_simulation";

  const handleModeChange = (mode: SecurityMode) => {
    void runAction(
      () => api.updateSettings({ ...snapshot.settings, mode }),
      isBrowserPreview
        ? `Switched to ${mode === "smart" ? "Smart" : "Strict"} Mode (in-memory browser preview).`
        : `Switched to ${mode === "smart" ? "Smart" : "Strict"} Mode.`,
    );
  };

  const handleUpdateSettings = (settings: SecuritySettings) => {
    void runAction(
      () => api.updateSettings(settings),
      isBrowserPreview
        ? "Settings updated (in-memory browser preview — resets on reload)."
        : "Settings saved.",
    );
  };

  const handleSimulateConnect = (scenario: SimulationScenario) => {
    void runAction(
      () => api.simulateConnect(scenario),
      "Simulated USB device connected.",
    );
  };

  const handleDisconnect = (deviceId: string) => {
    void runAction(
      () => api.simulateDisconnect(deviceId),
      "Simulated device disconnected.",
    );
  };

  const handlePermissionSubmit = async (request: PermissionRequest): Promise<void> => {
    const next = await api.applyPermission(request);
    setSnapshot(next);
    setActiveDevice(null);
    showToast(
      isBrowserPreview
        ? "Permission applied (in-memory browser preview)."
        : "Permission decision saved (simulation).",
    );
  };

  const handleRevokeRule = (ruleId: string) => {
    void runAction(() => api.revokeRule(ruleId), "Rule removed.");
  };

  const handleRefreshHost = () => {
    void runAction(() => api.refreshHostDevices(), "Refreshed read-only host devices.");
  };

  const pendingCount = snapshot.simulated_devices.filter(
    (d) => d.status === "pending_approval",
  ).length;
  const trustedCount = snapshot.rules.filter((r) => r.disposition !== "blocked").length;
  const blockedCount = snapshot.rules.filter((r) => r.disposition === "blocked").length;

  return (
    <div className="app-shell">
      <Sidebar
        active={section}
        onSelect={setSection}
        mode={snapshot.settings.mode}
        onChangeMode={handleModeChange}
        pendingCount={pendingCount}
        trustedCount={trustedCount}
        blockedCount={blockedCount}
      />

      <div className="main-area">
        <StatusBanner
          runtimeMode={snapshot.runtime_mode}
          capabilities={snapshot.capabilities}
        />

        <main className="content">
          {section === "dashboard" && (
            <DashboardPage
              snapshot={snapshot}
              onSimulateConnect={handleSimulateConnect}
              onManageDevice={setActiveDevice}
              onDisconnect={handleDisconnect}
              onNavigate={setSection}
            />
          )}
          {section === "connected" && (
            <ConnectedDevicesPage
              snapshot={snapshot}
              onSimulateConnect={handleSimulateConnect}
              onManageDevice={setActiveDevice}
              onDisconnect={handleDisconnect}
              onRefreshHost={handleRefreshHost}
            />
          )}
          {section === "trusted" && (
            <RulesPage
              kind="trusted"
              rules={snapshot.rules}
              runtimeMode={snapshot.runtime_mode}
              onRevokeRule={handleRevokeRule}
            />
          )}
          {section === "blocked" && (
            <RulesPage
              kind="blocked"
              rules={snapshot.rules}
              runtimeMode={snapshot.runtime_mode}
              onRevokeRule={handleRevokeRule}
            />
          )}
          {section === "logs" && <ActivityLogsPage events={snapshot.audit_events} />}
          {section === "settings" && (
            <SettingsPage
              snapshot={snapshot}
              onUpdateSettings={handleUpdateSettings}
            />
          )}
        </main>
      </div>

      {activeDevice && (
        <PermissionDialog
          device={activeDevice}
          runtimeMode={snapshot.runtime_mode}
          onClose={() => setActiveDevice(null)}
          onSubmit={handlePermissionSubmit}
        />
      )}

      {toast && (
        <div className={`toast ${toast.isError ? "error" : ""}`} role="alert">
          {toast.text}
        </div>
      )}
    </div>
  );
}

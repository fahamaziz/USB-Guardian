import type { PlatformCapabilities } from "../types/usb";

interface Props {
  runtimeMode: "tauri_simulation" | "browser_simulation";
  capabilities: PlatformCapabilities;
}

export function StatusBanner({ runtimeMode, capabilities }: Props) {
  const modeText =
    runtimeMode === "browser_simulation"
      ? "SIMULATION · BROWSER PREVIEW"
      : "SIMULATION MODE · READ-ONLY HOST";

  return (
    <div className="status-banner" role="status">
      <div>
        <strong>{modeText}:</strong>{" "}
        {capabilities.enforcement_active
          ? "Privileged enforcement daemon is active."
          : "No kernel USB policies or udev rules are modified. This prototype does NOT protect your system yet (enforcement requires the Stage 3 privileged daemon)."}
      </div>
      <span className="badge badge-warn">
        {capabilities.enforcement_active ? "ENFORCED" : "NOT ENFORCING"}
      </span>
    </div>
  );
}

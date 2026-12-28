import { describe, expect, it } from "vitest";
import { BrowserSimulationEngine, evaluateBrowserPolicy } from "./engine";
import { interfaceTuple } from "../types/usb";

describe("BrowserSimulationEngine", () => {
  it("tags all simulated devices and never claims enforcement is active", () => {
    const engine = new BrowserSimulationEngine();
    const snap = engine.snapshot();
    expect(snap.capabilities.enforcement_active).toBe(false);
    expect(snap.runtime_mode).toBe("browser_simulation");
    expect(snap.simulated_devices.length).toBeGreaterThanOrEqual(2);
    for (const dev of snap.simulated_devices) {
      expect(dev.source).toBe("simulation");
    }
  });

  it("prompts storage in Smart Mode and respects keyboard opt-in overridden by Strict Mode", () => {
    const engine = new BrowserSimulationEngine();
    let snap = engine.simulateConnect("keyboard");
    const kb = snap.simulated_devices[0];
    expect(kb.category).toBe("keyboard");
    expect(kb.status).toBe("pending_approval");

    snap = engine.updateSettings({
      ...snap.settings,
      auto_approve_keyboards: true,
    });
    expect(snap.simulated_devices.find((d) => d.id === kb.id)?.status).toBe("allowed_auto");

    // Storage must still be prompted even with keyboard auto-approve enabled.
    const storage = snap.simulated_devices.find((d) => d.category === "mass_storage");
    expect(storage?.status).toBe("pending_approval");

    // Strict Mode overrides Smart Mode keyboard auto-approval.
    snap = engine.updateSettings({ ...snap.settings, mode: "strict" });
    expect(snap.simulated_devices.find((d) => d.id === kb.id)?.status).toBe("pending_approval");
  });

  it("enforces selected functions per interface on composite BadUSB device", () => {
    const engine = new BrowserSimulationEngine();
    let snap = engine.simulateConnect("bad_usb_keystroke_injector");
    const bad = snap.simulated_devices[0];
    expect(bad.risk_level).toBe("critical");
    expect(bad.interfaces).toHaveLength(2);

    snap = engine.applyPermission({
      device_id: bad.id,
      action: "allow_selected_functions",
      selected_interfaces: [0],
      note: "Allow HID only for testing",
    });
    const updated = snap.simulated_devices.find((d) => d.id === bad.id)!;
    expect(updated.status).toBe("partial_functions");
    expect(updated.interfaces.find((i) => i.number === 0)?.allowed).toBe(true);
    expect(updated.interfaces.find((i) => i.number === 1)?.allowed).toBe(false);
  });

  it("blocks data interfaces for Charge Only and remembers blocked devices across reconnects", () => {
    const engine = new BrowserSimulationEngine();
    let snap = engine.simulateConnect("android_phone");
    const phone = snap.simulated_devices[0];

    snap = engine.applyPermission({
      device_id: phone.id,
      action: "charge_only",
      selected_interfaces: [],
    });
    const charged = snap.simulated_devices.find((d) => d.id === phone.id)!;
    expect(charged.status).toBe("charge_only");
    expect(charged.interfaces.every((i) => !i.allowed)).toBe(true);

    snap = engine.applyPermission({
      device_id: phone.id,
      action: "block_device",
      selected_interfaces: [],
    });
    expect(() =>
      engine.applyPermission({
        device_id: phone.id,
        action: "allow_once",
        selected_interfaces: [],
      }),
    ).toThrow(/blocked/i);
    snap = engine.simulateDisconnect(phone.id);
    snap = engine.simulateConnect("android_phone");
    expect(snap.simulated_devices[0].status).toBe("blocked");
  });

  it("clears Allow Once on disconnect and revokes rules cleanly", () => {
    const engine = new BrowserSimulationEngine();
    let snap = engine.simulateConnect("usb_hub");
    const hub = snap.simulated_devices[0];

    snap = engine.applyPermission({
      device_id: hub.id,
      action: "allow_once",
      selected_interfaces: [],
    });
    expect(snap.simulated_devices.find((d) => d.id === hub.id)?.status).toBe("allowed_once");
    expect(snap.rules).toHaveLength(0);

    snap = engine.simulateDisconnect(hub.id);
    snap = engine.simulateConnect("usb_hub");
    expect(snap.simulated_devices[0].status).toBe("pending_approval");
  });

  it("re-prompts a trusted device if unexpected new interfaces appear (BadUSB drift)", () => {
    const engine = new BrowserSimulationEngine();
    let snap = engine.simulateConnect("keyboard");
    const kb = snap.simulated_devices[0];
    snap = engine.applyPermission({
      device_id: kb.id,
      action: "always_trust",
      selected_interfaces: [],
    });
    const drifted = {
      ...kb,
      interfaces: [
        ...kb.interfaces,
        {
          number: 1,
          class_code: 0x08,
          subclass_code: 0x06,
          protocol_code: 0x50,
          label: "USB Mass Storage",
          category: "mass_storage" as const,
          allowed: false,
        },
      ],
    };
    const ev = evaluateBrowserPolicy(drifted, snap.settings, snap.rules, new Set());
    expect(ev.status).toBe("pending_approval");
    expect(interfaceTuple(drifted.interfaces[1])).toBe("08:06:50");
  });

  it("scopes Allow File Transfer strictly to PTP/storage and keeps ADB blocked", () => {
    const engine = new BrowserSimulationEngine();
    let snap = engine.simulateConnect("android_phone");
    const phone = snap.simulated_devices[0];

    snap = engine.applyPermission({
      device_id: phone.id,
      action: "allow_file_transfer",
      selected_interfaces: [],
    });
    const updated = snap.simulated_devices.find((d) => d.id === phone.id)!;
    expect(updated.status).toBe("partial_functions");
    expect(updated.interfaces.find((i) => i.number === 0)?.allowed).toBe(true);
    expect(updated.interfaces.find((i) => i.number === 1)?.allowed).toBe(false);

    snap = engine.simulateConnect("keyboard");
    const kb = snap.simulated_devices[0];
    expect(() =>
      engine.applyPermission({
        device_id: kb.id,
        action: "allow_file_transfer",
        selected_interfaces: [],
      }),
    ).toThrow(/no storage or PTP/i);
  });

  it("rejects Allow Once on trusted devices, deduplicates selected interfaces, and orders session_started first", () => {
    const engine = new BrowserSimulationEngine();
    const initialEvents = engine.snapshot().audit_events;
    // Newest-first order: [android_phone, flash_drive, session_started].
    expect(initialEvents[initialEvents.length - 1].event_type).toBe("session_started");

    let snap = engine.simulateConnect("keyboard");
    const kb = snap.simulated_devices[0];
    snap = engine.applyPermission({
      device_id: kb.id,
      action: "always_trust",
      selected_interfaces: [],
    });
    expect(() =>
      engine.applyPermission({
        device_id: kb.id,
        action: "allow_once",
        selected_interfaces: [],
      }),
    ).toThrow(/Always Trust/i);

    snap = engine.simulateConnect("bad_usb_keystroke_injector");
    const bad = snap.simulated_devices[0];
    snap = engine.applyPermission({
      device_id: bad.id,
      action: "allow_selected_functions",
      selected_interfaces: [0, 0],
    });
    expect(snap.rules.find((r) => r.fingerprint === bad.fingerprint)?.allowed_interfaces).toEqual([0]);
  });
});

import { describe, expect, it } from "vitest";
import { affectedAsset, alertSummaryLine, ruleDescription, ruleLevel } from "./alertPayload";

describe("alert telemetry display", () => {
  it("keeps ordinary rule and agent fields as text", () => {
    const payload = {
      rule: { description: "A session opened", level: 0 },
      full_log: "fallback log",
      agent: { name: "workstation-1", ip: "192.0.2.1" },
    };
    expect(alertSummaryLine(payload, "Wazuh")).toBe("A session opened");
    expect(affectedAsset(payload)).toBe("workstation-1");
    expect(ruleLevel(payload)).toBe("0");
  });

  it("falls back when a known field contains a structured value", () => {
    const payload = {
      rule: { description: { text: "a structured message" }, level: [3, 5] },
      full_log: "fallback log",
      agent: { name: { label: "workstation-1" }, ip: "192.0.2.1" },
    };
    expect(ruleDescription(payload)).toBeNull();
    expect(alertSummaryLine(payload, "Wazuh")).toBe("fallback log");
    expect(affectedAsset(payload)).toBe("192.0.2.1");
    expect(ruleLevel(payload)).toBeNull();
  });

  it("handles missing and malformed sections without exposing raw values", () => {
    expect(ruleDescription(null)).toBeNull();
    expect(alertSummaryLine({ rule: ["invalid"], full_log: { text: "invalid" } }, "Wazuh")).toBe("Wazuh");
    expect(alertSummaryLine({ rule: { description: "   " }, full_log: false }, "Wazuh")).toBe("Wazuh");
    expect(affectedAsset({ agent: "workstation-1" })).toBeNull();
    expect(ruleLevel({ rule: { level: Number.POSITIVE_INFINITY } })).toBeNull();
  });
});

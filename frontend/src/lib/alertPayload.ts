// Raw telemetry can contain any JSON value. These accessors only return strings that React can
// render as text.
function field(value: unknown, key: string): unknown {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return (value as Record<string, unknown>)[key];
}

function asText(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return null;
}

export function ruleDescription(payload?: unknown): string | null {
  return asText(field(field(payload, "rule"), "description"));
}

/** Description for list views: rule description, else the log line, else the fallback. */
export function alertSummaryLine(payload: unknown, fallback: string): string {
  return ruleDescription(payload) ?? asText(field(payload, "full_log")) ?? fallback;
}

export function affectedAsset(payload?: unknown): string | null {
  const agent = field(payload, "agent");
  return asText(field(agent, "name")) ?? asText(field(agent, "ip"));
}

export function ruleLevel(payload?: unknown): string | null {
  return asText(field(field(payload, "rule"), "level"));
}

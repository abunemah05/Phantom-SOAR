import { describe, expect, it } from "vitest";
import { readAlertWindow } from "./alertQueue";
import type { Alert } from "./types";

const alerts = (highest: number, count: number) =>
  Array.from({ length: count }, (_, index) => ({ alert_id: highest - index }) as Alert);

const reader = (rows: Alert[]) => async (limit: number, beforeId?: number) =>
  rows.filter((row) => beforeId === undefined || row.alert_id < beforeId).slice(0, limit);

describe("alert queue pagination", () => {
  it("preserves both sides of the page boundary when polling finds a new alert", async () => {
    const previous = alerts(100, 100);
    const result = await readAlertWindow(reader(alerts(101, 101)), previous);
    expect(result.alerts.map((row) => row.alert_id)).toEqual(alerts(101, 101).map((row) => row.alert_id));
    expect(result.hasMore).toBe(false);
  });

  it("refreshes older rows and updates whether more matching alerts are available", async () => {
    const previous = alerts(101, 100);
    const current = alerts(101, 101).filter((row) => row.alert_id !== 51);
    const result = await readAlertWindow(reader(current), previous);
    expect(result.alerts).toEqual(current);
    expect(result.hasMore).toBe(false);
  });

  it("uses the previous batch's last ID when a refresh exceeds the backend page cap", async () => {
    const previous = alerts(500, 210);
    const result = await readAlertWindow(reader(alerts(501, 500)), previous);
    expect(result.alerts).toEqual(alerts(501, 211));
    expect(result.hasMore).toBe(true);
  });

  it("shows Load more when a large influx displaces the previous window", async () => {
    const result = await readAlertWindow(reader(alerts(301, 301)), alerts(100, 100));
    expect(result.alerts).toEqual(alerts(301, 150));
    expect(result.hasMore).toBe(true);
  });
});

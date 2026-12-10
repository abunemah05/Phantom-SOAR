import type { Alert } from "./types";

const API_PAGE_LIMIT = 200;
export const ALERT_PAGE_SIZE = 50;

type ReadPage = (limit: number, beforeId?: number) => Promise<Alert[]>;

export async function readAlertWindow(readPage: ReadPage, previous: Alert[] = []) {
  const rows: Alert[] = [];
  const minimum = Math.max(previous.length, ALERT_PAGE_SIZE);
  // Allow up to one page of new arrivals without dropping previously visible rows.
  // Any larger backlog remains reachable through the cursor and Load more.
  const capacity = previous.length > 0 ? minimum + ALERT_PAGE_SIZE : minimum;
  const lookahead = capacity + 1;
  while (rows.length < lookahead) {
    const size = Math.min(lookahead - rows.length, API_PAGE_LIMIT);
    const page = await readPage(size, rows.at(-1)?.alert_id);
    rows.push(...page);
    if (page.length < size) break;
  }

  const previousEnd = previous.at(-1);
  const overlap = previousEnd ? rows.findIndex((row) => row.alert_id === previousEnd.alert_id) : -1;
  const count = previousEnd && overlap < 0 ? capacity : Math.min(capacity, Math.max(minimum, overlap + 1));
  return { alerts: rows.slice(0, count), hasMore: rows.length > count };
}

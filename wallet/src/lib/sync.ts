import { call, fmtAsset, HeldAsset } from "./api";

/**
 * What the phone and the desktop both say about the chain: how far this wallet has read,
 * what just arrived, and the check a payment makes before it spends. One copy, so the two
 * shells cannot drift into saying different things about the same state.
 */

export interface NodeStatus {
  connected: boolean;
  height: number;
  error: string;
}

/** Where the wallet stands against the chain, as far as a status line needs it. */
export interface SyncView {
  /** `null` until the node has answered once. */
  node: NodeStatus | null;
  /** The block this wallet has read up to. */
  cursor: number;
  /** While a scan is reading the chain: the block it has reached, else 0. */
  readingAt: number;
  /** A scan the user can see is running. */
  syncing: boolean;
  /** Why the last scan stopped before the tip, or "" when it reached it. */
  syncErr: string;
}

/** The last scan did not reach the tip: the balance on screen may be out of date. */
export function isBehind(v: SyncView): boolean {
  return !!v.node?.connected && v.syncErr !== "" && !/locked/i.test(v.syncErr);
}

/** The dot beside the status line: green by default, amber when behind, grey when offline. */
export function syncTone(v: SyncView): "" | "warn" | "off" {
  return !v.node?.connected ? "off" : isBehind(v) ? "warn" : "";
}

/** The one line that says where the wallet stands: connecting, offline, behind, syncing, synced. */
export function syncLine(v: SyncView): string {
  const { node, cursor, readingAt, syncing } = v;
  if (node === null) return "Connecting…";
  if (!node.connected) return "Offline · last synced balance";
  if (isBehind(v)) return "Sync incomplete · balance may be out of date";
  const n = (x: number) => x.toLocaleString();
  if (syncing) {
    const at = Math.max(readingAt, cursor);
    return at > 0 && node.height > 0 ? `Syncing · block ${n(Math.min(at, node.height))} of ${n(node.height)}` : "Syncing…";
  }
  return cursor > 0 && node.height > 0 ? `Synced · block ${n(Math.min(cursor, node.height))} of ${n(node.height)}` : `Synced · block ${n(node.height)}`;
}

/** The text of the banner shown while the wallet is behind. */
export const BEHIND_TITLE = "Sync incomplete";
export const BEHIND_BODY = "The wallet could not read the chain to the end, so this balance may be out of date. Nothing is lost.";

/** A row of the wallet's history, as far as the arrival notice needs it. */
interface Arrival {
  kind: string;
  amount: number;
  counterparty: string;
  timestamp: number;
  asset_id: string;
  decimals: number;
}
/** The newest history row this device has told its owner about (the wallet's own counter). */
const SEEN_KEY = "zc-arrivals-seen";

/**
 * Says "Received +X" for each payment that arrived since the last time this was called:
 * coins sent to this wallet, a swap settling, a deposit being minted. It covers what came
 * in while the wallet was closed too, on the next scan after it opens. A first run only
 * notes where the history stands and announces nothing.
 */
export async function announceArrivals(toast: (title: string, body: string) => void, held: HeldAsset[]) {
  const rows = await call<Arrival[]>("get_history").catch(() => null);
  if (!rows || rows.length === 0) return;
  const newest = rows.reduce((m, r) => Math.max(m, r.timestamp), 0);
  let last: number | null = null;
  try {
    const raw = localStorage.getItem(SEEN_KEY);
    last = raw === null ? null : Number(raw);
    localStorage.setItem(SEEN_KEY, String(newest));
  } catch {
    return; // nowhere to remember what was said: say nothing rather than repeat it
  }
  if (last === null || !Number.isFinite(last)) return;
  const since = last;
  const fresh = rows.filter(
    (r) => r.timestamp > since && r.amount > 0 && ((r.kind === "receive" && r.counterparty === "incoming") || r.kind === "escrow")
  );
  for (const r of fresh.slice(0, 3)) {
    const a = held.find((x) => x.asset_id === r.asset_id);
    const unit = r.asset_id === "0" ? "ZCRYPT" : a?.ticker ?? "";
    toast("Received", `+${fmtAsset(r.amount, a?.decimals ?? r.decimals)} ${unit}`.trim());
  }
  if (fresh.length > 3) toast("Received", `and ${fresh.length - 3} more. See History.`);
}

/**
 * Step 1 of every payment: spend only from an up-to-date view. A first sync still running,
 * or a scan that cannot finish, stops the payment here with nothing sent. Returns what the
 * wallet holds once it is up to date.
 */
export async function bringUpToDate(): Promise<HeldAsset[]> {
  const job = await call<{ running: boolean }>("index_job").catch(() => ({ running: false }));
  if (job.running) throw new Error("Your wallet is still syncing with the chain. Nothing was sent; try again when the sync has finished.");
  try {
    await call("scan_onchain");
  } catch {
    throw new Error("Could not bring this wallet up to date with the chain, so nothing was sent. Check your connection and try again.");
  }
  return call<HeldAsset[]>("held_assets");
}

/** The wait screen of a two-step payment: what step 1 and step 2 show. */
export const SEND_STEP_PCT = { 1: 25, 2: 70 } as const;
export const SEND_STEP1_LINE = "Checking your wallet against the chain.";

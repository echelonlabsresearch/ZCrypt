import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { fmtAsset } from "../lib/api";
import "./MergeTrack.css";

/** One merge of a run, as the backend reports it (`MergeStep` in lib.rs). */
type Step = { a: number; b: number; merged: number; state: "merging" | "confirming" | "done" };

/** A merging run (`MergeView` in lib.rs). Amounts are base units of the asset. */
export type MergeView = {
  asset_id: string;
  need: number;
  coins: number[];
  steps: Step[];
  of: number;
  stage: "merging" | "ready" | "failed";
};

type Named = { asset_id: string | number; ticker: string; decimals: number };

/** The name of the event in the browser preview, where there is no backend to listen to. */
export const MERGE_EVENT = "merge-progress";

/**
 * What the wallet is doing when a payment has to merge coins first: what is needed, the
 * coins it is spread over, each merge as it is built, sent and confirmed, and the payment
 * that follows. A spend takes two coins, so an amount spread over more is merged two at a
 * time, and each merge is a proof of its own. Shows nothing until a merge starts.
 *
 * Mount it only while the payment is in flight: it starts empty each time.
 */
export default function MergeTrack({ assets, then }: { assets: Named[]; then: string }) {
  const [view, setView] = useState<MergeView | null>(null);
  useEffect(() => {
    const un = listen<MergeView>(MERGE_EVENT, (e) => setView(e.payload)).catch(() => null);
    const local = (e: Event) => setView((e as CustomEvent<MergeView>).detail);
    window.addEventListener(MERGE_EVENT, local);
    return () => {
      un.then((f) => f && f());
      window.removeEventListener(MERGE_EVENT, local);
    };
  }, []);
  if (!view || view.steps.length === 0) return null;

  const named = assets.find((a) => String(a.asset_id) === view.asset_id);
  const ticker = named?.ticker ?? (view.asset_id === "0" ? "ZCRYPT" : "");
  const decimals = named?.decimals ?? 6;
  const n = (v: number) => fmtAsset(v, decimals);
  const unit = ticker ? ` ${ticker}` : "";

  const shown = view.coins.slice(0, 8).map(n).join(", ");
  const more = view.coins.length - 8;
  const total = Math.max(view.of, view.steps.length);
  const left = view.stage === "merging" ? total - view.steps.length : 0;

  return (
    <div className="merge-track">
      <p className="merge-why">
        This needs {n(view.need)}{unit}. Yours is in {view.coins.length} coins: {shown}
        {more > 0 ? ` and ${more} more` : ""}. One payment spends two coins, so the wallet merges them first. Each merge takes about as long as a payment.
      </p>
      <ul>
        {view.steps.map((s, i) => {
          const pair = `${n(s.a)} + ${n(s.b)}`;
          const at = `${i + 1} of ${total}`;
          if (s.state === "done") {
            return (
              <li key={i} className="done">
                Merged {pair} into {n(s.merged)}
              </li>
            );
          }
          if (view.stage === "failed") {
            return <li key={i}>Merge {at}: {pair} did not finish</li>;
          }
          return (
            <li key={i} className="now">
              {s.state === "merging"
                ? `Merge ${at}: ${pair}. Building the proof`
                : `Merge ${at}: ${pair} sent. Waiting for the ${n(s.merged)} coin to appear on the chain`}
            </li>
          );
        })}
        {Array.from({ length: left }, (_, i) => (
          <li key={`next-${i}`}>Merge {view.steps.length + i + 1} of {total}</li>
        ))}
        <li className={view.stage === "ready" ? "now" : ""}>{then}</li>
      </ul>
    </div>
  );
}

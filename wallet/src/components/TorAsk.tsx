import { useCallback, useEffect, useState } from "react";
import { call } from "../lib/api";

/** Set once the question below has been answered on this computer. */
const ASKED_KEY = "zc-tor-asked";

export function torAsked(): boolean {
  try {
    return localStorage.getItem(ASKED_KEY) === "1";
  } catch {
    return true; // nowhere to remember the answer: do not ask on every start
  }
}
function remember() {
  try {
    localStorage.setItem(ASKED_KEY, "1");
  } catch {
    /* asked again next time */
  }
}

/** Whether the question is still owed: never answered here, and Tor is off. */
export async function torQuestionOwed(): Promise<boolean> {
  if (torAsked()) return false;
  const s = await call<{ tor_enabled: boolean }>("get_settings").catch(() => null);
  if (!s) return false;
  if (s.tor_enabled) remember();
  return !s.tor_enabled;
}

/**
 * Asked once, before the wallet first reads the chain: with Tor or without. Tor is off by
 * default because it needs a Tor proxy running on this computer, so a wallet that just
 * started syncing would otherwise have made that choice for its owner without saying so.
 */
export default function TorAsk({ onDone }: { onDone: () => void }) {
  // `null` while looking, "" when no proxy answers, else the proxy found.
  const [found, setFound] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const look = useCallback(() => {
    setFound(null);
    setErr("");
    call<string>("tor_detect").then(setFound).catch(() => setFound(""));
  }, []);
  useEffect(() => look(), [look]);

  function without() {
    remember();
    onDone();
  }
  async function withTor() {
    if (!found) return;
    setBusy(true);
    setErr("");
    try {
      const s = await call<Record<string, unknown>>("get_settings");
      await call("save_settings", { settings: { ...s, tor_enabled: true, tor_proxy: found } });
      remember();
      onDone();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="password-form tor-ask">
      <h2>Connect through Tor?</h2>
      <p>
        The wallet is about to read the chain from a node. The node's operator can see your IP address and which
        blocks you fetch. It cannot see your keys, your amounts or your addresses. Tor hides your IP address from the node.
      </p>
      {found === null ? (
        <p className="tor-ask-state">Looking for a Tor proxy on this computer…</p>
      ) : found ? (
        <p className="tor-ask-state ok">A Tor proxy is running on this computer ({found}). Syncing through Tor is slower.</p>
      ) : (
        <p className="tor-ask-state warn">
          No Tor proxy was found on this computer. To use Tor, start the Tor daemon (it listens on 127.0.0.1:9050) or
          open Tor Browser (127.0.0.1:9150), then check again.
        </p>
      )}
      {err && <div className="msg err">{err}</div>}
      {found ? (
        <button className="btn-primary btn-block" disabled={busy} onClick={withTor}>
          {busy ? "Turning Tor on…" : "Use Tor"}
        </button>
      ) : (
        <button className="btn-primary btn-block" disabled={found === null} onClick={look}>
          Check again
        </button>
      )}
      <div style={{ height: "0.8rem" }} />
      <button className="btn-secondary btn-block" disabled={busy} onClick={without}>
        Continue without Tor
      </button>
      <p className="tor-ask-foot">You can change this at any time under Settings, Tor Privacy.</p>
    </div>
  );
}

import { useEffect, useRef, useState, useCallback } from "react";
import { call, fmt, fmtAsset, trunc, copySensitive, clearSensitiveClipboard, noteActivity, LOCKED_EVENT, usdtRedeemProgress, usdtRedeems, type RewardNotice } from "./lib/api";
import { listen } from "@tauri-apps/api/event";
import Balance from "./components/Balance";
import Fog from "./components/Fog";
import Send from "./components/Send";
import Receive from "./components/Receive";
import History from "./components/History";
import Mint from "./components/Mint";
import Rewards from "./components/Rewards";
import AssetSwap from "./components/AssetSwap";
import Buy from "./components/Buy";
import SyncScreen from "./mobile/SyncScreen";
import Waiting from "./mobile/Waiting";
import { announceArrivals, type NodeStatus, type SyncView } from "./lib/sync";
import type { HeldAsset } from "./lib/api";
import Settings from "./components/Settings";
import TorAsk, { torQuestionOwed } from "./components/TorAsk";

type Tab = "balance" | "buy" | "receive" | "send" | "history" | "mint" | "rewards" | "swap" | "settings";
type Mode = "loading" | "choose" | "create" | "restore" | "seed" | "tor" | "sync" | "unlock" | "ready";

interface Toast {
  id: number;
  title: string;
  body: string;
}

interface WalletHealth {
  save_error: string | null;
  pending_secrets: number;
  pending_deposits: number;
  pending_redeems: number;
  reward_notice?: RewardNotice | null;
}

interface PendingSecret {
  id: number;
  kind: string;
  label: string;
  secret: string;
  created: number;
}

const VERSION = "0.2.12";

export default function App() {
  const [mode, setMode] = useState<Mode>("loading");
  const [tab, setTab] = useState<Tab>("balance");
  const [address, setAddress] = useState("");
  const [balance, setBalance] = useState(0);
  const [toasts, setToasts] = useState<Toast[]>([]);
  // A `.zcrypt` file the OS opened with the app (tap on an attachment, AirDrop, Finder):
  // queued here until the wallet is unlocked, then credited under Receive.
  const [incoming, setIncoming] = useState<string[]>([]);

  // create/restore form
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [mnemonicIn, setMnemonicIn] = useState("");
  const [seedPhrase, setSeedPhrase] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [copiedSeed, setCopiedSeed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  // Persistent-banner state (wallet H2): a failed post-action save, and secrets the wallet
  // still owes the user (bearer tokens / stealth notes) until they are dismissed.
  const [health, setHealth] = useState<WalletHealth | null>(null);
  const [secrets, setSecrets] = useState<PendingSecret[]>([]);
  const [showSecrets, setShowSecrets] = useState(false);

  const toast = useCallback((title: string, body: string) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, title, body }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000);
  }, []);

  // Where the wallet stands against the chain, shown on the portfolio the way the phone
  // shows it: the block read up to, a scan in progress, and a scan that stopped early.
  const [node, setNode] = useState<NodeStatus | null>(null);
  const [cursor, setCursor] = useState(0);
  const [readingAt, setReadingAt] = useState(0);
  const [syncing, setSyncing] = useState(false);
  const [syncErr, setSyncErr] = useState("");
  // One scan at a time. A second request while one is reading the chain waits for that one.
  const scanRun = useRef<Promise<void> | null>(null);

  const loadLocal = useCallback(async () => {
    const b = await call<{ total: number; scan_height?: number }>("get_balance");
    setBalance(b.total);
    if (b.scan_height !== undefined) setCursor(b.scan_height);
  }, []);

  const scan = useCallback(
    (quiet: boolean): Promise<void> => {
      if (!quiet) setSyncing(true);
      if (scanRun.current) return scanRun.current;
      // A scan that stops early keeps what it found and says so; hiding that would show
      // an out-of-date balance as if it were current.
      const p = call("scan_onchain")
        .then(() => setSyncErr(""))
        .catch((e) => setSyncErr(String(e instanceof Error ? e.message : e)))
        .then(() => loadLocal())
        .then(() => call<HeldAsset[]>("held_assets"))
        .then((held) => announceArrivals(toast, held))
        .catch(() => {})
        .finally(() => {
          scanRun.current = null;
          setSyncing(false);
        });
      scanRun.current = p;
      return p;
    },
    [loadLocal, toast]
  );

  const refresh = useCallback(async () => {
    try {
      // Show locally-known address + balance IMMEDIATELY (no network on this path).
      const a = await call<string>("get_address");
      setAddress(a);
      await loadLocal();
      call<NodeStatus>("node_status").then(setNode).catch(() => setNode({ connected: false, height: 0, error: "" }));
      // Scan the chain for incoming coins, then refresh the balance. Awaited here so a
      // Refresh button can spin until the number is final; the start-up call does not
      // await it, so showing the wallet never blocks.
      await scan(false);
    } catch {
      /* locked */
    }
  }, [loadLocal, scan]);

  // Keep reading the chain while the wallet is open, so a payment shows up by itself.
  useEffect(() => {
    if (mode !== "ready") return;
    const t = setInterval(() => {
      if (document.visibilityState !== "visible") return;
      call<NodeStatus>("node_status").then(setNode).catch(() => {});
      void scan(true);
    }, 20000);
    return () => clearInterval(t);
  }, [mode, scan]);

  // While a scan runs, follow how far it has read.
  useEffect(() => {
    if (!syncing) {
      setReadingAt(0);
      return;
    }
    const t = setInterval(() => {
      call<{ scanning_at?: number }>("get_balance").then((b) => setReadingAt(b.scanning_at ?? 0)).catch(() => {});
    }, 1500);
    return () => clearInterval(t);
  }, [syncing]);

  const sync: SyncView = { node, cursor, readingAt, syncing, syncErr };

  // Settings' "Rescan from genesis" asks for a balance refresh once its scan is done.
  useEffect(() => {
    const h = () => void refresh();
    window.addEventListener("zc-refresh", h);
    return () => window.removeEventListener("zc-refresh", h);
  }, [refresh]);

  useEffect(() => {
    (async () => {
      const exists = await call<boolean>("wallet_exists").catch(() => false);
      setMode(exists ? "unlock" : "choose");
    })();
  }, []);

  useEffect(() => {
    if (mode === "ready") refresh();
  }, [mode, refresh]);

  // Files opened with the app: those queued before the webview was up, then live ones.
  useEffect(() => {
    call<string[]>("take_opened_files")
      .then((f) => f.length && setIncoming((q) => [...q, ...f]))
      .catch(() => {});
    let un: (() => void) | null = null;
    listen<string>("zcrypt-open", (e) => setIncoming((q) => [...q, e.payload]))
      .then((u) => (un = u))
      .catch(() => {});
    return () => {
      if (un) un();
    };
  }, []);
  useEffect(() => {
    if (mode === "ready" && incoming.length) setTab("receive");
  }, [mode, incoming.length]);

  const pollHealth = useCallback(async () => {
    try {
      const h = await call<WalletHealth>("wallet_health");
      setHealth(h);
      if (h.pending_secrets > 0) {
        setSecrets(await call<PendingSecret[]>("list_pending_secrets"));
      } else {
        setSecrets([]);
      }
    } catch {
      /* locked */
    }
  }, []);

  useEffect(() => {
    if (mode !== "ready") return;
    pollHealth();
    const t = setInterval(pollHealth, 15000);
    const onSaved = () => void pollHealth();
    window.addEventListener("zc-secrets", onSaved);
    return () => {
      clearInterval(t);
      window.removeEventListener("zc-secrets", onSaved);
    };
  }, [mode, pollHealth]);

  // Transfers to other chains finish in steps the wallet takes itself, whatever tab is open:
  // a withdrawal to Ethereum is moved along, and fresh zBTC is helped to become spendable.
  useEffect(() => {
    if (mode !== "ready") return;
    let stepping = false;
    const told = new Set<number>();
    let first = true;
    let ticks = 0;
    let btcFirst = true;
    const btcSeen = new Map<string, number>();
    const tick = async () => {
      if (stepping) return;
      stepping = true;
      try {
        let list = await usdtRedeems();
        // Withdrawals that had finished before the wallet opened are not news.
        if (first) list.filter((r) => r.done).forEach((r) => told.add(r.index));
        first = false;
        if (list.some((r) => !r.done || r.eth_tx_pending)) list = await usdtRedeemProgress();
        for (const r of list) {
          if (r.status === "paid" && !told.has(r.index)) {
            told.add(r.index);
            toast("Withdrawal paid", `${fmtAsset(r.receive, r.decimals || 6)} ${r.symbol || "USDT"} sent to ${trunc(r.to, 8, 6)}`);
            void refresh();
          }
        }
      } catch {
        /* no token bridge on this network, or locked */
      }
      try {
        const s = await call<{ zbtc_maturing: number }>("bridge_status", { withBtc: false });
        if ((s.zbtc_maturing ?? 0) > 0) await call<string>("bridge_mature");
      } catch {
        /* best effort */
      }
      // Bitcoin arriving at the deposit address, once a minute: say so when a payment is
      // first seen and when it confirms. What was there when the wallet opened is not news.
      if (ticks++ % 4 === 0) {
        try {
          const r = await call<{ payments: { txid: string; vout: number; sats: number; block_height: number | null }[] }>("btc_received");
          for (const p of r.payments) {
            const key = `${p.txid}:${p.vout}`;
            const was = btcSeen.get(key);
            const conf = p.block_height != null ? 1 : 0;
            if (!btcFirst && was === undefined) toast("Bitcoin on its way", `${fmtAsset(p.sats, 8)} BTC seen on Bitcoin. Follow it in History.`);
            if (!btcFirst && conf > 0 && (was === undefined || was === 0)) toast("Bitcoin received", `${fmtAsset(p.sats, 8)} BTC is in this wallet`);
            btcSeen.set(key, conf);
          }
          btcFirst = false;
        } catch {
          /* no Bitcoin server set, or not reachable */
        }
      }
      stepping = false;
    };
    void tick();
    const t = setInterval(tick, 15_000);
    return () => clearInterval(t);
  }, [mode, toast, refresh]);

  async function dismissSecret(id: number) {
    try {
      await call("dismiss_pending_secret", { id });
      await pollHealth();
    } catch (e) {
      toast("Could not dismiss", String(e));
    }
  }

  // The first time the wallet is about to read the chain, it asks: with Tor or without.
  // `enter` is how every path into the wallet gets there, so the question comes first.
  const [afterTor, setAfterTor] = useState<"sync" | "ready">("ready");
  async function enter(next: "sync" | "ready") {
    if (await torQuestionOwed()) {
      setAfterTor(next);
      setMode("tor");
    } else setMode(next);
  }

  async function doCreate() {
    setErr("");
    if (pw.length < 8) return setErr("Password must be at least 8 characters.");
    if (pw !== pw2) return setErr("Passwords do not match.");
    setBusy(true);
    try {
      const r = await call<{ address: string; seed_phrase: string }>("create_wallet", { password: pw });
      setAddress(r.address);
      setSeedPhrase(r.seed_phrase);
      setMode("seed");
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function doRestore() {
    setErr("");
    if (pw.length < 8) return setErr("Password must be at least 8 characters.");
    if (pw !== pw2) return setErr("Passwords do not match.");
    setBusy(true);
    try {
      // 1) Rebuild the account from the recovery phrase.
      await call("restore_wallet", { password: pw, mnemonic: mnemonicIn.trim() });
      // 2) Recover the coins: the first sync reads the whole chain, so it gets a screen of
      //    its own with a progress ring, the coins found so far, and, when the connection
      //    drops, the reason and a way to continue from where it stopped.
      setMnemonicIn("");
      await enter("sync");
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function doUnlock() {
    setErr("");
    setBusy(true);
    try {
      await call("unlock_wallet", { password: pw });
      await enter("ready");
    } catch (e) {
      setErr("Wrong password.");
    } finally {
      setBusy(false);
    }
  }

  async function lock() {
    await clearSensitiveClipboard();
    await call("lock_wallet").catch(() => {});
    setPw("");
    setMode("unlock");
  }

  // Auto-lock. The backend keeps the clock and locks by itself; this window only says
  // when the owner is here (a click, a key, the wheel, at most once every 15 s) and
  // shows the unlock screen when the backend says it has locked.
  useEffect(() => {
    if (mode !== "ready") return;
    let last = 0;
    const seen = () => {
      const now = Date.now();
      if (now - last < 15_000) return;
      last = now;
      noteActivity().catch(() => {});
    };
    seen();
    const events = ["pointerdown", "keydown", "wheel"] as const;
    events.forEach((e) => window.addEventListener(e, seen, { passive: true }));
    let un: (() => void) | null = null;
    let gone = false;
    listen(LOCKED_EVENT, () => {
      void clearSensitiveClipboard();
      setPw("");
      setErr("");
      setMode("unlock");
    })
      .then((u) => (gone ? u() : (un = u)))
      .catch(() => {});
    return () => {
      gone = true;
      events.forEach((e) => window.removeEventListener(e, seen));
      if (un) un();
    };
  }, [mode]);

  // ---------- onboarding ----------
  if (mode === "loading") {
    return (
      <div className="app">
        <Fog />
        <div className="gate">
          <div className="spinner" />
          <div>Loading ZCrypt Wallet…</div>
        </div>
      </div>
    );
  }

  if (mode === "sync") {
    return (
      <div className="app">
        <Fog />
        <div className="gate">
          <SyncScreen onDone={() => setMode("ready")} />
        </div>
      </div>
    );
  }
  // Creating or restoring takes a few seconds of key work: a screen of its own, as on the phone.
  if (busy && mode === "create") {
    return (
      <div className="app">
        <Fog />
        <div className="gate">
          <Waiting icon="shield" title="Creating your wallet" subtitle="Generating your post-quantum keys on this computer." hint="Keep the wallet open. This takes a few seconds." />
        </div>
      </div>
    );
  }
  if (busy && mode === "restore") {
    // A restore goes straight on to the sync screen, so it starts as that screen at 0%.
    return (
      <div className="app">
        <Fog />
        <div className="gate">
          <Waiting title="Restoring your wallet" subtitle="Rebuilding your keys from the recovery phrase." hint="Keep the app open. A full restore reads the whole chain and takes a few minutes." pct={0} caption="syncing" />
        </div>
      </div>
    );
  }
  if (busy && mode === "unlock") {
    return (
      <div className="app">
        <Fog />
        <div className="gate">
          <Waiting icon="shield" title="Unlocking your wallet" subtitle="Opening the wallet with your password." hint="This takes a moment." />
        </div>
      </div>
    );
  }
  if (mode !== "ready") {
    return (
      <div className="app">
        <Fog />
        <div className="main">
          <div className="gate">
            <div className="logo-big"><svg viewBox="0 0 40 40" fill="none" aria-hidden><path d="M9 10h22L9 30h22" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" /></svg></div>
            <h1>ZCrypt Wallet</h1>
            <div className="tagline">Post-quantum · private · zero-knowledge</div>

            {mode === "choose" && (
              <div className="password-form">
                <button className="btn-primary btn-block" onClick={() => { setErr(""); setMode("create"); }}>
                  Create New Wallet
                </button>
                <div style={{ height: "0.8rem" }} />
                <button className="btn-secondary btn-block" onClick={() => { setErr(""); setMode("restore"); }}>
                  Restore from Seed Phrase
                </button>
                <div className="feature-chips">
                  <span className="chip">Post-Quantum Keys</span>
                  <span className="chip">Plonky3 ZK Proofs</span>
                  <span className="chip">BFT Consensus</span>
                </div>
              </div>
            )}

            {mode === "create" && (
              <div className="password-form">
                <div className="field">
                  <label>Password</label>
                  <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="min 8 characters" />
                </div>
                <div className="field">
                  <label>Confirm Password</label>
                  <input type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} />
                </div>
                {err && <div className="msg err">{err}</div>}
                <button className="btn-primary btn-block" disabled={busy} onClick={doCreate}>
                  Generate Wallet
                </button>
                <div style={{ marginTop: "0.8rem" }}>
                  <button className="btn-link" onClick={() => setMode("choose")}>← Back</button>
                </div>
              </div>
            )}

            {mode === "restore" && (
              <div className="password-form">
                <div className="field">
                  <label>Recovery Phrase (24 words)</label>
                  <textarea className="mnemonic-input" value={mnemonicIn} onChange={(e) => setMnemonicIn(e.target.value)} placeholder="word1 word2 word3 …" />
                </div>
                <div className="field">
                  <label>New Password</label>
                  <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} />
                </div>
                <div className="field">
                  <label>Confirm Password</label>
                  <input type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} />
                </div>
                <div style={{ fontSize: "0.8rem", opacity: 0.7, marginBottom: "0.2rem" }}>
                  After restoring, your coins are recovered by scanning the chain. This reads the whole chain and can take a few minutes; the next screen shows the progress.
                </div>
                {err && <div className="msg err">{err}</div>}
                <button className="btn-primary btn-block" disabled={busy} onClick={doRestore}>
                  Restore Wallet
                </button>
                <div style={{ marginTop: "0.8rem" }}>
                  <button className="btn-link" onClick={() => setMode("choose")}>← Back</button>
                </div>
              </div>
            )}

            {mode === "seed" && (
              <div className="password-form" style={{ maxWidth: 640 }}>
                <h2 style={{ color: "var(--color-cyan)" }}>Your Recovery Phrase</h2>
                <p className="warn">Write these 24 words down and store them offline. They are the ONLY way to recover this wallet.</p>
                <div className="seed-grid">
                  {seedPhrase.split(/\s+/).map((w, i) => (
                    <div className="seed-word" key={i}>
                      <span className="num">{i + 1}</span>
                      <span className="word">{w}</span>
                    </div>
                  ))}
                </div>
                <button
                  className="copy-btn"
                  style={copiedSeed ? { background: "var(--color-green)", color: "var(--color-bg)", borderColor: "var(--color-green)" } : undefined}
                  onClick={() => { copySensitive(seedPhrase); setCopiedSeed(true); setTimeout(() => setCopiedSeed(false), 1800); }}
                >
                  {copiedSeed ? "✓ Copied (clipboard clears in 60 s)" : "Copy phrase"}
                </button>
                <ul className="danger-list">
                  <li>Never share your phrase with anyone.</li>
                  <li>ZCrypt cannot recover it for you.</li>
                  <li>Anyone with these words controls your funds.</li>
                </ul>
                <label style={{ display: "flex", gap: "0.5rem", alignItems: "center", fontWeight: "normal" }}>
                  <input type="checkbox" style={{ width: "auto" }} checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
                  I have saved my recovery phrase securely.
                </label>
                <button className="btn-primary btn-block" disabled={!confirmed} onClick={() => void enter("ready")}>
                  Continue to Wallet
                </button>
              </div>
            )}

            {mode === "tor" && <TorAsk onDone={() => setMode(afterTor)} />}

            {mode === "unlock" && (
              <div className="password-form">
                <div className="field">
                  <label>Password</label>
                  <input
                    type="password"
                    value={pw}
                    onChange={(e) => setPw(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && doUnlock()}
                    autoFocus
                  />
                </div>
                {err && <div className="msg err">{err}</div>}
                <button className="btn-primary btn-block" disabled={busy} onClick={doUnlock}>
                  Unlock Wallet
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  // ---------- main app ----------
  const tabs: Tab[] = ["balance", "buy", "send", "receive", "swap", "history", "mint", "rewards", "settings"];
  return (
    <div className="app">
        <Fog />
      <header className="header">
        <div className="brand">
          <span className="logo-symbol"><svg viewBox="0 0 40 40" fill="none" aria-hidden><path d="M9 10h22L9 30h22" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" /></svg></span>
          <h1>ZCrypt</h1>
          <span className="version">v{VERSION}</span>
        </div>
        <div className="header-right">
          <span className="balance-pill"><i aria-hidden="true" />{fmt(balance)} <b>ZCRYPT</b></span>
        </div>
      </header>

      <nav className="nav">
        <div className="nav-tabs">
          {tabs.map((t) => (
            <button key={t} className={`nav-tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
              {t === "balance" ? "portfolio" : t}
            </button>
          ))}
        </div>
        <button className="btn-lock" onClick={lock}>Lock</button>
      </nav>

      {health?.save_error && (
        <div className="msg err" style={{ margin: "0.6rem 1rem 0" }}>
          <b>Wallet could not save to disk.</b> {health.save_error}
        </div>
      )}
      {health?.reward_notice && (
        <div className={health.reward_notice.warn ? "msg err" : "msg ok"} style={{ margin: "0.6rem 1rem 0" }}>
          {health.reward_notice.text}
        </div>
      )}
      {secrets.length > 0 && (
        <div className="card" style={{ margin: "0.6rem 1rem 0", borderLeft: "3px solid var(--color-amber, #d99a00)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <b>{secrets.length} secret{secrets.length === 1 ? "" : "s"} waiting for you</b>
            <span style={{ fontSize: "0.74rem", color: "var(--color-text-dim)" }}>
              bearer tokens and stealth notes are the ONLY copy of that money: hand them over, then dismiss
            </span>
            <span className="spacer" />
            <button className="btn-link" onClick={() => setShowSecrets((v) => !v)}>
              {showSecrets ? "Hide" : "Show"}
            </button>
          </div>
          {showSecrets &&
            secrets.map((sx) => (
              <div key={sx.id} style={{ marginTop: 8, fontSize: "0.8rem" }}>
                <div style={{ color: "var(--color-text-dim)" }}>
                  {sx.kind === "bearer" ? "Bearer coin" : "Stealth note"}: {sx.label}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 4 }}>
                  <code style={{ wordBreak: "break-all", flex: 1 }}>{trunc(sx.secret, 40, 12)}</code>
                  <button
                    className="btn-secondary"
                    onClick={() => { copySensitive(sx.secret); toast("Copied", "Secret copied (clipboard clears shortly)."); }}
                  >
                    Copy
                  </button>
                  <button className="btn-link" onClick={() => dismissSecret(sx.id)} title="I have handed this over safely">
                    Dismiss
                  </button>
                </div>
              </div>
            ))}
        </div>
      )}

      <main className="main">
        <div style={{ display: tab === "balance" ? "block" : "none" }}>
          <Balance balance={balance} onRefresh={refresh} sync={sync} />
        </div>
        <div style={{ display: tab === "buy" ? "block" : "none" }}>
          <Buy active={tab === "buy"} onBought={(a) => { refresh(); toast("ZCRYPT Bought", `+${fmt(a)} ZCRYPT arrived from the sale desk`); }} />
        </div>
        <div className={tab === "receive" ? "receive-fill" : undefined} style={{ display: tab === "receive" ? "flex" : "none" }}>
          <Receive
            incoming={incoming[0] ?? ""}
            onConsumed={() => setIncoming((q) => q.slice(1))}
            onReceived={() => { refresh(); }}
            active={tab === "receive"}
            onHistory={() => setTab("history")}
            onChanged={(m) => { refresh(); toast("Done", m); }}
          />
        </div>
        <div style={{ display: tab === "send" ? "block" : "none" }}>
          <Send active={tab === "send"} onSent={refresh} onHistory={() => setTab("history")} toast={toast} />
        </div>
        <div style={{ display: tab === "history" ? "block" : "none" }}>
          <History active={tab === "history"} onChanged={(m) => { refresh(); toast("Done", m); }} />
        </div>
        <div style={{ display: tab === "mint" ? "block" : "none" }}>
          <Mint onMinted={() => { refresh(); toast("Minted", "The new asset is in your portfolio and under Send."); }} />
        </div>
        <div style={{ display: tab === "rewards" ? "block" : "none" }}>
          <Rewards active={tab === "rewards"} onClaimed={(a) => { refresh(); toast("Rewards Claimed", `+${fmt(a)} ZCRYPT now spendable`); }} />
        </div>
        <div style={{ display: tab === "swap" ? "block" : "none" }}>
          <h2 className="view-title">Swap</h2>
          <div className="card" style={{ maxWidth: 620, margin: "0 auto" }}>
            <AssetSwap active={tab === "swap"} />
          </div>
        </div>
        <div style={{ display: tab === "settings" ? "block" : "none" }}>
          <Settings />
        </div>
      </main>

      <footer className="footer">
        <span className="util">post-quantum · amounts hidden · whole-pool anonymity</span>
        <span className="spacer" />
        <button className="btn-link" style={{ fontSize: "0.8rem" }} onClick={() => setTab("receive")}>your addresses → Receive</button>
      </footer>

      <div className="toast-stack">
        {toasts.map((t) => (
          <div className="toast" key={t.id}>
            <div className="t-title">{t.title}</div>
            <div>{t.body}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

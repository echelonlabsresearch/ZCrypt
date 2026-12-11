//! The compact scan feed: every delivered transaction with its proofs cut out, for wallets.
//!
//! A wallet finds its coins by reading every transaction on the chain. Read from the node,
//! that is megabytes per shielded transaction, nearly all of it proofs the wallet never
//! looks at. This feed serves the same transactions through `zcrypt_core::compact`, a few
//! kilobytes each, in the same order and layout, so a wallet restores from its seed in
//! seconds instead of downloading the chain.
//!
//! A background thread reads the node's transaction index once, from genesis, and then
//! follows the tip. Requests are answered from memory. Nothing here is consensus: a wallet
//! that cannot reach the feed, or asks beyond what it has indexed, reads the rest from the
//! node as before.
//!
//! Like the node's own RPC, the feed is trusted to say which transactions were delivered:
//! it keeps the ones whose result code is 0 and drops the rest. It learns nothing about a
//! wallet beyond the heights it asks for, and every wallet asks for all of them.

use base64::Engine;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The newest blocks are left for the next pass: the node indexes a block's transactions
/// just after committing it, and a feed that moved past an unindexed one would hide it.
const LAG_BLOCKS: i64 = 2;
/// Transactions per `tx_search` page. A shielded transaction is megabytes on the wire.
const PER_PAGE: usize = 10;
const PAGE_TIMEOUT_S: u64 = 240;
/// Height windows, sized so each holds about one page (the node loads every match of a
/// query to cut one page out of it, so a wide query is paid for again on every page).
const FIRST_WINDOW: i64 = 20_000;
const MIN_WINDOW: i64 = 200;
const MAX_WINDOW: i64 = 1_000_000;
/// One answer carries about this many bytes of transactions, cut at a block boundary.
const ANSWER_BYTES: usize = 2 << 20;
/// The feed stops growing here and wallets read the rest from the node. Stripped
/// transactions are small, so this is hundreds of thousands of them.
const DEFAULT_MAX_BYTES: usize = 1 << 30;

/// One delivered transaction: height, position in its block, stripped bytes.
#[derive(Clone)]
struct Row {
    h: i64,
    i: u32,
    tx: Vec<u8>,
}

#[derive(Default)]
struct Inner {
    /// Which chain the rows belong to (chain id and first block hash).
    tag: String,
    /// Every height up to this one is in `rows`.
    upto: i64,
    /// Ascending by (height, position).
    rows: Vec<Row>,
    bytes: usize,
}

#[derive(Clone, Default)]
pub struct Feed {
    inner: Arc<Mutex<Inner>>,
}

impl Feed {
    /// Start indexing `node` in the background and return the feed it fills.
    pub fn start(node: &str) -> Feed {
        let feed = Feed::default();
        let (f, node) = (feed.clone(), node.trim_end_matches('/').to_string());
        let max_bytes = std::env::var("EXPLORER_SCAN_MAX_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_MAX_BYTES);
        std::thread::spawn(move || loop {
            let pause = match f.follow(&node, max_bytes) {
                Ok(()) => 2,
                Err(e) => {
                    eprintln!("[scan] {e}; retrying");
                    10
                }
            };
            std::thread::sleep(Duration::from_secs(pause));
        });
        feed
    }

    /// Index everything between what is held and the node's tip.
    fn follow(&self, node: &str, max_bytes: usize) -> Result<(), String> {
        let (tag, tip) = chain_point(node)?;
        let (mut lo, was_full) = {
            let mut g = self.inner.lock().unwrap();
            if g.tag != tag || tip < g.upto {
                if !g.tag.is_empty() {
                    eprintln!("[scan] the chain changed under the feed; indexing again from genesis");
                }
                *g = Inner { tag: tag.clone(), ..Default::default() };
            }
            (g.upto + 1, g.bytes >= max_bytes)
        };
        if was_full {
            return Ok(());
        }
        let to = tip - LAG_BLOCKS;
        let mut win = FIRST_WINDOW;
        while lo <= to {
            let hi = lo.saturating_add(win - 1).min(to);
            let rows = window_rows(node, lo, hi)?;
            win = next_window(win, rows.len());
            let mut g = self.inner.lock().unwrap();
            if g.tag != tag {
                return Ok(());
            }
            g.bytes += rows.iter().map(|r| r.tx.len()).sum::<usize>();
            g.rows.extend(rows);
            g.upto = hi;
            if hi == to || g.bytes >= max_bytes {
                eprintln!("[scan] indexed to height {hi}: {} transactions, {} bytes", g.rows.len(), g.bytes);
            }
            if g.bytes >= max_bytes {
                eprintln!("[scan] the feed is full; wallets read later blocks from the node");
                return Ok(());
            }
            lo = hi + 1;
        }
        Ok(())
    }

    /// The answer to `/scan?from=A&to=B`.
    pub fn answer(&self, from: i64, to: i64) -> Value {
        let g = self.inner.lock().unwrap();
        let from = from.max(1);
        let (covered_to, rows) = page(&g.rows, g.upto, from, to, ANSWER_BYTES);
        let txs: Vec<Value> = rows.iter().map(|r| json!([r.h, r.i, B64.encode(&r.tx)])).collect();
        json!({ "from": from, "covered_to": covered_to, "indexed_to": g.upto, "txs": txs })
    }
}

/// The rows of heights `[from, covered_to]` and that `covered_to`: as far toward `to` as
/// the index reaches and about `budget` bytes allow, never splitting a block. Nothing to
/// give is `covered_to == from - 1`.
fn page(rows: &[Row], upto: i64, from: i64, to: i64, budget: usize) -> (i64, &[Row]) {
    let end = to.min(upto);
    if end < from {
        return (from - 1, &[]);
    }
    let start = rows.partition_point(|r| r.h < from);
    let mut bytes = 0usize;
    let mut n = start;
    while n < rows.len() && rows[n].h <= end {
        // A new block starts here: stop before it once the budget is spent.
        if n > start && rows[n].h != rows[n - 1].h && bytes >= budget {
            return (rows[n].h - 1, &rows[start..n]);
        }
        bytes += rows[n].tx.len();
        n += 1;
    }
    (end, &rows[start..n])
}

fn next_window(win: i64, got: usize) -> i64 {
    let sized = win.saturating_mul(PER_PAGE as i64) / (got as i64).max(1);
    sized.clamp(win / 4, win.saturating_mul(4)).clamp(MIN_WINDOW, MAX_WINDOW)
}

fn get(url: &str) -> Result<Value, String> {
    let agent = ureq::builder().timeout(Duration::from_secs(PAGE_TIMEOUT_S)).build();
    let mut last = String::new();
    for attempt in 0..4u64 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(attempt * 2));
        }
        match agent.get(url).call() {
            Ok(r) => return r.into_json().map_err(|e| e.to_string()),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// The chain's identity and the node's height.
fn chain_point(node: &str) -> Result<(String, i64), String> {
    let v = get(&format!("{node}/status"))?;
    let chain = v["result"]["node_info"]["network"].as_str().unwrap_or("");
    let first = v["result"]["sync_info"]["earliest_block_hash"].as_str().unwrap_or("");
    let tip = v["result"]["sync_info"]["latest_block_height"].as_str().and_then(|s| s.parse::<i64>().ok());
    match tip {
        Some(tip) if !chain.is_empty() => Ok((format!("{chain}:{first}"), tip)),
        _ => Err("the node's status has no chain id or height".into()),
    }
}

/// Every delivered transaction of heights `[lo, hi]`, stripped, in chain order.
fn window_rows(node: &str, lo: i64, hi: i64) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    let mut page = 1usize;
    loop {
        let u = format!(
            "{node}/tx_search?query=%22tx.height%3E%3D{lo}%20AND%20tx.height%3C%3D{hi}%22&per_page={PER_PAGE}&page={page}&order_by=%22asc%22"
        );
        let v = get(&u)?;
        if let Some(err) = v.get("error") {
            return Err(format!("tx_search {lo}..{hi}: {}", err["data"].as_str().or(err["message"].as_str()).unwrap_or("error")));
        }
        let res = &v["result"];
        let total = res["total_count"]
            .as_str()
            .and_then(|s| s.parse::<usize>().ok())
            .or_else(|| res["total_count"].as_u64().map(|n| n as usize))
            .ok_or("tx_search: no total_count")?;
        let txs = res["txs"].as_array().ok_or("tx_search: no txs")?;
        for t in txs {
            if let Some(row) = delivered_row(t)? {
                rows.push(row);
            }
        }
        if txs.is_empty() || page * PER_PAGE >= total {
            break;
        }
        page += 1;
    }
    rows.sort_by_key(|r| (r.h, r.i));
    Ok(rows)
}

/// One `tx_search` row: the stripped transaction when it was delivered (result code 0),
/// `None` when it is in a block but failed and so changed nothing. A row that cannot be
/// read is an error, never a skip. The same rule as the wallet's own scan and the bridge's
/// `Zcrypt::block_txs`.
fn delivered_row(t: &Value) -> Result<Option<Row>, String> {
    let h = t["height"].as_str().and_then(|s| s.parse::<i64>().ok()).ok_or("tx_search: row without a height")?;
    let res = &t["tx_result"];
    if !res.is_object() {
        return Err(format!("tx_search height {h}: malformed tx result"));
    }
    let code = match &res["code"] {
        Value::Null => 0,
        c => c.as_i64().ok_or_else(|| format!("tx_search height {h}: malformed result code"))?,
    };
    let raw = t["tx"].as_str().and_then(|s| B64.decode(s).ok()).ok_or_else(|| format!("tx_search height {h}: undecodable tx"))?;
    let i = t["index"].as_u64().unwrap_or(0) as u32;
    Ok((code == 0).then(|| Row { h, i, tx: zcrypt_core::compact::strip_proofs(&raw) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(spec: &[(i64, usize)]) -> Vec<Row> {
        let mut out = Vec::new();
        for &(h, len) in spec {
            let i = out.iter().filter(|r: &&Row| r.h == h).count() as u32;
            out.push(Row { h, i, tx: vec![0; len] });
        }
        out
    }

    fn heights(r: &[Row]) -> Vec<i64> {
        r.iter().map(|r| r.h).collect()
    }

    #[test]
    fn an_answer_covers_whole_blocks_up_to_what_is_indexed() {
        let r = rows(&[(5, 10), (5, 10), (9, 10), (20, 10), (31, 10)]);
        // Everything asked for is indexed and fits.
        let (c, got) = page(&r, 40, 1, 30, 1000);
        assert_eq!((c, heights(got)), (30, vec![5, 5, 9, 20]));
        // The index ends below the request: covered only that far.
        let (c, got) = page(&r, 25, 6, 100, 1000);
        assert_eq!((c, heights(got)), (25, vec![9, 20]));
        // Nothing to give: the cursor does not move.
        assert_eq!(page(&r, 25, 26, 100, 1000).0, 25);
        assert_eq!(page(&r, 0, 1, 100, 1000).0, 0);
        assert_eq!(page(&r, 40, 10, 9, 1000).0, 9);
        // Empty stretches are covered at no cost.
        let (c, got) = page(&r, 40, 10, 19, 1000);
        assert_eq!((c, got.len()), (19, 0));
    }

    #[test]
    fn a_budget_cuts_between_blocks_and_always_moves() {
        let r = rows(&[(5, 10), (5, 10), (9, 10), (20, 10), (31, 10)]);
        // Budget spent inside block 5: both of its rows go, and the answer covers up to
        // just under the next block that has any.
        let (c, got) = page(&r, 40, 1, 40, 15);
        assert_eq!((c, heights(got)), (8, vec![5, 5]));
        // Asking again from there keeps moving, one block at least.
        let (c, got) = page(&r, 40, 9, 40, 1);
        assert_eq!((c, heights(got)), (19, vec![9]));
        let (c, got) = page(&r, 40, 20, 40, 1);
        assert_eq!((c, heights(got)), (30, vec![20]));
        let (c, got) = page(&r, 40, 31, 40, 1);
        assert_eq!((c, heights(got)), (40, vec![31]));
    }

    #[test]
    fn only_delivered_rows_are_kept_and_a_broken_row_is_an_error() {
        let tx = B64.encode([0x63u8, 1, 2, 3]);
        let ok = json!({ "height": "7", "index": 2, "tx": tx, "tx_result": { "code": 0 } });
        let r = delivered_row(&ok).unwrap().unwrap();
        assert_eq!((r.h, r.i, r.tx), (7, 2, vec![0x63, 1, 2, 3]));
        let no_code = json!({ "height": "7", "index": 0, "tx": tx, "tx_result": {} });
        assert!(delivered_row(&no_code).unwrap().is_some());
        let failed = json!({ "height": "7", "index": 0, "tx": tx, "tx_result": { "code": 5 } });
        assert!(delivered_row(&failed).unwrap().is_none());
        for bad in [
            json!({ "index": 0, "tx": tx, "tx_result": { "code": 0 } }),
            json!({ "height": "7", "index": 0, "tx": tx }),
            json!({ "height": "7", "index": 0, "tx": tx, "tx_result": { "code": "0" } }),
            json!({ "height": "7", "index": 0, "tx": "***", "tx_result": { "code": 0 } }),
        ] {
            assert!(delivered_row(&bad).is_err());
        }
    }

    #[test]
    fn windows_aim_for_one_page() {
        assert_eq!(next_window(20_000, 0), 80_000);
        assert_eq!(next_window(20_000, 10), 20_000);
        assert_eq!(next_window(20_000, 400), 5_000);
        assert_eq!(next_window(300, 10_000), MIN_WINDOW);
        assert_eq!(next_window(MAX_WINDOW, 0), MAX_WINDOW);
    }
}

//! The chain read from an Esplora API (Reference schemas, `[sources] bitcoin`), for
//! a miner on a community hub, who runs no node (spec §8).
//!
//! An explorer is someone else's server, so what it says is checked wherever the
//! chain itself can check it:
//!
//! - Every header is rebuilt from the fields the explorer serves and must hash to
//!   the block it names; its bits must be a target the chain allows (no easier
//!   than its proof-of-work limit) and its hash must meet them.
//! - Headers read in a run are linked by `prev_hash`, and on mainnet and signet
//!   their bits follow the retarget rules: unchanged within a 2016-block period,
//!   and computed by Bitcoin's exact retarget formula across one. From an anchor
//!   (the built-in mainnet checkpoint at block 900,000, the block a miner names in
//!   `anchor_height` and `anchor_hash`, and rolled/persisted anchors in
//!   `[rules] state_file`) headers within `4,032` blocks are linked continuously
//!   by `prev_hash`; longer spans above an anchor on mainnet and signet step across
//!   every 2016-block retarget boundary—requiring a full 10-header `prev_hash`-linked
//!   PoW batch, non-future timestamps within `7,200 s` of the auditor's clock,
//!   period-constant bits, and exact retarget `nBits` computed from the epoch's
//!   opening and closing timestamps (clamped to `[1/4, 4]` times the 2-week target
//!   timespan and capped at `pow_limit`), without linking skipped intra-epoch blocks;
//!   a run's chain must still hold the last run's block.
//! - A block's transactions must match its merkle root, with no txid twice (Bitcoin
//!   Core's mutated-block check: a duplicated last transaction keeps the root and
//!   would count a payment twice).
//! - Header time and bits come from those headers, the median time past from the
//!   eleven ending at a block, and a block's reward from its coinbase, whose merkle
//!   branch must reach the header's root.
//!
//! What it can still do: hide a block, or report a chain that is not the best one,
//! as long as each block in it carries real work at a difficulty those rules allow.
//! On mainnet, within `4,032` blocks of a configured or persisted anchor, that costs
//! as much as mining the whole span; across longer spans stepped from an old anchor
//! or the built-in checkpoint, forging a false branch requires mining 10 linked
//! headers per 2,016-block boundary at each epoch's exact retargeted difficulty
//! rather than every skipped intra-epoch block. Because the explorer chooses each
//! period's boundary timestamps, a forged branch can drop difficulty fourfold per
//! period and costs about 12 blocks of work at the anchor's difficulty in total.
//! Nowhere else does it cost anything:
//! a signet block's authority is its signature (BIP325), which this reader does not
//! check, and its proof of work is far below difficulty 1; testnet4 and regtest
//! allow blocks at the proof-of-work limit. On those chains the explorer is
//! trusted, and the report says so ([`EsploraReader`]'s `trusted`). A miner who
//! needs those answers too runs a node (`[sources.bitcoind]`).
//!
//! `reward` reads the coinbase instead of paging every transaction's fee, so its
//! `totalfee` is what the coinbase claimed. A block that claims less than its fees
//! differs from `getblockstats` there, and rule 9 reports that day against this
//! reader; a node's answer settles it.

use crate::node::{BlockReader, SAVED_DEPTH};
use anyhow::{anyhow, bail, Context, Result};
use hubledger::btc::{self, BlockTx, Header};
use hubledger::fpps::{median_time_past, BlockFacts};
use hubledger::target::{self, U256};
use hubledger::util::Clock;
use hubledger::Key32;
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Bitcoin's block weight limit bounds a raw block well below this.
const MAX_BLOCK_BYTES: u64 = 8_000_000;
const TIMEOUT: Duration = Duration::from_secs(30);
const ATTEMPTS: u32 = 5;
/// Blocks between retargets.
const RETARGET: u32 = 2016;
/// Bitcoin's 2-week target retarget timespan and its 1/4..4x clamping bounds.
const TARGET_TIMESPAN: u64 = 2016 * 600;
const MIN_TIMESPAN: u64 = TARGET_TIMESPAN / 4;
const MAX_TIMESPAN: u64 = TARGET_TIMESPAN * 4;
/// Maximum allowed clock skew for block timestamps (2 hours, Bitcoin Core's `MAX_FUTURE_BLOCK_TIME`).
const MAX_FUTURE_BLOCK_TIME_S: u64 = 7_200;
/// What `/blocks/:height` serves: that block and the nine below it.
const BATCH: u32 = 10;
/// Real Bitcoin mainnet checkpoint (block 900,000, mined 2025-06-06) pinned so
/// mainnet Esplora audits cannot be tricked by an unanchored easy-PoW chain.
pub const MAINNET_CHECKPOINT_HEIGHT: u32 = 900_000;
pub const MAINNET_CHECKPOINT_HASH: &str =
    "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a";
/// Maximum block gap bridged continuously across `/blocks/:height` batches when
/// proving `prev_hash` ancestry back to an anchor (~4 weeks of blocks).
const MAX_ANCHOR_LINK_BLOCKS: u32 = 4_032;

fn is_mainnet(chain: &str) -> bool {
    matches!(chain, "mainnet" | "main" | "bitcoin")
}

fn mainnet_checkpoint_hash() -> Key32 {
    Key32(btc::from_display_hex(MAINNET_CHECKPOINT_HASH).expect("valid mainnet checkpoint hash"))
}

/// Maximal contiguous `[lo..=hi]` height span in `headers` containing `height`.
fn contiguous_span(headers: &BTreeMap<u32, Header>, height: u32) -> (u32, u32) {
    let mut lo = height;
    while lo > 0 && headers.contains_key(&(lo - 1)) {
        lo -= 1;
    }
    let mut hi = height;
    while headers.contains_key(&(hi + 1)) {
        hi += 1;
    }
    (lo, hi)
}

pub struct EsploraReader {
    base: String,
    chain: String,
    halving_interval: u32,
    /// Headers checked this run, by height. Any two at neighbouring heights are linked.
    headers: Mutex<BTreeMap<u32, Header>>,
    /// Verified anchors: `(height, block_hash, target, bits)`.
    anchors: Mutex<Vec<(u32, Key32, U256, u32)>>,
    /// Heights explicitly pinned via `with_anchor` or `anchor()` (not rolled boundaries).
    explicit_anchors: Mutex<Vec<u32>>,
    /// `anchor_height` and `anchor_hash`, until checked.
    configured: Mutex<Option<(u32, Key32)>>,
    /// Built-in mainnet checkpoint, checked if no explicit anchor is configured/persisted.
    checkpoint: Mutex<Option<(u32, Key32)>>,
    /// True once a configured anchor or `anchor()` has been verified.
    has_explicit_anchor: AtomicBool,
    tip: AtomicU32,
    clock: Clock,
    #[cfg(test)]
    test_pow_limit: Option<u32>,
}

impl EsploraReader {
    pub fn new(base: &str, chain: &str) -> Self {
        let checkpoint =
            is_mainnet(chain).then(|| (MAINNET_CHECKPOINT_HEIGHT, mainnet_checkpoint_hash()));
        Self {
            base: base.trim_end_matches('/').to_string(),
            chain: chain.to_string(),
            halving_interval: if chain == "regtest" { 150 } else { 210_000 },
            headers: Mutex::new(BTreeMap::new()),
            anchors: Mutex::new(Vec::new()),
            explicit_anchors: Mutex::new(Vec::new()),
            configured: Mutex::new(None),
            checkpoint: Mutex::new(checkpoint),
            has_explicit_anchor: AtomicBool::new(false),
            tip: AtomicU32::new(0),
            clock: Clock::default(),
            #[cfg(test)]
            test_pow_limit: None,
        }
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    #[cfg(test)]
    fn with_test_checkpoint(self, height: u32, hash: Key32) -> Self {
        *self.checkpoint.lock().unwrap() = Some((height, hash));
        self
    }

    #[cfg(test)]
    fn with_test_pow_limit(mut self, bits: u32) -> Self {
        self.test_pow_limit = Some(bits);
        self
    }

    /// A block the miner knows is on the chain (from its own wallet, or another
    /// explorer): the explorer's chain must hold it, and every block read is
    /// continuously linked to it by `prev_hash` and held to its difficulty.
    pub fn with_anchor(self, height: u32, hash: Key32) -> Self {
        *self.configured.lock().unwrap() = Some((height, hash));
        self
    }

    /// GET with backoff: public instances answer bursts with 429.
    fn get(&self, path: &str) -> Result<ureq::Response> {
        let url = format!("{}{path}", self.base);
        let mut wait = Duration::from_millis(500);
        for attempt in 1..=ATTEMPTS {
            match hub_api::http().get(&url).timeout(TIMEOUT).call() {
                Ok(r) => return Ok(r),
                Err(ureq::Error::Status(code, _)) if code != 429 && code < 500 => {
                    bail!("esplora {url}: HTTP {code}")
                }
                Err(e) if attempt == ATTEMPTS => return Err(anyhow!("esplora {url}: {e}")),
                Err(_) => {
                    std::thread::sleep(wait);
                    wait *= 2;
                }
            }
        }
        unreachable!("the last attempt returns")
    }

    fn bytes(&self, path: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.get(path)?
            .into_reader()
            .take(MAX_BLOCK_BYTES + 1)
            .read_to_end(&mut out)?;
        if out.len() as u64 > MAX_BLOCK_BYTES {
            bail!("esplora {path}: larger than any block");
        }
        Ok(out)
    }

    fn text(&self, path: &str) -> Result<String> {
        let body = String::from_utf8(self.bytes(path)?).context("esplora: not text")?;
        Ok(body.trim().to_string())
    }

    fn json(&self, path: &str) -> Result<serde_json::Value> {
        serde_json::from_str(&self.text(path)?).with_context(|| format!("esplora {path}"))
    }

    fn subsidy(&self, height: u32) -> u64 {
        match height / self.halving_interval {
            halvings @ 0..=63 => 50_0000_0000u64 >> halvings,
            _ => 0,
        }
    }

    fn pow_limit_bits(&self) -> u32 {
        #[cfg(test)]
        if let Some(lim) = self.test_pow_limit {
            return lim;
        }
        target::pow_limit_bits(&self.chain)
    }

    fn check_header_time(&self, header: &Header, height: u32) -> Result<()> {
        let now_s = self.clock.now_ms() / 1000;
        let max_time = now_s.saturating_add(MAX_FUTURE_BLOCK_TIME_S);
        if u64::from(header.time) > max_time {
            bail!(
                "esplora: block {height} timestamp {} exceeds auditor clock + {MAX_FUTURE_BLOCK_TIME_S}s ({max_time})",
                header.time
            );
        }
        Ok(())
    }

    fn check_header_work(&self, header: &Header) -> Result<()> {
        #[cfg(test)]
        if let Some(lim) = self.test_pow_limit {
            let shown = btc::display_hex(&header.hash());
            let Some(t) = target::from_compact_checked(header.bits)
                .filter(|t| !t.is_zero() && *t <= target::from_compact(lim))
            else {
                bail!(
                    "block {shown}: bits {:08x} are no target {} allows",
                    header.bits,
                    self.chain
                );
            };
            if !target::meets(&header.hash(), t) {
                bail!("block {shown} does not meet its own target");
            }
            return Ok(());
        }
        check_work(header, &self.chain)
    }

    /// Record a verified anchor `(height, hash, target, bits)`, checking for conflicts.
    fn record_anchor(&self, height: u32, hash: Key32, bits: u32) -> Result<()> {
        let mut anchors = self.anchors.lock().unwrap();
        if let Some(&(_, existing, _, _)) = anchors.iter().find(|&&(h, _, _, _)| h == height) {
            if existing == hash {
                return Ok(());
            }
            bail!(
                "esplora: conflicting anchors at height {height}: {} vs {}",
                btc::display_hex(&existing.0),
                btc::display_hex(&hash.0)
            );
        }
        anchors.push((height, hash, target::from_compact(bits), bits));
        Ok(())
    }

    /// Fetch and verify one 10-header batch at `top` (without touching caches).
    fn fetch_batch(&self, top: u32) -> Result<BTreeMap<u32, Header>> {
        let list = self.json(&format!("/blocks/{top}"))?;
        let mut batch = BTreeMap::new();
        for (i, b) in list
            .as_array()
            .into_iter()
            .flatten()
            .take(BATCH as usize)
            .enumerate()
        {
            let Some(want) = top.checked_sub(i as u32) else {
                break;
            };
            let header = header_from_json(b, want)?;
            self.check_header_work(&header)?;
            if retargets(&self.chain) {
                self.check_header_time(&header, want)?;
            }
            batch.insert(want, header);
        }
        let want_lo = top.saturating_sub(BATCH - 1);
        for h in want_lo..=top {
            if !batch.contains_key(&h) {
                bail!("esplora /blocks/{top} does not hold block {h}");
            }
        }
        check_links(&batch, &self.chain)?;
        Ok(batch)
    }

    /// Check every header in `batch` against every verified anchor: exact hash at
    /// an anchor height, and on mainnet/signet no easier than four times per
    /// retarget period after each anchor at or below it.
    fn check_batch_anchors(&self, batch: &BTreeMap<u32, Header>) -> Result<()> {
        let anchors = self.anchors.lock().unwrap().clone();
        for (&h, header) in batch {
            for &(a, a_hash, at, _) in &anchors {
                if h == a && header.hash() != a_hash.0 {
                    bail!(
                        "esplora: block {h} ({}) does not match pinned anchor {}",
                        btc::display_hex(&header.hash()),
                        btc::display_hex(&a_hash.0)
                    );
                }
                if retargets(&self.chain) && h >= a {
                    let target = target::from_compact(header.bits);
                    if target > easiest_after(at, a, h) {
                        bail!(
                            "esplora: block {h} has bits {:08x}, easier than the chain allows {} \
                             blocks after the anchor at {a}",
                            header.bits,
                            h - a
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Step across every `2,016`-block retarget boundary from `a_h` up to `target_lo`'s
    /// retarget period on mainnet/signet, verifying a full 10-header `prev_hash`-linked
    /// batch (`b-9..=b`), non-future timestamps, period-constant bits, PoW, and
    /// Bitcoin's exact retarget `nBits` at each transition, recording each boundary as a
    /// rolled anchor.
    fn step_retargets_up(&self, a_h: u32, a_bits: u32, target_lo: u32) -> Result<()> {
        let start_period = a_h / RETARGET;
        let end_period = target_lo / RETARGET;
        let mut cur_bits = a_bits;
        let first_period_start = start_period * RETARGET;
        let mut period_start_time = {
            let cached = self
                .headers
                .lock()
                .unwrap()
                .get(&first_period_start)
                .copied();
            match cached {
                Some(hdr) => {
                    if hdr.bits != cur_bits {
                        bail!(
                            "esplora: block {first_period_start} has bits {:08x}, expected \
                             {:08x} in retarget period {start_period}",
                            hdr.bits,
                            cur_bits
                        );
                    }
                    hdr.time
                }
                None => {
                    let start_batch = self.fetch_batch(first_period_start + BATCH - 1)?;
                    self.check_batch_anchors(&start_batch)?;
                    let hdr = start_batch.get(&first_period_start).ok_or_else(|| {
                        anyhow!("esplora: period start batch missing block {first_period_start}")
                    })?;
                    if hdr.bits != cur_bits {
                        bail!(
                            "esplora: block {first_period_start} has bits {:08x}, expected \
                             {:08x} in retarget period {start_period}",
                            hdr.bits,
                            cur_bits
                        );
                    }
                    hdr.time
                }
            }
        };
        let pow_limit = self.pow_limit_bits();
        for p in (start_period + 1)..=end_period {
            let b = p * RETARGET;
            let batch = self.fetch_batch(b)?;
            self.check_batch_anchors(&batch)?;
            let prev = batch
                .get(&(b - 1))
                .ok_or_else(|| anyhow!("esplora: retarget batch missing block {}", b - 1))?;
            if prev.bits != cur_bits {
                bail!(
                    "esplora: block {} has bits {:08x}, expected {:08x} in retarget period {}",
                    b - 1,
                    prev.bits,
                    cur_bits,
                    p - 1
                );
            }
            let cur = batch
                .get(&b)
                .ok_or_else(|| anyhow!("esplora: retarget batch missing block {b}"))?;
            let expected_bits =
                calculate_next_bits(period_start_time, prev.time, cur_bits, pow_limit);
            if cur.bits != expected_bits {
                bail!(
                    "esplora: block {b} has bits {:08x}, expected exact retarget {:08x} \
                     (period {}..={})",
                    cur.bits,
                    expected_bits,
                    b - RETARGET,
                    b - 1
                );
            }
            cur_bits = cur.bits;
            period_start_time = cur.time;
            self.record_anchor(b, Key32(cur.hash()), cur_bits)?;
        }
        Ok(())
    }

    /// Record any retarget boundary inside `[lo..=hi]` as a rolled anchor once the span
    /// is verified against an anchor.
    fn promote_retargets_in_span(
        &self,
        lo: u32,
        hi: u32,
        cache: &BTreeMap<u32, Header>,
    ) -> Result<()> {
        if !retargets(&self.chain) {
            return Ok(());
        }
        let mut h = if lo == 0 {
            RETARGET
        } else {
            lo.div_ceil(RETARGET) * RETARGET
        };
        while h <= hi {
            if let Some(hdr) = cache.get(&h) {
                self.record_anchor(h, Key32(hdr.hash()), hdr.bits)?;
            }
            let Some(next) = h.checked_add(RETARGET) else {
                break;
            };
            h = next;
        }
        Ok(())
    }

    /// Ensure `height` (already present in `self.headers`) sits in a contiguous
    /// `prev_hash`- and `bits_follow`-verified run reaching a verified anchor (or
    /// via retarget-boundary anchors on mainnet/signet when more than
    /// `MAX_ANCHOR_LINK_BLOCKS` above an anchor).
    fn ensure_linked(&self, height: u32) -> Result<()> {
        loop {
            let anchors = self.anchors.lock().unwrap().clone();
            if anchors.is_empty() {
                return Ok(());
            }
            let (c_lo, c_hi) = {
                let cache = self.headers.lock().unwrap();
                if !cache.contains_key(&height) {
                    bail!("esplora: header {height} missing while linking to anchor");
                }
                let (lo, hi) = contiguous_span(&cache, height);
                if let Some(&(a_h, a_hash, _, _)) =
                    anchors.iter().find(|&&(a, _, _, _)| (lo..=hi).contains(&a))
                {
                    if cache.get(&a_h).is_none_or(|hdr| hdr.hash() != a_hash.0) {
                        bail!(
                            "esplora: block {a_h} in linked chain does not match anchor {}",
                            btc::display_hex(&a_hash.0)
                        );
                    }
                    self.promote_retargets_in_span(lo, hi, &cache)?;
                    return Ok(());
                }
                (lo, hi)
            };
            // Pick the best anchor for [c_lo..=c_hi]: prefer any anchor within
            // `MAX_ANCHOR_LINK_BLOCKS` (tier 0), then a lower anchor that can step
            // forward up to `height` (tier 1), over an upper anchor > 4,032 above (tier 2).
            let &(a_h, a_hash, _, a_bits) = anchors
                .iter()
                .min_by_key(|&&(a, _, _, _)| {
                    let dist = if a < c_lo {
                        c_lo - a
                    } else {
                        a.saturating_sub(c_hi)
                    };
                    let tier = if dist <= MAX_ANCHOR_LINK_BLOCKS {
                        0u8
                    } else if a < c_lo {
                        1u8
                    } else {
                        2u8
                    };
                    (tier, dist)
                })
                .expect("anchors non-empty");
            if a_h < c_lo {
                let gap = c_lo - a_h;
                if gap > MAX_ANCHOR_LINK_BLOCKS {
                    if retargets(&self.chain) {
                        self.step_retargets_up(a_h, a_bits, c_lo)?;
                        continue;
                    }
                    return Ok(());
                }
                let bridge_top = c_lo - 1;
                let batch = self.fetch_batch(bridge_top)?;
                self.check_batch_anchors(&batch)?;
                let mut cache = self.headers.lock().unwrap();
                let Some(prev) = batch.get(&bridge_top) else {
                    bail!("esplora: bridge batch missing block {bridge_top}");
                };
                let Some(cur) = cache.get(&c_lo) else {
                    bail!("esplora: cached block {c_lo} missing while linking to anchor {a_h}");
                };
                if cur.prev_hash != prev.hash()
                    || !bits_follow(&self.chain, c_lo, prev.bits, cur.bits)
                {
                    bail!(
                        "esplora: block {c_lo} does not link to anchor at {a_h} ({}) through \
                         block {bridge_top}",
                        btc::display_hex(&a_hash.0)
                    );
                }
                let agrees = batch
                    .iter()
                    .all(|(h, x)| cache.get(h).is_none_or(|c| c.hash() == x.hash()))
                    && joins(&cache, &batch, &self.chain);
                if !agrees {
                    bail!(
                        "esplora: header chain breaks before anchor at {a_h} ({})",
                        btc::display_hex(&a_hash.0)
                    );
                }
                cache.extend(batch);
            } else {
                let gap = a_h - c_hi;
                if gap > MAX_ANCHOR_LINK_BLOCKS {
                    if !retargets(&self.chain) {
                        return Ok(());
                    }
                    bail!(
                        "esplora: block {height} is {gap} blocks below the nearest anchor at {a_h} \
                         (max {MAX_ANCHOR_LINK_BLOCKS}); configure [sources.esplora] anchor_height \
                         and anchor_hash closer to the audit range"
                    );
                }
                let tip = self.tip.load(Ordering::Relaxed).max(a_h);
                let bridge_top = c_hi.saturating_add(BATCH).min(a_h).min(tip);
                let batch = self.fetch_batch(bridge_top)?;
                self.check_batch_anchors(&batch)?;
                let mut cache = self.headers.lock().unwrap();
                let Some(next) = batch.get(&(c_hi + 1)) else {
                    bail!("esplora: bridge batch missing block {}", c_hi + 1);
                };
                let Some(cur) = cache.get(&c_hi) else {
                    bail!("esplora: cached block {c_hi} missing while linking to anchor {a_h}");
                };
                if next.prev_hash != cur.hash()
                    || !bits_follow(&self.chain, c_hi + 1, cur.bits, next.bits)
                {
                    bail!(
                        "esplora: block {} does not link from block {c_hi} toward anchor at {a_h} ({})",
                        c_hi + 1,
                        btc::display_hex(&a_hash.0)
                    );
                }
                let agrees = batch
                    .iter()
                    .all(|(h, x)| cache.get(h).is_none_or(|c| c.hash() == x.hash()))
                    && joins(&cache, &batch, &self.chain);
                if !agrees {
                    bail!(
                        "esplora: header chain breaks below anchor at {a_h} ({})",
                        btc::display_hex(&a_hash.0)
                    );
                }
                cache.extend(batch);
            }
        }
    }

    /// Verify a configured, persisted, or built-in checkpoint anchor on the chain.
    /// Each such anchor is trusted input and does not require a header-walk link to
    /// other trusted anchors more than `MAX_ANCHOR_LINK_BLOCKS` away.
    fn verify_anchor_inner(&self, height: u32, hash: &Key32) -> Result<()> {
        {
            let anchors = self.anchors.lock().unwrap();
            if let Some(&(_, existing, _, _)) = anchors.iter().find(|&&(h, _, _, _)| h == height) {
                if existing == *hash {
                    return Ok(());
                }
                bail!(
                    "esplora: conflicting anchors at height {height}: {} vs {}",
                    btc::display_hex(&existing.0),
                    btc::display_hex(&hash.0)
                );
            }
        }
        let cached = self.headers.lock().unwrap().get(&height).copied();
        let header = match cached {
            Some(h) => h,
            None => {
                let mut tip = self.tip.load(Ordering::Relaxed);
                if tip == 0 || height > tip {
                    tip = self.tip()?;
                    if height > tip {
                        bail!("esplora: no block at {height}, its tip is {tip}");
                    }
                }
                let batch = self.fetch_batch(height.saturating_add(BATCH - 1).min(tip))?;
                let hdr = *batch
                    .get(&height)
                    .ok_or_else(|| anyhow!("esplora: no header at {height}"))?;
                if hdr.hash() != hash.0 {
                    bail!(
                        "esplora's chain does not hold block {} at {height}",
                        btc::display_hex(&hash.0)
                    );
                }
                self.check_batch_anchors(&batch)?;
                let mut cache = self.headers.lock().unwrap();
                let agrees = batch
                    .iter()
                    .all(|(h, x)| cache.get(h).is_none_or(|c| c.hash() == x.hash()))
                    && joins(&cache, &batch, &self.chain);
                if !agrees {
                    tracing::warn!(
                        "esplora: its chain changed while checking anchor at {height}; resetting header cache"
                    );
                    cache.clear();
                }
                cache.extend(batch);
                hdr
            }
        };
        if header.hash() != hash.0 {
            bail!(
                "esplora's chain does not hold block {} at {height}",
                btc::display_hex(&hash.0)
            );
        }
        self.record_anchor(height, *hash, header.bits)
    }

    /// Ensure the configured anchor (or built-in mainnet checkpoint when unanchored)
    /// is verified before trusting any header.
    fn ensure_anchors(&self) -> Result<()> {
        let pending = self.configured.lock().unwrap().take();
        if let Some((height, hash)) = pending {
            if let Err(e) = self.verify_anchor_inner(height, &hash) {
                *self.configured.lock().unwrap() = pending;
                return Err(e.context("the configured anchor (anchor_height, anchor_hash)"));
            }
            self.explicit_anchors.lock().unwrap().push(height);
            self.has_explicit_anchor.store(true, Ordering::Relaxed);
        }
        if is_mainnet(&self.chain) && self.anchors.lock().unwrap().is_empty() {
            let cp = self.checkpoint.lock().unwrap().take();
            if let Some((height, hash)) = cp {
                if let Err(e) = self.verify_anchor_inner(height, &hash) {
                    *self.checkpoint.lock().unwrap() = cp;
                    return Err(e.context("built-in mainnet checkpoint"));
                }
            }
        }
        Ok(())
    }

    /// The checked header at `height`, continuously linked to any anchor.
    fn header(&self, height: u32) -> Result<Header> {
        self.ensure_anchors()?;
        let cached = self.headers.lock().unwrap().get(&height).copied();
        if let Some(h) = cached {
            self.ensure_linked(height)?;
            return Ok(h);
        }
        let mut tip = self.tip.load(Ordering::Relaxed);
        if tip == 0 || height > tip {
            tip = self.tip()?;
            if height > tip {
                bail!("esplora: no block at {height}, its tip is {tip}");
            }
        }
        let top = height.saturating_add(BATCH - 1).min(tip);
        let batch = self.fetch_batch(top)?;
        self.check_batch_anchors(&batch)?;
        {
            let mut cache = self.headers.lock().unwrap();
            // What this batch says must agree with what was read before; where it does
            // not, the explorer's chain changed under the run (a reorganisation, or
            // another answer). Clear stale headers; `ensure_linked` immediately verifies
            // that the new chain still descends from every pinned anchor.
            let agrees = batch
                .iter()
                .all(|(h, x)| cache.get(h).is_none_or(|c| c.hash() == x.hash()))
                && joins(&cache, &batch, &self.chain);
            if !agrees {
                tracing::warn!("esplora: its chain changed during the run; reading on from {top}");
                cache.clear();
            }
            cache.extend(batch);
        }
        self.ensure_linked(height)?;
        self.headers
            .lock()
            .unwrap()
            .get(&height)
            .copied()
            .ok_or_else(|| anyhow!("esplora: no header at {height}"))
    }
}

/// A header rebuilt from Esplora's JSON for one block, which must hash to its `id`.
fn header_from_json(b: &serde_json::Value, height: u32) -> Result<Header> {
    let id = b["id"].as_str().unwrap_or("");
    let field = |k: &str| {
        b[k].as_i64()
            .ok_or_else(|| anyhow!("esplora block {id}: no {k}"))
    };
    if field("height")? != i64::from(height) {
        bail!("esplora: block {id} served as height {height}");
    }
    let hash32 = |k: &str| -> Result<[u8; 32]> {
        match b[k].as_str() {
            Some(s) => {
                Ok(btc::from_display_hex(s).with_context(|| format!("esplora block {id}: {k}"))?)
            }
            // The genesis block has none before it.
            None if k == "previousblockhash" && height == 0 => Ok([0; 32]),
            None => bail!("esplora block {id}: no {k}"),
        }
    };
    let header = Header {
        version: field("version")? as u32,
        prev_hash: hash32("previousblockhash")?,
        merkle_root: hash32("merkle_root")?,
        time: field("timestamp")? as u32,
        bits: field("bits")? as u32,
        nonce: field("nonce")? as u32,
    };
    if btc::display_hex(&header.hash()) != id {
        bail!("esplora: block {id} at {height} does not hash to its id");
    }
    Ok(header)
}

/// A header's bits are a target `chain` allows, and its hash meets them.
fn check_work(header: &Header, chain: &str) -> Result<()> {
    let shown = btc::display_hex(&header.hash());
    let Some(t) = target::pow_target(header.bits, chain) else {
        bail!(
            "block {shown}: bits {:08x} are no target {chain} allows",
            header.bits
        );
    };
    if !target::meets(&header.hash(), t) {
        bail!("block {shown} does not meet its own target");
    }
    Ok(())
}

/// Bitcoin's exact retarget `nBits` (`CalculateNextWorkRequired` in Bitcoin Core):
/// `(prev_target * clamped_timespan) / (2016 * 600)`, clamped to `[1/4, 4]` times
/// the 2-week target timespan and capped at `pow_limit`, then rounded to compact.
pub fn calculate_next_bits(
    period_start_time: u32,
    period_end_time: u32,
    prev_bits: u32,
    pow_limit_bits: u32,
) -> u32 {
    let actual_timespan = i64::from(period_end_time) - i64::from(period_start_time);
    let clamped = actual_timespan.clamp(MIN_TIMESPAN as i64, MAX_TIMESPAN as i64) as u64;
    let prev_target = target::from_compact(prev_bits);
    let pow_limit = target::from_compact(pow_limit_bits);

    // Multiply in 320 bits so synthetic or high-target tests cannot overflow U256.
    let mut prod = [0u64; 5];
    let mut carry = 0u128;
    for (i, limb) in prev_target.0.iter().enumerate() {
        let v = u128::from(*limb) * u128::from(clamped) + carry;
        prod[i] = v as u64;
        carry = v >> 64;
    }
    prod[4] = carry as u64;

    let mut q = [0u64; 5];
    let mut rem = 0u128;
    let denom = u128::from(TARGET_TIMESPAN);
    for i in (0..5).rev() {
        let cur = (rem << 64) | u128::from(prod[i]);
        q[i] = (cur / denom) as u64;
        rem = cur % denom;
    }
    let next_target = if q[4] != 0 {
        pow_limit
    } else {
        U256([q[0], q[1], q[2], q[3]]).min(pow_limit)
    };
    target::to_compact(next_target)
}

/// Whether `chain` retargets as mainnet does, with no blocks at the limit allowed
/// between: mainnet and signet. Testnet4 mines at the limit after 20 minutes, and
/// regtest never retargets.
fn retargets(chain: &str) -> bool {
    matches!(chain, "mainnet" | "main" | "bitcoin" | "signet")
}

/// Whether bits `next`, at `height`, may follow bits `prev` at the height below.
pub fn bits_follow(chain: &str, height: u32, prev: u32, next: u32) -> bool {
    if !retargets(chain) {
        return true;
    }
    if height % RETARGET != 0 {
        return next == prev;
    }
    // A retarget: no more than four times easier (Core clamps the timespan, then
    // rounds the target down to compact).
    target::from_compact(next) <= target::from_compact(prev).saturating_mul(U256::from(4u8))
}

/// The easiest target a block at `height` may have, `anchor` its target at `at`:
/// four times easier per retarget since.
pub fn easiest_after(anchor: U256, at: u32, height: u32) -> U256 {
    let periods = (height / RETARGET).saturating_sub(at / RETARGET);
    let shift = 2 * periods as usize;
    if shift >= 256 || (anchor.leading_zeros() as usize) < shift {
        return U256::MAX;
    }
    anchor << shift
}

/// Consecutive headers in `batch` link, and their bits follow the chain's rules.
fn check_links(batch: &BTreeMap<u32, Header>, chain: &str) -> Result<()> {
    for ((&h0, a), (&h1, b)) in batch.iter().zip(batch.iter().skip(1)) {
        if h1 != h0 + 1 {
            bail!("esplora: a batch of headers skips from {h0} to {h1}");
        }
        if b.prev_hash != a.hash() {
            bail!("esplora: block {h1} does not build on block {h0}");
        }
        if !bits_follow(chain, h1, a.bits, b.bits) {
            bail!(
                "esplora: block {h1}'s bits {:08x} cannot follow {:08x}",
                b.bits,
                a.bits
            );
        }
    }
    Ok(())
}

/// Whether `batch` joins what `cache` holds at its ends: the block below its lowest
/// and the one above its highest, where the cache has them.
fn joins(cache: &BTreeMap<u32, Header>, batch: &BTreeMap<u32, Header>, chain: &str) -> bool {
    let (Some((&lo, low)), Some((&hi, high))) = (batch.first_key_value(), batch.last_key_value())
    else {
        return true;
    };
    let below = lo
        .checked_sub(1)
        .and_then(|h| cache.get(&h))
        .is_none_or(|b| low.prev_hash == b.hash() && bits_follow(chain, lo, b.bits, low.bits));
    let above = cache.get(&(hi + 1)).is_none_or(|a| {
        a.prev_hash == high.hash() && bits_follow(chain, hi + 1, high.bits, a.bits)
    });
    below && above
}

/// The checks that make a served block the one its hash names: its header, its
/// transactions under its merkle root, and no transaction twice.
#[cfg(test)]
fn verified_txs(hash: &Key32, raw: &[u8], chain: &str) -> Result<Vec<BlockTx>> {
    verified_txs_with(hash, raw, |hdr| check_work(hdr, chain))
}

fn verified_txs_with(
    hash: &Key32,
    raw: &[u8],
    check: impl FnOnce(&Header) -> Result<()>,
) -> Result<Vec<BlockTx>> {
    let (header, txs) = btc::parse_block(raw).map_err(|e| anyhow!("{e:?}"))?;
    let shown = btc::display_hex(&hash.0);
    if header.hash() != hash.0 {
        bail!("esplora served another block for {shown}");
    }
    check(&header)?;
    let (coinbase, rest) = txs
        .split_first()
        .ok_or_else(|| anyhow!("block {shown} has no transactions"))?;
    let others: Vec<_> = rest.iter().map(|t| t.txid).collect();
    let root = btc::merkle_root_from_branch(&coinbase.txid, &btc::merkle_branch(&others));
    if root != header.merkle_root {
        bail!("block {shown}: its transactions do not match its merkle root");
    }
    let mut seen = HashSet::new();
    if !txs.iter().all(|t| seen.insert(t.txid)) {
        bail!("block {shown} lists a transaction twice (a mutated block)");
    }
    Ok(txs)
}

/// Esplora's merkle branch hashes, as served, in the order that reaches `root` from
/// `txid` at position 0: they are shown reversed, as txids are, and both orders are
/// tried, since only the right one can reach the root.
fn coinbase_proven(txid: &[u8; 32], merkle: &[serde_json::Value], root: &[u8; 32]) -> bool {
    let parse = |reverse: bool| -> Option<Vec<[u8; 32]>> {
        merkle
            .iter()
            .map(|h| {
                let mut b: [u8; 32] = hex::decode(h.as_str()?).ok()?.try_into().ok()?;
                if reverse {
                    b.reverse();
                }
                Some(b)
            })
            .collect()
    };
    [true, false].into_iter().any(|reverse| {
        parse(reverse).is_some_and(|branch| &btc::merkle_root_from_branch(txid, &branch) == root)
    })
}

impl BlockReader for EsploraReader {
    fn tip(&self) -> Result<u32> {
        let tip = self
            .text("/blocks/tip/height")?
            .parse()
            .context("esplora tip height")?;
        self.tip.store(tip, Ordering::Relaxed);
        Ok(tip)
    }

    fn block_hash(&self, height: u32) -> Result<Key32> {
        Ok(Key32(self.header(height)?.hash()))
    }

    fn block_txs(&self, hash: &Key32) -> Result<Vec<BlockTx>> {
        let shown = btc::display_hex(&hash.0);
        verified_txs_with(hash, &self.bytes(&format!("/block/{shown}/raw"))?, |hdr| {
            self.check_header_work(hdr)
        })
    }

    fn header_facts(&self, height: u32) -> Result<BlockFacts> {
        let from = height.saturating_sub(10);
        let mut times = Vec::new();
        for h in from..=height {
            times.push(self.header(h)?.time);
        }
        let header = self.header(height)?;
        Ok(BlockFacts {
            height,
            time: header.time,
            mediantime: median_time_past(&times, times.len() - 1),
            bits: header.bits,
        })
    }

    fn reward(&self, height: u32) -> Result<(u64, u64)> {
        let header = self.header(height)?;
        let shown = btc::display_hex(&header.hash());
        let txid = self.text(&format!("/block/{shown}/txid/0"))?;
        let bytes = hex::decode(self.text(&format!("/tx/{txid}/hex"))?)
            .with_context(|| format!("esplora tx {txid}"))?;
        let coinbase =
            btc::parse_coinbase(&bytes).map_err(|e| anyhow!("esplora tx {txid}: {e:?}"))?;
        let proof = self.json(&format!("/tx/{txid}/merkle-proof"))?;
        let merkle = proof["merkle"].as_array().cloned().unwrap_or_default();
        if proof["pos"].as_u64() != Some(0)
            || proof["block_height"].as_u64() != Some(u64::from(height))
            || !coinbase_proven(&coinbase.txid, &merkle, &header.merkle_root)
        {
            bail!("esplora: the coinbase it serves for block {height} is not that block's");
        }
        let claimed = coinbase
            .outputs
            .iter()
            .fold(0u64, |a, o| a.saturating_add(o.value));
        let subsidy = self.subsidy(height);
        Ok((subsidy, claimed.saturating_sub(subsidy)))
    }

    fn holds_to_history(&self) -> bool {
        true
    }

    fn trusted(&self) -> Option<String> {
        if !is_mainnet(&self.chain) {
            return Some(format!(
                "the chain is read from an Esplora API on {}, where a block costs nothing to \
                 make: signet's are signed (BIP325), which this auditor does not check, and \
                 testnet4's and regtest's may be mined at the proof-of-work limit. The blocks \
                 and payments here are the explorer's word; your own node ([sources.bitcoind]) \
                 is not",
                self.chain
            ));
        }
        let stepping_desc = "boundary retarget stepping (exact retarget math and 10-header PoW \
             batches per 2,016-block epoch, without full-chain header linkage across skipped \
             intra-epoch blocks; because the explorer chooses boundary timestamps, a forged \
             branch can drop difficulty fourfold per period and costs ~12 blocks of work at \
             the anchor's difficulty)";
        if !self.has_explicit_anchor.load(Ordering::Relaxed) {
            return Some(format!(
                "mainnet Esplora has no configured anchor_height/anchor_hash or persisted \
                 state_file anchor yet; relying on the built-in checkpoint (block \
                 {MAINNET_CHECKPOINT_HEIGHT}) and {stepping_desc}. Set [sources.esplora] \
                 anchor_height and anchor_hash (and [rules] state_file) to pin a closer \
                 block, or use [sources.bitcoind]"
            ));
        }
        let tip = self.tip.load(Ordering::Relaxed);
        if tip > 0 {
            let explicit = self.explicit_anchors.lock().unwrap();
            let has_close = explicit
                .iter()
                .any(|&a| tip.saturating_sub(a) <= MAX_ANCHOR_LINK_BLOCKS);
            if !explicit.is_empty() && !has_close {
                return Some(format!(
                    "mainnet Esplora's configured or persisted anchor is more than \
                     {MAX_ANCHOR_LINK_BLOCKS} blocks below the tip ({tip}); relying on \
                     {stepping_desc}. Set [sources.esplora] anchor_height and anchor_hash \
                     closer to the audit range, or use [sources.bitcoind]"
                ));
            }
        }
        None
    }

    fn anchor(&self, height: u32, hash: &Key32) -> Result<()> {
        self.verify_anchor_inner(height, hash)?;
        self.explicit_anchors.lock().unwrap().push(height);
        self.has_explicit_anchor.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn verified_anchors(&self) -> Vec<(u32, Key32)> {
        let max_saved = self.tip.load(Ordering::Relaxed).checked_sub(SAVED_DEPTH);
        self.anchors
            .lock()
            .unwrap()
            .iter()
            .filter(|&&(h, _, _, _)| {
                h > 0 && h % RETARGET == 0 && max_saved.is_some_and(|m| h <= m)
            })
            .max_by_key(|&&(h, _, _, _)| h)
            .map(|&(h, hash, _, _)| vec![(h, hash)])
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::serve;
    use hubledger::btc::TxOut;
    use serde_json::json;

    const EASY_BITS: u32 = 0x207f_ffff;

    /// A one-input, no-witness coinbase paying `value`.
    fn coinbase(value: u64) -> Vec<u8> {
        let (c1, c2) = btc::coinbase_parts(
            1,
            &[TxOut {
                value,
                script: vec![0x51],
            }],
        );
        btc::assemble_coinbase(&c1, &[0; 4], &[0; 4], &c2)
    }

    /// A transaction paying `value` to OP_TRUE, spending something.
    fn payment(value: u64) -> Vec<u8> {
        let mut tx = vec![2, 0, 0, 0, 1];
        tx.extend_from_slice(&[9; 36]);
        tx.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 1]);
        tx.extend_from_slice(&value.to_le_bytes());
        tx.extend_from_slice(&[1, 0x51, 0, 0, 0, 0]);
        tx
    }

    /// A header over `txs` on `prev`, mined at regtest's bits.
    fn mine(prev: [u8; 32], time: u32, txs: &[Vec<u8>]) -> Header {
        let ids: Vec<[u8; 32]> = txs.iter().map(|t| btc::txid(t)).collect();
        let mut h = Header {
            version: 0x2000_0000,
            prev_hash: prev,
            merkle_root: btc::merkle_root_from_branch(&ids[0], &btc::merkle_branch(&ids[1..])),
            time,
            bits: EASY_BITS,
            nonce: 0,
        };
        while !target::meets(&h.hash(), target::from_compact(EASY_BITS)) {
            h.nonce += 1;
        }
        h
    }

    fn raw(h: &Header, txs: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = h.to_bytes().to_vec();
        raw.push(txs.len() as u8);
        for t in txs {
            raw.extend_from_slice(t);
        }
        raw
    }

    fn json_of(h: &Header, height: u32) -> serde_json::Value {
        json!({
            "id": btc::display_hex(&h.hash()),
            "height": height,
            "version": h.version,
            "timestamp": h.time,
            "bits": h.bits,
            "nonce": h.nonce,
            "merkle_root": btc::display_hex(&h.merkle_root),
            "previousblockhash": (height > 0).then(|| btc::display_hex(&h.prev_hash)),
        })
    }

    /// A chain of `n` blocks, each a coinbase paying `50 BTC + i` and a payment.
    struct Chain {
        headers: Vec<Header>,
        txs: Vec<Vec<Vec<u8>>>,
    }

    fn chain(n: u32) -> Chain {
        let (mut headers, mut txs) = (Vec::new(), Vec::new());
        let mut prev = [0; 32];
        for i in 0..n {
            let t = vec![
                coinbase(50_0000_0000 + u64::from(i)),
                payment(1000 + u64::from(i)),
            ];
            let h = mine(prev, 1_700_000_000 + i * 600, &t);
            prev = h.hash();
            headers.push(h);
            txs.push(t);
        }
        Chain { headers, txs }
    }

    impl Chain {
        /// Esplora's routes for this chain.
        fn routes(&self) -> Vec<(String, Vec<u8>)> {
            let tip = self.headers.len() as u32 - 1;
            let mut r = vec![(
                "/blocks/tip/height".to_string(),
                format!("{tip}\n").into_bytes(),
            )];
            for (i, h) in self.headers.iter().enumerate() {
                let height = i as u32;
                let shown = btc::display_hex(&h.hash());
                let list: Vec<_> = (height.saturating_sub(BATCH - 1)..=height)
                    .rev()
                    .map(|k| json_of(&self.headers[k as usize], k))
                    .collect();
                r.push((
                    format!("/blocks/{height}"),
                    serde_json::to_vec(&list).unwrap(),
                ));
                r.push((format!("/block/{shown}/raw"), raw(h, &self.txs[i])));
                let cb = &self.txs[i][0];
                let txid = btc::display_hex(&btc::txid(cb));
                r.push((format!("/block/{shown}/txid/0"), txid.clone().into_bytes()));
                r.push((format!("/tx/{txid}/hex"), hex::encode(cb).into_bytes()));
                let others: Vec<[u8; 32]> = self.txs[i][1..].iter().map(|t| btc::txid(t)).collect();
                let merkle: Vec<String> = btc::merkle_branch(&others)
                    .iter()
                    .map(btc::display_hex)
                    .collect();
                r.push((
                    format!("/tx/{txid}/merkle-proof"),
                    serde_json::to_vec(
                        &json!({"block_height": height, "merkle": merkle, "pos": 0}),
                    )
                    .unwrap(),
                ));
            }
            r
        }
    }

    #[test]
    fn reads_what_a_node_would() {
        let c = chain(14);
        let base = serve(c.routes());
        let r = EsploraReader::new(&format!("{base}/"), "regtest");
        assert_eq!(r.tip().unwrap(), 13);
        let hash = r.block_hash(7).unwrap();
        assert_eq!(hash.0, c.headers[7].hash());
        let txs = r.block_txs(&hash).unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].outputs[0].value, 50_0000_0007);
        let f = r.header_facts(12).unwrap();
        // The median of the eleven times ending at 12: block 7's.
        assert_eq!(
            (f.height, f.time, f.mediantime, f.bits),
            (
                12,
                1_700_000_000 + 12 * 600,
                1_700_000_000 + 7 * 600,
                EASY_BITS
            )
        );
        // Near the start, fewer than eleven.
        assert_eq!(r.header_facts(2).unwrap().mediantime, 1_700_000_000 + 600);
        // Regtest halves every 150 blocks.
        assert_eq!(r.reward(7).unwrap(), (50_0000_0000, 7));
        // The last run's block holds; another at its height does not.
        r.anchor(9, &Key32(c.headers[9].hash())).unwrap();
        assert!(r.anchor(9, &Key32(c.headers[8].hash())).is_err());
        assert!(r.holds_to_history());
    }

    #[test]
    fn refuses_headers_that_do_not_link_or_hash() {
        let c = chain(12);
        // Block 11 built on something other than block 10.
        let mut stray = c.headers.clone();
        stray[11] = mine([7; 32], stray[11].time, &c.txs[11]);
        let other = Chain {
            headers: stray,
            txs: c.txs.clone(),
        };
        let r = EsploraReader::new(&serve(other.routes()), "regtest");
        r.tip().unwrap();
        let e = r.block_hash(11).unwrap_err().to_string();
        assert!(e.contains("does not build on block 10"), "{e}");

        // A header whose fields do not hash to the id served with it: block 7, in
        // the ten below the tip.
        let mut routes = c.routes();
        let mut list: serde_json::Value =
            serde_json::from_slice(&routes.iter().find(|r| r.0 == "/blocks/11").unwrap().1)
                .unwrap();
        list[4]["timestamp"] = json!(1);
        routes.retain(|r| r.0 != "/blocks/11");
        routes.push(("/blocks/11".into(), serde_json::to_vec(&list).unwrap()));
        let r = EsploraReader::new(&serve(routes), "regtest");
        r.tip().unwrap();
        let e = r.block_hash(2).unwrap_err().to_string();
        assert!(e.contains("does not hash to its id"), "{e}");

        // An anchor the explorer's chain does not hold stops every read.
        let r = EsploraReader::new(&serve(c.routes()), "regtest")
            .with_anchor(4, Key32(c.headers[5].hash()));
        r.tip().unwrap();
        let e = format!("{:#}", r.block_hash(8).unwrap_err());
        assert!(e.contains("configured anchor"), "{e}");
        let ok = EsploraReader::new(&serve(c.routes()), "regtest")
            .with_anchor(4, Key32(c.headers[4].hash()));
        ok.tip().unwrap();
        assert_eq!(ok.block_hash(8).unwrap().0, c.headers[8].hash());
    }

    #[test]
    fn refuses_a_block_that_is_not_the_one_named() {
        let t = vec![coinbase(1000)];
        let h = mine([0; 32], 1, &t);
        let hash = Key32(h.hash());
        assert!(verified_txs(&hash, &raw(&h, &t), "regtest").is_ok());

        // Another block altogether.
        let t2 = vec![coinbase(2000)];
        let other = raw(&mine([0; 32], 1, &t2), &t2);
        let e = verified_txs(&hash, &other, "regtest")
            .unwrap_err()
            .to_string();
        assert!(e.contains("another block"), "{e}");

        // The right header over different transactions.
        let e = verified_txs(&hash, &raw(&h, &t2), "regtest")
            .unwrap_err()
            .to_string();
        assert!(e.contains("merkle root"), "{e}");

        // Regtest's bits are no block on mainnet, however much work they show.
        let e = verified_txs(&hash, &raw(&h, &t), "mainnet")
            .unwrap_err()
            .to_string();
        assert!(e.contains("no target mainnet allows"), "{e}");
    }

    /// CVE-2012-2459: a block whose last transaction is listed twice has the same
    /// merkle root, and would count a payment twice.
    #[test]
    fn refuses_a_mutated_block() {
        let t = vec![coinbase(1000), payment(5), payment(6)];
        let h = mine([0; 32], 1, &t);
        let hash = Key32(h.hash());
        assert_eq!(
            verified_txs(&hash, &raw(&h, &t), "regtest").unwrap().len(),
            3
        );
        let mut mutated = t.clone();
        mutated.push(payment(6));
        let e = verified_txs(&hash, &raw(&h, &mutated), "regtest")
            .unwrap_err()
            .to_string();
        assert!(e.contains("twice"), "{e}");
    }

    #[test]
    fn refuses_a_header_without_its_proof_of_work() {
        let tx = coinbase(1000);
        let mut h = Header {
            version: 0x2000_0000,
            prev_hash: [0; 32],
            merkle_root: btc::merkle_root_from_branch(&btc::txid(&tx), &[]),
            time: 1_700_000_000,
            bits: 0x1d00_ffff,
            nonce: 0,
        };
        while target::meets(&h.hash(), target::from_compact(h.bits)) {
            h.nonce += 1;
        }
        let e = verified_txs(&Key32(h.hash()), &raw(&h, &[tx]), "mainnet")
            .unwrap_err()
            .to_string();
        assert!(e.contains("does not meet"), "{e}");
        // Bits past 256 bits read as the easiest target there is: refused, not met.
        h.bits = 0x2301_0000;
        assert!(check_work(&h, "regtest").is_err());
    }

    #[test]
    fn difficulty_follows_the_retarget_rules() {
        let (d, easier, harder) = (0x1703_4219u32, 0x1704_4219u32, 0x1702_4219u32);
        // Within a period, unchanged.
        assert!(bits_follow("mainnet", 2017, d, d));
        assert!(!bits_follow("mainnet", 2017, d, easier));
        assert!(!bits_follow("signet", 4033, d, harder));
        // At a retarget, at most four times easier.
        assert!(bits_follow("mainnet", 4032, d, harder));
        let four = target::to_compact(target::from_compact(d) * U256::from(4u8));
        assert!(bits_follow("mainnet", 4032, d, four));
        let five = target::to_compact(target::from_compact(d) * U256::from(5u8));
        assert!(!bits_follow("mainnet", 4032, d, five));
        // Testnet4 and regtest allow the limit, so only the limit binds them.
        assert!(bits_follow("testnet4", 2017, d, 0x1d00_ffff));
        assert!(bits_follow("regtest", 5, EASY_BITS, EASY_BITS));
        // From an anchor: four times per period, and never past 256 bits.
        let a = target::from_compact(d);
        assert_eq!(easiest_after(a, 4032, 6047), a);
        assert_eq!(easiest_after(a, 4032, 6048), a * U256::from(4u8));
        assert_eq!(easiest_after(a, 4031, 6048), a * U256::from(16u8));
        assert_eq!(easiest_after(a, 0, 2016 * 200), U256::MAX);
    }

    #[test]
    fn a_coinbase_proof_must_reach_the_root() {
        let t = vec![coinbase(1000), payment(5), payment(6)];
        let ids: Vec<[u8; 32]> = t.iter().map(|x| btc::txid(x)).collect();
        let h = mine([0; 32], 1, &t);
        let shown: Vec<serde_json::Value> = btc::merkle_branch(&ids[1..])
            .iter()
            .map(|b| json!(btc::display_hex(b)))
            .collect();
        assert!(coinbase_proven(&ids[0], &shown, &h.merkle_root));
        // Another transaction at position 0 does not reach it.
        assert!(!coinbase_proven(&ids[1], &shown, &h.merkle_root));
        assert!(!coinbase_proven(&ids[0], &shown[..1], &h.merkle_root));
    }

    #[test]
    fn subsidy_halves_on_each_chains_schedule() {
        let main = EsploraReader::new("http://x", "signet");
        assert_eq!(main.subsidy(0), 50_0000_0000);
        assert_eq!(main.subsidy(210_000), 25_0000_0000);
        assert_eq!(main.subsidy(210_000 * 64), 0);
        assert_eq!(
            EsploraReader::new("http://x", "regtest").subsidy(150),
            25_0000_0000
        );
    }

    /// Off mainnet an explorer's blocks cost nothing to make, signet's included (its
    /// signatures go unchecked), and the audit's report says the explorer is trusted.
    #[test]
    fn off_mainnet_the_explorer_is_trusted_and_the_report_says_so() {
        for chain in ["signet", "testnet4", "regtest"] {
            let note = EsploraReader::new("http://x", chain).trusted().unwrap();
            assert!(note.contains(chain) && note.contains("bitcoind"), "{note}");
            let src = crate::NodeSources::new(
                "http://hub".into(),
                EsploraReader::new("http://x", chain),
                None,
                0,
            );
            assert_eq!(crate::Sources::notes(&src), vec![note]);
        }
        let unanchored = EsploraReader::new("http://x", "mainnet").trusted().unwrap();
        assert!(unanchored.contains("anchor_height"), "{unanchored}");
        // Unverified with_anchor does not mark has_explicit_anchor until verified against the chain.
        let unverified = EsploraReader::new("http://x", "mainnet")
            .with_anchor(MAINNET_CHECKPOINT_HEIGHT, mainnet_checkpoint_hash())
            .trusted()
            .unwrap();
        assert!(unverified.contains("anchor_height"), "{unverified}");
        let c = chain(10);
        let verified_url = serve(c.routes());
        let verified_reader = EsploraReader::new(&verified_url, "mainnet")
            .with_anchor(4, Key32(c.headers[4].hash()))
            .with_test_pow_limit(0x207f_ffff);
        assert_eq!(
            verified_reader.block_hash(8).unwrap().0,
            c.headers[8].hash()
        );
        assert_eq!(verified_reader.trusted(), None);
    }

    #[test]
    fn links_across_multiple_batches_to_anchor_and_refuses_detached_fork() {
        // 30-block honest chain: anchor at 4, read block 28 (spans batches 4..13, 10..19, 20..29).
        let c = chain(30);
        let ok = EsploraReader::new(&serve(c.routes()), "regtest")
            .with_anchor(4, Key32(c.headers[4].hash()));
        ok.tip().unwrap();
        assert_eq!(ok.block_hash(28).unwrap().0, c.headers[28].hash());

        // Now forge a detached fork from height 20..=29 that is internally linked and
        // has valid PoW, while keeping blocks 0..=19 intact so the anchor at 4 still matches.
        let mut forked = c.headers.clone();
        let mut prev = [0xaa; 32];
        for (slot, txs) in forked[20..30].iter_mut().zip(&c.txs[20..30]) {
            let hdr = mine(prev, slot.time, txs);
            prev = hdr.hash();
            *slot = hdr;
        }
        let bad_chain = Chain {
            headers: forked,
            txs: c.txs.clone(),
        };
        let bad = EsploraReader::new(&serve(bad_chain.routes()), "regtest")
            .with_anchor(4, Key32(c.headers[4].hash()));
        bad.tip().unwrap();
        let err = format!("{:#}", bad.block_hash(28).unwrap_err());
        assert!(
            err.contains("does not link to anchor"),
            "expected detached-fork rejection, got: {err}"
        );
    }

    #[test]
    fn mainnet_without_anchor_refuses_easy_pow_detached_chain() {
        // A hostile Esplora claiming mainnet at height 11 with easy-PoW blocks
        // (or any chain missing the built-in mainnet checkpoint at block 900,000)
        // must be refused even when no anchor_height/anchor_hash is configured.
        let c = chain(12);
        let r = EsploraReader::new(&serve(c.routes()), "mainnet");
        let err = format!("{:#}", r.block_hash(11).unwrap_err());
        assert!(
            err.contains("built-in mainnet checkpoint"),
            "expected mainnet checkpoint rejection, got: {err}"
        );
    }

    /// Mine one header with `bits` on `prev`.
    fn mine_bits(prev: [u8; 32], time: u32, bits: u32, txs: &[Vec<u8>]) -> Header {
        let ids: Vec<[u8; 32]> = txs.iter().map(|t| btc::txid(t)).collect();
        let mut h = Header {
            version: 0x2000_0000,
            prev_hash: prev,
            merkle_root: btc::merkle_root_from_branch(&ids[0], &btc::merkle_branch(&ids[1..])),
            time,
            bits,
            nonce: 0,
        };
        let target = target::from_compact(bits);
        while !target::meets(&h.hash(), target) {
            h.nonce += 1;
        }
        h
    }

    #[test]
    fn mainnet_checkpoint_bridges_to_985000_and_rejects_detached_easy_pow() {
        // Build a sparse mainnet-shaped chain from checkpoint 900,000 through every
        // 2,016-block retarget boundary (901,152 ..= 983,808) and a contiguous run
        // 983,808..=985,000 (spanning >80,000 blocks above block 900,000).
        // Batch containing checkpoint 900,000 (verify_anchor_inner fetches /blocks/900009),
        // plus period 446's opening batch 899,136..=899,145.
        const TEST_BITS: u32 = 0x1f7f_ffff;
        const POW_LIMIT: u32 = 0x2007_ffff;
        let txs = vec![coinbase(3_1250_0000)];
        let mut blocks: BTreeMap<u32, Header> = BTreeMap::new();
        let t_of = |h: u32| 1_700_000_000 + (h - 899_136) * 600;
        let add_span = |blocks: &mut BTreeMap<u32, Header>,
                        start: u32,
                        end: u32,
                        prev_init: [u8; 32],
                        bits: u32| {
            let mut prev = prev_init;
            for h in start..=end {
                let hdr = mine_bits(prev, t_of(h), bits, &txs);
                prev = hdr.hash();
                blocks.insert(h, hdr);
            }
        };

        add_span(&mut blocks, 899_136, 899_145, [0x02; 32], TEST_BITS);
        add_span(&mut blocks, 899_991, 900_009, [0x01; 32], TEST_BITS);

        // Retarget boundary batches from 901,152 up to 983,808 with exact Bitcoin
        // retarget bits, then a continuous run from 983,808..=985,000.
        let mut p = 900_000 / RETARGET + 1;
        let end_p = 985_000 / RETARGET;
        let mut cur_bits = TEST_BITS;
        let mut period_start_time = blocks[&899_136].time;
        while p < end_p {
            let b = p * RETARGET;
            add_span(&mut blocks, b - 9, b - 1, [p as u8; 32], cur_bits);
            let prev_hdr = blocks[&(b - 1)];
            let next_bits =
                calculate_next_bits(period_start_time, prev_hdr.time, cur_bits, POW_LIMIT);
            let cur_hdr = mine_bits(prev_hdr.hash(), t_of(b), next_bits, &txs);
            blocks.insert(b, cur_hdr);
            cur_bits = next_bits;
            period_start_time = cur_hdr.time;
            p += 1;
        }
        let b_last = end_p * RETARGET; // 983,808
        add_span(&mut blocks, b_last - 9, b_last - 1, [0x42; 32], cur_bits);
        let prev_last = blocks[&(b_last - 1)];
        let last_bits = calculate_next_bits(period_start_time, prev_last.time, cur_bits, POW_LIMIT);
        let hdr_last = mine_bits(prev_last.hash(), t_of(b_last), last_bits, &txs);
        blocks.insert(b_last, hdr_last);
        add_span(&mut blocks, b_last + 1, 985_000, hdr_last.hash(), last_bits);
        let cp_hash = Key32(blocks[&900_000].hash());

        let routes_from = |map: &BTreeMap<u32, Header>, tip: u32| -> Vec<(String, Vec<u8>)> {
            let mut out = vec![("/blocks/tip/height".into(), format!("{tip}\n").into_bytes())];
            for &h in map.keys() {
                if (h >= 900_000 && h % RETARGET == 0)
                    || h == 899_145
                    || h == 900_009
                    || h >= b_last
                {
                    let lo = h.saturating_sub(BATCH - 1);
                    if (lo..=h).all(|k| map.contains_key(&k)) {
                        let list: Vec<_> = (lo..=h).rev().map(|k| json_of(&map[&k], k)).collect();
                        out.push((format!("/blocks/{h}"), serde_json::to_vec(&list).unwrap()));
                    }
                }
            }
            out
        };

        let ok_url = serve(routes_from(&blocks, 985_000));
        let reader = EsploraReader::new(&ok_url, "mainnet")
            .with_test_checkpoint(900_000, cp_hash)
            .with_test_pow_limit(POW_LIMIT);
        // Relies on built-in checkpoint (not explicit anchor yet).
        assert!(reader.trusted().unwrap().contains("built-in checkpoint"));
        assert_eq!(
            reader.block_hash(985_000).unwrap().0,
            blocks[&985_000].hash()
        );
        // Rolled retarget boundary 983,808 is recorded for persistence.
        assert_eq!(
            reader.verified_anchors(),
            vec![(b_last, Key32(blocks[&b_last].hash()))]
        );

        // Two trusted anchors > MAX_ANCHOR_LINK_BLOCKS apart do not reject each other,
        // and failed anchor verification must NOT mark `has_explicit_anchor` true.
        assert!(reader
            .anchor(984_500, &Key32(blocks[&984_499].hash()))
            .is_err());
        assert!(reader.trusted().is_some());
        reader
            .anchor(984_500, &Key32(blocks[&984_500].hash()))
            .unwrap();
        assert_eq!(reader.trusted(), None);

        // Stepping from an old configured anchor (>4,032 below tip) still reports the
        // boundary-stepping caveat in `trusted()`.
        let old_anchored = EsploraReader::new(&ok_url, "mainnet")
            .with_anchor(900_000, cp_hash)
            .with_test_pow_limit(POW_LIMIT);
        assert_eq!(
            old_anchored.block_hash(985_000).unwrap().0,
            blocks[&985_000].hash()
        );
        assert!(old_anchored
            .trusted()
            .unwrap()
            .contains("boundary retarget stepping"));

        // Detached / easy-PoW fork above 983,808 (violating retarget/prev_hash) is still rejected!
        let mut bad_blocks = blocks.clone();
        let easy_bits = 0x2007_ffffu32;
        let mut prev = [0x99; 32];
        for h in 984_991..=985_000 {
            let hdr = mine_bits(prev, t_of(h), easy_bits, &txs);
            prev = hdr.hash();
            bad_blocks.insert(h, hdr);
        }
        let bad_url = serve(routes_from(&bad_blocks, 985_000));
        let bad_reader = EsploraReader::new(&bad_url, "mainnet")
            .with_test_checkpoint(900_000, cp_hash)
            .with_test_pow_limit(easy_bits);
        let err = format!("{:#}", bad_reader.block_hash(985_000).unwrap_err());
        assert!(
            err.contains("easier than the chain allows")
                || err.contains("does not link")
                || err.contains("cannot follow"),
            "expected easy-PoW detached chain rejection, got: {err}"
        );
    }

    #[test]
    fn persisted_state_rolls_retarget_anchor_across_runs() {
        let state_file =
            std::env::temp_dir().join(format!("hb-esplora-roll-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&state_file);
        let state_path = state_file.to_str().unwrap().to_string();

        // Build a 2,040-block signet chain (retargets at block 2,016).
        // Start from block 2,000 -> 2,040 (anchor at 2,000, crosses retarget 2,016).
        const TEST_BITS: u32 = 0x1f7f_ffff;
        let txs = vec![coinbase(50_0000_0000)];
        let mut blocks: BTreeMap<u32, Header> = BTreeMap::new();
        let mut prev = [0x11; 32];
        for h in 1_990..=2_040 {
            let hdr = mine_bits(prev, 1_750_000_000 + h * 600, TEST_BITS, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }
        let mut routes = vec![("/blocks/tip/height".into(), b"2040\n".to_vec())];
        for h in 1_999..=2_040 {
            let list: Vec<_> = (h - 9..=h).rev().map(|k| json_of(&blocks[&k], k)).collect();
            routes.push((format!("/blocks/{h}"), serde_json::to_vec(&list).unwrap()));
            let shown = btc::display_hex(&blocks[&h].hash());
            routes.push((format!("/block/{shown}/raw"), raw(&blocks[&h], &txs)));
        }
        let esplora_url = serve(routes);

        let hub_key = hubledger::SigningKey::from_seed("esplora-roll-hub");
        let hub_npub = hub_key.pubkey();
        let hub_body = json!({
            "pubkey": hub_npub.hex(),
            "payout_script": hex::encode([0x51]),
            "coinbase_maturity": 100,
            "hub_share_days": 0,
        });
        let hub_env =
            serde_json::to_vec(&hubledger::canon::Envelope::sign(&hub_key, hub_body, 1)).unwrap();
        let hub_url = serve(vec![("/hub".into(), hub_env)]);

        // Run 1: configured anchor at 2,000, scans 2,010..=2,040, crosses retarget 2,016,
        // and saves state (scanned_to = 2,028 + rolled anchor = 2,016).
        let r1 = EsploraReader::new(&esplora_url, "signet")
            .with_anchor(2_000, Key32(blocks[&2_000].hash()))
            .with_test_pow_limit(0x2007_ffff);
        let src1 = crate::NodeSources::new(hub_url.clone(), r1, Some(vec![0x52]), 2_010)
            .with_state_file(Some(state_path.clone()));
        crate::Sources::fed_hub_shares(&src1, &hub_npub).unwrap();
        crate::Sources::save_state(&src1);

        let scan_json = crate::state::read_part(&state_path, "scan")
            .unwrap()
            .unwrap();
        let anchors: Vec<(u32, Key32)> =
            serde_json::from_value(scan_json["anchors"].clone()).unwrap();
        assert_eq!(anchors, vec![(2_016, Key32(blocks[&2_016].hash()))]);

        // Run 2: new EsploraReader WITHOUT configured anchor loads state_file;
        // load_state registers rolled anchor 2,016 and scanned_to 2,028 before block_hash_at.
        let r2 = EsploraReader::new(&esplora_url, "signet").with_test_pow_limit(0x2007_ffff);
        let src2 = crate::NodeSources::new(hub_url, r2, Some(vec![0x52]), 2_010)
            .with_state_file(Some(state_path.clone()));
        crate::Sources::fed_hub_shares(&src2, &hub_npub).unwrap();
        crate::Sources::chain_payments(&src2, &[0x52]).unwrap();

        let _ = std::fs::remove_file(&state_file);
    }

    #[test]
    fn second_audit_with_persisted_state_anchor_does_not_emit_unanchored_note() {
        let state_file =
            std::env::temp_dir().join(format!("hb-esplora-notes-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&state_file);
        let state_path = state_file.to_str().unwrap().to_string();

        const TEST_BITS: u32 = 0x1f7f_ffff;
        let txs = vec![coinbase(50_0000_0000)];
        let mut blocks: BTreeMap<u32, Header> = BTreeMap::new();
        let mut prev = [0x22; 32];
        for h in 1_990..=2_040 {
            let hdr = mine_bits(prev, 1_750_000_000 + h * 600, TEST_BITS, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }
        let mut routes = vec![("/blocks/tip/height".into(), b"2040\n".to_vec())];
        for h in 1_999..=2_040 {
            let list: Vec<_> = (h - 9..=h).rev().map(|k| json_of(&blocks[&k], k)).collect();
            routes.push((format!("/blocks/{h}"), serde_json::to_vec(&list).unwrap()));
            let shown = btc::display_hex(&blocks[&h].hash());
            routes.push((format!("/block/{shown}/raw"), raw(&blocks[&h], &txs)));
        }
        let esplora_url = serve(routes);

        let hub_key = hubledger::SigningKey::from_seed("esplora-notes-hub");
        let hub_npub = hub_key.pubkey();
        let miner_key = hubledger::SigningKey::from_seed("esplora-notes-miner");
        let miner_npub = miner_key.pubkey();
        let sign = |body: serde_json::Value| {
            serde_json::to_vec(&hubledger::canon::Envelope::sign(&hub_key, body, 1)).unwrap()
        };
        let hub_url = serve(vec![
            (
                "/hub".into(),
                sign(json!({
                    "pubkey": hub_npub.hex(),
                    "payout_script": hex::encode([0x51]),
                    "coinbase_maturity": 100,
                    "hub_share_days": 0,
                    "paths": ["federation"],
                })),
            ),
            ("/key/rotations".into(), sign(json!({ "rotations": [] }))),
            (
                "/network".into(),
                sign(json!({
                    "chain": "mainnet",
                    "ruleset_version": 2,
                    "max_payees": 16,
                    "max_uncles": 3,
                })),
            ),
            (
                format!(
                    "/receipts/{}?path=federation&since=0&limit=1000",
                    miner_npub.hex()
                ),
                sign(json!({ "receipts": [], "next": null })),
            ),
            (
                "/rescales?path=federation".into(),
                sign(json!({ "rescales": [] })),
            ),
            (
                "/federation/fallbacks".into(),
                sign(json!({ "fallbacks": [] })),
            ),
        ]);

        let cfg = crate::AuditConfig {
            hub_npub,
            miner_npub,
            miner_key: None,
            expected_script: None,
            donation_bps: None,
            accepted_shares: None,
            accepted_mode: crate::AcceptedMode::Exact,
            grace_blocks: 6,
            credit_tolerance_ppm: 100,
            path: hubledger::types::Path::Federation,
            chain: "mainnet".into(),
            known_terms: vec![],
            federation_id: None,
            limits: None,
            split: None,
            account: None,
            pool_days_file: None,
            account_since_ms: None,
            max_unpaid_sats: None,
            max_interval_days: None,
            max_settle_days: None,
            max_outage_secs_per_day: None,
            genesis_share_hash: None,
            clock: crate::Clock::default(),
            ehash_wallet_file: None,
            max_ehash_hold_days: None,
        };

        // Run 1: configured anchor at 2,000 rolls retarget boundary 2,016 into state_file.
        let r1 = EsploraReader::new(&esplora_url, "mainnet")
            .with_anchor(2_000, Key32(blocks[&2_000].hash()))
            .with_test_pow_limit(0x2007_ffff);
        let src1 = crate::NodeSources::new(hub_url.clone(), r1, Some(vec![0x52]), 2_010)
            .with_state_file(Some(state_path.clone()));
        let rep1 = crate::audit(&cfg, &src1).unwrap();
        assert!(
            !rep1.notes.iter().any(|n| n.contains("built-in checkpoint")),
            "run 1 should not emit built-in checkpoint note: {:?}",
            rep1.notes
        );
        crate::Sources::save_state(&src1);

        // Run 2: new reader WITHOUT configured anchor loads state_file anchor 2,016 BEFORE src.notes().
        let r2 = EsploraReader::new(&esplora_url, "mainnet").with_test_pow_limit(0x2007_ffff);
        let src2 = crate::NodeSources::new(hub_url, r2, Some(vec![0x52]), 2_010)
            .with_state_file(Some(state_path.clone()));
        let rep2 = crate::audit(&cfg, &src2).unwrap();
        assert!(
            !rep2
                .notes
                .iter()
                .any(|n| n.contains("no configured anchor") || n.contains("built-in checkpoint")),
            "run 2 emitted false unanchored note: {:?}",
            rep2.notes
        );

        // Also verify `NodeSources::notes()` reads tip even when `from_height == 0` so the
        // boundary-stepping caveat is accurate when the explicit anchor is > 4,032 below tip.
        let r3 = EsploraReader::new(&esplora_url, "mainnet").with_test_pow_limit(0x2007_ffff);
        r3.anchor(2_000, &Key32(blocks[&2_000].hash())).unwrap();
        let src3 = crate::NodeSources::new("http://unused".into(), r3, None, 0);
        // 2,040 - 2,000 <= 4,032 so no stepping note; check an anchor > 4,032 below tip.
        assert!(!crate::Sources::notes(&src3)
            .iter()
            .any(|n| n.contains("boundary retarget stepping")));
        let far_routes = vec![
            ("/blocks/tip/height".into(), b"10000\n".to_vec()),
            (
                "/blocks/2009".into(),
                serde_json::to_vec(
                    &(2_000..=2_009)
                        .rev()
                        .map(|k| json_of(&blocks[&k], k))
                        .collect::<Vec<_>>(),
                )
                .unwrap(),
            ),
        ];
        let far_url = serve(far_routes);
        let r4 = EsploraReader::new(&far_url, "mainnet").with_test_pow_limit(0x2007_ffff);
        r4.anchor(2_000, &Key32(blocks[&2_000].hash())).unwrap();
        let src4 = crate::NodeSources::new("http://unused".into(), r4, None, 0);
        assert!(
            crate::Sources::notes(&src4)
                .iter()
                .any(|n| n.contains("boundary retarget stepping")),
            "notes() with from_height == 0 must read tip for stepping caveat"
        );

        let _ = std::fs::remove_file(&state_file);
    }

    #[test]
    fn retarget_matches_bitcoin_core_vectors() {
        // Mainnet block 30240 -> 32256 (first retarget).
        assert_eq!(
            calculate_next_bits(1_261_130_161, 1_262_152_739, 0x1d00_ffff, 0x1d00_ffff),
            0x1d00_d86a
        );
        // Bitcoin Core `get_next_work_lower_limit_actual` (block 66528 -> 68544).
        assert_eq!(
            calculate_next_bits(1_279_008_237, 1_279_297_671, 0x1c05_a3f4, 0x1d00_ffff),
            0x1c01_68fd
        );
        // Bitcoin Core `get_next_work_upper_limit_actual` (block 44352 -> 46368).
        assert_eq!(
            calculate_next_bits(1_263_163_443, 1_269_211_443, 0x1c38_7f6f, 0x1d00_ffff),
            0x1d00_e1fd
        );
        // Capped at pow_limit when 4x ease would exceed pow_limit.
        assert_eq!(
            calculate_next_bits(1_000_000, 1_000_000 + 10_000_000, 0x1d00_8000, 0x1d00_ffff),
            0x1d00_ffff
        );
    }

    #[test]
    fn retarget_stepping_rejects_forged_4x_drop_short_batch_and_future_timestamp() {
        const START_BITS: u32 = 0x1f3f_ffff;
        const POW_LIMIT: u32 = 0x2007_ffff;
        let txs = vec![coinbase(3_1250_0000)];
        let mut blocks: BTreeMap<u32, Header> = BTreeMap::new();
        let t0 = 1_700_000_000u32;

        // Anchor at 899,136 (on a 2,016-block boundary).
        let mut prev = [0x01; 32];
        for h in 899_136..=899_145 {
            let hdr = mine_bits(prev, t0 + (h - 899_136) * 600, START_BITS, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }

        // Epoch 1 -> boundary 901,152: slow epoch (2x target timespan => 2x easier).
        let mut prev = [0x02; 32];
        for h in (901_152 - 9)..=901_151 {
            let time = t0 + 2 * TARGET_TIMESPAN as u32 - (901_151 - h) * 600;
            let hdr = mine_bits(prev, time, START_BITS, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }
        let bits_1 = calculate_next_bits(
            blocks[&899_136].time,
            blocks[&901_151].time,
            START_BITS,
            POW_LIMIT,
        );
        let t_901152 = blocks[&901_151].time + 600;
        let h_901152 = mine_bits(blocks[&901_151].hash(), t_901152, bits_1, &txs);
        blocks.insert(901_152, h_901152);

        // Epoch 2 -> boundary 903,168: fast epoch (1/2x target timespan => 2x harder).
        let mut prev = [0x03; 32];
        for h in (903_168 - 9)..=903_167 {
            let time = t_901152 + (TARGET_TIMESPAN as u32 / 2) - (903_167 - h) * 600;
            let hdr = mine_bits(prev, time, bits_1, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }
        let bits_2 = calculate_next_bits(
            blocks[&901_152].time,
            blocks[&903_167].time,
            bits_1,
            POW_LIMIT,
        );
        let t_903168 = blocks[&903_167].time + 600;
        let h_903168 = mine_bits(blocks[&903_167].hash(), t_903168, bits_2, &txs);
        blocks.insert(903_168, h_903168);

        // Continuous span 903,169..=904,000.
        let mut prev = h_903168.hash();
        for h in 903_169..=904_000 {
            let hdr = mine_bits(prev, t_903168 + (h - 903_168) * 600, bits_2, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }

        let build_routes = |map: &BTreeMap<u32, Header>| -> Vec<(String, Vec<u8>)> {
            let mut out = vec![("/blocks/tip/height".into(), b"904000\n".to_vec())];
            for &h in map.keys() {
                if h == 899_145 || h == 901_152 || h >= 903_168 {
                    let lo = h.saturating_sub(BATCH - 1);
                    if (lo..=h).all(|k| map.contains_key(&k)) {
                        let list: Vec<_> = (lo..=h).rev().map(|k| json_of(&map[&k], k)).collect();
                        out.push((format!("/blocks/{h}"), serde_json::to_vec(&list).unwrap()));
                    }
                }
            }
            out
        };

        let clock = Clock::starting_at(u64::from(blocks[&904_000].time) * 1000);
        let a_hash = Key32(blocks[&899_136].hash());

        // 1) Honest multi-epoch trace passes.
        let ok_reader = EsploraReader::new(&serve(build_routes(&blocks)), "mainnet")
            .with_anchor(899_136, a_hash)
            .with_clock(clock.clone())
            .with_test_pow_limit(POW_LIMIT);
        assert_eq!(
            ok_reader.block_hash(904_000).unwrap().0,
            blocks[&904_000].hash()
        );

        // 2) Forged 4x-drop at 901,152 (while timestamps only justify 2x) is rejected!
        let mut forged = blocks.clone();
        let drop4_bits = target::to_compact(target::from_compact(START_BITS) * U256::from(4u8));
        forged.insert(
            901_152,
            mine_bits(forged[&901_151].hash(), t_901152, drop4_bits, &txs),
        );
        let forged_reader = EsploraReader::new(&serve(build_routes(&forged)), "mainnet")
            .with_anchor(899_136, a_hash)
            .with_clock(clock.clone())
            .with_test_pow_limit(POW_LIMIT);
        let err = format!("{:#}", forged_reader.block_hash(904_000).unwrap_err());
        assert!(err.contains("expected exact retarget"), "{err}");

        // 3) Truncated 2-header batch at /blocks/901152 is rejected!
        let mut short_routes = build_routes(&blocks);
        short_routes.retain(|r| r.0 != "/blocks/901152");
        let two = vec![
            json_of(&blocks[&901_152], 901_152),
            json_of(&blocks[&901_151], 901_151),
        ];
        short_routes.push(("/blocks/901152".into(), serde_json::to_vec(&two).unwrap()));
        let short_reader = EsploraReader::new(&serve(short_routes), "mainnet")
            .with_anchor(899_136, a_hash)
            .with_clock(clock.clone())
            .with_test_pow_limit(POW_LIMIT);
        let err = format!("{:#}", short_reader.block_hash(904_000).unwrap_err());
        assert!(err.contains("does not hold block 901143"), "{err}");

        // 4) Future timestamp (> auditor clock + 7,200 s) in boundary batch is rejected!
        let mut future_blocks = blocks.clone();
        let future_time = blocks[&904_000].time + 86_400;
        let future_bits =
            calculate_next_bits(blocks[&899_136].time, future_time, START_BITS, POW_LIMIT);
        future_blocks.insert(
            901_151,
            mine_bits(
                future_blocks[&901_150].hash(),
                future_time,
                START_BITS,
                &txs,
            ),
        );
        future_blocks.insert(
            901_152,
            mine_bits(
                future_blocks[&901_151].hash(),
                future_time + 1,
                future_bits,
                &txs,
            ),
        );
        let future_reader = EsploraReader::new(&serve(build_routes(&future_blocks)), "mainnet")
            .with_anchor(899_136, a_hash)
            .with_clock(clock)
            .with_test_pow_limit(POW_LIMIT);
        let err = format!("{:#}", future_reader.block_hash(904_000).unwrap_err());
        assert!(err.contains("exceeds auditor clock"), "{err}");
    }

    #[test]
    fn rolled_anchor_persists_only_at_12_depth_and_prefers_lower_steppable_anchor() {
        const BITS: u32 = 0x1f7f_ffff;
        const POW_LIMIT: u32 = 0x2007_ffff;
        let txs = vec![coinbase(50_0000_0000)];
        let mut blocks: BTreeMap<u32, Header> = BTreeMap::new();
        let t0 = 1_700_000_000u32;

        let mut prev = [0x11; 32];
        for h in 2_007..=2_015 {
            let hdr = mine_bits(prev, t0 + h * 600, BITS, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }
        // Adjust block 2,016's bits to match exact retarget from 2,007 -> 2,015.
        let b2016 = calculate_next_bits(blocks[&2_007].time, blocks[&2_015].time, BITS, POW_LIMIT);
        let h2016 = mine_bits(blocks[&2_015].hash(), t0 + 2_016 * 600, b2016, &txs);
        blocks.insert(2_016, h2016);
        let mut prev = h2016.hash();
        for h in 2_017..=2_028 {
            let hdr = mine_bits(prev, t0 + h * 600, b2016, &txs);
            prev = hdr.hash();
            blocks.insert(h, hdr);
        }

        let routes_at_tip = |tip: u32| -> Vec<(String, Vec<u8>)> {
            let mut out = vec![("/blocks/tip/height".into(), format!("{tip}\n").into_bytes())];
            for h in 2_016..=tip {
                let list: Vec<_> = (h - 9..=h).rev().map(|k| json_of(&blocks[&k], k)).collect();
                out.push((format!("/blocks/{h}"), serde_json::to_vec(&list).unwrap()));
            }
            out
        };

        // At tip = 2,027, boundary 2,016 is only 11 deep -> NOT persisted.
        let r_shallow = EsploraReader::new(&serve(routes_at_tip(2_027)), "signet")
            .with_anchor(2_007, Key32(blocks[&2_007].hash()))
            .with_test_pow_limit(POW_LIMIT);
        r_shallow.block_hash(2_027).unwrap();
        assert!(r_shallow.verified_anchors().is_empty());

        // At tip = 2,028, boundary 2,016 is 12 deep -> persisted.
        let r_deep = EsploraReader::new(&serve(routes_at_tip(2_028)), "signet")
            .with_anchor(2_007, Key32(blocks[&2_007].hash()))
            .with_test_pow_limit(POW_LIMIT);
        r_deep.block_hash(2_028).unwrap();
        assert_eq!(
            r_deep.verified_anchors(),
            vec![(2_016, Key32(blocks[&2_016].hash()))]
        );

        // Anchor selection: with both a lower anchor (0, >4,032 below? Check 6,500) and an
        // upper anchor (12,000, >4,032 above), reading 6,500 prefers stepping from 0!
        let mut span: BTreeMap<u32, Header> = BTreeMap::new();
        let t_of = |h: u32| t0 + h * 600;
        let add = |span: &mut BTreeMap<u32, Header>,
                   start: u32,
                   end: u32,
                   prev_init: [u8; 32],
                   bits: u32| {
            let mut p = prev_init;
            for h in start..=end {
                let hdr = mine_bits(p, t_of(h), bits, &txs);
                p = hdr.hash();
                span.insert(h, hdr);
            }
        };
        add(&mut span, 0, 9, [0; 32], BITS);
        let mut cur_b = BITS;
        let mut p_time = span[&0].time;
        for b in [2_016u32, 4_032, 6_048] {
            add(&mut span, b - 9, b - 1, [b as u8; 32], cur_b);
            let next_b = calculate_next_bits(p_time, span[&(b - 1)].time, cur_b, POW_LIMIT);
            let hdr = mine_bits(span[&(b - 1)].hash(), t_of(b), next_b, &txs);
            span.insert(b, hdr);
            cur_b = next_b;
            p_time = hdr.time;
            if b == 6_048 {
                add(&mut span, 6_049, 6_509, hdr.hash(), cur_b);
            }
        }
        add(&mut span, 11_991, 12_009, [0x44; 32], cur_b);
        let mut span_routes = vec![("/blocks/tip/height".into(), b"12009\n".to_vec())];
        for &h in span.keys() {
            if [9, 2_016, 4_032, 6_048, 12_009].contains(&h) || (6_048..=6_509).contains(&h) {
                let lo = h.saturating_sub(BATCH - 1);
                if (lo..=h).all(|k| span.contains_key(&k)) {
                    let list: Vec<_> = (lo..=h).rev().map(|k| json_of(&span[&k], k)).collect();
                    span_routes.push((format!("/blocks/{h}"), serde_json::to_vec(&list).unwrap()));
                }
            }
        }
        let r_pick = EsploraReader::new(&serve(span_routes), "mainnet")
            .with_anchor(0, Key32(span[&0].hash()))
            .with_test_pow_limit(POW_LIMIT);
        r_pick.anchor(12_000, &Key32(span[&12_000].hash())).unwrap();
        assert_eq!(r_pick.block_hash(6_500).unwrap().0, span[&6_500].hash());
    }
}

//! A hub that answers whatever a test tells it to, signed by its key, over a chain
//! the test writes: the rules against a hub that lies, without a hub to make lie.

use crate::sources::{Payment, SourceError, Sources};
use crate::state::{Memory, TermsRead};
use crate::*;
use fed_sidecar::federation::{BlockRecord, HubPaid, ShareBlock};
use fed_sidecar::ipc::PaidShare;
use hubledger::fpps::{BlockFacts, MemChain, PoolTerms, Terms, DAY_MS, DAY_S};
use hubledger::scoring::{alpha_for_window, ScoreLedger};
use std::sync::Mutex;

/// A local target of difficulty 1: each share weighs 2^16.
const T1: u32 = 0x1d00_ffff;

/// Serves canned bodies by path over HTTP, as Esplora or a hub's API would, until
/// the test ends; anything else is a 404.
pub fn serve(routes: Vec<(String, Vec<u8>)>) -> String {
    serve_status(routes.into_iter().map(|(p, b)| (p, 200, b)).collect())
}

/// [`serve`], each route with its HTTP status.
pub fn serve_status(routes: Vec<(String, u16, Vec<u8>)>) -> String {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut line = String::new();
            let mut r = BufReader::new(s.try_clone().unwrap());
            if r.read_line(&mut line).is_err() {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let (status, body) = routes
                .iter()
                .find(|(p, _, _)| *p == path)
                .map_or((404, &[][..]), |(_, s, b)| (*s, &b[..]));
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(body);
        }
    });
    format!("http://{addr}")
}

pub struct MockHub {
    pub key: SigningKey,
    /// Path and query, exactly as the auditor asks, to the body the hub signs.
    pub routes: Mutex<BTreeMap<String, Value>>,
    pub signed_at_ms: u64,
    pub shares: Vec<ShareBlock>,
    pub blocks: Vec<BlockRecord>,
    pub payments: Vec<Payment>,
    pub chain: MemChain,
    /// The first height whose payments count (`Sources::payments_from_height`).
    pub payments_from: u32,
}

impl MockHub {
    pub fn set(&self, path: &str, body: Value) {
        self.routes.lock().unwrap().insert(path.to_string(), body);
    }

    pub fn body(&self, path: &str) -> Value {
        self.routes.lock().unwrap()[path].clone()
    }
}

impl Sources for MockHub {
    fn hub_get(&self, path: &str, _auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
        match self.routes.lock().unwrap().get(path) {
            Some(b) => Ok(Envelope::sign(&self.key, b.clone(), self.signed_at_ms)),
            None => Err(SourceError::NotFound(path.into())),
        }
    }
    fn fed_hub_shares(&self, _hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        Ok(self.shares.clone())
    }
    fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
        Ok(self.blocks.clone())
    }
    /// The chain's tip, or with none written, far past every block's maturity.
    fn chain_tip(&self) -> Result<u32, SourceError> {
        Ok(match self.chain.blocks.len() {
            0 => 1_000,
            n => n as u32 - 1,
        })
    }
    fn chain_payments(&self, _script: &[u8]) -> Result<Vec<Payment>, SourceError> {
        Ok(self.payments.clone())
    }
    fn publish_evidence(&self, _ev: &Event) -> Result<(), SourceError> {
        Ok(())
    }
    fn chain_header(&self, height: u32) -> Result<BlockFacts, SourceError> {
        self.chain
            .blocks
            .get(height as usize)
            .map(|b| b.facts)
            .ok_or_else(|| SourceError::NotFound(format!("no block at {height}")))
    }
    fn chain_reward(&self, height: u32) -> Result<(u64, u64), SourceError> {
        let b = &self.chain.blocks[height as usize];
        Ok((b.subsidy, b.totalfee))
    }
    fn payments_from_height(&self) -> u32 {
        self.payments_from
    }
}

/// One miner's history at a hub: receipts, a snapshot that a hub-share commits and
/// a block pays, and the payment.
pub struct World {
    pub hub: MockHub,
    pub cfg: AuditConfig,
    pub receipts: Vec<Receipt>,
    pub header: SnapshotHeader,
    pub leaves: Vec<LedgerLeaf>,
}

pub const FEE_BPS: u16 = 100;
pub const DONATION_BPS: u16 = 100;
pub const BLOCK_SATS: u64 = 1_000_000_000;

pub fn npub(i: u8) -> Key32 {
    SigningKey::from_seed(&format!("miner {i}")).pubkey()
}

pub fn script(i: u8) -> Vec<u8> {
    [&[0x00, 0x14][..], &[i; 20]].concat()
}

/// A snapshot of `leaves` on `path`, version 2, as the hub keyed `key` signs it.
pub fn snapshot(
    key: &SigningKey,
    path: Path,
    seq: u32,
    ledger: &ScoreLedger,
    leaves: &mut [LedgerLeaf],
) -> SnapshotHeader {
    let (_, root) = merkle::build(leaves);
    SnapshotHeader {
        hub_npub: key.pubkey(),
        path,
        snapshot_seq: seq,
        scale_gen: ledger.scale_gen,
        d_at_snapshot: ledger.d_fp,
        total_stored: ledger.total_stored,
        leaf_count: leaves.len() as u32,
        tree_root: Key32(root),
        donation_bps_committed: DONATION_BPS,
        taken_at_ms: 1_000 + u64::from(seq),
        version: hubledger::SNAPSHOT_V2,
    }
}

/// Serve snapshot `header` of `leaves` at `/ledger` and `/proof` for each leaf.
pub fn serve_snapshot(hub: &MockHub, header: &SnapshotHeader, leaves: &[LedgerLeaf]) {
    let (seq, pq) = (
        header.snapshot_seq,
        format!("path={}", header.path.as_str()),
    );
    let header_hex = hex::encode(header.to_bytes());
    hub.set(
        &format!("/ledger/{seq}?{pq}"),
        json!({ "header_hex": header_hex }),
    );
    let hashes: Vec<_> = leaves.iter().map(|l| l.hash()).collect();
    for (i, l) in leaves.iter().enumerate() {
        hub.set(
            &format!("/proof/{seq}/{}?{pq}", l.miner_npub.hex()),
            json!({
                "leaf_hex": hex::encode(l.to_bytes()),
                "path": merkle::proof(&hashes, i),
                "header_hex": header_hex,
            }),
        );
    }
}

pub fn receipts_body(rs: &[Receipt]) -> Value {
    json!({
        "receipts": rs.iter().enumerate().map(|(i, r)| json!({
            "seq": i + 1,
            "hex": hex::encode(r.to_bytes()),
        })).collect::<Vec<_>>(),
        "next": null,
    })
}

pub fn hub_info(key: &SigningKey) -> Value {
    json!({
        "pubkey": key.pubkey().hex(),
        "fee_bps": FEE_BPS,
        "donation_bps": DONATION_BPS,
        "coinbase_maturity": 100,
        "distribution": { "interval_days": 1, "min_sats": 50_000, "dust_sats": 1_000 },
        "receipts_retention_days": 30,
        "paths": ["federation"],
    })
}

/// Miner 1 mines 20 shares beside miner 2's 20; snapshot 1 is taken after them, a
/// hub-share commits it and a block pays the hub `BLOCK_SATS` by it; the hub pays
/// miner 1 its due in full.
pub fn world() -> World {
    let key = SigningKey::from_seed("lying hub");
    let hub_npub = key.pubkey();
    let mut ledger = ScoreLedger::new(alpha_for_window(1_000), 32);
    let (m1, m2) = (npub(1), npub(2));
    let mut receipts = Vec::new();
    for i in 0..40u32 {
        let miner = if i % 2 == 0 { m1 } else { m2 };
        let o = ledger.credit(miner, share_weight(T1));
        if miner == m1 {
            let mut r = Receipt {
                hub_npub,
                path: Path::Federation,
                miner_npub: m1,
                share_hash: Key32([i as u8; 32]),
                local_target: T1,
                snapshot_seq: 0,
                scale_gen: o.scale_gen,
                d_fp_after: o.d_fp_after,
                stored_score_after: o.stored_after,
                total_stored_after: o.total_after,
                unix_ms: 1_000 + u64::from(i),
                sig: [0; 64],
            };
            r.sign(&key);
            receipts.push(r);
        }
    }
    let mut leaves: Vec<LedgerLeaf> = [(m1, 1u8), (m2, 2)]
        .iter()
        .map(|&(m, i)| LedgerLeaf {
            miner_npub: m,
            payout_script: script(i),
            stored_score: ledger.stored(&m),
            donation_bps: Some(DONATION_BPS),
        })
        .collect();
    let header = snapshot(&key, Path::Federation, 1, &ledger, &mut leaves);
    let share = Key32([0xab; 32]);
    let hub_shares = vec![ShareBlock {
        index: 0,
        share_hash: share,
        prev_share: Key32::default(),
        hub_npub,
        payout_script: vec![],
        snapshot_seq: 1,
        hub_ledger_root: Key32(header.hub_ledger_root()),
        donation_bps: 0,
        weight: 0,
        height: 10,
        is_block: true,
        received_ms: 0,
    }];
    let due = miner_due(
        BLOCK_SATS,
        ledger.stored(&m1),
        ledger.total_stored,
        DONATION_BPS,
        0,
        FEE_BPS,
    )
    .net;
    let hub = MockHub {
        key: key.clone(),
        routes: Mutex::new(BTreeMap::new()),
        signed_at_ms: hubledger::util::now_ms(),
        shares: hub_shares,
        blocks: vec![BlockRecord {
            block_hash: share,
            height: 10,
            found_by: hub_npub,
            total_sats: BLOCK_SATS,
            donation_sats: 0,
            outputs: vec![],
            hubs: vec![HubPaid {
                hub_npub,
                script: vec![],
                sats: BLOCK_SATS,
                shares: vec![PaidShare {
                    share_hash: share,
                    snapshot_seq: 1,
                    sats: BLOCK_SATS,
                    paid_on_chain: vec![],
                }],
            }],
            matured: true,
        }],
        payments: vec![Payment {
            txid: Key32([9; 32]),
            vout: 0,
            sats: due,
            height: 120,
        }],
        chain: MemChain::default(),
        payments_from: 0,
    };
    hub.set("/key/rotations", json!({ "rotations": [] }));
    hub.set("/hub", hub_info(&key));
    hub.set(
        &format!("/receipts/{}?path=federation&since=0&limit=1000", m1.hex()),
        receipts_body(&receipts),
    );
    hub.set("/rescales?path=federation", json!({ "rescales": [] }));
    serve_snapshot(&hub, &header, &leaves);
    let cfg = AuditConfig {
        miner_npub: m1,
        miner_key: None,
        hub_npub,
        expected_script: Some(script(1)),
        donation_bps: None,
        accepted_shares: None,
        grace_blocks: 0,
        credit_tolerance_ppm: 0,
        chain: "regtest".into(),
        path: Path::Federation,
        known_terms: vec![],
        federation_id: None,
        split: None,
        max_unpaid_sats: None,
        max_interval_days: None,
        max_settle_days: None,
        max_outage_secs_per_day: None,
        genesis_share_hash: None,
        clock: Default::default(),
    };
    World {
        hub,
        cfg,
        receipts,
        header,
        leaves,
    }
}

fn failed(r: &Report, rule: u8, text: &str) -> bool {
    r.failures
        .iter()
        .any(|f| f.rule == rule && f.detail.contains(text))
}

#[test]
fn an_honest_world_passes() {
    let w = world();
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    for rule in 1..=5u8 {
        assert_eq!(r.rules[&rule], Status::Pass, "rule {rule}");
    }
    assert_eq!(r.blocks_checked, 1);
    assert!(r.notes.iter().any(|n| n.contains("first run")));
    assert!(r.memory.first_seen.is_some());
}

/// What `/hub` says may not take rule 5 out of reach: a payout minimum past any
/// due, a maturity no block reaches.
#[test]
fn the_hubs_own_numbers_do_not_excuse_it_from_rule_5() {
    let mut w = world();
    w.hub.payments[0].sats /= 2;
    let mut info = hub_info(&w.hub.key);
    info["distribution"]["min_sats"] = json!(1_000_000_000_000_000u64);
    info["coinbase_maturity"] = json!(1_000_000_000u64);
    w.hub.set("/hub", info);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.blocks_checked, 1, "the block was judged");
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
    // The miner may allow less still.
    w.cfg.max_unpaid_sats = Some(0);
    w.hub.payments[0].sats = w.hub.payments[0].sats * 2 - 1;
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
}

/// A fee raised after the auditor first saw the hub re-prices history: rule 5 fails
/// on it, and still computes with the fee first seen.
#[test]
fn a_fee_changed_since_the_first_run_fails_rule_5() {
    let w = world();
    let first = audit(&w.cfg, &w.hub).unwrap();
    let mut info = hub_info(&w.hub.key);
    info["fee_bps"] = json!(10_000);
    w.hub.set("/hub", info);
    let unaware = audit(&w.cfg, &w.hub).unwrap();
    assert!(unaware.ok(), "a first run takes the fee as served");
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(failed(&r, 5, "it was 100 bps"), "{:?}", r.failures);
    assert_eq!(r.expected_sats, first.expected_sats);
    // Another hub's memory says nothing of this one.
    let other = Memory {
        hub: Some(Key32([1; 32])),
        ..first.memory.clone()
    };
    assert!(audit_with(&w.cfg, &w.hub, &other).unwrap().ok());
}

/// A snapshot one scale generation ahead, with no rescale published to get there,
/// can carry a leaf of 1 that no receipt lifts to: rule 1 fails.
#[test]
fn a_snapshot_at_an_unpublished_generation_fails_rule_1() {
    let w = world();
    let mut leaves = w.leaves.clone();
    for l in leaves.iter_mut() {
        l.stored_score = 1;
    }
    let mut ledger = ScoreLedger::new(alpha_for_window(1_000), 32);
    ledger.scale_gen = 1;
    ledger.total_stored = 2;
    let header = snapshot(&w.hub.key, Path::Federation, 1, &ledger, &mut leaves);
    let mut hub = w.hub;
    hub.shares[0].hub_ledger_root = Key32(header.hub_ledger_root());
    serve_snapshot(&hub, &header, &leaves);
    let r = audit(&w.cfg, &hub).unwrap();
    assert!(failed(&r, 1, "published put it at 0"), "{:?}", r.failures);
    assert!(
        failed(&r, 1, "no published rescale lifts"),
        "{:?}",
        r.failures
    );
}

/// The receipts the hub's retention deleted leave the first one served more than
/// one credit above nothing: no failure. Less than one is still one.
#[test]
fn the_first_receipt_served_may_follow_deleted_ones() {
    let w = world();
    let path = format!(
        "/receipts/{}?path=federation&since=0&limit=1000",
        w.cfg.miner_npub.hex()
    );
    w.hub.set(&path, receipts_body(&w.receipts[5..]));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.rules[&2], Status::Pass, "{:?}", r.failures);
    // The first one served under-credited.
    let mut first = w.receipts[0].clone();
    first.stored_score_after = 1;
    first.sign(&w.hub.key);
    w.hub.set(&path, receipts_body(&[first]));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 2, "under-credited"), "{:?}", r.failures);
}

/// Two npubs, one leaf: the hub proves miner 2's leaf as miner 1's.
#[test]
fn another_miners_leaf_fails_rule_4() {
    let w = world();
    let seq = w.header.snapshot_seq;
    let theirs = w
        .hub
        .body(&format!("/proof/{seq}/{}?path=federation", npub(2).hex()));
    w.hub.set(
        &format!("/proof/{seq}/{}?path=federation", w.cfg.miner_npub.hex()),
        theirs,
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 4, "serves the leaf of"), "{:?}", r.failures);
    assert!(failed(&r, 5, "another miner's leaf"), "{:?}", r.failures);
}

/// A list whose pages do not move on, and an answer signed by another key, stop the
/// audit as the hub's doing.
#[test]
fn a_hub_that_will_not_answer_is_named() {
    let w = world();
    let path = format!(
        "/receipts/{}?path=federation&since=0&limit=1000",
        w.cfg.miner_npub.hex()
    );
    let mut body = receipts_body(&w.receipts);
    body["next"] = json!(0);
    w.hub.set(&path, body);
    let e = audit(&w.cfg, &w.hub).unwrap_err();
    assert!(hub_fault(&e), "{e:#}");
    assert!(format!("{e:#}").contains("names 0 as the next"), "{e:#}");

    let w = world();
    let imposter = MockHub {
        key: SigningKey::from_seed("someone else"),
        routes: Mutex::new(w.hub.routes.lock().unwrap().clone()),
        signed_at_ms: 1,
        shares: vec![],
        blocks: vec![],
        payments: vec![],
        chain: MemChain::default(),
        payments_from: 0,
    };
    let e = audit(&w.cfg, &imposter).unwrap_err();
    assert!(hub_fault(&e), "{e:#}");
    // The auditor's own trouble is not the hub's.
    assert!(!hub_fault(&anyhow!(SourceError::Other("no route".into()))));
}

/// After a key rotation the upstream receipts under the old key still count, as on
/// the path they were issued on.
#[test]
fn receipts_under_a_rotated_key_are_read() {
    let w = world();
    let (old, new) = (
        w.hub.key.clone(),
        SigningKey::from_seed("lying hub, rotated"),
    );
    let rotation = keyrot::rotation_event(&old, &new.pubkey(), [5, 5], "regtest", 1);
    let confirmation = keyrot::confirmation_event(&new, &rotation, 2);
    let keys =
        HubKeys::from_pairs_on(&old.pubkey(), &[(rotation, confirmation)], "regtest").unwrap();
    let mut rs = w.receipts.clone();
    for (i, r) in rs.iter_mut().enumerate() {
        r.path = Path::Upstream;
        r.snapshot_seq = i as u32;
        r.hub_npub = keys.key_at(Path::Upstream, r.snapshot_seq);
        r.sign(if r.hub_npub == old.pubkey() {
            &old
        } else {
            &new
        });
    }
    let hub = MockHub {
        key: new.clone(),
        ..w.hub
    };
    hub.set(
        &format!(
            "/receipts/{}?path=upstream&since=0&limit=1000",
            w.cfg.miner_npub.hex()
        ),
        receipts_body(&rs),
    );
    let cfg = AuditConfig {
        hub_npub: new.pubkey(),
        ..w.cfg.clone()
    };
    let read = fetch_receipts(&cfg, &keys, &hub, Path::Upstream)
        .unwrap()
        .unwrap();
    assert_eq!(read.receipts.len(), rs.len());
    assert!(read.refused.is_empty(), "{:?}", read.refused);
    assert!(rs.iter().any(|r| r.hub_npub == old.pubkey()));
    // A hub with no such path answers 404: nothing, not an error.
    hub.routes
        .lock()
        .unwrap()
        .retain(|p, _| !p.contains("path=upstream"));
    let none = fetch_receipts(&cfg, &keys, &hub, Path::Upstream).unwrap();
    assert!(none.is_none());
}

/// A rotation made for another chain moves no key here.
#[test]
fn a_rotation_for_another_chain_is_refused() {
    let w = world();
    let new = SigningKey::from_seed("lying hub, rotated");
    let rotation = keyrot::rotation_event(&w.hub.key, &new.pubkey(), [5, 5], "signet", 1);
    let confirmation = keyrot::confirmation_event(&new, &rotation, 2);
    w.hub.set(
        "/key/rotations",
        json!({ "rotations": [{ "rotation": rotation, "confirmation": confirmation }] }),
    );
    let e = audit(&w.cfg, &w.hub).unwrap_err();
    assert!(format!("{e:#}").contains("for chain \"signet\""), "{e:#}");
}

// ---- upstream: rules 8 and 9 ----

/// Day `D`'s upstream world: terms version 1 in force from its start, miner 1's
/// receipts that day, a chain that makes the day final, the hub's closing snapshot
/// with miner 1's leaf at `leaf_bps` and its figure for the day at that rate.
fn upstream_world(leaf_bps: u16) -> (World, hubledger::fpps::TermsVersion) {
    let mut w = world();
    let key = w.hub.key.clone();
    let m1 = w.cfg.miner_npub;
    const D: u64 = 20_000;
    let start = D * DAY_S;
    let terms = Terms {
        seq: 1,
        prev: None,
        effective_from: start,
        pools: vec![PoolTerms {
            name: "pool".into(),
            mining_url: "pool:3333".into(),
            jds_url: "pool:3334".into(),
            authority_pubkey: "9auq".into(),
            user_identity: "hub".into(),
            scheme: "fpps".into(),
            pool_fee_bps: 200,
            protocol: None,
        }],
        arrangements: vec![1],
        hub_fee_bps: FEE_BPS,
        donation_bps: DONATION_BPS,
        settle_days: 0,
        fpps_method: hubledger::fpps::METHOD.into(),
        payout_address: "bcrt1q".into(),
        split: None,
    };
    let ev = terms.to_event(&key, start, "regtest");
    let version = hubledger::fpps::TermsVersion {
        event: ev.clone(),
        terms: terms.clone(),
    };
    // Six blocks a day, from the day before to two days after.
    let times: Vec<(u32, u32, u64, u64)> = (0..24u64)
        .map(|i| ((start - DAY_S + i * 14_400) as u32, T1, 312_500_000, 10_000))
        .collect();
    w.hub.chain = MemChain::from_times(&times);
    let mut ledger = ScoreLedger::new(alpha_for_window(1_000), 32);
    let mut receipts = Vec::new();
    for i in 0..10u64 {
        let o = ledger.credit(m1, share_weight(T1));
        let mut r = Receipt {
            hub_npub: key.pubkey(),
            path: Path::Upstream,
            miner_npub: m1,
            share_hash: Key32([i as u8 + 100; 32]),
            local_target: T1,
            snapshot_seq: 0,
            scale_gen: o.scale_gen,
            d_fp_after: o.d_fp_after,
            stored_score_after: o.stored_after,
            total_stored_after: o.total_after,
            unix_ms: D * DAY_MS + 1_000 + i,
            sig: [0; 64],
        };
        r.sign(&key);
        receipts.push(r);
    }
    let mut leaves = vec![LedgerLeaf {
        miner_npub: m1,
        payout_script: script(1),
        stored_score: ledger.stored(&m1),
        donation_bps: Some(leaf_bps),
    }];
    let mut header = snapshot(&key, Path::Upstream, 1, &ledger, &mut leaves);
    header.taken_at_ms = D * DAY_MS + 60_000;
    serve_snapshot(&w.hub, &header, &leaves);
    let mut chain = w.hub.chain.clone();
    let rate = hubledger::fpps::rate_for(&mut chain, D, D, &mut BTreeMap::new())
        .unwrap()
        .unwrap();
    let work = 10 * u128::from(share_weight(T1));
    let net = hubledger::fpps::day_obligation(work, &rate, &terms, leaf_bps).net;
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    w.hub.set(
        &format!("/upstream/days/{}?from=0&hub={}", m1.hex(), key.pubkey().hex()),
        json!({
            "settled_through": D,
            "days": [{ "day": D, "credited_sats": net, "obligations": [{ "terms_seq": 1, "net_sats": net }] }],
        }),
    );
    w.hub.set(
        &format!("/receipts/{}?path=upstream&since=0&limit=1000", m1.hex()),
        receipts_body(&receipts),
    );
    w.hub
        .set("/rescales?path=upstream", json!({ "rescales": [] }));
    w.hub.set(
        "/snapshots?path=upstream&after=0&limit=1000",
        json!({
            "snapshots": [{
                "snapshot_seq": 1,
                "taken_at_ms": header.taken_at_ms,
                "referenced_by": null,
                "event": hubledger::nostr::Event::new_signed(
                    &key,
                    kinds::SNAPSHOT_HEADER,
                    vec![tag("d", "upstream:1"), tag("root", hex::encode(header.hub_ledger_root()))],
                    hex::encode(header.to_bytes()),
                    1,
                ),
            }],
            "next": null,
        }),
    );
    w.receipts = receipts;
    w.header = header;
    w.leaves = leaves;
    w.cfg.path = Path::Upstream;
    w.cfg.expected_script = None;
    (w, version)
}

#[test]
fn an_honest_upstream_day_passes_rules_8_and_9() {
    let (w, _) = upstream_world(DONATION_BPS);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.rules[&9], Status::Pass);
    assert_eq!(r.rules[&8], Status::Pass);
    assert_eq!(r.upstream_days_checked, 1);
}

/// A closing leaf at 10,000 bps zeroes the day's due, and the hub's figure with it:
/// the due is the miner's rate's whatever the leaf says.
#[test]
fn a_closing_leaf_at_another_rate_does_not_zero_the_due() {
    let (mut w, _) = upstream_world(10_000);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 9, "the hub owes 0 sats net"), "{:?}", r.failures);
    assert!(failed(&r, 5, "donation rate of 10000"), "{:?}", r.failures);
    // The federation audit, which counts the upstream dues in rule 5, says so too.
    w.cfg.path = Path::Federation;
    w.cfg.expected_script = Some(script(1));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 5, "which closes"), "{:?}", r.failures);
}

/// A version published after the auditor's last read, dated before it, fails rule 8;
/// one dated after it does not.
#[test]
fn a_backdated_terms_version_fails_rule_8() {
    let (w, v1) = upstream_world(DONATION_BPS);
    let first = audit(&w.cfg, &w.hub).unwrap();
    let read = first.memory.terms_read.clone().unwrap();
    assert_eq!(read, TermsRead::of(w.hub.signed_at_ms, &[v1.event.clone()]));
    // Version 2, a 100% pool fee, made after that read and dated a day before it.
    let at = |created_s: u64| {
        let mut t = v1.terms.clone();
        t.seq = 2;
        t.prev = Some(v1.event.id.clone());
        t.effective_from = created_s + hubledger::fpps::TERMS_DELAY_S;
        t.pools[0].pool_fee_bps = 10_000;
        t.to_event(&w.hub.key, created_s, "regtest")
    };
    let memory = Memory {
        terms_read: Some(TermsRead {
            signed_at_ms: (v1.terms.effective_from + 2 * DAY_S) * 1000,
            ids: read.ids.clone(),
        }),
        ..first.memory.clone()
    };
    let signed_s = memory.terms_read.as_ref().unwrap().signed_at_ms / 1000;
    for (created, backdated) in [(signed_s - DAY_S, true), (signed_s + 60, false)] {
        let v2 = at(created);
        w.hub.set(
            "/upstream/terms",
            json!({ "terms": [{ "seq": 1, "event": v1.event }, { "seq": 2, "event": v2 }] }),
        );
        let r = audit_with(&w.cfg, &w.hub, &memory).unwrap();
        assert_eq!(failed(&r, 8, "backdated"), backdated, "{:?}", r.failures);
    }
    // A history rewritten since the last read.
    let mut rewritten = memory.clone();
    rewritten.terms_read.as_mut().unwrap().ids = vec!["another".into()];
    let r = audit_with(&w.cfg, &w.hub, &rewritten).unwrap();
    assert!(
        failed(&r, 8, "differs from the 1 versions"),
        "{:?}",
        r.failures
    );
}

/// Days whose receipts the hub's retention deleted are credited and not judged: no
/// rule 8 failure for a credit no receipt is left to show.
#[test]
fn a_day_before_the_first_receipt_served_is_not_judged() {
    let (w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    let path = format!(
        "/upstream/days/{}?from=0&hub={}",
        m1.hex(),
        w.cfg.hub_npub.hex()
    );
    let mut days = w.hub.body(&path);
    let earlier = json!({ "day": 19_990, "credited_sats": 5, "obligations": [{ "terms_seq": 1, "net_sats": 5 }] });
    days["days"].as_array_mut().unwrap().insert(0, earlier);
    w.hub.set(&path, days);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert!(
        r.notes.iter().any(|n| n.contains("retention")),
        "{:?}",
        r.notes
    );
}

const D: u64 = 20_000;

fn upstream_receipts(m: &Key32) -> String {
    format!("/receipts/{}?path=upstream&since=0&limit=1000", m.hex())
}

fn upstream_days(m: &Key32, hub: &Key32) -> String {
    // The auditor names the hub in its signed query (`hub=`), so the route does too.
    format!("/upstream/days/{}?from=0&hub={}", m.hex(), hub.hex())
}

/// The upstream world audited on the federation path, whose rule 5 counts the
/// upstream dues: day `D`'s is past due on its chain.
fn federation_audit_of(w: &mut World) {
    w.cfg.path = Path::Federation;
    w.cfg.expected_script = Some(script(1));
}

/// Numbers no hub could mean, each of which stopped the audit on an overflow (exit
/// 101, no webhook, `watch` gone): two obligations of 2^63 on one day, a credit on a
/// day past 9999, a receipt dated where its day's end is past `u64`.
#[test]
fn numbers_no_hub_could_mean_do_not_stop_the_audit() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    let half = 1u64 << 63;
    w.hub.set(
        &upstream_days(&m1, &w.cfg.hub_npub),
        json!({
            "settled_through": D,
            "days": [
                { "day": D, "credited_sats": i64::MAX, "obligations": [
                    { "terms_seq": 1, "net_sats": half },
                    { "terms_seq": 2, "net_sats": half },
                ] },
                { "day": i64::MAX as u64, "credited_sats": 0, "obligations": [
                    { "terms_seq": 1, "net_sats": 1 },
                ] },
                { "day": u64::MAX, "credited_sats": 0, "obligations": [
                    { "terms_seq": 1, "net_sats": 1 },
                ] },
            ],
        }),
    );
    let mut far = w.receipts[0].clone();
    far.unix_ms = u64::MAX - 1;
    far.sign(&w.hub.key);
    let mut rs = w.receipts.clone();
    rs.push(far);
    w.hub.set(&upstream_receipts(&m1), receipts_body(&rs));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 2, "more than a day past"), "{:?}", r.failures);
    assert!(failed(&r, 8, "day 9223372036854775807"), "{:?}", r.failures);
    // The federation audit owes the hub's own figures, saturated, and says what rule 8
    // found: its upstream dues rest on the terms.
    federation_audit_of(&mut w);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.expected_sats, u64::MAX);
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
    assert!(
        failed(&r, 2, "upstream receipt seq 11 is dated"),
        "{:?}",
        r.failures
    );
    assert!(failed(&r, 8, "day 9223372036854775807"), "{:?}", r.failures);
}

/// A terms version published and taking effect past any date is no version: the
/// chain's arithmetic took its times as `i64` and stopped on them.
#[test]
fn a_terms_version_past_any_date_is_refused() {
    let (w, v1) = upstream_world(DONATION_BPS);
    let mut terms = v1.terms.clone();
    terms.effective_from = i64::MAX as u64;
    let ev = terms.to_event(&w.hub.key, 1 << 63, "regtest");
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 8, "past any date"), "{:?}", r.failures);
}

/// What still stops an audit is said as the hub's doing: a panic, caught.
#[test]
fn a_panic_is_the_hub_stopping_the_audit() {
    struct Exploding;
    impl Sources for Exploding {
        fn hub_get(&self, _: &str, _: Option<&SigningKey>) -> Result<Envelope, SourceError> {
            panic!("a number past any")
        }
        fn fed_hub_shares(&self, _: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
            unreachable!()
        }
        fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
            unreachable!()
        }
        fn chain_tip(&self) -> Result<u32, SourceError> {
            unreachable!()
        }
        fn chain_payments(&self, _: &[u8]) -> Result<Vec<Payment>, SourceError> {
            unreachable!()
        }
        fn publish_evidence(&self, _: &Event) -> Result<(), SourceError> {
            unreachable!()
        }
    }
    let w = world();
    let e = audit_guarded(&w.cfg, &Exploding, &Memory::default()).unwrap_err();
    assert!(e.is::<Panicked>() && hub_fault(&e), "{e:#}");
    assert!(format!("{e:#}").contains("a number past any"), "{e:#}");
}

/// A hub cannot put its upstream dues and the split out of reach by answering that it
/// has no upstream path, once it has had one, lists one, or publishes upstream terms;
/// and a split that sends work upstream has nowhere to go on a hub without one.
#[test]
fn a_hub_cannot_answer_its_upstream_path_away() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    federation_audit_of(&mut w);
    w.cfg.split = Some(hub_api::split::Split::Fixed(5_000));
    let first = audit(&w.cfg, &w.hub).unwrap();
    assert!(first.memory.upstream_seen_ms.is_some());
    w.hub.routes.lock().unwrap().remove(&upstream_receipts(&m1));
    // Remembered.
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    for rule in [5, 10] {
        assert!(
            failed(&r, rule, "served this auditor an upstream path"),
            "{rule}: {:?}",
            r.failures
        );
    }
    // A first run: its terms say it has one.
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 5, "publishes upstream terms"),
        "{:?}",
        r.failures
    );
    // No terms either, and `/hub` lists the path.
    let terms = w.hub.body("/upstream/terms");
    w.hub.routes.lock().unwrap().remove("/upstream/terms");
    let mut info = hub_info(&w.hub.key);
    info["paths"] = json!(["federation", "upstream"]);
    w.hub.set("/hub", info);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 10, "lists an upstream path"), "{:?}", r.failures);
    // Nothing says it has one: half the work has nowhere to go, and none is fine.
    w.hub.set("/hub", hub_info(&w.hub.key));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 10, "has no upstream path"), "{:?}", r.failures);
    assert_eq!(r.failed_rules(), vec![10]);
    w.cfg.split = Some(hub_api::split::Split::Fixed(0));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    // The upstream audit of a hub that served the path before.
    w.cfg.path = Path::Upstream;
    w.cfg.expected_script = None;
    w.cfg.split = None;
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(
        failed(&r, 8, "served this auditor an upstream path"),
        "{:?}",
        r.failures
    );
    assert!(audit(&w.cfg, &w.hub).is_err(), "a path the hub never had");
    // Terms once read cannot go either: the next read says so.
    w.hub
        .set(&upstream_receipts(&m1), receipts_body(&w.receipts));
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(failed(&r, 8, "publishes none"), "{:?}", r.failures);
    w.hub.set("/upstream/terms", terms);
    assert!(audit_with(&w.cfg, &w.hub, &first.memory).unwrap().ok());
}

/// A distribution interval of ten years and terms that settle a day four billion
/// days on would keep every upstream due out of rule 5: they count for no more than
/// the miner allows, and the report says so.
#[test]
fn the_hubs_interval_and_settlement_count_for_no_more_than_the_miner_allows() {
    let (mut w, v1) = upstream_world(DONATION_BPS);
    federation_audit_of(&mut w);
    let mut info = hub_info(&w.hub.key);
    info["distribution"]["interval_days"] = json!(3_650);
    w.hub.set("/hub", info);
    let mut terms = v1.terms.clone();
    terms.settle_days = u32::MAX;
    let ev = terms.to_event(&w.hub.key, v1.event.created_at, "regtest");
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    // Seven days and seven more are not past on this chain, which ends three days on.
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.upstream_due_sats, 0);
    for key in ["max_interval_days", "max_settle_days"] {
        assert!(
            r.notes.iter().any(|n| n.contains(key)),
            "{key}: {:?}",
            r.notes
        );
    }
    w.cfg.max_interval_days = Some(1);
    w.cfg.max_settle_days = Some(0);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.upstream_due_sats > 0);
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
}

/// A day's upstream due, once recomputed, still counts after the hub deletes the
/// day's receipts and its own figure for it; but not where its payment could come
/// before the payments counted.
#[test]
fn a_days_due_counts_after_the_hub_deletes_its_receipts() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    federation_audit_of(&mut w);
    let first = audit(&w.cfg, &w.hub).unwrap();
    let due = first.upstream_due_sats;
    assert!(due > 0);
    let kept = first.memory.upstream_dues.clone().unwrap();
    assert_eq!((kept.miner, kept.days.len()), (m1, 1));
    assert_eq!((kept.days[0].day, kept.days[0].receipts), (D, 10));
    w.hub.set(&upstream_receipts(&m1), receipts_body(&[]));
    w.hub.set(
        &upstream_days(&m1, &w.cfg.hub_npub),
        json!({ "settled_through": D, "days": [] }),
    );
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert_eq!(r.upstream_due_sats, due);
    assert_eq!(r.memory.upstream_dues, first.memory.upstream_dues);
    assert_eq!(audit(&w.cfg, &w.hub).unwrap().upstream_due_sats, 0);
    // Another miner's dues are not this one's.
    let mut theirs = first.memory.clone();
    theirs.upstream_dues.as_mut().unwrap().miner = npub(2);
    let r = audit_with(&w.cfg, &w.hub, &theirs).unwrap();
    assert_eq!(r.upstream_due_sats, 0);
    // The payments counted from the chain's tip: the day settled before them.
    w.hub.payments_from = w.hub.chain_tip().unwrap();
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert_eq!(r.upstream_due_sats, 0);
}

/// A payout minimum many pools set leaves a balance below it unpaid, and is no
/// failure; a miner who allows less is told why rule 5 fails.
#[test]
fn a_common_payout_minimum_is_no_failure() {
    let mut w = world();
    let mut info = hub_info(&w.hub.key);
    info["distribution"]["min_sats"] = json!(5_000_000);
    w.hub.set("/hub", info);
    w.hub.payments[0].sats -= 3_000_000;
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    w.cfg.max_unpaid_sats = Some(1_000_000);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 5, "max_unpaid_sats, 1000000"),
        "{:?}",
        r.failures
    );
    assert!(
        r.notes.iter().any(|n| n.contains("max_unpaid_sats")),
        "{:?}",
        r.notes
    );
}

/// `w` with every leaf of its snapshot committing `bps`, and miner 1 paid its due at it.
fn at_leaf_rate(mut w: World, bps: u16) -> World {
    let mut leaves = w.leaves.clone();
    for l in leaves.iter_mut() {
        l.donation_bps = Some(bps);
    }
    let (_, root) = merkle::build(&mut leaves);
    let mut header = w.header.clone();
    header.tree_root = Key32(root);
    w.hub.shares[0].hub_ledger_root = Key32(header.hub_ledger_root());
    serve_snapshot(&w.hub, &header, &leaves);
    let mine = leaves
        .iter()
        .find(|l| l.miner_npub == w.cfg.miner_npub)
        .unwrap();
    w.hub.payments[0].sats = miner_due(
        BLOCK_SATS,
        mine.stored_score,
        header.total_stored,
        bps,
        0,
        FEE_BPS,
    )
    .net;
    w.header = header;
    w.leaves = leaves;
    w
}

/// A fee lowered since the first run, or a default donation rate lowered and committed
/// in the leaves, costs the miner nothing: no failure. A leaf above the default first
/// seen, for a miner without its own rate, does.
#[test]
fn only_a_change_against_the_miner_fails_rule_5() {
    let w = world();
    let first = audit(&w.cfg, &w.hub).unwrap();
    let mut info = hub_info(&w.hub.key);
    info["fee_bps"] = json!(50);
    w.hub.set("/hub", info.clone());
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert!(
        r.notes.iter().any(|n| n.contains("lower than the 100 bps")),
        "{:?}",
        r.notes
    );
    info["donation_bps"] = json!(50);
    let w = at_leaf_rate(w, 50);
    w.hub.set("/hub", info);
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    let w = at_leaf_rate(w, 150);
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(
        failed(&r, 5, "more than the hub's default of 100 bps"),
        "{:?}",
        r.failures
    );
    // A miner with its own rate is held to it exactly.
    let mut cfg = w.cfg.clone();
    cfg.donation_bps = Some(150);
    let r = audit_with(&cfg, &w.hub, &first.memory).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    cfg.donation_bps = Some(100);
    let r = audit_with(&cfg, &w.hub, &first.memory).unwrap();
    assert!(failed(&r, 5, "the miner's is 100"), "{:?}", r.failures);
}

/// A rescale signed just before a key rotation takes effect, at the snapshot it takes
/// effect from, is the old key's, as the receipts of that time are.
#[test]
fn a_rescale_signed_before_a_rotation_takes_effect_is_the_old_keys() {
    let w = world();
    let (old, new) = (
        w.hub.key.clone(),
        SigningKey::from_seed("lying hub, rotated"),
    );
    let rotation = keyrot::rotation_event(&old, &new.pubkey(), [5, 5], "regtest", 1);
    let confirmation = keyrot::confirmation_event(&new, &rotation, 2);
    let mut rescale = Rescale {
        hub_npub: old.pubkey(),
        path: Path::Federation,
        scale_gen_old: 0,
        scale_gen_new: 1,
        factor_fp: 1 << 63,
        at_snapshot_seq: 5,
        sig: [0; 64],
    };
    rescale.sign(&old);
    let hub = MockHub {
        key: new.clone(),
        ..w.hub
    };
    hub.set(
        "/key/rotations",
        json!({ "rotations": [{ "rotation": rotation, "confirmation": confirmation }] }),
    );
    hub.set("/hub", hub_info(&new));
    hub.set(
        "/rescales?path=federation",
        json!({ "rescales": [{ "hex": hex::encode(rescale.to_bytes()) }] }),
    );
    let r = audit(&w.cfg, &hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
}

/// A day that closes on no leaf for the miner is priced at the terms' rate, as the hub
/// prices it, but no higher than the hub's default first seen: terms at 10,000 bps
/// would owe nothing. The report says which days.
#[test]
fn a_day_closing_on_no_leaf_is_priced_at_no_more_than_the_default() {
    let (w, v1) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    let mut terms = v1.terms.clone();
    terms.donation_bps = 10_000;
    let ev = terms.to_event(&w.hub.key, v1.event.created_at, "regtest");
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    w.hub
        .routes
        .lock()
        .unwrap()
        .remove(&format!("/proof/1/{}?path=upstream", m1.hex()));
    w.hub.set(
        &upstream_days(&m1, &w.cfg.hub_npub),
        json!({
            "settled_through": D,
            "days": [{ "day": D, "credited_sats": 0, "obligations": [{ "terms_seq": 1, "net_sats": 0 }] }],
        }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 9, "the hub owes 0 sats net"), "{:?}", r.failures);
    assert!(
        r.notes.iter().any(|n| n.contains("close on no snapshot")),
        "{:?}",
        r.notes
    );
}

/// Rule 10 judges a UTC day once the auditor's clock has passed its end: the day in
/// progress shows, its receipts counted, but neither fails nor counts toward the 30
/// days, since the rest of the day could still bring its split back.
#[test]
fn rule_10_judges_a_day_once_it_is_over() {
    let w = world();
    let day = 20_400u64;
    // 600 receipts from midnight to 10:00, all on the federation path, from a miner
    // whose split sends everything upstream.
    let fed: Vec<Receipt> = (0..600u64)
        .map(|i| Receipt {
            unix_ms: day * DAY_MS + 1_000 + i * 60_000,
            ..w.receipts[0].clone()
        })
        .collect();
    let keys = HubKeys::single(w.cfg.hub_npub);
    let judge = |at_ms: u64| {
        let cfg = AuditConfig {
            clock: Clock::starting_at(at_ms),
            ..w.cfg.clone()
        };
        let split = hub_api::split::Split::Fixed(10_000);
        split::check(&cfg, &keys, &w.hub, 30, split, &fed, &[]).unwrap()
    };
    // Midday: not over.
    let c = judge(day * DAY_MS + DAY_MS / 2);
    assert!(c.failures.is_empty(), "{:?}", c.failures);
    assert_eq!(c.judged, 0);
    let d = &c.report.days[0];
    assert_eq!((d.day, d.receipts, d.fails), (day, 600, None));
    assert!(c.report.period.is_none(), "{:?}", c.report.period);
    assert!(
        c.report.notes.iter().any(|n| n.contains("not over")),
        "{:?}",
        c.report.notes
    );
    // The last millisecond of the day, and a receipt dated past the clock: still not.
    let mut ahead = fed.clone();
    ahead.push(Receipt {
        unix_ms: (day + 1) * DAY_MS + 1_000,
        ..w.receipts[0].clone()
    });
    let cfg = AuditConfig {
        clock: Clock::starting_at((day + 1) * DAY_MS - 1),
        ..w.cfg.clone()
    };
    let c = split::check(
        &cfg,
        &keys,
        &w.hub,
        30,
        hub_api::split::Split::Fixed(10_000),
        &ahead,
        &[],
    )
    .unwrap();
    assert_eq!((c.judged, c.failures.len()), (0, 0), "{:?}", c.failures);
    // Past midnight: judged, and it fails.
    let c = judge((day + 1) * DAY_MS + 1);
    assert_eq!(c.judged, 1, "{:?}", c.report.notes);
    assert_eq!(c.report.days[0].fails, Some(true));
    assert_eq!(c.failures.len(), 1, "{:?}", c.failures);
}

#[test]
fn rule_5_groups_same_snapshot_shares_per_block_like_the_hub() {
    let mut w = world();
    let leaf = w
        .leaves
        .iter()
        .find(|l| l.miner_npub == w.cfg.miner_npub)
        .unwrap()
        .clone();
    let total = w.header.total_stored;
    let bps = leaf.donation_bps.unwrap();
    // Pick two share payouts on snapshot 1 where summing `sats` first yields a
    // 1-sat higher floored hub fee (so 1-sat lower net due) than flooring per share.
    let (s1, s2, grouped_net) = (10_000u64..30_000)
        .find_map(|s| {
            let per_share = miner_due(s, leaf.stored_score, total, bps, 0, FEE_BPS)
                .net
                .saturating_mul(2);
            let grouped = miner_due(s * 2, leaf.stored_score, total, bps, 0, FEE_BPS).net;
            (grouped + 1 == per_share).then_some((s, s, grouped))
        })
        .expect("a pair where per-snapshot fee floor differs by 1 sat from per-share");
    let share_b = Key32([0xac; 32]);
    let mut s_row = w.hub.shares[0].clone();
    s_row.index = 1;
    s_row.share_hash = share_b;
    s_row.is_block = false;
    w.hub.shares.push(s_row);
    w.hub.blocks[0].total_sats = s1 + s2;
    w.hub.blocks[0].hubs[0].sats = s1 + s2;
    w.hub.blocks[0].hubs[0].shares = vec![
        PaidShare {
            share_hash: w.hub.shares[0].share_hash,
            snapshot_seq: 1,
            sats: s1,
            paid_on_chain: vec![],
        },
        PaidShare {
            share_hash: share_b,
            snapshot_seq: 1,
            sats: s2,
            paid_on_chain: vec![],
        },
    ];
    w.hub.payments[0].sats = grouped_net;
    w.cfg.max_unpaid_sats = Some(0);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.expected_sats, grouped_net);
    assert_eq!(r.received_sats, grouped_net);
}

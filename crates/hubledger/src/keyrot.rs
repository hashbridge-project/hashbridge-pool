//! Hub key rotation (kind 1382, Reference schemas; threat model, "Hub key compromise").
//!
//! The old key signs a rotation naming the new key and the first snapshot it
//! signs on each path; the new key signs a confirmation naming that event. Both
//! are needed, so neither a stolen old key's say-so alone nor a key nobody handed
//! over can move the hub. A stolen key can still rotate to one its thief holds:
//! that is public, and the miner sees it (the web UI and `auditor` report it).
//!
//! What a rotation buys is the line it draws: from `effective_seq` on, a receipt,
//! rescale or snapshot under the old key is refused, so a key lost after rotating
//! cannot write new history. Older ones keep verifying under the key that signed
//! them, which is why [`HubKeys::key_at`] takes the snapshot sequence.

use crate::keys::{parse_pubkey, SigningKey};
use crate::nostr::{kinds, tag, Event};
use crate::types::Path;
use crate::Key32;

/// A rotation and its confirmation, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub old: Key32,
    pub new: Key32,
    /// The first snapshot sequence the new key signs, by `Path::byte`.
    pub effective: [u32; 2],
}

pub fn rotation_event(
    old: &SigningKey,
    new: &Key32,
    effective: [u32; 2],
    chain: &str,
    now_s: u64,
) -> Event {
    Event::new_signed(
        old,
        kinds::KEY_ROTATION,
        vec![
            tag("new_pubkey", new.hex()),
            tag("effective_seq", effective[0].to_string()),
            tag("effective_seq_upstream", effective[1].to_string()),
            tag("chain", chain),
        ],
        String::new(),
        now_s,
    )
}

pub fn confirmation_event(new: &SigningKey, rotation: &Event, now_s: u64) -> Event {
    Event::new_signed(
        new,
        kinds::KEY_ROTATION,
        vec![tag("e", rotation.id.clone())],
        String::new(),
        now_s,
    )
}

/// Whether a hub's event (a rotation, a terms version) names `chain` in its `chain` tag.
/// A key a hub uses on two chains signs for each, and what it signed for one must not
/// count on the other. `main` and `bitcoin` are `mainnet`, as for addresses.
pub fn names_chain(ev: &Event, chain: &str) -> bool {
    let canon = |c: &str| match c {
        "main" | "bitcoin" => "mainnet".to_string(),
        c => c.to_string(),
    };
    ev.tag("chain").is_some_and(|c| canon(c) == canon(chain))
}

/// Check a rotation against its confirmation.
pub fn parse_rotation(rotation: &Event, confirmation: &Event) -> Result<Rotation, String> {
    if rotation.kind != kinds::KEY_ROTATION || confirmation.kind != kinds::KEY_ROTATION {
        return Err("is not a kind-1382 event".into());
    }
    if !rotation.verify() {
        return Err("the rotation does not verify".into());
    }
    if !confirmation.verify() {
        return Err("the confirmation does not verify".into());
    }
    let new_hex = rotation
        .tag("new_pubkey")
        .ok_or("the rotation names no new_pubkey")?;
    let new = parse_pubkey(new_hex).map_err(|e| format!("new_pubkey: {e}"))?;
    let old = parse_pubkey(&rotation.pubkey).map_err(|e| format!("pubkey: {e}"))?;
    if old == new {
        return Err("rotates a key to itself".into());
    }
    if confirmation.pubkey != new.hex() {
        return Err("the confirmation is not signed by the new key".into());
    }
    if confirmation.tag("e") != Some(rotation.id.as_str()) {
        return Err("the confirmation names another event".into());
    }
    let seq = |name: &str| -> Result<u32, String> {
        rotation
            .tag(name)
            .ok_or_else(|| format!("the rotation has no {name}"))?
            .parse()
            .map_err(|_| format!("{name} is not a number"))
    };
    Ok(Rotation {
        old,
        new,
        effective: [seq("effective_seq")?, seq("effective_seq_upstream")?],
    })
}

/// A hub's keys in order: each with the first snapshot it signs on each path,
/// and the Unix timestamp (seconds) at which a superseding rotation retired it
/// (`None` for the current active key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubKeys {
    spans: Vec<(Key32, [u32; 2], Option<u64>)>,
}

impl HubKeys {
    pub fn single(key: Key32) -> Self {
        Self {
            spans: vec![(key, [0, 0], None)],
        }
    }

    /// The chain the `(rotation, confirmation)` pairs form, oldest first, which
    /// must hold `anchor`: the key the caller already trusts. A miner who
    /// onboarded after a rotation anchors on a later key and still reads earlier
    /// history, because every link was signed by the key it replaces.
    pub fn from_pairs(anchor: &Key32, pairs: &[(Event, Event)]) -> Result<Self, String> {
        let Some(first) = pairs.first() else {
            return Ok(Self::single(*anchor));
        };
        let start = parse_rotation(&first.0, &first.1).map_err(|e| format!("version 1 {e}"))?;
        let first_at = first.0.created_at.max(first.1.created_at);
        let mut spans = vec![
            (start.old, [0, 0], Some(first_at)),
            (start.new, start.effective, None),
        ];
        for (i, (rotation, confirmation)) in pairs.iter().enumerate().skip(1) {
            let r = parse_rotation(rotation, confirmation)
                .map_err(|e| format!("version {} {e}", i + 1))?;
            let (last, from, _) = *spans.last().expect("starts with two");
            if r.old != last {
                return Err(format!(
                    "version {} rotates {}, the chain is at {}",
                    i + 1,
                    r.old,
                    last
                ));
            }
            if r.effective[0] < from[0] || r.effective[1] < from[1] {
                return Err(format!("version {} takes effect before the last", i + 1));
            }
            let rot_at = rotation.created_at.max(confirmation.created_at);
            // Bound every earlier retired key so a later rotation with an earlier
            // timestamp cannot reopen a previously retired key's window.
            for s in &mut spans {
                s.2 = Some(s.2.map_or(rot_at, |prev| prev.min(rot_at)));
            }
            spans.push((r.new, r.effective, None));
        }
        let keys: Vec<Key32> = spans.iter().map(|s| s.0).collect();
        let mut seen = keys.clone();
        seen.sort_unstable_by_key(|k| k.0);
        seen.dedup();
        if seen.len() != keys.len() {
            return Err("a key comes back after being rotated out".into());
        }
        if !keys.contains(anchor) {
            return Err(format!("the chain does not hold the key {anchor}"));
        }
        Ok(Self { spans })
    }

    /// [`Self::from_pairs`] for a hub on `chain`: every rotation must name it.
    pub fn from_pairs_on(
        anchor: &Key32,
        pairs: &[(Event, Event)],
        chain: &str,
    ) -> Result<Self, String> {
        if let Some(i) = pairs.iter().position(|(r, _)| !names_chain(r, chain)) {
            return Err(format!(
                "version {} is for chain {:?}, not {chain}",
                i + 1,
                pairs[i].0.tag("chain").unwrap_or("none")
            ));
        }
        Self::from_pairs(anchor, pairs)
    }

    /// The key the hub signs with now.
    pub fn current(&self) -> Key32 {
        self.spans.last().expect("never empty").0
    }

    pub fn all(&self) -> Vec<Key32> {
        self.spans.iter().map(|s| s.0).collect()
    }

    pub fn contains(&self, key: &Key32) -> bool {
        self.spans.iter().any(|s| &s.0 == key)
    }

    /// Whether this event's author is one of the hub's keys.
    pub fn signed(&self, ev: &Event) -> bool {
        parse_pubkey(&ev.pubkey).is_ok_and(|k| self.contains(&k))
    }

    /// The key that signs snapshot `seq` on `path`, and the receipts and rescales
    /// that name it.
    pub fn key_at(&self, path: Path, seq: u32) -> Key32 {
        let i = path.byte() as usize;
        self.spans
            .iter()
            .rev()
            .find(|s| s.1[i] <= seq)
            .unwrap_or(&self.spans[0])
            .0
    }

    /// Index of `key` in the rotation chain (0 = oldest, `len - 1` = current).
    pub fn key_index(&self, key: &Key32) -> Option<usize> {
        self.spans.iter().position(|s| &s.0 == key)
    }

    /// Unix timestamp (seconds) at which `key` was retired by a superseding
    /// rotation, or `None` if `key` is the current key (or unknown).
    pub fn retired_at_s(&self, key: &Key32) -> Option<u64> {
        self.spans.iter().find(|s| &s.0 == key).and_then(|s| s.2)
    }

    /// Whether `key` is authorized to sign a timestamped record (such as an
    /// `AccountReceipt`, which has no `snapshot_seq`) dated `unix_ms`.
    ///
    /// A retired key is accepted only up to the end of the Unix second in which
    /// its superseding rotation was signed/confirmed (`retired_at_s * 1000 + 999`),
    /// preventing a retired or compromised pre-rotation key from signing new
    /// `AccountReceipt`s after key rotation while keeping pre-rotation history valid.
    pub fn key_valid_at_ms(&self, key: &Key32, unix_ms: u64) -> bool {
        let Some(span) = self.spans.iter().find(|s| &s.0 == key) else {
            return false;
        };
        match span.2 {
            None => true,
            Some(retired_s) => unix_ms <= retired_s.saturating_mul(1_000).saturating_add(999),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: &str) -> SigningKey {
        SigningKey::from_seed(seed)
    }

    fn pair(old: &SigningKey, new: &SigningKey, effective: [u32; 2]) -> (Event, Event) {
        let r = rotation_event(old, &new.pubkey(), effective, "signet", 1_000);
        let c = confirmation_event(new, &r, 1_001);
        (r, c)
    }

    #[test]
    fn a_chain_says_which_key_signs_which_snapshot() {
        let (a, b, c) = (key("a"), key("b"), key("c"));
        let keys =
            HubKeys::from_pairs(&a.pubkey(), &[pair(&a, &b, [10, 4]), pair(&b, &c, [20, 9])])
                .unwrap();
        assert_eq!(keys.current(), c.pubkey());
        let at = |p, s| keys.key_at(p, s);
        assert_eq!(at(Path::Federation, 0), a.pubkey());
        assert_eq!(at(Path::Federation, 9), a.pubkey());
        assert_eq!(at(Path::Federation, 10), b.pubkey());
        assert_eq!(at(Path::Federation, 19), b.pubkey());
        assert_eq!(at(Path::Federation, 20), c.pubkey());
        // Each path has its own sequence.
        assert_eq!(at(Path::Upstream, 3), a.pubkey());
        assert_eq!(at(Path::Upstream, 4), b.pubkey());
        assert_eq!(at(Path::Upstream, 9), c.pubkey());
    }

    #[test]
    fn a_later_key_reads_the_earlier_history_too() {
        let (a, b) = (key("a"), key("b"));
        let keys = HubKeys::from_pairs(&b.pubkey(), &[pair(&a, &b, [5, 5])]).unwrap();
        assert_eq!(keys.key_at(Path::Federation, 1), a.pubkey());
        assert_eq!(keys.current(), b.pubkey());
    }

    #[test]
    fn no_rotations_is_the_one_key() {
        let a = key("a");
        let keys = HubKeys::from_pairs(&a.pubkey(), &[]).unwrap();
        assert_eq!(keys.all(), vec![a.pubkey()]);
        assert_eq!(keys.key_at(Path::Upstream, 99), a.pubkey());
    }

    #[test]
    fn the_new_key_must_confirm() {
        let (a, b, mallory) = (key("a"), key("b"), key("mallory"));
        let r = rotation_event(&a, &b.pubkey(), [1, 1], "signet", 1);
        // Confirmed by someone else.
        let wrong = confirmation_event(&mallory, &r, 2);
        let e = parse_rotation(&r, &wrong).unwrap_err();
        assert!(e.contains("not signed by the new key"), "{e}");
        // Confirming another event.
        let other = rotation_event(&a, &b.pubkey(), [2, 2], "signet", 1);
        let e = parse_rotation(&r, &confirmation_event(&b, &other, 2)).unwrap_err();
        assert!(e.contains("names another event"), "{e}");
    }

    #[test]
    fn a_tampered_rotation_fails() {
        let (a, b) = (key("a"), key("b"));
        let (mut r, c) = pair(&a, &b, [7, 7]);
        r.tags[1][1] = "0".into();
        assert!(parse_rotation(&r, &c)
            .unwrap_err()
            .contains("does not verify"));
    }

    #[test]
    fn only_the_key_in_force_can_rotate() {
        let (a, b, c) = (key("a"), key("b"), key("c"));
        // A stolen `a`, rotated out already, tries to rotate again.
        let e = HubKeys::from_pairs(
            &a.pubkey(),
            &[pair(&a, &b, [10, 10]), pair(&a, &c, [20, 20])],
        )
        .unwrap_err();
        assert!(e.contains("rotates"), "{e}");
    }

    #[test]
    fn a_chain_cannot_rewind() {
        let (a, b, c) = (key("a"), key("b"), key("c"));
        let e = HubKeys::from_pairs(
            &a.pubkey(),
            &[pair(&a, &b, [10, 10]), pair(&b, &c, [5, 20])],
        )
        .unwrap_err();
        assert!(e.contains("before the last"), "{e}");
        let e = HubKeys::from_pairs(
            &a.pubkey(),
            &[pair(&a, &b, [10, 10]), pair(&b, &a, [20, 20])],
        )
        .unwrap_err();
        assert!(e.contains("comes back"), "{e}");
    }

    #[test]
    fn a_rotation_counts_only_on_its_chain() {
        let (a, b) = (key("a"), key("b"));
        let pairs = [pair(&a, &b, [3, 3])];
        assert_eq!(
            HubKeys::from_pairs_on(&a.pubkey(), &pairs, "signet")
                .unwrap()
                .current(),
            b.pubkey()
        );
        let e = HubKeys::from_pairs_on(&a.pubkey(), &pairs, "mainnet").unwrap_err();
        assert!(e.contains("for chain \"signet\""), "{e}");
        let r = rotation_event(&a, &b.pubkey(), [3, 3], "mainnet", 1);
        assert!(names_chain(&r, "main") && names_chain(&r, "bitcoin"));
        assert!(!names_chain(&r, "testnet4"));
    }

    #[test]
    fn a_chain_without_the_trusted_key_is_refused() {
        let (a, b, mallory) = (key("a"), key("b"), key("mallory"));
        let e = HubKeys::from_pairs(&mallory.pubkey(), &[pair(&a, &b, [1, 1])]).unwrap_err();
        assert!(e.contains("does not hold"), "{e}");
    }

    #[test]
    fn retired_keys_cannot_sign_after_rotation_cutoff() {
        let (a, b, c) = (key("a"), key("b"), key("c"));
        let p1 = {
            let r = rotation_event(&a, &b.pubkey(), [10, 4], "signet", 1_000);
            let conf = confirmation_event(&b, &r, 1_001);
            (r, conf)
        };
        let p2 = {
            let r = rotation_event(&b, &c.pubkey(), [20, 9], "signet", 2_000);
            let conf = confirmation_event(&c, &r, 2_000);
            (r, conf)
        };
        let keys = HubKeys::from_pairs(&a.pubkey(), &[p1, p2]).unwrap();
        assert_eq!(keys.key_index(&a.pubkey()), Some(0));
        assert_eq!(keys.key_index(&b.pubkey()), Some(1));
        assert_eq!(keys.key_index(&c.pubkey()), Some(2));
        assert_eq!(keys.retired_at_s(&a.pubkey()), Some(1_001));
        assert_eq!(keys.retired_at_s(&b.pubkey()), Some(2_000));
        assert_eq!(keys.retired_at_s(&c.pubkey()), None);

        // Pre-rotation and same-second timestamps remain valid for historical receipts.
        assert!(keys.key_valid_at_ms(&a.pubkey(), 999_999));
        assert!(keys.key_valid_at_ms(&a.pubkey(), 1_001_999));
        // One millisecond past the retirement second is refused.
        assert!(!keys.key_valid_at_ms(&a.pubkey(), 1_002_000));
        assert!(keys.key_valid_at_ms(&b.pubkey(), 2_000_999));
        assert!(!keys.key_valid_at_ms(&b.pubkey(), 2_001_000));
        // Current key remains valid for any timestamp.
        assert!(keys.key_valid_at_ms(&c.pubkey(), 9_999_999));
    }
}

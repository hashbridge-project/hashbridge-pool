//! Window scripts as small integers (ADR-0007 §5, W6).
//!
//! A payout window can hold 7,741,440 payee entries: 120,960 shares and three uncles
//! each, sixteen payees a list. The payout rule orders payees by their address strings,
//! and making those strings for every entry of every window was most of its cost. An
//! [`Interner`] gives each script a [`ScriptId`] the first time it is seen and works out
//! then, once, where its address sorts. Weights are then summed in arrays, and only the
//! outputs that are left at the end are ever named by an address.
//!
//! The order is the address strings' own, on every chain. Where a script's stored key
//! cannot decide it (two keys alike, or a witness program so short that its address's
//! checksum takes part), the two addresses themselves are compared.

use hubledger::btc::{hrp_for_chain, script_to_address};
use std::cmp::Ordering;
use std::collections::hash_map::{Entry, RandomState};
use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};

/// A script an [`Interner`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScriptId(pub u32);

impl ScriptId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// The map's keys are hashes already.
#[derive(Default)]
struct Hashed(u64);

impl Hasher for Hashed {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys")
    }
    fn write_u64(&mut self, h: u64) {
        self.0 = h;
    }
}

/// What a script's address looks like, the key's top byte.
const NO_ADDRESS: u8 = 0;
const P2PKH: u8 = 1;
const P2SH: u8 = 2;
const SEGWIT: u8 = 3;
/// A witness program under 15 bytes: its address's checksum starts inside the key.
const SEGWIT_SHORT: u8 = 4;

const KEY_BITS: u32 = 120;

/// Where each of bech32's 32 characters sorts among them, by the value it stands for.
const BECH32_RANK: [u8; 32] = {
    let set = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut rank = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let mut j = 0;
        while j < 32 {
            if set[j] < set[i] {
                rank[i] += 1;
            }
            j += 1;
        }
        i += 1;
    }
    rank
};

fn first_15(b: &[u8]) -> u128 {
    b[..15].iter().fold(0, |k, x| k << 8 | u128::from(*x))
}

/// The version's character and the next 23, as their ranks.
fn bech32_key(version: u8, program: &[u8]) -> u128 {
    let mut b = [0u8; 15];
    let n = program.len().min(15);
    b[..n].copy_from_slice(&program[..n]);
    let bits = first_15(&b);
    let mut k = u128::from(BECH32_RANK[version as usize]);
    for i in 0..23 {
        k = k << 5 | u128::from(BECH32_RANK[(bits >> (KEY_BITS - 5 - 5 * i)) as usize & 31]);
    }
    k
}

/// The 17 characters after a mainnet P2PKH address's leading `1`. Such addresses differ
/// in length with their leading zeros, so the hash's own order is not theirs.
fn base58_key(address: &str) -> u128 {
    // Base58's characters are in ASCII order, so a character sorts as itself.
    address.as_bytes()[1..18]
        .iter()
        .fold(0, |k, c| k << 7 | u128::from(*c))
}

fn key_of(script: &[u8]) -> u128 {
    let (kind, key) = match script {
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => (
            P2PKH,
            base58_key(&script_to_address(script, "mainnet").expect("a P2PKH script")),
        ),
        // One version byte, never zero, and one length: the hash's order is the string's.
        [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => (P2SH, first_15(hash)),
        _ if script_to_address(script, "mainnet").is_err() => (NO_ADDRESS, 0),
        _ => {
            let version = script[0].saturating_sub(0x50);
            let program = &script[2..];
            let kind = if program.len() < 15 {
                SEGWIT_SHORT
            } else {
                SEGWIT
            };
            (kind, bech32_key(version, program))
        }
    };
    u128::from(kind) << KEY_BITS | key
}

/// Scripts by [`ScriptId`], in the order they were first seen.
#[derive(Default)]
pub struct Interner {
    /// Keyed at random, since peers choose the scripts.
    hasher: RandomState,
    ids: HashMap<u64, u32, BuildHasherDefault<Hashed>>,
    /// Every script, end to end, and where each one ends.
    bytes: Vec<u8>,
    ends: Vec<usize>,
    keys: Vec<u128>,
}

impl std::fmt::Debug for Interner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Interner({} scripts)", self.len())
    }
}

impl Interner {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn script(&self, id: ScriptId) -> &[u8] {
        let i = id.index();
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.bytes[start..self.ends[i]]
    }

    /// Two scripts of one hash take the next free one after it.
    fn next_hash(h: u64) -> u64 {
        h.wrapping_add(0x9e37_79b9_7f4a_7c15)
    }

    pub fn get(&self, script: &[u8]) -> Option<ScriptId> {
        let mut h = self.hasher.hash_one(script);
        loop {
            let id = ScriptId(*self.ids.get(&h)?);
            if self.script(id) == script {
                return Some(id);
            }
            h = Self::next_hash(h);
        }
    }

    pub fn intern(&mut self, script: &[u8]) -> ScriptId {
        self.intern_keyed(script, || key_of(script))
    }

    fn intern_keyed(&mut self, script: &[u8], key: impl FnOnce() -> u128) -> ScriptId {
        let mut h = self.hasher.hash_one(script);
        let new = u32::try_from(self.len()).expect("fewer than 2^32 scripts");
        loop {
            let id = match self.ids.entry(h) {
                Entry::Vacant(e) => {
                    e.insert(new);
                    break;
                }
                Entry::Occupied(e) => ScriptId(*e.get()),
            };
            if self.script(id) == script {
                return id;
            }
            h = Self::next_hash(h);
        }
        self.bytes.extend_from_slice(script);
        self.ends.push(self.bytes.len());
        self.keys.push(key());
        ScriptId(new)
    }

    /// Forget every script that `keep` does not mark. Every id changes: what each one is
    /// now, `None` for a script that is gone.
    pub fn compact(&mut self, keep: &[bool]) -> Vec<Option<ScriptId>> {
        let old = std::mem::take(self);
        (0..old.len())
            .map(|i| {
                let script = old.script(ScriptId(i as u32));
                keep[i].then(|| self.intern_keyed(script, || old.keys[i]))
            })
            .collect()
    }

    fn kind(&self, id: ScriptId) -> u8 {
        (self.keys[id.index()] >> KEY_BITS) as u8
    }

    /// Whether the script has an address, which it then has on every chain.
    pub fn has_address(&self, id: ScriptId) -> bool {
        self.kind(id) != NO_ADDRESS
    }

    /// How these scripts' addresses on `chain` sort.
    pub fn order<'a>(&'a self, chain: &'a str) -> AddressOrder<'a> {
        let hrp = hrp_for_chain(chain);
        let mainnet = hrp == "bc";
        AddressOrder {
            scripts: self,
            chain,
            mainnet,
            first: match mainnet {
                true => [0, b'1', b'3', b'b', b'b'],
                // A test network's P2PKH address starts with `m` or `n`, and nothing else
                // sorts between those.
                false => [0, b'm', b'2', hrp.as_bytes()[0], hrp.as_bytes()[0]],
            },
        }
    }
}

/// The order of an [`Interner`]'s scripts by their address strings on one chain.
pub struct AddressOrder<'a> {
    scripts: &'a Interner,
    chain: &'a str,
    mainnet: bool,
    /// The first character of each kind's addresses.
    first: [u8; 5],
}

impl<'a> AddressOrder<'a> {
    pub fn scripts(&self) -> &'a Interner {
        self.scripts
    }

    fn key(&self, id: ScriptId) -> (u8, u128) {
        let k = self.scripts.keys[id.index()];
        let kind = (k >> KEY_BITS) as u8;
        let key = match kind == P2PKH && !self.mainnet {
            true => first_15(&self.scripts.script(id)[3..]),
            false => k & ((1 << KEY_BITS) - 1),
        };
        (self.first[kind as usize], key)
    }

    /// The script with the last address.
    pub fn last(&self, ids: impl IntoIterator<Item = ScriptId>) -> Option<ScriptId> {
        let mut last = LastAddress::default();
        for id in ids {
            last.offer(self, id);
        }
        last.id()
    }

    /// Compare two scripts that have addresses.
    pub fn cmp(&self, a: ScriptId, b: ScriptId) -> Ordering {
        self.cmp_keyed((a, self.key(a)), (b, self.key(b)))
    }

    fn cmp_keyed(
        &self,
        (a, ka): (ScriptId, (u8, u128)),
        (b, kb): (ScriptId, (u8, u128)),
    ) -> Ordering {
        if a == b {
            return Ordering::Equal;
        }
        let short = |id| self.scripts.kind(id) == SEGWIT_SHORT;
        if ka.0 != kb.0 || (ka.1 != kb.1 && !short(a) && !short(b)) {
            return ka.cmp(&kb);
        }
        let address = |id| script_to_address(self.scripts.script(id), self.chain).ok();
        address(a).cmp(&address(b))
    }
}

/// The script with the last address of those offered so far, all in one order.
#[derive(Default)]
pub struct LastAddress(Option<(ScriptId, (u8, u128))>);

impl LastAddress {
    pub fn offer(&mut self, order: &AddressOrder<'_>, id: ScriptId) {
        let new = (id, order.key(id));
        if self.0.is_none_or(|l| order.cmp_keyed(new, l).is_gt()) {
            self.0 = Some(new);
        }
    }

    pub fn id(&self) -> Option<ScriptId> {
        self.0.map(|l| l.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// A script with an address, often one that shares its start with others, or whose
    /// hash starts with zeros.
    fn some_script(rng: &mut StdRng) -> Vec<u8> {
        let body = |rng: &mut StdRng, n: usize| -> Vec<u8> {
            let mut b: Vec<u8> = (0..n).map(|_| rng.gen()).collect();
            let same = rng.gen_range(0..=n);
            match rng.gen_range(0..4) {
                0 => b[..same].fill(0),
                1 => b[..same].fill(0xff),
                2 => b[..same].fill(7),
                _ => {}
            }
            b
        };
        match rng.gen_range(0..6) {
            0 => [&[0x76, 0xa9, 0x14][..], &body(rng, 20), &[0x88, 0xac]].concat(),
            1 => [&[0xa9, 0x14][..], &body(rng, 20), &[0x87]].concat(),
            2 => [&[0x00, 0x14][..], &body(rng, 20)].concat(),
            3 => [&[0x00, 0x20][..], &body(rng, 32)].concat(),
            4 => [&[0x51, 0x20][..], &body(rng, 32)].concat(),
            _ => {
                let len = rng.gen_range(2..=40);
                let version = 0x50 + rng.gen_range(1..=16u8);
                [&[version, len as u8][..], &body(rng, len)].concat()
            }
        }
    }

    #[test]
    fn scripts_sort_as_their_addresses_do() {
        let mut rng = StdRng::seed_from_u64(0x4842_5737);
        let mut scripts = Interner::default();
        while scripts.len() < 6_000 {
            scripts.intern(&some_script(&mut rng));
        }
        for chain in ["mainnet", "testnet4", "signet", "regtest"] {
            let order = scripts.order(chain);
            let mut ids: Vec<ScriptId> = (0..scripts.len() as u32).map(ScriptId).collect();
            ids.sort_by(|a, b| order.cmp(*a, *b));
            let named: Vec<String> = ids
                .iter()
                .map(|id| script_to_address(scripts.script(*id), chain).unwrap())
                .collect();
            assert_eq!(
                order.last((0..scripts.len() as u32).map(ScriptId)),
                ids.last().copied()
            );
            for w in named.windows(2) {
                assert!(w[0] < w[1], "{chain}: {} before {}", w[0], w[1]);
            }
        }
    }

    #[test]
    fn compacting_forgets_the_scripts_not_kept() {
        let mut rng = StdRng::seed_from_u64(2);
        let mut scripts = Interner::default();
        while scripts.len() < 400 {
            scripts.intern(&some_script(&mut rng));
        }
        let before: Vec<Vec<u8>> = (0..400)
            .map(|i| scripts.script(ScriptId(i)).to_vec())
            .collect();
        let keep: Vec<bool> = (0..400).map(|i| i % 3 == 0).collect();
        let now = scripts.compact(&keep);
        assert_eq!(scripts.len(), 134);
        assert_eq!(scripts.bytes.len(), *scripts.ends.last().unwrap());
        for (i, script) in before.iter().enumerate() {
            assert_eq!(now[i].is_some(), keep[i]);
            assert_eq!(scripts.get(script), now[i]);
            if let Some(id) = now[i] {
                assert_eq!(scripts.script(id), &script[..]);
                assert_eq!(scripts.keys[id.index()], key_of(script));
            }
        }
        // A script that comes back gets an id as a new one does.
        let id = scripts.intern(&before[1]);
        assert_eq!((id, scripts.len()), (ScriptId(134), 135));
    }

    #[test]
    fn a_script_keeps_its_id() {
        let mut rng = StdRng::seed_from_u64(1);
        let mut scripts = Interner::default();
        let all: Vec<Vec<u8>> = (0..500).map(|_| some_script(&mut rng)).collect();
        let ids: Vec<ScriptId> = all.iter().map(|s| scripts.intern(s)).collect();
        for (s, id) in all.iter().zip(&ids) {
            assert_eq!(scripts.intern(s), *id);
            assert_eq!(scripts.get(s), Some(*id));
            assert_eq!(scripts.script(*id), &s[..]);
            assert!(scripts.has_address(*id));
        }
        assert_eq!(scripts.get(&[0x6a, 1, 7]), None);
        for bad in [&[][..], &[0x6a, 1, 7], &[0x51], &[0x00, 0x03, 1, 2, 3]] {
            let id = scripts.intern(bad);
            assert!(!scripts.has_address(id), "{bad:?}");
            assert_eq!(scripts.script(id), bad);
        }
    }
}

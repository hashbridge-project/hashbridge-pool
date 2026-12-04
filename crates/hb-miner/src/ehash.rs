//! The mode B eHash wallet (B#8, blueprint §1.5 and §1.7): the miner's side of the
//! hub's Cashu mint.
//!
//! The hub signs blinded messages against the miner's settled balance
//! (`POST /ehash/blind`, NIP-98 with a `payload` tag), swaps proofs
//! (`POST /ehash/v1/swap`, NUT-03), reports their state (`/v1/checkstate`, NUT-07),
//! returns signatures it already made (`/v1/restore`, NUT-09) and redeems proofs
//! into an on-chain output (`POST /ehash/redeem-onchain`). Nothing the hub serves
//! is taken on its word:
//!
//! - the hub's signed `GET /hub` is read once per run and must be signed by the key
//!   the wallet pinned on first contact (or `--hub-npub`), before any unsigned NUT
//!   request, so a URL that now leads to another hub is refused;
//! - every keyset must have a NUT-02 version-2 id, unit `sat`, no fee and no expiry,
//!   and keys that hash to its id ([`hubledger::ehash::keyset_id_v2`]);
//! - every blind signature must carry a NUT-12 DLEQ proof that verifies against the
//!   keyset's key for its amount before it is unblinded;
//! - every signed answer (`/ehash/blind`, `/ehash/:npub`, `/ehash/redeem-onchain`,
//!   `/ehash/redeem/:id`) must be an envelope signed by the pinned key;
//! - a mint's `issuance_id` and a redemption's `redeem_id`, `script` and `sats` are
//!   recomputed here and must match;
//! - redirects are never followed (a redirected POST would carry bearer proofs
//!   elsewhere), and every amount is bounded and summed with overflow checks.
//!
//! The NUT answers themselves are unsigned (as in every Cashu mint), so a hub not on
//! this machine should be reached over `https://`.
//!
//! # Crash safety
//!
//! Every request that moves value is written to the wallet file, with the secrets and
//! blinding factors it needs, before it is sent (`pending_mints`, `pending_swaps`,
//! `pending_redeems`). The hub commits each request in one transaction and answers
//! after the commit, so a request whose answer never arrived either did nothing or
//! can be finished: a mint or a swap by asking for its signatures again
//! (`/v1/restore`), a redemption by sending it again (the hub answers a repeated
//! redemption with its stored record). A pending request is dropped only once the
//! hub has refused it outright (a 4xx other than 408 and 429) and `/v1/restore` and
//! `/v1/checkstate` show it did nothing; its inputs then go back to the wallet.
//! [`restore`] (`hb-miner ehash-restore`) finishes what is pending, rebuilding a
//! swap whose keyset is no longer active (a UTC day passed), and the next
//! `ehash-mint` sends a pending mint again first.
//!
//! One run at a time holds a wallet: `<wallet>.lock` is locked (`flock` on Unix) for
//! as long as a [`Session`] is open. The file is written to a fresh temporary file in
//! the same directory (`0600` on Unix), synced and renamed over the old one. On Unix
//! a wallet or key file group or world can read is refused.
//!
//! # The wallet file (format 1)
//!
//! A JSON object; every field but `format` may be absent in a new wallet:
//!
//! ```text
//! {
//!   "format": 1,
//!   "hub_url": "https://hub.example",            // the hub's API base; the mint URL is <hub_url>/ehash
//!   "hub_npub": "<64 hex>",                      // the hub key its envelopes must be signed by
//!   "chain": "signet",                            // the hub's chain, from its signed /hub
//!   "keysets": { "<keyset id>": { "unit": "sat", "keys": { "1": "<66 hex>", "2": ..., ... } } },
//!   "proofs": [ { "amount": 8, "id": "<keyset id>", "secret": "<64 hex>", "C": "<66 hex>",
//!                 "dleq": { "e": "<64 hex>", "s": "<64 hex>", "r": "<64 hex>" } } ],
//!   "spent_proofs": [ Proof ],                    // proofs the hub reported spent, kept as evidence
//!   "pending_mints":   [ { "id": "<issuance id>", "keyset_id", "amount", "body", "outputs": [Output], "created_ms" } ],
//!   "pending_swaps":   [ { "id": "<sha256 of body>", "purpose": "split" | "receive", "keyset_id",
//!                          "inputs": [Proof], "outputs": [Output], "body", "created_ms" } ],
//!   "pending_redeems": [ { "id": "<redeem id>", "address", "script", "sats", "inputs": [Proof], "body",
//!                          "created_ms", "error", "answer" } ],
//!   "sent":            [ { "token": "cashuB...", "amount", "memo", "ys": ["<66 hex>"], "created_ms" } ],
//!   "redemptions":     [ Redemption ]
//! }
//! ```
//!
//! An `Output` is `{ "amount", "secret", "r", "B_" }`: the secret (64 lowercase hex
//! characters, never a NUT-10 well-known secret), the blinding factor and the blinded
//! message. `body` is the exact request body sent, so a retry sends the same bytes.
//!
//! A [`Redemption`] is `{ "redeem_id", "sats", "address", "script", "queued_ms",
//! "ys", "envelope", "txid" }`: `envelope` is the hub's signed answer as it came (its
//! body holds `redeem_id`, `sats`, `script` and `queued_ms`), `txid` is filled in by
//! [`restore`] once the hub reports the payment. This list is what an auditor reads
//! to check that every redemption was paid on chain, to the satoshi.

use anyhow::{anyhow, bail, ensure, Context, Result};
use hubledger::canon::Envelope;
use hubledger::ehash::{
    self as cashu, BlindSignature, BlindedMessage, KeysetIdStr, Point, Proof, ProofDleq, PublicKey,
    SecretKey, Token,
};
use hubledger::nostr::{kinds, Event};
use hubledger::{Key32, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The wallet file's format version.
pub const WALLET_FORMAT: u32 = 1;
/// The most outputs one mint or swap request carries (`[ehash] max_outputs`).
pub const MAX_OUTPUTS: usize = 64;
/// The most inputs one swap or redemption carries (`[ehash] max_inputs`).
pub const MAX_INPUTS: usize = 256;
/// The most outputs one `ehash-mint` run makes, in requests of [`MAX_OUTPUTS`].
pub const MAX_MINT_OUTPUTS: usize = 64 * MAX_OUTPUTS;
/// The most keys a keyset may have.
pub const MAX_KEYSET_KEYS: usize = 64;
/// A wallet file larger than this is not read.
const MAX_WALLET_BYTES: u64 = 64 << 20;
/// A hub answer larger than this is not read to the end.
const MAX_ANSWER_BYTES: u64 = 4 << 20;
/// A refused answer is kept as evidence only up to this size.
const MAX_EVIDENCE_BYTES: usize = 64 << 10;
/// A key file larger than this is not read.
const MAX_KEY_FILE_BYTES: u64 = 4096;

// ---------------------------------------------------------------- secrets

/// Overwrites `b` with zeros in a way the optimiser keeps.
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: `x` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Overwrites a string's bytes with zeros, then empties it.
pub fn wipe_string(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8, and the string is emptied right after.
    wipe(unsafe { s.as_bytes_mut() });
    s.clear();
}

/// A buffer wiped when dropped.
struct WipeOnDrop(Vec<u8>);

impl Drop for WipeOnDrop {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// A random 32 bytes, from the OS random source (a fresh secp256k1 secret key, so
/// also a valid scalar). The caller wipes it.
fn random32() -> [u8; 32] {
    SigningKey::generate().secret_bytes()
}

// ---------------------------------------------------------------- the file

/// A keyset's public keys, as the hub served them and this wallet checked them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedKeyset {
    pub unit: String,
    /// Amount to compressed public key (66 hex characters).
    pub keys: BTreeMap<u64, String>,
}

/// One output of a pending request: what unblinds its signature. Its secret and
/// blinding factor are wiped when it is dropped and never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOutput {
    pub amount: u64,
    /// 64 lowercase hex characters.
    pub secret: String,
    /// The blinding factor, 64 hex characters.
    pub r: String,
    /// The blinded message, 66 hex characters.
    #[serde(rename = "B_")]
    pub b: String,
}

impl Drop for PendingOutput {
    fn drop(&mut self) {
        wipe_string(&mut self.secret);
        wipe_string(&mut self.r);
    }
}

impl Drop for PendingSwap {
    /// Its body holds the inputs' secrets.
    fn drop(&mut self) {
        wipe_string(&mut self.body);
    }
}

impl Drop for PendingRedeem {
    /// Its body holds the inputs' secrets.
    fn drop(&mut self) {
        wipe_string(&mut self.body);
    }
}

/// A string wiped when dropped (a token, say), however the scope is left.
pub struct SecretString(pub String);

impl Drop for SecretString {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

/// 32 secret bytes wiped when dropped.
struct Secret32([u8; 32]);

impl Drop for Secret32 {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The most of a refusal's text kept in a pending record.
pub const MAX_ERROR_BYTES: usize = 4096;

/// `s` cut to at most `max` bytes, at a character boundary.
pub fn cap_utf8(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

impl fmt::Debug for PendingOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOutput")
            .field("amount", &self.amount)
            .field("B_", &self.b)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingMint {
    /// The issuance id the hub will give it ([`hubledger::ehash::issuance_id`]).
    pub id: String,
    pub keyset_id: String,
    pub amount: u64,
    /// The exact `POST /ehash/blind` body, signed by the NIP-98 `payload` tag.
    pub body: String,
    pub outputs: Vec<PendingOutput>,
    pub created_ms: u64,
}

impl fmt::Debug for PendingMint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingMint")
            .field("id", &self.id)
            .field("keyset_id", &self.keyset_id)
            .field("amount", &self.amount)
            .field("outputs", &self.outputs)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingSwap {
    /// SHA-256 of `body`, hex.
    pub id: String,
    /// `split` (this wallet's proofs, to make change) or `receive` (a token's).
    pub purpose: String,
    pub keyset_id: String,
    pub inputs: Vec<Proof>,
    pub outputs: Vec<PendingOutput>,
    /// The exact body sent; it holds the inputs' secrets.
    pub body: String,
    pub created_ms: u64,
}

impl fmt::Debug for PendingSwap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSwap")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("keyset_id", &self.keyset_id)
            .field("inputs", &self.inputs.len())
            .field("outputs", &self.outputs)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRedeem {
    /// The redeem id the hub must give it ([`hubledger::ehash::redeem_id`]).
    pub id: String,
    pub address: String,
    /// The address's scriptPubKey, hex.
    pub script: String,
    pub sats: u64,
    pub inputs: Vec<Proof>,
    /// The exact body sent; it holds the inputs' secrets.
    pub body: String,
    pub created_ms: u64,
    /// Why the hub's last answer was refused, if it was: kept as evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The refused answer itself (when it was at most 64 KiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Value>,
}

impl fmt::Debug for PendingRedeem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRedeem")
            .field("id", &self.id)
            .field("address", &self.address)
            .field("sats", &self.sats)
            .field("inputs", &self.inputs.len())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// A token this wallet printed: its proofs left the wallet when it did. The token
/// is wiped when dropped and never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentToken {
    pub token: String,
    pub amount: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    /// The proofs' `Y`s, to ask the hub whether the token was claimed.
    pub ys: Vec<String>,
    pub created_ms: u64,
}

impl Drop for SentToken {
    fn drop(&mut self) {
        wipe_string(&mut self.token);
    }
}

impl fmt::Debug for SentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentToken")
            .field("amount", &self.amount)
            .field("memo", &self.memo)
            .field("ys", &self.ys)
            .finish_non_exhaustive()
    }
}

/// A redemption the hub accepted, with its signed receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redemption {
    pub redeem_id: String,
    pub sats: u64,
    pub address: String,
    /// The scriptPubKey paid, hex.
    pub script: String,
    pub queued_ms: u64,
    /// The burned proofs' `Y`s, hex.
    pub ys: Vec<String>,
    /// The hub's signed answer to `POST /ehash/redeem-onchain`, as it came.
    pub envelope: Envelope,
    /// The paying transaction, once the hub reports it (display hex).
    #[serde(default)]
    pub txid: Option<String>,
    /// When this wallet first asked (its own clock): no payment from before it counts
    /// for the redemption, whatever `queued_ms` the hub signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_ms: Option<u64>,
}

/// How far a receipt's `queued_ms` may be from this wallet's clock: before the request
/// was first made, or after now.
pub const MAX_RECEIPT_SKEW_MS: u64 = 2 * 3_600_000;

/// The wallet file (see the module documentation).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wallet {
    pub format: u32,
    #[serde(default)]
    pub hub_url: Option<String>,
    #[serde(default)]
    pub hub_npub: Option<Key32>,
    #[serde(default)]
    pub chain: Option<String>,
    #[serde(default)]
    pub keysets: BTreeMap<String, CachedKeyset>,
    #[serde(default)]
    pub proofs: Vec<Proof>,
    #[serde(default)]
    pub spent_proofs: Vec<Proof>,
    #[serde(default)]
    pub pending_mints: Vec<PendingMint>,
    #[serde(default)]
    pub pending_swaps: Vec<PendingSwap>,
    #[serde(default)]
    pub pending_redeems: Vec<PendingRedeem>,
    #[serde(default)]
    pub sent: Vec<SentToken>,
    #[serde(default)]
    pub redemptions: Vec<Redemption>,
}

impl fmt::Debug for Wallet {
    /// Never prints a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wallet")
            .field("hub_url", &self.hub_url)
            .field("hub_npub", &self.hub_npub)
            .field("chain", &self.chain)
            .field("proofs", &self.proofs.len())
            .field("balance", &self.balance())
            .field("spent_proofs", &self.spent_proofs.len())
            .field("pending_mints", &self.pending_mints)
            .field("pending_swaps", &self.pending_swaps)
            .field("pending_redeems", &self.pending_redeems)
            .field("sent", &self.sent)
            .field("redemptions", &self.redemptions.len())
            .finish()
    }
}

impl Default for Wallet {
    fn default() -> Self {
        Wallet {
            format: WALLET_FORMAT,
            hub_url: None,
            hub_npub: None,
            chain: None,
            keysets: BTreeMap::new(),
            proofs: Vec::new(),
            spent_proofs: Vec::new(),
            pending_mints: Vec::new(),
            pending_swaps: Vec::new(),
            pending_redeems: Vec::new(),
            sent: Vec::new(),
            redemptions: Vec::new(),
        }
    }
}

impl Wallet {
    /// Reads a wallet file; a missing one is a new, empty wallet. On Unix a file
    /// group or world can read is refused.
    pub fn load(path: &Path) -> Result<Wallet> {
        let f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Wallet::default()),
            Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
        };
        check_private(&f, path)?;
        let mut raw = WipeOnDrop(Vec::new());
        f.take(MAX_WALLET_BYTES + 1).read_to_end(&mut raw.0)?;
        ensure!(
            raw.0.len() as u64 <= MAX_WALLET_BYTES,
            "{} is larger than {MAX_WALLET_BYTES} bytes",
            path.display()
        );
        let w: Wallet = serde_json::from_slice(&raw.0)
            .with_context(|| format!("{} is not a wallet file", path.display()))?;
        ensure!(
            w.format == WALLET_FORMAT,
            "{} is wallet format {}; this hb-miner reads format {WALLET_FORMAT}",
            path.display(),
            w.format
        );
        Ok(w)
    }

    /// Writes the wallet: a fresh temporary file in the same directory (a random
    /// name, created exclusively, `0600` on Unix), synced, renamed over the old file,
    /// and the directory synced.
    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::create_dir_all(&dir)?;
        let name = path
            .file_name()
            .ok_or_else(|| anyhow!("{} names no file", path.display()))?
            .to_string_lossy()
            .into_owned();
        let mut bytes = WipeOnDrop(serde_json::to_vec_pretty(self)?);
        bytes.0.push(b'\n');
        let (tmp, mut f) = create_temp(&dir, &name)?;
        let written = (|| -> Result<()> {
            f.write_all(&bytes.0)?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);
        let renamed = written.and_then(|_| {
            std::fs::rename(&tmp, path)
                .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))
        });
        if renamed.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return renamed;
        }
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(&dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    /// The unspent proofs' total (a `u128`: proofs a hub signed may sum past
    /// `u64`).
    pub fn balance(&self) -> u128 {
        self.proofs.iter().map(|p| u128::from(p.amount)).sum()
    }

    /// The unspent proofs' totals by keyset id.
    pub fn by_keyset(&self) -> BTreeMap<String, (usize, u128)> {
        let mut m: BTreeMap<String, (usize, u128)> = BTreeMap::new();
        for p in &self.proofs {
            let e = m.entry(p.id.to_string()).or_default();
            e.0 += 1;
            e.1 += u128::from(p.amount);
        }
        m
    }

    /// The sats held in pending requests, which [`restore`] finishes.
    pub fn pending_sats(&self) -> u128 {
        let outs = |o: &[PendingOutput]| o.iter().map(|o| u128::from(o.amount)).sum::<u128>();
        self.pending_mints
            .iter()
            .map(|m| outs(&m.outputs))
            .sum::<u128>()
            + self
                .pending_swaps
                .iter()
                .map(|s| outs(&s.outputs))
                .sum::<u128>()
            + self
                .pending_redeems
                .iter()
                .map(|r| u128::from(r.sats))
                .sum::<u128>()
    }

    /// The cached sat keyset `id`'s keys, checked against the id again.
    pub fn keyset_keys(&self, id: &str) -> Option<Vec<(u64, PublicKey)>> {
        let k = self.keysets.get(id)?;
        if k.unit != cashu::UNIT {
            return None;
        }
        let keys = k
            .keys
            .iter()
            .map(|(a, p)| Ok((*a, cashu::parse_point_hex(p)?)))
            .collect::<Result<Vec<_>, cashu::EhashError>>()
            .ok()?;
        verify_keyset_id(id, cashu::UNIT, &keys).ok()?;
        Some(keys)
    }

    /// Adds proofs not already held (by secret, so by `Y`); returns how many.
    pub fn add_proofs(&mut self, proofs: impl IntoIterator<Item = Proof>) -> usize {
        let mut have: HashSet<String> = self.proofs.iter().map(|p| p.secret.clone()).collect();
        let mut n = 0;
        for p in proofs {
            if have.insert(p.secret.clone()) {
                self.proofs.push(p);
                n += 1;
            }
        }
        n
    }

    fn add_redemption(&mut self, r: Redemption) {
        if !self.redemptions.iter().any(|x| x.redeem_id == r.redeem_id) {
            self.redemptions.push(r);
        }
    }
}

/// A new file next to the wallet: a random name, created exclusively (so never a
/// file or link someone placed there), `0600` on Unix.
fn create_temp(dir: &Path, name: &str) -> Result<(PathBuf, std::fs::File)> {
    for _ in 0..16 {
        let mut r = random32();
        let tmp = dir.join(format!(
            ".{name}.tmp-{}-{}",
            std::process::id(),
            hex::encode(&r[..8])
        ));
        wipe(&mut r);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {}", tmp.display())),
        }
    }
    bail!("could not create a temporary file in {}", dir.display())
}

/// On Unix, refuses a file group or others can read: it holds secrets.
#[cfg(unix)]
pub fn check_private(f: &std::fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = f.metadata()?.permissions().mode();
    ensure!(
        mode & 0o077 == 0,
        "{} is readable by group or others (mode {:o}): it holds secrets; chmod 600 it",
        path.display(),
        mode & 0o777
    );
    Ok(())
}

#[cfg(not(unix))]
pub fn check_private(_: &std::fs::File, _: &Path) -> Result<()> {
    Ok(())
}

/// Reads a Nostr key file (an nsec or 64 hex characters): at most 4 KiB, and on
/// Unix not readable by group or others.
pub fn read_key_file(path: &Path) -> Result<SigningKey> {
    let f = std::fs::File::open(path)
        .with_context(|| format!("reading the key file {}", path.display()))?;
    check_private(&f, path)?;
    let mut raw = WipeOnDrop(Vec::new());
    f.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut raw.0)?;
    ensure!(
        raw.0.len() as u64 <= MAX_KEY_FILE_BYTES,
        "{} is larger than a key file",
        path.display()
    );
    let s = std::str::from_utf8(&raw.0).map_err(|_| anyhow!("{} holds no nsec", path.display()))?;
    SigningKey::parse(s).with_context(|| format!("{} holds no nsec", path.display()))
}

// ---------------------------------------------------------------- the lock

/// An exclusive hold on a wallet: `<wallet>.lock`, locked with `flock` on Unix (the
/// system lets go when the process ends, however it ends), created afresh and
/// removed on drop elsewhere.
pub struct WalletLock {
    /// Closed before the lock file is removed (on Windows a file still open cannot
    /// always be unlinked).
    _file: Option<std::fs::File>,
    #[cfg(not(unix))]
    path: PathBuf,
}

#[cfg(unix)]
mod sys {
    use std::os::raw::c_int;
    extern "C" {
        pub fn flock(fd: c_int, operation: c_int) -> c_int;
    }
    /// The same on Linux, the BSDs and macOS.
    pub const LOCK_EX: c_int = 2;
    pub const LOCK_NB: c_int = 4;
}

fn lock_path(wallet: &Path) -> PathBuf {
    let mut s = wallet.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

/// Takes the wallet's lock, or fails at once if another run holds it.
pub fn lock_wallet(wallet: &Path) -> Result<WalletLock> {
    let path = lock_path(wallet);
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        // SAFETY: flock acts on the descriptor alone, which `f` keeps open for as
        // long as the lock is held.
        if unsafe { sys::flock(f.as_raw_fd(), sys::LOCK_EX | sys::LOCK_NB) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::WouldBlock {
                bail!(
                    "another hb-miner is using {} (it holds {}): wait for it to finish",
                    wallet.display(),
                    path.display()
                );
            }
            return Err(e).with_context(|| format!("locking {}", path.display()));
        }
        Ok(WalletLock { _file: Some(f) })
    }
    #[cfg(not(unix))]
    {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(f) => Ok(WalletLock {
                _file: Some(f),
                path,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(
                "another hb-miner is using {} ({} exists); if none is running, remove it",
                wallet.display(),
                path.display()
            ),
            Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
        }
    }
}

#[cfg(not(unix))]
impl Drop for WalletLock {
    fn drop(&mut self) {
        drop(self._file.take());
        let _ = std::fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------- pure helpers

/// The hub's API base as the wallet stores it: scheme and host lower case, no
/// default port, no trailing `/`, and a mint URL (`…/ehash`) taken as its hub. No
/// user info, query, fragment, whitespace or control characters.
pub fn canonical_hub_url(url: &str) -> Result<String> {
    let url = url.trim();
    let bad = |why: &str| anyhow!("{url:?} is not a hub base URL: {why}");
    if url
        .bytes()
        .any(|c| c.is_ascii_whitespace() || c.is_ascii_control() || !c.is_ascii())
    {
        return Err(bad("it holds whitespace, control or non-ASCII characters"));
    }
    if url.contains(['?', '#', '@', '\\']) {
        return Err(bad(
            "give the base URL alone, without user info, a query or a fragment",
        ));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| bad("no http(s) scheme"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(bad("not http or https"));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(|| bad("an unclosed ["))?;
        if h.is_empty()
            || !h
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
        {
            return Err(bad("not an IPv6 address in [ ]"));
        }
        let port = match after {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .ok_or_else(|| bad("something after ]"))?,
            ),
        };
        (format!("[{}]", h.to_ascii_lowercase()), port)
    } else {
        let (h, p) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if h.is_empty()
            || !h
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_')
        {
            return Err(bad("not a host name or address"));
        }
        (h.to_ascii_lowercase(), p)
    };
    let port = match port {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return Err(bad("not a port"));
            }
            let n: u32 = p.parse().map_err(|_| bad("not a port"))?;
            if !(1..=65535).contains(&n) {
                return Err(bad("not a port"));
            }
            Some(n)
        }
    };
    let port = match (scheme.as_str(), port) {
        ("http", Some(80)) | ("https", Some(443)) => None,
        (_, p) => p,
    };
    let mut path = path.trim_end_matches('/');
    if let Some(p) = path.strip_suffix("/ehash") {
        path = p.trim_end_matches('/');
    }
    let port = port.map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{scheme}://{host}{port}{path}"))
}

/// The mint URL a token from this hub names.
pub fn mint_url(hub_url: &str) -> String {
    format!("{hub_url}/ehash")
}

/// Whether a URL's host is this machine (plain HTTP is fine there).
fn is_loopback_url(url: &str) -> bool {
    hub_api::nip98::origin(url).is_some_and(|o| hub_api::nip98::is_loopback(&o))
}

/// A checked sum.
pub fn total(amounts: impl IntoIterator<Item = u64>) -> Result<u64> {
    amounts
        .into_iter()
        .try_fold(0u64, |s, a| s.checked_add(a))
        .ok_or_else(|| anyhow!("the amounts sum past 2^64 - 1 sat"))
}

/// `amount` as Cashu denominations over the keyset's amounts (powers of two),
/// largest first and fewest outputs, in at most `limit` outputs. Refused, before
/// anything is allocated, when it would take more, or when the keyset lacks the
/// denominations it needs.
pub fn decompose(amount: u64, key_amounts: &[u64], limit: usize) -> Result<Vec<u64>> {
    let mut avail: Vec<u64> = key_amounts
        .iter()
        .copied()
        .filter(|a| a.is_power_of_two())
        .collect();
    avail.sort_unstable_by(|a, b| b.cmp(a));
    avail.dedup();
    let largest = avail.first().copied().unwrap_or(0);
    let mut out = Vec::new();
    let mut rest = amount;
    for a in avail {
        let n = rest / a;
        if n == 0 {
            continue;
        }
        ensure!(
            n <= (limit - out.len()) as u64,
            "{amount} sat takes more than {limit} outputs on this keyset (its largest key is \
             {largest} sat): refusing it"
        );
        out.extend(std::iter::repeat_n(a, n as usize));
        rest -= n * a;
    }
    ensure!(
        rest == 0,
        "the keyset has no keys to make {rest} of {amount} sat"
    );
    Ok(out)
}

/// Indices of proofs summing to exactly `amount`, or `None`. Greedy from the
/// largest is exact for powers of two: any exact subset that skips a power `c` it
/// could take holds smaller powers that sum to `c` exactly.
pub fn exact_subset(amounts: &[u64], amount: u64) -> Option<Vec<usize>> {
    let mut idx: Vec<usize> = (0..amounts.len()).collect();
    idx.sort_by(|a, b| amounts[*b].cmp(&amounts[*a]));
    let mut rest = amount;
    let mut out = Vec::new();
    for i in idx {
        if rest == 0 {
            break;
        }
        if amounts[i] <= rest {
            rest -= amounts[i];
            out.push(i);
        }
    }
    (rest == 0).then_some(out)
}

/// Indices of proofs covering `amount`: the smallest single proof that does, else
/// the largest first until they do. `None` if all of them do not.
pub fn covering_subset(amounts: &[u64], amount: u64) -> Option<Vec<usize>> {
    if let Some(i) = (0..amounts.len())
        .filter(|i| amounts[*i] >= amount)
        .min_by_key(|i| amounts[*i])
    {
        return Some(vec![i]);
    }
    let mut idx: Vec<usize> = (0..amounts.len()).collect();
    idx.sort_by(|a, b| amounts[*b].cmp(&amounts[*a]));
    let mut sum = 0u128;
    let mut out = Vec::new();
    for i in idx {
        if sum >= u128::from(amount) {
            break;
        }
        sum += u128::from(amounts[i]);
        out.push(i);
    }
    (sum >= u128::from(amount)).then_some(out)
}

/// Checks a keyset's keys against its id: a NUT-02 version-2 id (66 lowercase hex
/// characters, version `01`) that is `keyset_id_v2(keys, unit)`, every amount a
/// power of two, none twice, and at most [`MAX_KEYSET_KEYS`] of them. Version-1 ids
/// commit to neither amounts nor unit and are refused.
pub fn verify_keyset_id(id: &str, unit: &str, keys: &[(u64, PublicKey)]) -> Result<()> {
    cashu::check_keyset_id(id)?;
    ensure!(
        id.len() == 66 && id.starts_with("01"),
        "keyset {id} is not a version-2 keyset id: refusing it"
    );
    ensure!(
        !keys.is_empty() && keys.len() <= MAX_KEYSET_KEYS,
        "keyset {id} has {} keys",
        keys.len()
    );
    let mut seen = HashSet::new();
    for (a, _) in keys {
        cashu::check_amount(*a)?;
        ensure!(seen.insert(*a), "keyset {id} has two keys for {a} sat");
    }
    let want = cashu::keyset_id_v2(keys, unit, None, None);
    ensure!(
        want == id,
        "the hub served keys that do not hash to keyset id {id} (they hash to {want}): refusing them"
    );
    Ok(())
}

/// Builds `amounts`' outputs: fresh random secrets (64 lowercase hex, never a NUT-10
/// secret) and blinding factors.
pub fn new_outputs(amounts: &[u64]) -> Result<Vec<PendingOutput>> {
    amounts
        .iter()
        .map(|a| {
            let mut sb = random32();
            let secret = hex::encode(sb);
            wipe(&mut sb);
            let mut rb = random32();
            let r = SecretKey::from_slice(&rb);
            wipe(&mut rb);
            let r = r?;
            let b = cashu::blind_message(secret.as_bytes(), &r)?;
            Ok(PendingOutput {
                amount: *a,
                secret,
                r: hex::encode(r.secret_bytes()),
                b: hex::encode(b.serialize()),
            })
        })
        .collect()
}

fn blinded(outputs: &[PendingOutput], id: &str) -> Result<Vec<BlindedMessage>> {
    let id = KeysetIdStr::parse(id)?;
    outputs
        .iter()
        .map(|o| {
            Ok(BlindedMessage {
                amount: o.amount,
                id,
                b: Point(cashu::parse_point_hex(&o.b)?),
            })
        })
        .collect()
}

fn output_pairs(outputs: &[PendingOutput]) -> Result<Vec<(u64, [u8; 33])>> {
    outputs
        .iter()
        .map(|o| {
            let mut b = [0u8; 33];
            hex::decode_to_slice(&o.b, &mut b).context("an output's B_")?;
            Ok((o.amount, b))
        })
        .collect()
}

/// Checks a blind signature for `out` on keyset `id` (amount, id, the NUT-12 DLEQ
/// against the keyset's key) and unblinds it into a proof carrying its DLEQ and `r`.
pub fn unblind(
    keys: &[(u64, PublicKey)],
    id: &str,
    out: &PendingOutput,
    sig: &BlindSignature,
) -> Result<Proof> {
    ensure!(
        sig.amount == out.amount,
        "the hub signed amount {} for an output of {}",
        sig.amount,
        out.amount
    );
    ensure!(
        sig.id.as_str() == id,
        "the hub signed on keyset {} for an output on {id}",
        sig.id
    );
    let a = keys
        .iter()
        .find(|(amt, _)| *amt == out.amount)
        .map(|(_, k)| *k)
        .ok_or_else(|| anyhow!("keyset {id} has no key for amount {}", out.amount))?;
    let b = cashu::parse_point_hex(&out.b)?;
    let dleq = sig.dleq.ok_or_else(|| {
        anyhow!("the hub's signature carries no DLEQ proof (NUT-12): refusing it")
    })?;
    ensure!(
        cashu::dleq_verify(&a, &b, &sig.c.0, &dleq),
        "the hub's DLEQ proof does not verify against keyset {id}'s key for {} sat: refusing the signature",
        out.amount
    );
    let mut r = Secret32([0u8; 32]);
    hex::decode_to_slice(&out.r, &mut r.0)?;
    let r_key = SecretKey::from_slice(&r.0)?;
    let c = cashu::unblind_signature(&sig.c.0, &r_key, &a)?;
    let d = ProofDleq {
        e: dleq.e,
        s: dleq.s,
        r: r.0,
    };
    drop(r);
    // The output's own B_ must be its secret blinded by its r: a damaged record would
    // otherwise unblind into a proof no one can spend.
    ensure!(
        cashu::dleq_verify_proof(&a, out.secret.as_bytes(), &c, &d),
        "an output's secret and blinding factor do not match its B_: the record is damaged"
    );
    Ok(Proof {
        amount: out.amount,
        id: KeysetIdStr::parse(id)?,
        secret: out.secret.clone(),
        c: Point(c),
        dleq: Some(d),
        witness: None,
    })
}

fn ys_hex(proofs: &[Proof]) -> Result<Vec<String>> {
    proofs.iter().map(|p| Ok(hex::encode(p.y()?))).collect()
}

/// The first 16 characters of an id, for messages.
pub fn short_id(id: &str) -> String {
    id.chars().take(16).collect()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A NIP-98 `Authorization` value for `method` on `url`, with the `payload` tag
/// (SHA-256 of the exact body) when there is a body.
pub fn nip98_header(
    key: &SigningKey,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    now_secs: u64,
) -> String {
    let mut tags = vec![
        vec!["u".to_string(), url.to_string()],
        vec!["method".to_string(), method.to_string()],
    ];
    if let Some(b) = body {
        tags.push(vec![
            "payload".to_string(),
            hex::encode(hubledger::sha256(b)),
        ]);
    }
    let ev = Event::new_signed(key, kinds::HTTP_AUTH, tags, String::new(), now_secs);
    format!(
        "Nostr {}",
        base64_encode(&serde_json::to_vec(&ev).expect("an event serializes"))
    )
}

/// Standard base64 with padding (RFC 4648 §4).
pub fn base64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn now_ms() -> u64 {
    hubledger::util::now_ms()
}

// ---------------------------------------------------------------- HTTP

/// What a request came back as.
enum Answer {
    Ok(Value),
    /// The hub answered with an error status (4xx or 5xx).
    Refused(u16, String),
}

/// A refusal that says the hub did not do what was asked: a 4xx, but not a 408
/// (it may have done it after all) or a 429 (it may do it on a retry).
pub fn definitive(code: u16) -> bool {
    (400..500).contains(&code) && code != 408 && code != 429
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .redirects(0)
        .build()
}

fn read_json(r: ureq::Response) -> Result<Value> {
    let mut raw = Vec::new();
    r.into_reader()
        .take(MAX_ANSWER_BYTES + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        raw.len() as u64 <= MAX_ANSWER_BYTES,
        "the hub's answer is larger than {MAX_ANSWER_BYTES} bytes"
    );
    serde_json::from_slice(&raw).context("the hub's answer is not JSON")
}

fn answer(r: Result<ureq::Response, ureq::Error>, what: &str) -> Result<Answer> {
    match r {
        Ok(r) if (200..300).contains(&r.status()) => {
            Ok(Answer::Ok(read_json(r).with_context(|| what.to_string())?))
        }
        // Redirects are not followed (a POST's body holds bearer proofs) and are
        // not a refusal either: whatever is pending stays pending.
        Ok(r) => bail!(
            "{what}: the hub answered {} (to {:?}); redirects are not followed",
            r.status(),
            r.header("Location").unwrap_or("")
        ),
        Err(ureq::Error::Status(code, r)) => {
            let mut s = String::new();
            let _ = r.into_reader().take(4096).read_to_string(&mut s);
            s.retain(|c| !c.is_control());
            Ok(Answer::Refused(code, s))
        }
        Err(e) => Err(anyhow!(e)).with_context(|| format!("{what}: no answer from the hub")),
    }
}

/// What `/v1/checkstate` says of a request's inputs together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputsState {
    /// Every input is reported unspent.
    AllUnspent,
    /// Every input has a state, none is pending, and at least one is spent.
    Spent,
    /// Some input is pending, or has no (known) state.
    Unsure,
}

/// How a redemption request failed.
enum RedeemFailure {
    /// The hub answered with an error status.
    Refused(u16, String),
    /// The hub answered, and its receipt is wrong (kept as evidence).
    BadReceipt(anyhow::Error),
    /// No answer, or one that could not be read.
    Other(anyhow::Error),
}

impl RedeemFailure {
    fn into_error(self) -> anyhow::Error {
        match self {
            RedeemFailure::Refused(code, s) => {
                anyhow!("POST /ehash/redeem-onchain: the hub refused ({code}): {s}")
            }
            RedeemFailure::BadReceipt(e) | RedeemFailure::Other(e) => e,
        }
    }
}

/// A keyset as a hub served it, checked.
struct Served {
    id: String,
    keys: Vec<(u64, PublicKey)>,
}

/// Checks one served keyset: a version-2 id, unit `sat` (explicitly), no fee, no
/// expiry, at most 64 keys under canonical decimal amounts, hashing to its id.
fn parse_keyset(k: &Value) -> Result<Served> {
    let id = k["id"]
        .as_str()
        .ok_or_else(|| anyhow!("a keyset without an id"))?
        .to_string();
    ensure!(
        k["unit"].as_str() == Some(cashu::UNIT),
        "keyset {id} is not in sat"
    );
    for f in ["input_fee_ppk", "final_expiry"] {
        let v = &k[f];
        ensure!(
            v.is_null() || v.as_u64() == Some(0),
            "keyset {id} has {f} {v}: not supported"
        );
    }
    let obj = k["keys"]
        .as_object()
        .ok_or_else(|| anyhow!("keyset {id} has no keys"))?;
    ensure!(
        !obj.is_empty() && obj.len() <= MAX_KEYSET_KEYS,
        "keyset {id} has {} keys",
        obj.len()
    );
    let keys = obj
        .iter()
        .map(|(a, p)| {
            let amount: u64 = a
                .parse()
                .map_err(|_| anyhow!("keyset {id}: amount {a:?}"))?;
            ensure!(
                *a == amount.to_string(),
                "keyset {id}: amount {a:?} is not a canonical number"
            );
            let p = cashu::parse_point_hex(p.as_str().unwrap_or(""))
                .map_err(|e| anyhow!("keyset {id}, amount {amount}: {e}"))?;
            Ok((amount, p))
        })
        .collect::<Result<Vec<_>>>()?;
    verify_keyset_id(&id, cashu::UNIT, &keys)?;
    Ok(Served { id, keys })
}

/// A session against the wallet's hub, holding the wallet's lock.
pub struct Session {
    pub path: PathBuf,
    pub wallet: Wallet,
    agent: ureq::Agent,
    /// `--hub-npub`.
    given_npub: Option<Key32>,
    /// The hub key this run read from a signed `/hub`.
    checked: Option<Key32>,
    /// Lines for the user (progress, warnings), in order.
    pub notes: Vec<String>,
    _lock: WalletLock,
}

impl Session {
    /// Locks and opens the wallet at `path` for the hub `hub_api`; a wallet already
    /// bound to another hub, or pinned to another key than `hub_npub`, is refused.
    /// Without `hub_api` the wallet's own hub is used.
    pub fn open(path: &Path, hub_api: Option<&str>, hub_npub: Option<Key32>) -> Result<Session> {
        let lock = lock_wallet(path)?;
        let mut wallet = Wallet::load(path)?;
        if let Some(h) = hub_api {
            let h = canonical_hub_url(h)?;
            match &wallet.hub_url {
                Some(w) if *w != h => bail!(
                    "{} holds proofs of the hub at {w}, not {h}: use another wallet file for another hub",
                    path.display()
                ),
                Some(_) => {}
                None => wallet.hub_url = Some(h),
            }
        }
        if let (Some(g), Some(p)) = (hub_npub, wallet.hub_npub) {
            ensure!(
                g == p,
                "--hub-npub {} is not the hub key this wallet pinned ({})",
                hubledger::keys::npub_encode(&g),
                hubledger::keys::npub_encode(&p)
            );
        }
        Ok(Session {
            path: path.to_path_buf(),
            wallet,
            agent: agent(),
            given_npub: hub_npub,
            checked: None,
            notes: Vec::new(),
            _lock: lock,
        })
    }

    fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }

    pub fn save(&self) -> Result<()> {
        self.wallet.save(&self.path)
    }

    pub fn hub_url(&self) -> Result<String> {
        self.wallet.hub_url.clone().ok_or_else(|| {
            anyhow!(
                "{} is bound to no hub yet: give --hub-api",
                self.path.display()
            )
        })
    }

    fn url(&self, path: &str) -> Result<String> {
        Ok(format!("{}{path}", self.hub_url()?))
    }

    fn get(&self, url: &str, auth: Option<&str>) -> Result<Answer> {
        let mut req = self.agent.get(url);
        if let Some(a) = auth {
            req = req.set("Authorization", a);
        }
        answer(req.call(), &format!("GET {url}"))
    }

    fn post(&self, url: &str, body: &str, auth: Option<&str>) -> Result<Answer> {
        let mut req = self.agent.post(url).set("Content-Type", "application/json");
        if let Some(a) = auth {
            req = req.set("Authorization", a);
        }
        answer(req.send_string(body), &format!("POST {url}"))
    }

    fn ok(a: Answer, what: &str) -> Result<Value> {
        match a {
            Answer::Ok(v) => Ok(v),
            Answer::Refused(code, s) => bail!("{what}: the hub refused ({code}): {s}"),
        }
    }

    /// Reads the hub's signed `GET /hub` (once per run) and checks it: signed by the
    /// key it announces, that key `--hub-npub` if given and the pinned one if the
    /// wallet has one (else it is pinned: trust on first use), and a chain named. Run
    /// before any unsigned request, so a URL that now leads to another hub is refused.
    pub fn hub_key(&mut self) -> Result<Key32> {
        if let Some(k) = self.checked {
            return Ok(k);
        }
        let url = self.url("/hub")?;
        let env: Envelope = serde_json::from_value(Self::ok(self.get(&url, None)?, "GET /hub")?)
            .context("the hub's /hub answer is not a signed envelope")?;
        ensure!(
            env.verify(),
            "the hub's /hub answer is not signed by its key"
        );
        let announced = hubledger::parse_pubkey(env.body["pubkey"].as_str().unwrap_or(""))
            .context("the hub's /hub names no pubkey")?;
        ensure!(
            announced == env.hub_npub,
            "the hub announces a different key than it signs with"
        );
        let chain = env.body["chain"]
            .as_str()
            .filter(|c| !c.is_empty() && c.len() <= 32)
            .ok_or_else(|| anyhow!("the hub's /hub names no chain"))?
            .to_string();
        if let Some(g) = self.given_npub {
            ensure!(
                g == env.hub_npub,
                "the hub at {url} signs with {}, not --hub-npub {}: refusing it",
                hubledger::keys::npub_encode(&env.hub_npub),
                hubledger::keys::npub_encode(&g)
            );
        }
        match self.wallet.hub_npub {
            Some(p) => ensure!(
                p == env.hub_npub,
                "the hub now signs with {}, not the key this wallet pinned ({}): refusing it",
                hubledger::keys::npub_encode(&env.hub_npub),
                hubledger::keys::npub_encode(&p)
            ),
            None => {
                self.note(format!(
                    "Pinned the hub key {} (first contact).",
                    hubledger::keys::npub_encode(&env.hub_npub)
                ));
                self.wallet.hub_npub = Some(env.hub_npub);
            }
        }
        match &self.wallet.chain {
            Some(c) => ensure!(
                *c == chain,
                "the hub now says it is on {chain}, and this wallet's proofs are from {c}"
            ),
            None => self.wallet.chain = Some(chain),
        }
        if url.starts_with("http://") && !is_loopback_url(&url) {
            self.note(
                "The hub is reached over plain HTTP: its NUT answers are unsigned, so use https:// \
                 for a hub not on this machine.",
            );
        }
        self.checked = Some(env.hub_npub);
        Ok(env.hub_npub)
    }

    /// The body of a signed answer, after checking its signature and signer.
    fn signed_body(&mut self, v: Value, what: &str) -> Result<Value> {
        let env: Envelope = serde_json::from_value(v)
            .with_context(|| format!("{what}: the answer is not a signed envelope"))?;
        self.check_envelope(&env, what)?;
        Ok(env.body)
    }

    fn check_envelope(&mut self, env: &Envelope, what: &str) -> Result<()> {
        ensure!(
            env.verify(),
            "{what}: the envelope's signature does not verify"
        );
        let pinned = self.hub_key()?;
        ensure!(
            env.hub_npub == pinned,
            "{what}: signed by {}, not the pinned hub key {}",
            hubledger::keys::npub_encode(&env.hub_npub),
            hubledger::keys::npub_encode(&pinned)
        );
        Ok(())
    }

    /// A NIP-98 URL for this hub: its path, with `hub=<pubkey>` so the token is this
    /// hub's whatever origin it was reached at.
    fn auth_url(&mut self, path: &str) -> Result<String> {
        let hub = self.hub_key()?;
        let sep = if path.contains('?') { '&' } else { '?' };
        self.url(&format!("{path}{sep}hub={}", hub.hex()))
    }

    // ------------------------------------------------------------ keysets

    /// The keysets at `path`, each checked: its id (or `?`) and the keyset or why
    /// it was refused. One bad keyset does not hide the others.
    fn fetch_keysets(&self, path: &str) -> Result<Vec<(String, Result<Served>)>> {
        let url = self.url(path)?;
        let v = Self::ok(self.get(&url, None)?, &format!("GET {path}"))?;
        let list = v["keysets"]
            .as_array()
            .ok_or_else(|| anyhow!("GET {path}: no keysets list"))?;
        ensure!(list.len() <= 1024, "GET {path}: {} keysets", list.len());
        Ok(list
            .iter()
            .map(|k| {
                let id = k["id"].as_str().unwrap_or("?").to_string();
                (id, parse_keyset(k))
            })
            .collect())
    }

    fn cache_keyset(&mut self, id: &str, keys: &[(u64, PublicKey)]) {
        self.wallet.keysets.insert(
            id.to_string(),
            CachedKeyset {
                unit: cashu::UNIT.to_string(),
                keys: keys
                    .iter()
                    .map(|(a, p)| (*a, hex::encode(p.serialize())))
                    .collect(),
            },
        );
    }

    /// The hub's active sat keyset (`GET /ehash/v1/keys`), checked.
    pub fn active_keyset(&mut self) -> Result<(String, Vec<(u64, PublicKey)>)> {
        let sets = self.fetch_keysets("/ehash/v1/keys")?;
        let mut why = Vec::new();
        for (id, r) in sets {
            match r {
                Ok(s) => {
                    self.cache_keyset(&s.id, &s.keys);
                    return Ok((s.id, s.keys));
                }
                Err(e) => why.push(format!("{}: {e:#}", short_id(&id))),
            }
        }
        bail!(
            "the hub serves no usable active sat keyset ({})",
            if why.is_empty() {
                "none listed".to_string()
            } else {
                why.join("; ")
            }
        )
    }

    /// Keyset `id`'s keys: from the cache, else `GET /ehash/v1/keys/:id`, checked. A
    /// 16-character short id is resolved to the one full id it starts.
    pub fn keyset(&mut self, id: &str) -> Result<(String, Vec<(u64, PublicKey)>)> {
        cashu::check_keyset_id(id)?;
        ensure!(
            id.starts_with("01"),
            "keyset {id} is a version-1 id: not accepted"
        );
        let short = id.len() == 16;
        if let Some(k) = self.wallet.keyset_keys(id) {
            return Ok((id.to_string(), k));
        }
        if short {
            let full: Vec<String> = self
                .wallet
                .keysets
                .keys()
                .filter(|k| k.len() == 66 && k.starts_with(id))
                .cloned()
                .collect();
            ensure!(full.len() <= 1, "the short keyset id {id} is ambiguous");
            if let Some(f) = full.first() {
                if let Some(k) = self.wallet.keyset_keys(f) {
                    return Ok((f.clone(), k));
                }
            }
        }
        let sets = self.fetch_keysets(&format!("/ehash/v1/keys/{id}"))?;
        let mut found: Vec<Result<Served>> = sets
            .into_iter()
            .filter(|(k, _)| k == id || (short && k.len() == 66 && k.starts_with(id)))
            .map(|(_, r)| r)
            .collect();
        ensure!(
            found.len() <= 1,
            "the hub serves more than one keyset for {id}"
        );
        let s = found
            .pop()
            .ok_or_else(|| anyhow!("the hub does not serve keyset {id}"))??;
        self.cache_keyset(&s.id, &s.keys);
        Ok((s.id, s.keys))
    }

    // ------------------------------------------------------------ NUT-07, NUT-09

    /// The hub's state of each `Y` (`POST /ehash/v1/checkstate`): `UNSPENT`,
    /// `PENDING` or `SPENT`. Unsigned: a hub can lie here, so nothing is deleted on
    /// its word.
    pub fn check_states(&self, ys: &[String]) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for chunk in ys.chunks(MAX_INPUTS) {
            let asked: HashSet<String> = chunk.iter().map(|y| y.to_ascii_lowercase()).collect();
            let body = json!({ "Ys": chunk }).to_string();
            let v = Self::ok(
                self.post(&self.url("/ehash/v1/checkstate")?, &body, None)?,
                "POST /ehash/v1/checkstate",
            )?;
            let states = v["states"].as_array().ok_or_else(|| {
                anyhow!("POST /ehash/v1/checkstate: the answer has no states list")
            })?;
            for s in states.iter().take(chunk.len()) {
                // Only NUT-07's three states count; anything else is as if missing,
                // and a missing state is never read as spent.
                if let (Some(y), Some(st @ ("UNSPENT" | "PENDING" | "SPENT"))) =
                    (s["Y"].as_str(), s["state"].as_str())
                {
                    let y = y.to_ascii_lowercase();
                    if asked.contains(&y) {
                        out.insert(y, st.to_string());
                    }
                }
            }
        }
        Ok(out)
    }

    /// What the hub says of a request's inputs, all together.
    fn inputs_state(&self, proofs: &[Proof]) -> Result<InputsState> {
        let ys = ys_hex(proofs)?;
        let st = self.check_states(&ys)?;
        let states: Vec<Option<&str>> = ys.iter().map(|y| st.get(y).map(String::as_str)).collect();
        Ok(if states.iter().all(|s| *s == Some("UNSPENT")) {
            InputsState::AllUnspent
        } else if states.iter().all(|s| s.is_some())
            && !states.contains(&Some("PENDING"))
            && states.contains(&Some("SPENT"))
        {
            InputsState::Spent
        } else {
            InputsState::Unsure
        })
    }

    fn all_unspent(&self, proofs: &[Proof]) -> Result<bool> {
        Ok(self.inputs_state(proofs)? == InputsState::AllUnspent)
    }

    /// The signatures the hub already made for `outputs` (`POST /ehash/v1/restore`),
    /// by `B_`.
    fn restore_signatures(
        &self,
        keyset_id: &str,
        outputs: &[PendingOutput],
    ) -> Result<BTreeMap<String, BlindSignature>> {
        let msgs = blinded(outputs, keyset_id)?;
        let body = json!({ "outputs": msgs }).to_string();
        let v = Self::ok(
            self.post(&self.url("/ehash/v1/restore")?, &body, None)?,
            "POST /ehash/v1/restore",
        )?;
        let sigs_key = if v.get("signatures").is_some() {
            "signatures"
        } else {
            "promises"
        };
        let (Some(outs), Some(sigs)) = (v["outputs"].as_array(), v[sigs_key].as_array()) else {
            bail!("POST /ehash/v1/restore: no outputs and signatures");
        };
        ensure!(
            outs.len() == sigs.len() && outs.len() <= outputs.len(),
            "POST /ehash/v1/restore: {} outputs and {} signatures for {} asked",
            outs.len(),
            sigs.len(),
            outputs.len()
        );
        let outs: Vec<BlindedMessage> = serde_json::from_value(v["outputs"].clone())
            .context("POST /ehash/v1/restore: outputs")?;
        let sigs: Vec<BlindSignature> = serde_json::from_value(v[sigs_key].clone())
            .context("POST /ehash/v1/restore: signatures")?;
        Ok(outs
            .iter()
            .zip(sigs)
            .map(|(o, s)| (hex::encode(o.b.0.serialize()), s))
            .collect())
    }

    /// Unblinds every output from `sigs` (in order), all or nothing.
    fn finish_outputs(
        &mut self,
        keyset_id: &str,
        outputs: &[PendingOutput],
        sigs: &[BlindSignature],
    ) -> Result<Vec<Proof>> {
        ensure!(
            sigs.len() == outputs.len(),
            "the hub returned {} signatures for {} outputs",
            sigs.len(),
            outputs.len()
        );
        let (_, keys) = self.keyset(keyset_id)?;
        outputs
            .iter()
            .zip(sigs)
            .map(|(o, s)| unblind(&keys, keyset_id, o, s))
            .collect()
    }

    /// Recovers outputs from `/v1/restore`: the proofs of those the hub signed, and
    /// how many it had not.
    fn recover_outputs(
        &mut self,
        keyset_id: &str,
        outputs: &[PendingOutput],
    ) -> Result<(Vec<Proof>, usize)> {
        let sigs = self.restore_signatures(keyset_id, outputs)?;
        let (_, keys) = self.keyset(keyset_id)?;
        let mut proofs = Vec::new();
        let mut missing = 0;
        for o in outputs {
            match sigs.get(&o.b.to_ascii_lowercase()) {
                Some(s) => proofs.push(unblind(&keys, keyset_id, o, s)?),
                None => missing += 1,
            }
        }
        Ok((proofs, missing))
    }

    // ------------------------------------------------------------ mint

    /// The hub's mode B view of this miner (`GET /ehash/:npub`): its `mintable_sats`.
    pub fn mintable_sats(&mut self, key: &SigningKey) -> Result<u64> {
        let path = format!("/ehash/{}", key.npub());
        let url = self.auth_url(&path)?;
        let auth = nip98_header(key, "GET", &url, None, now_ms() / 1000);
        let v = Self::ok(self.get(&url, Some(&auth))?, &format!("GET {path}"))?;
        let body = self.signed_body(v, &format!("GET {path}"))?;
        body["mintable_sats"]
            .as_u64()
            .ok_or_else(|| anyhow!("GET {path} names no mintable_sats"))
    }

    fn complete_mint(&mut self, pm: &PendingMint, proofs: Vec<Proof>) -> Result<u64> {
        self.wallet.add_proofs(proofs);
        self.wallet.pending_mints.retain(|m| m.id != pm.id);
        self.save()?;
        Ok(pm.amount)
    }

    /// Sends a pending mint (again) and stores its proofs. The hub answers a repeated
    /// mint with the signatures it stored, debiting nothing more. A mint the hub
    /// refuses outright, and for which `/v1/restore` holds nothing, is dropped.
    fn send_mint(&mut self, key: &SigningKey, pm: &PendingMint) -> Result<u64> {
        let own = cashu::issuance_id(&key.pubkey(), &pm.keyset_id, &output_pairs(&pm.outputs)?);
        ensure!(
            own.hex() == pm.id,
            "the pending mint {} is not this key's ({}): give the key file it was made with",
            short_id(&pm.id),
            key.npub()
        );
        let url = self.auth_url("/ehash/blind")?;
        let auth = nip98_header(key, "POST", &url, Some(pm.body.as_bytes()), now_ms() / 1000);
        let a = self
            .post(&url, &pm.body, Some(&auth))
            .context("the mint is kept in the wallet: run ehash-restore (or ehash-mint again)")?;
        match a {
            Answer::Ok(v) => {
                let body = self.signed_body(v, "POST /ehash/blind")?;
                let got = body["issuance_id"].as_str().unwrap_or("");
                ensure!(
                    got == pm.id,
                    "POST /ehash/blind: the hub names issuance {got:?}, not {} (the outputs' own id)",
                    pm.id
                );
                let sigs: Vec<BlindSignature> = serde_json::from_value(body["signatures"].clone())
                    .context("POST /ehash/blind: signatures")?;
                let proofs = self.finish_outputs(&pm.keyset_id, &pm.outputs, &sigs)?;
                self.complete_mint(pm, proofs)
            }
            Answer::Refused(code, s) if definitive(code) => {
                let (proofs, missing) = self
                    .recover_outputs(&pm.keyset_id, &pm.outputs)
                    .context("the refused mint is kept: run ehash-restore")?;
                if missing == 0 {
                    return self.complete_mint(pm, proofs);
                }
                ensure!(
                    proofs.is_empty(),
                    "the hub signed {} of mint {}'s {} outputs: the record is kept",
                    proofs.len(),
                    short_id(&pm.id),
                    pm.outputs.len()
                );
                self.wallet.pending_mints.retain(|m| m.id != pm.id);
                self.save()?;
                bail!(
                    "POST /ehash/blind: the hub refused ({code}): {s}; nothing was minted, and the \
                     request is dropped"
                )
            }
            Answer::Refused(code, s) => bail!(
                "POST /ehash/blind: the hub failed ({code}): {s}; the mint is kept: run ehash-restore \
                 (or ehash-mint again)"
            ),
        }
    }

    // ------------------------------------------------------------ swap

    /// Swaps `inputs` (already out of `wallet.proofs`, checked by the caller) into
    /// fresh outputs of `amounts` on keyset `keyset_id`, the record on disk first.
    fn swap(
        &mut self,
        inputs: Vec<Proof>,
        amounts: &[u64],
        keyset_id: &str,
        purpose: &str,
    ) -> Result<Vec<Proof>> {
        let ps = self.new_swap(inputs, amounts, keyset_id, purpose)?;
        self.wallet.pending_swaps.push(ps.clone());
        self.save()?;
        self.send_swap(&ps)
    }

    fn new_swap(
        &self,
        inputs: Vec<Proof>,
        amounts: &[u64],
        keyset_id: &str,
        purpose: &str,
    ) -> Result<PendingSwap> {
        ensure!(
            !inputs.is_empty() && inputs.len() <= MAX_INPUTS,
            "{} inputs; a swap takes 1 to {MAX_INPUTS}",
            inputs.len()
        );
        ensure!(
            !amounts.is_empty() && amounts.len() <= MAX_OUTPUTS,
            "{} outputs; a swap gives 1 to {MAX_OUTPUTS}",
            amounts.len()
        );
        let total_in = total(inputs.iter().map(|p| p.amount))?;
        let total_out = total(amounts.iter().copied())?;
        ensure!(
            total_in == total_out,
            "a swap of {total_in} into {total_out}"
        );
        let outputs = new_outputs(amounts)?;
        let body =
            json!({ "inputs": inputs, "outputs": blinded(&outputs, keyset_id)? }).to_string();
        Ok(PendingSwap {
            id: hex::encode(hubledger::sha256(body.as_bytes())),
            purpose: purpose.to_string(),
            keyset_id: keyset_id.to_string(),
            inputs,
            outputs,
            body,
            created_ms: now_ms(),
        })
    }

    fn complete_swap(&mut self, ps: &PendingSwap, proofs: Vec<Proof>) -> Result<Vec<Proof>> {
        self.wallet.add_proofs(proofs.iter().cloned());
        self.wallet.pending_swaps.retain(|s| s.id != ps.id);
        self.save()?;
        Ok(proofs)
    }

    fn send_swap(&mut self, ps: &PendingSwap) -> Result<Vec<Proof>> {
        let a = self
            .post(&self.url("/ehash/v1/swap")?, &ps.body, None)
            .context("the swap is kept: run ehash-restore to finish it")?;
        match a {
            Answer::Ok(v) => {
                let sigs: Vec<BlindSignature> = serde_json::from_value(v["signatures"].clone())
                    .context("POST /ehash/v1/swap: signatures; the swap is kept")?;
                let proofs = self
                    .finish_outputs(&ps.keyset_id, &ps.outputs, &sigs)
                    .context("the swap is kept in the wallet as evidence")?;
                self.complete_swap(ps, proofs)
            }
            Answer::Refused(code, s) if definitive(code) => {
                self.settle_refused_swap(ps, &format!("the hub refused ({code}): {s}"))
            }
            Answer::Refused(code, s) => bail!(
                "POST /ehash/v1/swap: the hub failed ({code}): {s}; the swap is kept: run ehash-restore"
            ),
        }
    }

    /// A swap the hub refused outright: finished if `/v1/restore` holds its
    /// signatures after all; else, if its inputs are all unspent, they go (back)
    /// into the wallet and the record is dropped; else the record is kept.
    fn settle_refused_swap(&mut self, ps: &PendingSwap, why: &str) -> Result<Vec<Proof>> {
        let (proofs, missing) = self
            .recover_outputs(&ps.keyset_id, &ps.outputs)
            .with_context(|| format!("POST /ehash/v1/swap: {why}; the swap is kept"))?;
        if missing == 0 {
            return self.complete_swap(ps, proofs);
        }
        ensure!(
            proofs.is_empty(),
            "POST /ehash/v1/swap: {why}, and the hub signed {} of its {} outputs: the swap is kept",
            proofs.len(),
            ps.outputs.len()
        );
        let state = self
            .inputs_state(&ps.inputs)
            .with_context(|| format!("POST /ehash/v1/swap: {why}; the swap is kept"))?;
        let receive = ps.purpose == "receive";
        match state {
            InputsState::Spent if receive => {
                // A token someone else already claimed: none of this wallet's outputs
                // were signed and none of its own proofs were in it.
                self.wallet.pending_swaps.retain(|x| x.id != ps.id);
                self.save()?;
                bail!(
                    "POST /ehash/v1/swap: {why}; the token was already spent, and nothing was \
                     received"
                )
            }
            InputsState::Spent | InputsState::Unsure => bail!(
                "POST /ehash/v1/swap: {why}; its inputs are not all unspent (spent, pending or \
                 unknown), so the swap is kept: run ehash-restore"
            ),
            InputsState::AllUnspent if !receive => {
                // This wallet's own proofs, untouched: back into the wallet.
                self.wallet.pending_swaps.retain(|x| x.id != ps.id);
                let n = self.wallet.add_proofs(ps.inputs.iter().cloned());
                self.save()?;
                bail!(
                    "POST /ehash/v1/swap: {why}; nothing was swapped, and its {n} unspent proofs \
                     ({} sat) are back in the wallet",
                    total(ps.inputs.iter().map(|p| p.amount))?
                )
            }
            InputsState::AllUnspent => {
                // A token's proofs are never held as they are: their sender still knows
                // their secrets. With a DLEQ each, they are the hub's own signatures,
                // so the swap stays pending for ehash-restore to claim them. Without
                // one, a refusal on the active keyset means they are not the hub's.
                let keep = ps.inputs.iter().all(|p| p.dleq.is_some())
                    || self
                        .active_keyset()
                        .map_or(true, |(active, _)| active != ps.keyset_id);
                if keep {
                    bail!(
                        "POST /ehash/v1/swap: {why}; the token's proofs are unspent, and the swap \
                         is kept: run ehash-restore to claim them"
                    );
                }
                self.wallet.pending_swaps.retain(|x| x.id != ps.id);
                self.save()?;
                bail!(
                    "POST /ehash/v1/swap: {why}; the token's proofs carry no DLEQ proof and the \
                     hub refuses them on its active keyset, so they are not its own: nothing was \
                     received"
                )
            }
        }
    }

    /// Takes proofs worth exactly `amount` out of the wallet, swapping first if no
    /// subset is exact. Everything is checked before the wallet changes.
    fn take_exact(&mut self, amount: u64) -> Result<Vec<Proof>> {
        ensure!(amount > 0, "the amount must be above 0");
        let have = self.wallet.balance();
        ensure!(
            have >= u128::from(amount),
            "the wallet holds {have} sat, less than {amount}"
        );
        let amounts: Vec<u64> = self.wallet.proofs.iter().map(|p| p.amount).collect();
        if let Some(pick) = exact_subset(&amounts, amount) {
            return Ok(remove_indices(&mut self.wallet.proofs, pick));
        }
        let cover = covering_subset(&amounts, amount).expect("the balance covers it");
        ensure!(
            cover.len() <= MAX_INPUTS,
            "making {amount} sat takes more than {MAX_INPUTS} proofs: send a smaller amount"
        );
        let covered = total(cover.iter().map(|i| amounts[*i]))?;
        self.hub_key()?;
        let (keyset_id, keys) = self.active_keyset()?;
        let ka: Vec<u64> = keys.iter().map(|(a, _)| *a).collect();
        let mut outs = decompose(amount, &ka, MAX_OUTPUTS)?;
        outs.extend(decompose(covered - amount, &ka, MAX_OUTPUTS - outs.len())?);
        let inputs = remove_indices(&mut self.wallet.proofs, cover);
        self.note(format!(
            "Swapping {covered} sat into {amount} and {} sat of change.",
            covered - amount
        ));
        let made = self.swap(inputs, &outs, &keyset_id, "split")?;
        // The exact amount from the swap's own outputs, the change left in the wallet.
        let made_amounts: Vec<u64> = made.iter().map(|p| p.amount).collect();
        let pick = exact_subset(&made_amounts, amount)
            .ok_or_else(|| anyhow!("no exact {amount} sat after the swap"))?;
        let secrets: HashSet<String> = pick.iter().map(|i| made[*i].secret.clone()).collect();
        let mut taken = Vec::new();
        self.wallet.proofs.retain(|p| {
            if secrets.contains(&p.secret) {
                taken.push(p.clone());
                false
            } else {
                true
            }
        });
        ensure!(
            total(taken.iter().map(|p| p.amount))? == amount,
            "no exact {amount} sat after the swap"
        );
        Ok(taken)
    }

    // ------------------------------------------------------------ redeem

    fn send_redeem(&mut self, pr: &PendingRedeem) -> Result<Redemption, RedeemFailure> {
        let url = self
            .url("/ehash/redeem-onchain")
            .map_err(RedeemFailure::Other)?;
        let v = match self.post(&url, &pr.body, None) {
            Ok(Answer::Ok(v)) => v,
            Ok(Answer::Refused(code, s)) => return Err(RedeemFailure::Refused(code, s)),
            Err(e) => return Err(RedeemFailure::Other(e)),
        };
        match self.check_redeem(pr, &v) {
            Ok(r) => {
                self.wallet.add_redemption(r.clone());
                self.wallet.pending_redeems.retain(|x| x.id != pr.id);
                self.save().map_err(RedeemFailure::Other)?;
                Ok(r)
            }
            Err(e) => {
                let keep = serde_json::to_string(&v)
                    .map(|s| s.len() <= MAX_EVIDENCE_BYTES)
                    .unwrap_or(false);
                if let Some(p) = self
                    .wallet
                    .pending_redeems
                    .iter_mut()
                    .find(|x| x.id == pr.id)
                {
                    p.error = Some(cap_utf8(format!("{e:#}"), MAX_ERROR_BYTES));
                    p.answer = keep.then_some(v);
                }
                if let Err(se) = self.save() {
                    return Err(RedeemFailure::Other(se));
                }
                Err(RedeemFailure::BadReceipt(e.context(
                    "the hub's redemption receipt is wrong; the request is kept in pending_redeems as evidence",
                )))
            }
        }
    }

    fn check_redeem(&mut self, pr: &PendingRedeem, v: &Value) -> Result<Redemption> {
        let env: Envelope = serde_json::from_value(v.clone())
            .context("POST /ehash/redeem-onchain: the answer is not a signed envelope")?;
        self.check_envelope(&env, "POST /ehash/redeem-onchain")?;
        let b = &env.body;
        let rid = b["redeem_id"].as_str().unwrap_or("");
        ensure!(
            rid == pr.id,
            "the hub's redeem_id {rid:?} is not {} (the inputs' and script's own id)",
            pr.id
        );
        let script = b["script"].as_str().unwrap_or("");
        ensure!(
            script == pr.script,
            "the hub would pay script {script:?}, not {} ({})",
            pr.script,
            pr.address
        );
        let sats = b["sats"].as_u64().unwrap_or(0);
        ensure!(
            sats == pr.sats,
            "the hub would pay {sats} sat for {} sat of proofs",
            pr.sats
        );
        let queued_ms = b["queued_ms"]
            .as_u64()
            .ok_or_else(|| anyhow!("the hub's receipt has no queued_ms"))?;
        // A receipt dated before the request was made, or in the future, would let the
        // hub count an older payment for it, or put it off for ever.
        let now = now_ms();
        ensure!(
            queued_ms.saturating_add(MAX_RECEIPT_SKEW_MS) >= pr.created_ms
                && queued_ms <= now.saturating_add(MAX_RECEIPT_SKEW_MS),
            "the hub dates the redemption {queued_ms} ms, and it was asked for at {} ms, now is \
             {now} ms",
            pr.created_ms
        );
        Ok(Redemption {
            redeem_id: pr.id.clone(),
            sats,
            address: pr.address.clone(),
            script: pr.script.clone(),
            queued_ms,
            ys: ys_hex(&pr.inputs)?,
            envelope: env,
            txid: None,
            created_ms: Some(pr.created_ms),
        })
    }

    /// A redemption the hub refused outright: if its proofs are all unspent they go
    /// back into the wallet and the record is dropped; else it is kept.
    fn settle_refused_redeem(&mut self, pr: &PendingRedeem, code: u16, s: &str) -> anyhow::Error {
        let why = format!("POST /ehash/redeem-onchain: the hub refused ({code}): {s}");
        match self.all_unspent(&pr.inputs) {
            Ok(true) => {
                self.wallet.pending_redeems.retain(|x| x.id != pr.id);
                self.wallet.add_proofs(pr.inputs.iter().cloned());
                match self.save() {
                    Ok(()) => anyhow!("{why}; nothing was redeemed, and its proofs are back in the wallet"),
                    Err(e) => e,
                }
            }
            Ok(false) => anyhow!(
                "{why}; its proofs are not all unspent, so the redemption is kept: run ehash-restore"
            ),
            Err(e) => e.context(format!("{why}; the redemption is kept")),
        }
    }

    fn redeem_once(&mut self, pr: &PendingRedeem) -> Result<Redemption> {
        match self.send_redeem(pr) {
            Ok(r) => Ok(r),
            Err(RedeemFailure::Refused(code, s)) if definitive(code) => {
                Err(self.settle_refused_redeem(pr, code, &s))
            }
            Err(f) => Err(f
                .into_error()
                .context("the redemption is kept in the wallet: run ehash-restore to finish it")),
        }
    }

    fn fetch_txid(&mut self, rid: &str) -> Result<Option<String>> {
        ensure!(
            is_hex64(rid),
            "redemption id {rid:?} is not 64 hex characters"
        );
        let path = format!("/ehash/redeem/{rid}");
        let v = Self::ok(self.get(&self.url(&path)?, None)?, &format!("GET {path}"))?;
        let body = self.signed_body(v, &format!("GET {path}"))?;
        let named = body["redeem_id"]
            .as_str()
            .ok_or_else(|| anyhow!("GET {path}: the answer is missing redeem_id"))?;
        ensure!(
            named == rid,
            "GET {path}: the hub answers for redemption {named}"
        );
        match body["txid"].as_str().filter(|t| !t.is_empty()) {
            Some(t) => {
                ensure!(
                    is_hex64(t),
                    "GET {path}: txid {t:?} is not 64 lowercase hex"
                );
                Ok(Some(t.to_string()))
            }
            None => Ok(None),
        }
    }
}

fn remove_indices<T>(v: &mut Vec<T>, mut idx: Vec<usize>) -> Vec<T> {
    idx.sort_unstable_by(|a, b| b.cmp(a));
    idx.dedup();
    let mut out: Vec<T> = idx.into_iter().map(|i| v.remove(i)).collect();
    out.reverse();
    out
}

// ---------------------------------------------------------------- commands

/// How much `ehash-mint` mints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintAmount {
    /// This many sats, counting a pending mint this run finishes.
    Sats(u64),
    /// Everything `GET /ehash/:npub` says is mintable.
    All,
}

/// `hb-miner ehash-mint`: sends any pending mint again, then mints the rest of
/// `amount` on the active keyset in requests of at most [`MAX_OUTPUTS`] outputs.
/// Returns the sats added to the wallet.
pub fn mint(s: &mut Session, key: &SigningKey, amount: MintAmount) -> Result<u64> {
    s.hub_key()?;
    s.save()?;
    let mut minted = 0u64;
    for pm in s.wallet.pending_mints.clone() {
        s.note(format!(
            "Finishing the pending mint {} ({} sat).",
            short_id(&pm.id),
            pm.amount
        ));
        let n = s.send_mint(key, &pm)?;
        minted = minted
            .checked_add(n)
            .ok_or_else(|| anyhow!("minted amounts overflow"))?;
    }
    let amount = match amount {
        MintAmount::Sats(n) => {
            if minted > 0 {
                s.note(format!(
                    "The pending mint counts toward --amount {n}: {} sat more to mint.",
                    n.saturating_sub(minted)
                ));
            }
            n.saturating_sub(minted)
        }
        MintAmount::All => {
            let n = s.mintable_sats(key)?;
            if n == 0 && minted == 0 {
                bail!("the hub says nothing is mintable for {}", key.npub());
            }
            n
        }
    };
    if amount == 0 {
        return Ok(minted);
    }
    let (keyset_id, keys) = s.active_keyset()?;
    let ka: Vec<u64> = keys.iter().map(|(a, _)| *a).collect();
    let denoms = decompose(amount, &ka, MAX_MINT_OUTPUTS)?;
    let npub = key.pubkey();
    for chunk in denoms.chunks(MAX_OUTPUTS) {
        let outputs = new_outputs(chunk)?;
        let id = cashu::issuance_id(&npub, &keyset_id, &output_pairs(&outputs)?);
        let body =
            json!({ "keyset": keyset_id, "outputs": blinded(&outputs, &keyset_id)? }).to_string();
        let pm = PendingMint {
            id: id.hex(),
            keyset_id: keyset_id.clone(),
            amount: total(chunk.iter().copied())?,
            body,
            outputs,
            created_ms: now_ms(),
        };
        // On disk before it is sent: a lost answer is recovered from these.
        s.wallet.pending_mints.push(pm.clone());
        s.save()?;
        let n = s.send_mint(key, &pm)?;
        minted = minted
            .checked_add(n)
            .ok_or_else(|| anyhow!("minted amounts overflow"))?;
    }
    Ok(minted)
}

/// What `ehash-balance` reports.
#[derive(Debug, Clone, Default)]
pub struct BalanceReport {
    pub total: u128,
    pub by_keyset: BTreeMap<String, (usize, u128)>,
    pub pending: u128,
    /// The hub's state of the proofs, by state: (proofs, sats). `None` if not asked.
    pub states: Option<BTreeMap<String, (usize, u128)>>,
    pub mintable_sats: Option<u64>,
}

/// `hb-miner ehash-balance`. Online, the hub's signed `/hub` is checked first.
pub fn balance(s: &mut Session, key: Option<&SigningKey>, online: bool) -> Result<BalanceReport> {
    let mut rep = BalanceReport {
        total: s.wallet.balance(),
        by_keyset: s.wallet.by_keyset(),
        pending: s.wallet.pending_sats(),
        ..Default::default()
    };
    if online && s.wallet.hub_url.is_some() {
        s.hub_key()?;
        let ys = ys_hex(&s.wallet.proofs)?;
        match s.check_states(&ys) {
            Ok(st) => {
                let mut m: BTreeMap<String, (usize, u128)> = BTreeMap::new();
                for (p, y) in s.wallet.proofs.iter().zip(&ys) {
                    let state = st.get(y).cloned().unwrap_or_else(|| "UNKNOWN".into());
                    let e = m.entry(state).or_default();
                    e.0 += 1;
                    e.1 += u128::from(p.amount);
                }
                rep.states = Some(m);
            }
            Err(e) => s.note(format!("Could not check the proofs with the hub: {e:#}")),
        }
        if let Some(k) = key {
            rep.mintable_sats = Some(s.mintable_sats(k)?);
        }
        s.save()?;
    }
    Ok(rep)
}

/// `hb-miner ehash-send`: takes `amount` out of the wallet (swapping for change if
/// needed), records it in `sent` and returns the `cashuB` token.
pub fn send(s: &mut Session, amount: u64, memo: Option<String>) -> Result<String> {
    let hub = s.hub_url()?;
    let proofs = s.take_exact(amount)?;
    let token = Token {
        mint: mint_url(&hub),
        unit: cashu::UNIT.to_string(),
        memo: memo.clone(),
        proofs: proofs.clone(),
    };
    let encoded = match cashu::encode_token_v4(&token) {
        Ok(t) => t,
        Err(e) => {
            s.wallet.add_proofs(proofs);
            s.save()?;
            return Err(e.into());
        }
    };
    s.wallet.sent.push(SentToken {
        token: encoded.clone(),
        amount,
        memo,
        ys: ys_hex(&proofs)?,
        created_ms: now_ms(),
    });
    // Saved before it is printed, so a token is never handed out twice.
    s.save()?;
    Ok(encoded)
}

/// `hb-miner ehash-receive`: checks a token's mint is this wallet's hub (a wallet
/// bound to no hub needs `--hub-api`: a token's own URL is not followed), the hub's
/// signed `/hub`, the token's keysets against their ids and any DLEQ it carries, and
/// swaps it into fresh proofs.
pub fn receive(s: &mut Session, token: &str) -> Result<u64> {
    let t = cashu::parse_token(token.trim())?;
    ensure!(
        t.unit == cashu::UNIT,
        "the token is in {:?}; this wallet holds sat",
        t.unit
    );
    let mint = canonical_hub_url(&t.mint)?;
    match &s.wallet.hub_url {
        Some(h) => ensure!(
            *h == mint,
            "the token is from the mint at {}, and this wallet holds the hub at {h}'s",
            t.mint
        ),
        None => bail!(
            "{} is bound to no hub: give --hub-api {mint} if you trust that hub (a token's own \
             URL is not followed)",
            s.path.display()
        ),
    }
    ensure!(
        t.proofs.len() <= MAX_INPUTS,
        "the token holds {} proofs; a swap takes at most {MAX_INPUTS}",
        t.proofs.len()
    );
    s.hub_key()?;
    let mut seen = HashSet::new();
    let mut unverified = 0;
    for p in &t.proofs {
        ensure!(seen.insert(p.y()?), "the token holds the same proof twice");
        ensure!(
            !s.wallet.proofs.iter().any(|q| q.secret == p.secret),
            "the token holds a proof this wallet already has"
        );
        let (_, keys) = s.keyset(p.id.as_str())?;
        let a = keys
            .iter()
            .find(|(amt, _)| *amt == p.amount)
            .map(|(_, k)| *k)
            .ok_or_else(|| anyhow!("keyset {} has no key for {} sat", p.id, p.amount))?;
        match &p.dleq {
            Some(d) => ensure!(
                cashu::dleq_verify_proof(&a, p.secret.as_bytes(), &p.c.0, d),
                "a proof's DLEQ does not verify against keyset {}: the token is forged or damaged",
                p.id
            ),
            None => unverified += 1,
        }
    }
    if unverified > 0 {
        s.note(format!(
            "{unverified} proof(s) carry no DLEQ; the swap is their check."
        ));
    }
    let amount = total(t.proofs.iter().map(|p| p.amount))?;
    let (keyset_id, keys) = s.active_keyset()?;
    let ka: Vec<u64> = keys.iter().map(|(a, _)| *a).collect();
    let outs = decompose(amount, &ka, MAX_OUTPUTS)?;
    s.swap(t.proofs, &outs, &keyset_id, "receive")?;
    Ok(amount)
}

/// `hb-miner ehash-redeem`: redeems `amount` (all the wallet holds if `None`) to
/// `address` on the hub's chain, and keeps the hub's signed receipt.
pub fn redeem(s: &mut Session, address: &str, amount: Option<u64>) -> Result<Redemption> {
    s.hub_key()?;
    let chain = s
        .wallet
        .chain
        .clone()
        .ok_or_else(|| anyhow!("the hub's chain is not known"))?;
    let script = hubledger::btc::address_to_script(address, Some(&chain))
        .with_context(|| format!("{address} is not an address on {chain}"))?;
    let inputs = match amount {
        Some(n) => s.take_exact(n)?,
        None => {
            ensure!(!s.wallet.proofs.is_empty(), "the wallet holds no proofs");
            ensure!(
                s.wallet.proofs.len() <= MAX_INPUTS,
                "{} proofs; a redemption takes at most {MAX_INPUTS}: redeem a smaller --amount",
                s.wallet.proofs.len()
            );
            total(s.wallet.proofs.iter().map(|p| p.amount))?;
            std::mem::take(&mut s.wallet.proofs)
        }
    };
    let sats = match total(inputs.iter().map(|p| p.amount)) {
        Ok(n) => n,
        Err(e) => {
            s.wallet.add_proofs(inputs);
            return Err(e);
        }
    };
    let ys: Vec<[u8; 33]> = inputs.iter().map(|p| p.y()).collect::<Result<_, _>>()?;
    let id = cashu::redeem_id(&ys, &script);
    let body = json!({ "inputs": inputs, "address": address }).to_string();
    let pr = PendingRedeem {
        id: id.hex(),
        address: address.to_string(),
        script: hex::encode(&script),
        sats,
        inputs,
        body,
        created_ms: now_ms(),
        error: None,
        answer: None,
    };
    // On disk before it is sent; the hub answers a repeated redemption with its record.
    s.wallet.pending_redeems.push(pr.clone());
    s.save()?;
    s.redeem_once(&pr)
}

/// What `ehash-restore` did.
#[derive(Debug, Clone, Default)]
pub struct RestoreReport {
    pub mints_finished: usize,
    pub swaps_finished: usize,
    pub redeems_finished: usize,
    pub recovered_sats: u128,
    /// Proofs the hub reports spent, moved to `spent_proofs`.
    pub archived_spent: u128,
    /// Redemptions whose txid the hub now reports.
    pub txids_found: usize,
    /// Pending requests left, and anything that failed, each with why.
    pub left: Vec<String>,
}

fn restore_mint(s: &mut Session, pm: &PendingMint, key: Option<&SigningKey>) -> Result<u64> {
    let (proofs, missing) = s.recover_outputs(&pm.keyset_id, &pm.outputs)?;
    if missing == 0 {
        return s.complete_mint(pm, proofs);
    }
    ensure!(
        proofs.is_empty(),
        "the hub signed {} of its {} outputs: a mint is all or nothing; the record is kept",
        proofs.len(),
        pm.outputs.len()
    );
    match key {
        Some(k) => s.send_mint(k, pm),
        None => bail!(
            "the hub never signed it, so nothing was debited; run ehash-mint (or ehash-restore \
             --key-file) to send it again"
        ),
    }
}

fn restore_swap(s: &mut Session, ps: &PendingSwap) -> Result<u64> {
    let (proofs, missing) = s.recover_outputs(&ps.keyset_id, &ps.outputs)?;
    if missing == 0 {
        let got = total(proofs.iter().map(|p| p.amount))?;
        s.complete_swap(ps, proofs)?;
        return Ok(got);
    }
    ensure!(
        proofs.is_empty(),
        "the hub signed {} of its {} outputs: a swap is all or nothing; the record is kept",
        proofs.len(),
        ps.outputs.len()
    );
    match s.inputs_state(&ps.inputs)? {
        InputsState::AllUnspent => {}
        InputsState::Spent if ps.purpose == "receive" => {
            s.wallet.pending_swaps.retain(|x| x.id != ps.id);
            s.save()?;
            bail!("the token was spent elsewhere and none of its outputs were signed: dropped");
        }
        InputsState::Spent => {
            bail!("its inputs are spent and the hub returns none of its outputs' signatures: kept")
        }
        InputsState::Unsure => {
            bail!("the hub reports its inputs pending or not at all: kept, to try again later")
        }
    }
    // The hub never took it. Its keyset may no longer be active (a UTC day passed):
    // then its outputs are made again on today's, before it is sent.
    let (active, keys) = s.active_keyset()?;
    let ps = if ps.keyset_id == active {
        ps.clone()
    } else {
        let ka: Vec<u64> = keys.iter().map(|(a, _)| *a).collect();
        let amount = total(ps.outputs.iter().map(|o| o.amount))?;
        let outs = decompose(amount, &ka, MAX_OUTPUTS)?;
        let fresh = s.new_swap(ps.inputs.clone(), &outs, &active, &ps.purpose)?;
        s.note(format!(
            "Swap {}: its keyset is no longer active; made again on {}.",
            short_id(&ps.id),
            short_id(&active)
        ));
        s.wallet.pending_swaps.retain(|x| x.id != ps.id);
        s.wallet.pending_swaps.push(fresh.clone());
        s.save()?;
        fresh
    };
    let got = s.send_swap(&ps)?;
    total(got.iter().map(|p| p.amount))
}

/// `hb-miner ehash-restore`: finishes every pending mint, swap and redemption
/// (one failing does not stop the others), moves proofs the hub reports spent to
/// `spent_proofs`, and fills in redemptions' txids.
pub fn restore(s: &mut Session, key: Option<&SigningKey>) -> Result<RestoreReport> {
    let mut rep = RestoreReport::default();
    s.hub_key()?;
    s.save()?;

    for pm in s.wallet.pending_mints.clone() {
        match restore_mint(s, &pm, key) {
            Ok(n) => {
                rep.mints_finished += 1;
                rep.recovered_sats += u128::from(n);
            }
            Err(e) => rep.left.push(format!("mint {}: {e:#}", short_id(&pm.id))),
        }
    }

    for ps in s.wallet.pending_swaps.clone() {
        match restore_swap(s, &ps) {
            Ok(n) => {
                rep.swaps_finished += 1;
                rep.recovered_sats += u128::from(n);
            }
            Err(e) => rep.left.push(format!("swap {}: {e:#}", short_id(&ps.id))),
        }
    }

    for pr in s.wallet.pending_redeems.clone() {
        match s.redeem_once(&pr) {
            Ok(r) => {
                rep.redeems_finished += 1;
                rep.recovered_sats += u128::from(r.sats);
            }
            Err(e) => rep
                .left
                .push(format!("redemption {}: {e:#}", short_id(&pr.id))),
        }
    }

    // Proofs the hub reports spent (a token sent from a copy of this file, say) are
    // moved aside, not deleted: the answer is unsigned.
    if !s.wallet.proofs.is_empty() {
        match ys_hex(&s.wallet.proofs).and_then(|ys| Ok((s.check_states(&ys)?, ys))) {
            Ok((st, ys)) => {
                let spent: HashSet<String> = s
                    .wallet
                    .proofs
                    .iter()
                    .zip(&ys)
                    .filter(|(_, y)| st.get(*y).map(String::as_str) == Some("SPENT"))
                    .map(|(p, _)| p.secret.clone())
                    .collect();
                let (gone, kept): (Vec<Proof>, Vec<Proof>) = std::mem::take(&mut s.wallet.proofs)
                    .into_iter()
                    .partition(|p| spent.contains(&p.secret));
                s.wallet.proofs = kept;
                rep.archived_spent = gone.iter().map(|p| u128::from(p.amount)).sum();
                let have: HashSet<String> = s
                    .wallet
                    .spent_proofs
                    .iter()
                    .map(|p| p.secret.clone())
                    .collect();
                s.wallet
                    .spent_proofs
                    .extend(gone.into_iter().filter(|p| !have.contains(&p.secret)));
                s.save()?;
            }
            Err(e) => rep.left.push(format!("checking the proofs' states: {e:#}")),
        }
    }

    for i in 0..s.wallet.redemptions.len() {
        if s.wallet.redemptions[i].txid.is_some() {
            continue;
        }
        let rid = s.wallet.redemptions[i].redeem_id.clone();
        match s.fetch_txid(&rid) {
            Ok(Some(t)) => {
                s.wallet.redemptions[i].txid = Some(t);
                rep.txids_found += 1;
            }
            Ok(None) => {}
            Err(e) => rep
                .left
                .push(format!("redemption {}: {e:#}", short_id(&rid))),
        }
    }
    s.save()?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [u64; 32] = {
        let mut a = [0u64; 32];
        let mut i = 0;
        while i < 32 {
            a[i] = 1 << i;
            i += 1;
        }
        a
    };

    #[test]
    fn amounts_decompose_over_the_keyset() {
        assert_eq!(decompose(0, &ALL, 64).unwrap(), Vec::<u64>::new());
        assert_eq!(decompose(13, &ALL, 64).unwrap(), vec![8, 4, 1]);
        assert_eq!(
            decompose(1000, &ALL, 64).unwrap(),
            vec![512, 256, 128, 64, 32, 8]
        );
        let big = (3u64 << 31) + 5;
        assert_eq!(
            decompose(big, &ALL, 64).unwrap(),
            vec![1 << 31, 1 << 31, 1 << 31, 4, 1]
        );
        // A sparse keyset: refused before anything is allocated, however large.
        for amount in [65, 1 << 31, u64::MAX] {
            let e = decompose(amount, &[1], 64).unwrap_err().to_string();
            assert!(e.contains("more than 64 outputs"), "{e}");
        }
        assert!(decompose(u64::MAX, &ALL, MAX_MINT_OUTPUTS).is_err());
        assert!(decompose(3, &[2], 64)
            .unwrap_err()
            .to_string()
            .contains("no keys to make 1"));
        assert_eq!(decompose(6, &[2, 1, 2, 3], 64).unwrap(), vec![2, 2, 2]);
        assert_eq!(decompose(1 << 63, &[1 << 63], 1).unwrap(), vec![1u64 << 63]);
    }

    #[test]
    fn exact_and_covering_subsets() {
        let a = [512, 256, 128, 64, 32, 8];
        assert!(exact_subset(&a, 300).is_none(), "300 needs a 4");
        let pick = exact_subset(&a, 296).unwrap();
        assert_eq!(pick.iter().map(|i| a[*i]).sum::<u64>(), 296);
        let b = [8, 2, 2, 2, 2];
        assert_eq!(exact_subset(&b, 6).unwrap().len(), 3);
        assert!(exact_subset(&b, 7).is_none());
        assert_eq!(covering_subset(&a, 300), Some(vec![0]));
        let c = [4, 4, 1];
        let cov = covering_subset(&c, 7).unwrap();
        assert!(cov.iter().map(|i| c[*i]).sum::<u64>() >= 7);
        assert!(covering_subset(&c, 10).is_none());
        let huge = [1u64 << 63, 1 << 63, 1];
        assert_eq!(covering_subset(&huge, u64::MAX).map(|v| v.len()), Some(2));
    }

    #[test]
    fn sums_are_checked() {
        assert_eq!(total([1, 2, 3]).unwrap(), 6);
        assert!(total([1u64 << 63, 1 << 63]).is_err());
        let p = |amount: u64, s: &str| Proof {
            amount,
            id: KeysetIdStr::parse(&format!("01{}", "00".repeat(32))).unwrap(),
            secret: s.into(),
            c: Point(cashu::hash_to_curve(b"x").unwrap()),
            dleq: None,
            witness: None,
        };
        let mut w = Wallet::default();
        assert_eq!(
            w.add_proofs([p(1 << 63, "a"), p(1 << 63, "b"), p(1 << 63, "a")]),
            2
        );
        assert_eq!(w.balance(), 1u128 << 64);
        assert_eq!(w.by_keyset().values().next().unwrap().1, 1u128 << 64);
    }

    #[test]
    fn remove_indices_keeps_order() {
        let mut v = vec!['a', 'b', 'c', 'd'];
        assert_eq!(remove_indices(&mut v, vec![3, 1]), vec!['b', 'd']);
        assert_eq!(v, vec!['a', 'c']);
    }

    #[test]
    fn base64_matches_rfc4648() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(i.as_bytes()), o);
        }
    }

    #[test]
    fn hub_urls_are_canonical() {
        let c = |u: &str| canonical_hub_url(u);
        assert_eq!(c("HTTPS://Hub.Example/").unwrap(), "https://hub.example");
        assert_eq!(c("http://h:8080/ehash").unwrap(), "http://h:8080");
        assert_eq!(c("http://h/api/ehash/").unwrap(), "http://h/api");
        assert_eq!(c("http://h:80/").unwrap(), "http://h");
        assert_eq!(c("https://h:443").unwrap(), "https://h");
        assert_eq!(c("https://h:80").unwrap(), "https://h:80");
        assert_eq!(c("http://[::1]:8080/").unwrap(), "http://[::1]:8080");
        assert_eq!(c("http://[FE80::1]:80").unwrap(), "http://[fe80::1]");
        for bad in [
            "ftp://h",
            "h:8080",
            "http://h/?x=1",
            "http://h?x=1",
            "http://h#frag",
            "http://user:pass@h",
            "http://h :80",
            "http://h\u{7}",
            "http://",
            "http://h:0",
            "http://h:99999",
            "http://h:8x",
            "http://[::1",
            "http://[::1]x",
            "http://h\u{e9}",
            "http://h\\x",
        ] {
            assert!(c(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn outputs_are_fresh_hex_secrets() {
        let o = new_outputs(&[1, 2]).unwrap();
        assert_ne!(o[0].secret, o[1].secret);
        for x in &o {
            assert_eq!(x.secret.len(), 64);
            assert!(x
                .secret
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            cashu::check_secret(&x.secret).unwrap();
            let r = SecretKey::from_slice(&hex::decode(&x.r).unwrap()).unwrap();
            let b = cashu::blind_message(x.secret.as_bytes(), &r).unwrap();
            assert_eq!(hex::encode(b.serialize()), x.b);
            let d = format!("{x:?}");
            assert!(!d.contains(&x.secret) && !d.contains(&x.r), "{d}");
        }
    }

    /// A signature unblinds only with a DLEQ that verifies against the keyset's own key.
    #[test]
    fn unblinding_checks_the_dleq() {
        let ks = cashu::derive_keyset(&[7; 32], "regtest", 20_000);
        let keys = ks.public_keys();
        verify_keyset_id(&ks.id, "sat", &keys).unwrap();
        let out = new_outputs(&[4]).unwrap().remove(0);
        let b = cashu::parse_point_hex(&out.b).unwrap();
        let (c, dleq) = cashu::sign_blinded(&ks.key(4).unwrap().secret, &b).unwrap();
        let id = KeysetIdStr::parse(&ks.id).unwrap();
        let sig = BlindSignature {
            amount: 4,
            id,
            c: Point(c),
            dleq: Some(dleq),
        };
        let p = unblind(&keys, &ks.id, &out, &sig).unwrap();
        assert!(cashu::verify_proof(
            &ks.key(4).unwrap().secret,
            p.secret.as_bytes(),
            &p.c.0
        ));
        let mut bad = sig;
        bad.dleq.as_mut().unwrap().s[31] ^= 1;
        assert!(unblind(&keys, &ks.id, &out, &bad).is_err());
        let (c8, d8) = cashu::sign_blinded(&ks.key(8).unwrap().secret, &b).unwrap();
        let wrong = BlindSignature {
            amount: 4,
            id,
            c: Point(c8),
            dleq: Some(d8),
        };
        assert!(unblind(&keys, &ks.id, &out, &wrong).is_err());
        assert!(unblind(&keys, &ks.id, &out, &BlindSignature { dleq: None, ..sig }).is_err());
        // A damaged record: its secret is not the one blinded into B_.
        let mut damaged = out.clone();
        damaged.secret = "ab".repeat(32);
        let e = unblind(&keys, &ks.id, &damaged, &sig)
            .unwrap_err()
            .to_string();
        assert!(e.contains("damaged"), "{e}");
        // Keys that do not hash to the id, duplicate amounts and v1 ids are refused.
        let other = cashu::derive_keyset(&[8; 32], "regtest", 20_000);
        assert!(verify_keyset_id(&ks.id, "sat", &other.public_keys()).is_err());
        let mut dup = keys.clone();
        dup.push(keys[0]);
        let dup_id = cashu::keyset_id_v2(&dup, "sat", None, None);
        assert!(verify_keyset_id(&dup_id, "sat", &dup).is_err());
        let v1 = cashu::keyset_id_v1(&keys);
        assert!(verify_keyset_id(&v1, "sat", &keys).is_err());
    }

    #[test]
    fn served_keysets_are_strict() {
        let ks = cashu::derive_keyset(&[7; 32], "regtest", 1);
        let keys: serde_json::Map<String, Value> = ks
            .public_keys()
            .iter()
            .map(|(a, p)| (a.to_string(), json!(hex::encode(p.serialize()))))
            .collect();
        let good = json!({ "id": ks.id, "unit": "sat", "keys": keys });
        assert!(parse_keyset(&good).is_ok());
        let mut fee0 = good.clone();
        fee0["input_fee_ppk"] = json!(0);
        assert!(parse_keyset(&fee0).is_ok());
        let with = |f: &str, v: Value| {
            let mut k = good.clone();
            k[f] = v;
            parse_keyset(&k)
        };
        assert!(with("unit", json!("usd")).is_err());
        assert!(with("input_fee_ppk", json!(100)).is_err());
        assert!(with("input_fee_ppk", json!("0")).is_err());
        assert!(with("final_expiry", json!(1)).is_err());
        let mut no_unit = good.clone();
        no_unit.as_object_mut().unwrap().remove("unit");
        assert!(parse_keyset(&no_unit).is_err());
        let mut odd = keys.clone();
        let v = odd.remove("1").unwrap();
        odd.insert("01".into(), v);
        assert!(
            with("keys", Value::Object(odd)).is_err(),
            "a non-canonical amount"
        );
    }

    #[test]
    fn the_wallet_file_round_trips_is_private_and_locked() {
        let dir = std::env::temp_dir().join(format!("hb-wallet-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.json");
        let _ = std::fs::remove_file(&path);
        let json = |w: &Wallet| serde_json::to_value(w).unwrap();
        assert_eq!(
            json(&Wallet::load(&path).unwrap()),
            json(&Wallet::default())
        );
        let mut w = Wallet {
            hub_url: Some("http://h".into()),
            ..Default::default()
        };
        let ks = cashu::derive_keyset(&[7; 32], "regtest", 1);
        w.keysets.insert(
            ks.id.clone(),
            CachedKeyset {
                unit: "sat".into(),
                keys: ks
                    .public_keys()
                    .iter()
                    .map(|(a, p)| (*a, hex::encode(p.serialize())))
                    .collect(),
            },
        );
        w.save(&path).unwrap();
        w.save(&path).unwrap();
        let back = Wallet::load(&path).unwrap();
        assert_eq!(json(&back), json(&w));
        assert!(back.keyset_keys(&ks.id).is_some());
        let mut other_unit = back.clone();
        other_unit.keysets.get_mut(&ks.id).unwrap().unit = "usd".into();
        assert!(other_unit.keyset_keys(&ks.id).is_none());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "no temporary file is left");
        {
            let _held = lock_wallet(&path).unwrap();
            let e = lock_wallet(&path).err().unwrap().to_string();
            assert!(e.contains("another hb-miner"), "{e}");
        }
        drop(lock_wallet(&path).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let e = Wallet::load(&path).unwrap_err().to_string();
            assert!(e.contains("readable by group or others"), "{e}");
        }
        std::fs::write(&path, r#"{"format": 1, "extra": true}"#).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(Wallet::load(&path).is_err(), "unknown fields are refused");
        let key = dir.join("k.nsec");
        std::fs::write(&key, SigningKey::from_seed("k").nsec()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_key_file(&key).is_err());
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            read_key_file(&key).unwrap().pubkey(),
            SigningKey::from_seed("k").pubkey()
        );
        std::fs::write(&key, "x".repeat(5000)).unwrap();
        assert!(read_key_file(&key).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn errors_are_capped_at_a_char_boundary() {
        assert_eq!(cap_utf8("abc".into(), 10), "abc");
        assert_eq!(cap_utf8("abcdef".into(), 4), "abcd");
        let s = "é".repeat(3000);
        let c = cap_utf8(s, MAX_ERROR_BYTES);
        assert!(c.len() <= MAX_ERROR_BYTES && c.len() >= MAX_ERROR_BYTES - 1);
        assert!(c.chars().all(|ch| ch == 'é'));
    }

    #[test]
    fn ids_are_shortened_safely() {
        assert_eq!(short_id("abc"), "abc");
        assert_eq!(short_id(&"a".repeat(40)).len(), 16);
        assert!(is_hex64(&"ab".repeat(32)));
        assert!(!is_hex64(&"AB".repeat(32)));
        assert!(!is_hex64("../../x"));
        assert!(definitive(400) && definitive(404) && definitive(422));
        assert!(!definitive(408) && !definitive(429) && !definitive(500) && !definitive(307));
    }
}

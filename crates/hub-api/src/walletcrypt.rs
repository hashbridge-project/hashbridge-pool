//! `[wallet] descriptor_file` encrypted at rest (`HBENC1`): the hot key's descriptors sealed with
//! ChaCha20-Poly1305 under a key from a key file or a passphrase, so that a copy of the file
//! (a backup, a volume snapshot) is not the hub's money. A file that does not start with the
//! magic is read as plain text, as before.
//!
//! The envelope, every integer big-endian:
//!
//! ```text
//! "HBENC1\n" | kdf u8 | iterations u32 | salt [16] | nonce [12] | ciphertext || tag [16]
//! ```
//!
//! `kdf` 1: a key file, 32 bytes (raw or 64 hex digits), stretched by PBKDF2-HMAC-SHA256 over the
//! salt for `iterations` (1) rounds. `kdf` 2: a passphrase, PBKDF2-HMAC-SHA256 with at least
//! [`MIN_PASSPHRASE_ROUNDS`]. Everything before the ciphertext is the AEAD's associated data, so
//! a header changed in place fails like a wrong key.

use anyhow::{bail, Context, Result};
use bdk_wallet::bitcoin::hashes::{hmac, sha256, Hash, HashEngine};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

/// What an encrypted descriptor file starts with.
pub const MAGIC: &[u8] = b"HBENC1\n";
const KDF_KEY_FILE: u8 = 1;
const KDF_PASSPHRASE: u8 = 2;
/// The fewest PBKDF2 rounds a passphrase is stretched by, written or read.
pub const MIN_PASSPHRASE_ROUNDS: u32 = 200_000;
/// What `hb-hub encrypt-wallet` uses for a passphrase.
pub const PASSPHRASE_ROUNDS: u32 = 600_000;
const HEADER_LEN: usize = 7 + 1 + 4 + 16 + 12;

/// What opens an encrypted descriptor file.
pub enum WalletSecret {
    /// The 32 bytes of a key file.
    Key(Zeroizing<Vec<u8>>),
    Passphrase(Zeroizing<String>),
}

impl WalletSecret {
    /// The secret `[wallet] descriptor_key_file` or `descriptor_passphrase_env` names, if either.
    pub fn from_config(
        key_file: Option<&str>,
        passphrase_env: Option<&str>,
    ) -> Result<Option<Self>> {
        match (key_file, passphrase_env) {
            (Some(_), Some(_)) => bail!("a key file or a passphrase, not both"),
            (Some(f), None) => Ok(Some(Self::Key(read_key_file(f)?))),
            (None, Some(var)) => {
                let p = std::env::var(var)
                    .with_context(|| format!("the wallet passphrase variable {var} is not set"))?;
                if p.is_empty() {
                    bail!("the wallet passphrase variable {var} is empty");
                }
                Ok(Some(Self::Passphrase(Zeroizing::new(p))))
            }
            (None, None) => Ok(None),
        }
    }
}

/// A key file: 32 bytes, raw or as 64 hex digits, that only its owner can read.
pub fn read_key_file(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("reading {path}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "{path} is readable by others (mode {:o}): chmod 600 it",
                mode & 0o777
            );
        }
    }
    let raw = Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {path}"))?);
    let text = std::str::from_utf8(&raw).map(str::trim).unwrap_or("");
    if text.len() == 64 {
        if let Ok(key) = hex::decode(text) {
            return Ok(Zeroizing::new(key));
        }
    }
    if raw.len() == 32 {
        return Ok(Zeroizing::new(raw.to_vec()));
    }
    bail!("{path}: a key file holds 32 bytes, raw or as 64 hex digits")
}

/// A new key file at `path`, mode 0600; refused if it exists.
pub fn new_key_file(path: &std::path::Path) -> Result<()> {
    let mut key = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key[..]);
    let text = Zeroizing::new(hex::encode(&key[..]));
    write_private(path, text.as_bytes())
}

/// Write `bytes` to a new file only its owner can read, whole or not at all: written to
/// `<path>.tmp` (mode 0600), synced, then renamed onto `path`, so that a crash leaves no
/// half-written file where a reader (the hub's watch on `psbt_dir`, a restart reading a
/// descriptor) would find it. Refused if `path` exists.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if path.exists() {
        bail!("{} exists", path.display());
    }
    let name = path
        .file_name()
        .with_context(|| format!("{} is not a file name", path.display()))?;
    let mut tmp_name = name.to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    // One left by a crash.
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        // The rename itself, on disk.
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// PBKDF2-HMAC-SHA256, one 32-byte block (RFC 8018).
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32) -> Zeroizing<[u8; 32]> {
    let keyed = hmac::HmacEngine::<sha256::Hash>::new(password);
    let mut e = keyed.clone();
    e.input(salt);
    e.input(&1u32.to_be_bytes());
    let mut u = Zeroizing::new(hmac::Hmac::<sha256::Hash>::from_engine(e).to_byte_array());
    let mut out = Zeroizing::new(*u);
    for _ in 1..rounds {
        let mut e = keyed.clone();
        e.input(&u[..]);
        *u = hmac::Hmac::<sha256::Hash>::from_engine(e).to_byte_array();
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
    out
}

fn derive(secret: &WalletSecret, salt: &[u8], rounds: u32) -> Zeroizing<[u8; 32]> {
    match secret {
        WalletSecret::Key(k) => pbkdf2_sha256(k, salt, rounds),
        WalletSecret::Passphrase(p) => pbkdf2_sha256(p.as_bytes(), salt, rounds),
    }
}

/// `plain` sealed in an `HBENC1` envelope.
pub fn encrypt(plain: &[u8], secret: &WalletSecret) -> Result<Vec<u8>> {
    let (kdf, rounds) = match secret {
        WalletSecret::Key(_) => (KDF_KEY_FILE, 1),
        WalletSecret::Passphrase(_) => (KDF_PASSPHRASE, PASSPHRASE_ROUNDS),
    };
    encrypt_with(plain, secret, kdf, rounds)
}

fn encrypt_with(plain: &[u8], secret: &WalletSecret, kdf: u8, rounds: u32) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
    out.extend_from_slice(MAGIC);
    out.push(kdf);
    out.extend_from_slice(&rounds.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let key = derive(secret, &salt, rounds);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &out,
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypting the descriptors failed"))?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Whether `bytes` is an `HBENC1` envelope.
pub fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// The text an `HBENC1` envelope seals.
pub fn decrypt(bytes: &[u8], secret: &WalletSecret) -> Result<Zeroizing<String>> {
    if !is_encrypted(bytes) {
        bail!("not an HBENC1 file");
    }
    if bytes.len() < HEADER_LEN + 16 {
        bail!("an HBENC1 file cut short");
    }
    let kdf = bytes[7];
    let rounds = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    let salt = &bytes[12..28];
    let nonce = &bytes[28..40];
    match (kdf, secret) {
        (KDF_KEY_FILE, WalletSecret::Key(_)) => {}
        (KDF_PASSPHRASE, WalletSecret::Passphrase(_)) => {
            if rounds < MIN_PASSPHRASE_ROUNDS {
                bail!("an HBENC1 passphrase stretched only {rounds} rounds: encrypt it again");
            }
        }
        (KDF_KEY_FILE, _) => bail!("this file was encrypted with a key file, not a passphrase"),
        (KDF_PASSPHRASE, _) => bail!("this file was encrypted with a passphrase, not a key file"),
        (k, _) => bail!("HBENC1 key derivation {k} unknown"),
    }
    if rounds == 0 || rounds > 100_000_000 {
        bail!("HBENC1 rounds {rounds} out of range");
    }
    let key = derive(secret, salt, rounds);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: &bytes[HEADER_LEN..],
                    aad: &bytes[..HEADER_LEN],
                },
            )
            .map_err(|_| {
                anyhow::anyhow!(
                    "cannot open it: the wrong key or passphrase, or the file was altered"
                )
            })?,
    );
    let text = std::str::from_utf8(&plain).context("decrypted descriptors are not text")?;
    Ok(Zeroizing::new(text.to_string()))
}

/// A descriptor file's text: decrypted when it is an `HBENC1` envelope, which needs `secret`;
/// as it is otherwise.
pub fn read_descriptor_text(
    path: &str,
    secret: Option<&WalletSecret>,
) -> Result<Zeroizing<String>> {
    let bytes = Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {path}"))?);
    if is_encrypted(&bytes) {
        let secret = secret.with_context(|| {
            format!(
                "{path} is encrypted (HBENC1): set wallet.descriptor_key_file or \
                 wallet.descriptor_passphrase_env"
            )
        })?;
        return decrypt(&bytes, secret).with_context(|| path.to_string());
    }
    let text = std::str::from_utf8(&bytes).with_context(|| format!("{path}: not text"))?;
    Ok(Zeroizing::new(text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7914 §11's PBKDF2-HMAC-SHA256 vector (first 32 bytes of its 64).
    #[test]
    fn pbkdf2_matches_its_published_vector() {
        let k = pbkdf2_sha256(b"passwd", b"salt", 1);
        assert_eq!(
            hex::encode(&k[..]),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        let k = pbkdf2_sha256(b"password", b"salt", 4096);
        assert_eq!(
            hex::encode(&k[..]),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn a_sealed_file_opens_with_its_key_and_nothing_else() {
        let key = WalletSecret::Key(Zeroizing::new(vec![7; 32]));
        let sealed = encrypt(b"wpkh(xprv...)\n", &key).unwrap();
        assert!(is_encrypted(&sealed));
        assert_eq!(&decrypt(&sealed, &key).unwrap()[..], "wpkh(xprv...)\n");
        let other = WalletSecret::Key(Zeroizing::new(vec![8; 32]));
        assert!(decrypt(&sealed, &other).is_err());
        let pass = WalletSecret::Passphrase(Zeroizing::new("x".into()));
        assert!(decrypt(&sealed, &pass).is_err());
        // Any byte changed, the header's included, and it does not open.
        for i in [7, 9, 13, 30, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(decrypt(&bad, &key).is_err(), "byte {i}");
        }
    }

    #[test]
    fn a_passphrase_is_stretched_and_a_weak_one_is_refused() {
        let pass = WalletSecret::Passphrase(Zeroizing::new("correct horse".into()));
        let sealed = encrypt_with(b"desc", &pass, KDF_PASSPHRASE, MIN_PASSPHRASE_ROUNDS).unwrap();
        assert_eq!(&decrypt(&sealed, &pass).unwrap()[..], "desc");
        let weak = encrypt_with(b"desc", &pass, KDF_PASSPHRASE, 1_000).unwrap();
        let err = decrypt(&weak, &pass).unwrap_err();
        assert!(err.to_string().contains("rounds"), "{err}");
    }
}

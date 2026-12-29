//! What the auditor keeps between runs (`[rules] state_file`), in one JSON file of
//! two parts: `scan`, the chain a [`crate::NodeSources`] has read, and `audit`, what
//! the rules remember of the hub ([`Memory`]). Each part is read and written alone,
//! so either owner keeps the other's.
//!
//! Format version 2. A version-1 file is the scan part alone, as runs before the
//! audit part wrote it: it is read as that, with no memory, which is a first run's.
//!
//! A run holds [`Lock`] from its first read of the file to its last write, so two
//! at once (a cron's federation and upstream audits, `watch` and a manual `run`)
//! take turns rather than lose each other's updates; each writes through a
//! temporary file of its own. A file that does not read is an error, never a fresh
//! start: a fresh start forgets what the hub was held to.

use hubledger::nostr::Event;
use hubledger::Key32;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

/// The state file's format.
pub const VERSION: u64 = 2;

/// What the rules remember of one hub between runs. Empty on a first run, which
/// can only take the hub at its word for what it serves now; the report says so.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    /// The hub this is about: the key the miner configured.
    pub hub: Option<Key32>,
    /// The hub's policy when this auditor first read it, and the longest receipt
    /// retention it has published since.
    pub first_seen: Option<HubPolicy>,
    /// The hub's upstream terms chain at this auditor's last read of it.
    pub terms_read: Option<TermsRead>,
    /// When this auditor first saw the hub serve an upstream path. A path it has
    /// served cannot go: its upstream dues and the split stay to be checked.
    #[serde(default)]
    pub upstream_seen_ms: Option<u64>,
    /// Each upstream day's due as this auditor recomputed it, which rule 5 still
    /// counts once the hub's retention has deleted that day's receipts.
    #[serde(default)]
    pub upstream_dues: Option<KeptDues>,
    /// The hub's mode B mint as this auditor last read it (rule 12): its hold, and
    /// each keyset's counters and keys, which may grow and never change otherwise.
    #[serde(default)]
    pub ehash: Option<EhashSeen>,
}

/// What rule 12 keeps of a hub's mint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EhashSeen {
    /// The hold first seen (the lowest since), in ms: rule 5 waits no longer.
    pub hold_ms: u64,
    /// By keyset id.
    pub keysets: std::collections::BTreeMap<String, KeysetSeen>,
    /// Verified issuance `(federation, upstream)` path parts pinned per miner hex
    /// and issuance id so a hub cannot shift path attribution between runs.
    #[serde(default)]
    pub miner_issuances:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, (u64, u64)>>,
}

/// One keyset as rule 12 last read it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysetSeen {
    pub issued_sats: u64,
    pub burned_sats: u64,
    pub keys_hash: String,
}

impl Memory {
    /// This memory if it is of `hub`, else an empty one.
    pub fn of(&self, hub: &Key32) -> Memory {
        match self.hub {
            Some(h) if &h == hub => self.clone(),
            _ => Memory {
                hub: Some(*hub),
                ..Default::default()
            },
        }
    }
}

/// The parts of `/hub` that rule 5 computes with and the audit's scope depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubPolicy {
    pub seen_ms: u64,
    pub fee_bps: u16,
    pub donation_bps: u16,
    /// `distribution.min_sats` or `dust_sats`, whichever is more: what a hub may
    /// hold of a miner's due without paying it.
    pub tolerance_sats: u64,
    /// `receipts_retention_days`: the longest the hub has said it keeps receipts.
    pub receipts_retention_days: u64,
    /// `distribution.interval_days` in seconds: how long after a day settles its
    /// upstream dues may wait for a distribution.
    #[serde(default)]
    pub interval_s: u64,
    /// `alpha_fp` (Q64.64 PPLNS decay constant) pinned at first sight.
    #[serde(default, with = "opt_u128_str")]
    pub alpha_fp: Option<u128>,
    #[serde(default, with = "opt_u128_str")]
    pub q_work: Option<u128>,
    /// `rescale_log2_threshold` pinned at first sight.
    #[serde(default)]
    pub rescale_log2_threshold: Option<u32>,
}

/// The terms chain as the hub served it at one read: when the hub signed that
/// answer, and the ids of the versions it held, oldest first. A version absent
/// from it can only have been published after it (rule 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermsRead {
    pub signed_at_ms: u64,
    pub ids: Vec<String>,
}

impl TermsRead {
    pub fn of(signed_at_ms: u64, events: &[Event]) -> Self {
        Self {
            signed_at_ms,
            ids: events.iter().map(|e| e.id.clone()).collect(),
        }
    }
}

/// The upstream dues kept for one miner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptDues {
    /// The miner they are owed to: another's say nothing of this one's.
    pub miner: Key32,
    pub days: Vec<KeptDue>,
}

/// One `(day, terms version)` of the miner's upstream work, recomputed (rule 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptDue {
    pub day: u64,
    pub terms_seq: u32,
    /// The due net of fee and donation.
    pub net_sats: u64,
    /// The receipts it was recomputed from: fewer later, and the hub has deleted some.
    pub receipts: u32,
}

/// An optional u128 as a decimal string, as u128 values are written everywhere else:
/// the file is written through a JSON tree (`serde_json::Value`), which takes no
/// number past u64, so that one kept bare stopped every write. A bare number, as
/// 0.2.0-rc4 wrote `alpha_fp`, still reads.
mod opt_u128_str {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(n) => s.serialize_str(&n.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Kept {
            Text(String),
            Bare(u64),
        }
        match Option::<Kept>::deserialize(d)? {
            None => Ok(None),
            Some(Kept::Text(s)) => s.parse().map(Some).map_err(D::Error::custom),
            Some(Kept::Bare(n)) => Ok(Some(u128::from(n))),
        }
    }
}

/// The whole file as JSON; `None` when there is none yet.
fn read_all(file: &str) -> Result<Option<Value>, String> {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{file}: {e}")),
    };
    let unreadable = |why: String| {
        format!(
            "{file} does not read ({why}). It holds what this auditor has seen of the hub, \
             which a fresh start would forget: restore it, or move it aside to start over"
        )
    };
    match serde_json::from_str::<Value>(&text) {
        Ok(v) if v.is_object() => Ok(Some(v)),
        Ok(_) => Err(unreadable("not a JSON object".into())),
        Err(e) => Err(unreadable(e.to_string())),
    }
}

/// One part of the state file (`"scan"` or `"audit"`); `None` when it has none.
pub fn read_part(file: &str, part: &str) -> Result<Option<Value>, String> {
    let Some(all) = read_all(file)? else {
        return Ok(None);
    };
    match all.get("version").and_then(Value::as_u64) {
        Some(VERSION) => Ok(all.get(part).filter(|v| !v.is_null()).cloned()),
        // Version 1: the scan alone.
        None if part == "scan" => Ok(Some(all)),
        None => Ok(None),
        Some(v) => Err(newer(file, v)),
    }
}

fn newer(file: &str, v: u64) -> String {
    format!("{file} is of format version {v}, written by a newer auditor; this one reads {VERSION}")
}

/// Replace one part of the state file, keeping the other, through a temporary file
/// of this write's own, so that a run stopped half way leaves the old file. A file
/// that does not read, or of a newer format, is left as it is.
pub fn write_part(file: &str, part: &str, value: Value) -> Result<(), String> {
    let mut all = match read_all(file)? {
        Some(v) => match v.get("version").and_then(Value::as_u64) {
            Some(VERSION) => v,
            None => json!({ "version": VERSION, "scan": v }),
            Some(n) => return Err(newer(file, n)),
        },
        None => json!({ "version": VERSION }),
    };
    all[part] = value;
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let tmp = format!(
        "{file}.{}-{}.tmp",
        std::process::id(),
        WRITES.fetch_add(1, Ordering::Relaxed)
    );
    let written = serde_json::to_vec(&all)
        .map_err(|e| e.to_string())
        .and_then(|bytes| std::fs::write(&tmp, bytes).map_err(|e| format!("{tmp}: {e}")))
        .and_then(|()| std::fs::rename(&tmp, file).map_err(|e| format!("{file}: {e}")));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// The audit part of `file`: a first run's when it holds none.
pub fn read_memory(file: &str) -> Result<Memory, String> {
    match read_part(file, "audit")? {
        None => Ok(Memory::default()),
        Some(v) => serde_json::from_value(v)
            .map_err(|e| format!("{file}: what it keeps of the hub does not read ({e})")),
    }
}

pub fn write_memory(file: &str, memory: &Memory) -> Result<(), String> {
    write_part(
        file,
        "audit",
        serde_json::to_value(memory).map_err(|e| e.to_string())?,
    )
}

/// Drop one part of the file (`auditor forget`), keeping the other.
pub fn forget(file: &str, part: &str) -> Result<(), String> {
    write_part(file, part, Value::Null)
}

/// An exclusive hold on a state file, released when dropped. It is a lock on
/// `{file}.lock`, which is never removed: the state file itself is replaced by each
/// write, and a lock on it would be on a file no longer there.
pub struct Lock {
    _file: std::fs::File,
    #[cfg(not(unix))]
    path: String,
}

/// Wait for and take the lock on `file`. On unix it is `flock`'s, which the system
/// lets go when the process ends, however it ends.
#[cfg(unix)]
pub fn lock(file: &str) -> Result<Lock, String> {
    use std::os::unix::io::AsRawFd;
    let path = format!("{file}.lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("{path}: {e}"))?;
    let fd = f.as_raw_fd();
    // SAFETY: flock acts on the descriptor alone, which `f` keeps open for as long
    // as the lock is held.
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::WouldBlock {
            return Err(format!("locking {path}: {e}"));
        }
        eprintln!("another audit run holds {file}; waiting for it");
        // SAFETY: as above.
        while unsafe { libc::flock(fd, libc::LOCK_EX) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("locking {path}: {e}"));
            }
        }
    }
    Ok(Lock { _file: f })
}

/// Wait for and take the lock on `file`: `{file}.lock` created afresh, removed when
/// dropped. A run that died holding it leaves it, and an hour's wait says so.
#[cfg(not(unix))]
pub fn lock(file: &str) -> Result<Lock, String> {
    let path = format!("{file}.lock");
    let start = std::time::Instant::now();
    let mut said = false;
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(f) => return Ok(Lock { _file: f, path }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if start.elapsed() > std::time::Duration::from_secs(3_600) {
                    return Err(format!(
                        "{path} has been held for an hour: if no audit is running, remove it"
                    ));
                }
                if !said {
                    eprintln!("another audit run holds {file}; waiting for it");
                    said = true;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Err(e) => return Err(format!("{path}: {e}")),
        }
    }
}

#[cfg(not(unix))]
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> String {
        let file =
            std::env::temp_dir().join(format!("hb-audit-state-{name}-{}.json", std::process::id()));
        file.to_str().unwrap().to_string()
    }

    #[test]
    fn each_part_keeps_the_other_and_a_version_1_file_is_its_scan() {
        let file = temp("parts");
        // A file as runs before format 2 wrote it: the scan alone.
        std::fs::write(&file, r#"{"hub":"aa","scanned_to":null}"#).unwrap();
        assert_eq!(read_part(&file, "scan").unwrap().unwrap()["hub"], "aa");
        assert_eq!(read_memory(&file).unwrap(), Memory::default());
        let m = Memory {
            hub: Some(Key32([7; 32])),
            terms_read: Some(TermsRead {
                signed_at_ms: 5,
                ids: vec!["x".into()],
            }),
            ..Default::default()
        };
        write_memory(&file, &m).unwrap();
        assert_eq!(read_memory(&file).unwrap(), m);
        assert_eq!(read_part(&file, "scan").unwrap().unwrap()["hub"], "aa");
        write_part(&file, "scan", json!({"hub": "bb"})).unwrap();
        assert_eq!(read_memory(&file).unwrap(), m);
        assert_eq!(read_part(&file, "scan").unwrap().unwrap()["hub"], "bb");
        // Another hub's memory is none of this one's.
        assert_eq!(m.of(&Key32([8; 32])).terms_read, None);
        assert_eq!(m.of(&Key32([7; 32])), m);
        // Each part can be forgotten alone.
        forget(&file, "audit").unwrap();
        assert_eq!(read_memory(&file).unwrap(), Memory::default());
        assert_eq!(read_part(&file, "scan").unwrap().unwrap()["hub"], "bb");
        let _ = std::fs::remove_file(&file);
    }

    /// A file that does not read, or that a newer auditor wrote, stops the run and is
    /// kept: starting over would forget what the hub was held to.
    #[test]
    fn a_file_that_does_not_read_is_an_error_and_is_kept() {
        let file = temp("corrupt");
        for text in ["{\"version\":2,\"audit\":", "[1]"] {
            std::fs::write(&file, text).unwrap();
            assert!(read_memory(&file).unwrap_err().contains("does not read"));
            assert!(write_memory(&file, &Memory::default()).is_err());
            assert!(read_part(&file, "scan").is_err());
            assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        }
        let later = r#"{"version":3,"audit":{}}"#;
        std::fs::write(&file, later).unwrap();
        assert!(read_part(&file, "audit").unwrap_err().contains("newer"));
        assert!(write_part(&file, "scan", json!({})).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), later);
        // What does not deserialise as memory is no first run either.
        std::fs::write(&file, r#"{"version":2,"audit":{"hub":5}}"#).unwrap();
        assert!(read_memory(&file).is_err());
        let _ = std::fs::remove_file(&file);
        assert_eq!(read_memory(&file).unwrap(), Memory::default(), "no file");
    }

    /// Two runs at once, each reading, changing and writing the memory a hundred
    /// times under the lock: none of the two hundred updates is lost.
    #[test]
    fn runs_at_once_take_turns_under_the_lock() {
        let file = temp("lock");
        let _ = std::fs::remove_file(&file);
        let runs: Vec<_> = (0..2)
            .map(|_| {
                let file = file.clone();
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        let _held = lock(&file).unwrap();
                        let mut m = read_memory(&file).unwrap();
                        *m.upstream_seen_ms.get_or_insert(0) += 1;
                        write_memory(&file, &m).unwrap();
                    }
                })
            })
            .collect();
        for r in runs {
            r.join().unwrap();
        }
        assert_eq!(read_memory(&file).unwrap().upstream_seen_ms, Some(200));
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_file(format!("{file}.lock"));
    }

    fn policy(alpha_fp: Option<u128>) -> HubPolicy {
        HubPolicy {
            seen_ms: 1,
            fee_bps: 100,
            donation_bps: 50,
            tolerance_sats: 50_000,
            receipts_retention_days: 30,
            interval_s: 86_400,
            alpha_fp,
            q_work: None,
            rescale_log2_threshold: Some(32),
        }
    }

    /// What is kept of a hub is written whatever it holds. `alpha_fp` is a u128, and
    /// one past u64 does not go through a JSON tree as a number: kept as one, it
    /// stopped every write, so that each run was a first run and held the hub to
    /// nothing.
    #[test]
    fn an_alpha_past_u64_is_written_and_read_back() {
        let file = temp("alpha");
        let _ = std::fs::remove_file(&file);
        let m = Memory {
            hub: Some(Key32([7; 32])),
            first_seen: Some(policy(Some(1u128 << 64))),
            ..Default::default()
        };
        write_memory(&file, &m).unwrap();
        assert_eq!(read_memory(&file).unwrap(), m);
        let _ = std::fs::remove_file(&file);
    }

    /// 0.2.0-rc4 wrote `alpha_fp` as a bare number: its files still read.
    #[test]
    fn the_bare_alpha_of_an_rc4_file_still_reads() {
        let file = temp("alpha-rc4");
        std::fs::write(
            &file,
            r#"{"version":2,"audit":{"hub":null,"first_seen":{"seen_ms":1,"fee_bps":100,"donation_bps":50,"tolerance_sats":50000,"receipts_retention_days":30,"interval_s":86400,"alpha_fp":18446462598732840960,"rescale_log2_threshold":32},"terms_read":null}}"#,
        )
        .unwrap();
        assert_eq!(
            read_memory(&file).unwrap().first_seen,
            Some(policy(Some(18_446_462_598_732_840_960)))
        );
        let _ = std::fs::remove_file(&file);
    }
}

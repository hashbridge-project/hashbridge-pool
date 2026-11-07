//! The vetted pool list (TDR 06b §4.2): `pools/<chain>.toml`, the SV2 pools
//! the HashBridge project has run a hub against, compiled into the release so
//! that its list is exactly as trustworthy as its binaries. A hub's pool is
//! *vetted* when its mining endpoint, JDS endpoint and authority key all equal
//! one entry's, otherwise *custom*. The label informs operators, miners and
//! auditors; it never gates a pool. `pools/README.md` says what vetting means.

use serde::{Deserialize, Serialize};

/// One `[[pool]]` of a list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolEntry {
    /// Unique in the file.
    pub name: String,
    pub mining_url: String,
    pub jds_url: String,
    /// Base58check, as `[upstream] authority_pubkey` takes it.
    pub authority_pubkey: String,
    pub scheme: String,
    /// The fee the pool published when it was verified.
    pub pool_fee_bps: u16,
    /// The last day (`YYYY-MM-DD`) the project's hub ran against it.
    pub verified: String,
    /// The HashBridge version that did.
    pub verified_with: String,
    #[serde(default)]
    pub signup: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    pool: Vec<PoolEntry>,
}

/// A chain's list.
#[derive(Debug, Clone, Default)]
pub struct PoolList {
    pub entries: Vec<PoolEntry>,
}

/// What a configured pool is, against a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolLabel {
    /// Its endpoints and key are this entry's.
    Vetted { entry: String, verified: String },
    /// Not on the list. `near_miss`: an entry with one of its endpoints but
    /// another key (a typo, or a key rotated since the list was updated).
    Custom { near_miss: Option<String> },
}

impl PoolLabel {
    pub fn as_str(&self) -> &'static str {
        match self {
            PoolLabel::Vetted { .. } => "vetted",
            PoolLabel::Custom { .. } => "custom",
        }
    }
}

impl PoolList {
    /// Parse a list's text.
    pub fn parse(text: &str) -> Result<PoolList, String> {
        let file: File = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut names = std::collections::HashSet::new();
        for p in &file.pool {
            let at = |what: &str| format!("pool {:?}: {what}", p.name);
            if p.name.is_empty() || !names.insert(p.name.as_str()) {
                return Err(at("the name is empty or not unique"));
            }
            for (key, addr) in [("mining_url", &p.mining_url), ("jds_url", &p.jds_url)] {
                if !host_port(addr) {
                    return Err(at(&format!("{key} must be host:port, not {addr:?}")));
                }
            }
            sv2_link::parse_authority_pubkey(&p.authority_pubkey)
                .map_err(|e| at(&format!("authority_pubkey: {e}")))?;
            if p.scheme != "fpps" {
                return Err(at("scheme must be fpps"));
            }
            if p.pool_fee_bps > 10_000 {
                return Err(at("pool_fee_bps must be at most 10000"));
            }
            if !is_date(&p.verified) {
                return Err(at("verified must be a date, YYYY-MM-DD"));
            }
        }
        Ok(PoolList { entries: file.pool })
    }

    /// The list compiled into this build for `chain`; empty for a chain with
    /// none (regtest: every pool is custom).
    pub fn builtin(chain: &str) -> PoolList {
        let text = match chain {
            "mainnet" => include_str!("../../../pools/mainnet.toml"),
            "signet" => include_str!("../../../pools/signet.toml"),
            "testnet4" => include_str!("../../../pools/testnet4.toml"),
            _ => return PoolList::default(),
        };
        // The shipped lists are checked by this crate's tests.
        PoolList::parse(text).unwrap_or_default()
    }

    /// The label of the pool at `pool` and `jds` with `authority_pubkey`.
    pub fn label(&self, pool: &str, jds: &str, authority_pubkey: &str) -> PoolLabel {
        let key = sv2_link::parse_authority_pubkey(authority_pubkey).ok();
        let same_key = |e: &PoolEntry| {
            key.is_some() && sv2_link::parse_authority_pubkey(&e.authority_pubkey).ok() == key
        };
        if let Some(e) = self
            .entries
            .iter()
            .find(|e| e.mining_url == pool && e.jds_url == jds && same_key(e))
        {
            return PoolLabel::Vetted {
                entry: e.name.clone(),
                verified: e.verified.clone(),
            };
        }
        PoolLabel::Custom {
            near_miss: self
                .entries
                .iter()
                .find(|e| e.mining_url == pool || e.jds_url == jds)
                .map(|e| e.name.clone()),
        }
    }
}

/// A label for people: logs, `hb-hub config-check`, the auditor's report.
pub fn describe(label: &PoolLabel) -> String {
    match label {
        PoolLabel::Vetted { entry, verified } => format!("vetted ({entry}, verified {verified})"),
        PoolLabel::Custom { near_miss: None } => "custom".into(),
        PoolLabel::Custom {
            near_miss: Some(entry),
        } => format!(
            "custom (near miss: {entry}, a vetted pool, shares an endpoint with it but not its \
             endpoints and key: check them against pools/README.md)"
        ),
    }
}

fn host_port(addr: &str) -> bool {
    matches!(addr.rsplit_once(':'), Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0))
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The x-only keys of G and 2G.
    fn key(i: usize) -> String {
        let x = [
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        ][i];
        sv2_link::encode_authority_pubkey(&hex::decode(x).unwrap().try_into().unwrap())
    }

    fn entry(name: &str, host: &str, k: usize) -> String {
        format!(
            "[[pool]]\nname = \"{name}\"\nmining_url = \"{host}:3333\"\njds_url = \"{host}:3334\"\n\
             authority_pubkey = \"{}\"\nscheme = \"fpps\"\npool_fee_bps = 250\n\
             verified = \"2026-12-01\"\nverified_with = \"0.2.0\"\n",
            key(k)
        )
    }

    #[test]
    fn every_shipped_list_parses() {
        for (chain, text) in [
            ("mainnet", include_str!("../../../pools/mainnet.toml")),
            ("signet", include_str!("../../../pools/signet.toml")),
            ("testnet4", include_str!("../../../pools/testnet4.toml")),
        ] {
            let l = PoolList::parse(text).unwrap_or_else(|e| panic!("{chain}: {e}"));
            assert_eq!(l.entries.len(), PoolList::builtin(chain).entries.len());
        }
        assert!(PoolList::builtin("regtest").entries.is_empty());
    }

    #[test]
    fn labels_vetted_custom_and_near_miss() {
        let l = PoolList::parse(&format!(
            "{}\n{}",
            entry("a", "a.example", 0),
            entry("b", "b.example", 1)
        ))
        .unwrap();
        assert_eq!(l.entries.len(), 2);
        assert_eq!(
            l.label("a.example:3333", "a.example:3334", &key(0)),
            PoolLabel::Vetted {
                entry: "a".into(),
                verified: "2026-12-01".into()
            }
        );
        assert_eq!(
            l.label("a.example:3333", "a.example:3334", &key(1)),
            PoolLabel::Custom {
                near_miss: Some("a".into())
            }
        );
        assert_eq!(
            l.label("other.example:3333", "a.example:3334", &key(0)),
            PoolLabel::Custom {
                near_miss: Some("a".into())
            }
        );
        assert_eq!(
            l.label("c.example:3333", "c.example:3334", &key(0)),
            PoolLabel::Custom { near_miss: None }
        );
        assert_eq!(l.label("c:1", "c:2", &key(0)).as_str(), "custom");
        assert_eq!(
            describe(&l.label("a.example:3333", "a.example:3334", &key(0))),
            "vetted (a, verified 2026-12-01)"
        );
        assert_eq!(describe(&l.label("c:1", "c:2", &key(0))), "custom");
        assert!(describe(&l.label("a.example:3333", "x:1", &key(0)))
            .starts_with("custom (near miss: a"));
    }

    #[test]
    fn parse_refuses_bad_lists() {
        let good = entry("a", "a.example", 0);
        assert!(PoolList::parse(&good).is_ok());
        for (why, text) in [
            (
                "duplicate name",
                format!("{good}\n{}", entry("a", "b.example", 1)),
            ),
            ("scheme", good.replace("\"fpps\"", "\"pplns\"")),
            ("fee", good.replace("250", "10001")),
            ("date", good.replace("2026-12-01", "Dec 1")),
            ("key", good.replace(&key(0), "notakey")),
            ("mining_url", good.replace("a.example:3333", "a.example")),
            ("jds_url", good.replace("a.example:3334", "a.example:0")),
            ("unknown key", format!("{good}extra = 1\n")),
        ] {
            assert!(PoolList::parse(&text).is_err(), "{why} accepted");
        }
    }
}

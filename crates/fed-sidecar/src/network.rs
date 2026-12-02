//! A federation's launch parameters (`networks/<chain>.toml`, phase plan 2.5): what
//! every hub on it has to agree on, and where to find it.
//!
//! The node compiles these in. Its genesis hash commits the start time and the share
//! floor, so a hub holds its node to the hash in this file, and the federation's id
//! is a hash of this file. Seeds and DNS seeds are left out of the id: adding one
//! changes nothing a hub has to agree on.

use crate::p2pool::{COINBASE_MATURITY, WINDOW_SHARES};
use crate::payee::Limits;
use hubledger::canon::canonical_json;
use hubledger::hash::tagged_hash;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkParams {
    /// This file's format.
    pub schema: u32,
    /// mainnet | testnet4 | signet | regtest
    pub chain: String,
    /// ASERT's goal.
    pub share_interval_secs: u32,
    pub asert_halflife_secs: u32,
    pub window_shares: u32,
    pub maturity_skip: u32,
    pub uncle_depth: u32,
    pub max_payees: usize,
    pub max_outputs: usize,
    pub dust_sats: u64,
    /// The easiest share target, compact, as eight hex digits.
    pub floor_bits: String,
    /// When the share chain starts, seconds since the epoch: ASERT's anchor.
    pub genesis_time: u32,
    /// The genesis share's hash as the node prints it. The node's build proves it.
    pub genesis_share_hash: String,
    /// Nodes to dial first, as libp2p multiaddrs.
    #[serde(default)]
    pub seeds: Vec<String>,
    /// DNS seed endpoints (`host:port`) resolved by the node for peer discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_seeds: Vec<String>,
}

/// Lowercase hex only: the federation's id hashes these strings as written, so
/// one spelling of a value, or two hubs on one chain would name two federations.
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a `dns_seeds` entry (`host:port` with strict ASCII LDH labels or `[ipv6]:port`,
/// non-zero port, no whitespace/control/quotes/backslashes so it cannot inject TOML or fail at startup).
fn validate_dns_seed(seed: &str) -> Result<(), String> {
    if seed.is_empty()
        || seed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err(format!(
            "dns_seeds entry {seed:?} contains invalid characters"
        ));
    }
    let (host, port_str) = seed
        .rsplit_once(':')
        .ok_or_else(|| format!("dns_seeds entry {seed:?} must be host:port"))?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("dns_seeds entry {seed:?} has invalid port"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("dns_seeds entry {seed:?} port out of range"))?;
    if port == 0 {
        return Err(format!("dns_seeds entry {seed:?} port must be non-zero"));
    }
    if host.starts_with('[') {
        let inner = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| format!("dns_seeds entry {seed:?} is not a valid [ipv6]:port"))?;
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!(
                "dns_seeds entry {seed:?} is not a valid [ipv6]:port"
            ));
        }
    } else {
        if host.is_empty() || host.len() > 253 {
            return Err(format!("dns_seeds entry {seed:?} has invalid host length"));
        }
        for label in host.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(format!("dns_seeds entry {seed:?} has invalid LDH host"));
            }
        }
    }
    Ok(())
}

impl NetworkParams {
    pub fn parse(text: &str) -> Result<Self, String> {
        let p: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        if p.schema != 1 {
            return Err(format!("schema {} (this build reads 1)", p.schema));
        }
        if !["mainnet", "testnet4", "signet", "regtest"].contains(&p.chain.as_str()) {
            return Err(format!("unknown chain {:?}", p.chain));
        }
        if !is_hex(&p.floor_bits, 8) {
            return Err("floor_bits: eight lowercase hex digits".into());
        }
        if !is_hex(&p.genesis_share_hash, 64) {
            return Err("genesis_share_hash: 64 lowercase hex digits".into());
        }
        for seed in &p.dns_seeds {
            validate_dns_seed(seed)?;
        }
        Ok(p)
    }

    /// This build's payout rule has these compiled in, like the node. A file that
    /// differs is for another release.
    pub fn check_build(&self) -> Result<(), String> {
        let limits = Limits::for_chain(&self.chain);
        let differs = [
            (
                "window_shares",
                self.window_shares as u64,
                WINDOW_SHARES as u64,
            ),
            (
                "maturity_skip",
                self.maturity_skip as u64,
                COINBASE_MATURITY as u64,
            ),
            (
                "max_payees",
                self.max_payees as u64,
                limits.max_payees as u64,
            ),
            (
                "max_outputs",
                self.max_outputs as u64,
                limits.max_outputs as u64,
            ),
            ("dust_sats", self.dust_sats, limits.dust_sats),
        ];
        for (key, file, build) in differs {
            if file != build {
                return Err(format!("{key} is {file}, this build's is {build}"));
            }
        }
        Ok(())
    }

    /// Hex of TaggedHash("hubledger/federation", canonical_json(the file, less seeds and dns_seeds)).
    pub fn federation_id(&self) -> String {
        let mut v = serde_json::to_value(self).expect("params serialize");
        let obj = v.as_object_mut().expect("params are a table");
        obj.remove("seeds");
        obj.remove("dns_seeds");
        hex::encode(tagged_hash(
            "hubledger/federation",
            canonical_json(&v).as_bytes(),
        ))
    }
}

/// What a node's Welcome calls this chain (rust-bitcoin's name for mainnet is `bitcoin`).
pub fn node_network_is(chain: &str, network: &str) -> bool {
    chain == network || (chain == "mainnet" && network == "bitcoin")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNET: &str = include_str!("../../../networks/signet.toml");
    const TESTNET4: &str = include_str!("../../../networks/testnet4.toml");
    const MAINNET: &str = include_str!("../../../networks/mainnet.toml");

    #[test]
    fn the_shipped_files_fit_this_build() {
        for (text, chain) in [
            (SIGNET, "signet"),
            (TESTNET4, "testnet4"),
            (MAINNET, "mainnet"),
        ] {
            let p = NetworkParams::parse(text).unwrap();
            assert_eq!(p.chain, chain);
            p.check_build().unwrap();
        }
    }

    #[test]
    fn each_network_has_its_own_id_and_seeds_are_not_part_of_it() {
        let signet = NetworkParams::parse(SIGNET).unwrap();
        let testnet4 = NetworkParams::parse(TESTNET4).unwrap();
        assert_ne!(signet.federation_id(), testnet4.federation_id());
        let mut seeded = signet.clone();
        seeded.seeds.push("/dns4/seed.example/tcp/6884".into());
        seeded.dns_seeds.push("seed.example:6884".into());
        assert_eq!(seeded.federation_id(), signet.federation_id());
        // Adding or omitting dns_seeds produces the exact same federation_id.
        let without_dns = SIGNET
            .lines()
            .filter(|l| !l.starts_with("dns_seeds"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed_without = NetworkParams::parse(&without_dns).unwrap();
        assert_eq!(parsed_without.federation_id(), signet.federation_id());
        assert!(parsed_without.dns_seeds.is_empty());
        let with_dns =
            format!("{without_dns}\ndns_seeds = [\"dns1.example:6884\", \"[2001:db8::1]:6884\"]\n");
        let parsed_with = NetworkParams::parse(&with_dns).unwrap();
        assert_eq!(parsed_with.federation_id(), signet.federation_id());
        let mut later = signet.clone();
        later.genesis_time += 1;
        assert_ne!(later.federation_id(), signet.federation_id());
    }

    #[test]
    fn malformed_dns_seeds_are_rejected() {
        let base = SIGNET
            .lines()
            .filter(|l| !l.starts_with("dns_seeds"))
            .collect::<Vec<_>>()
            .join("\n");
        for bad in [
            "",
            "seed.example",
            "seed.example:0",
            "seed.example:65536",
            "seed.example:abc",
            ":6884",
            "seed example:6884",
            "seed\"quote:6884",
            "seed\\slash:6884",
            "seed\nline:6884",
            "::1:6884",
            "[not-an-ip]:6884",
            "[fe80::1%eth0]:6884",
            "x|w/tmp/pwned:1",
            "a&b:1",
            "user@host:6884",
            "-bad.example:6884",
            "bad-.example:6884",
            "a..b:6884",
        ] {
            let escaped = bad
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n");
            let text = format!("{base}\ndns_seeds = [\"{escaped}\"]\n");
            assert!(
                NetworkParams::parse(&text).is_err(),
                "expected dns_seed {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn a_file_for_another_release_or_format_is_refused() {
        let unknown = format!("{SIGNET}\nnetwork_magic = \"0x48425030\"\n");
        assert!(NetworkParams::parse(&unknown).is_err());
        let bad_hash = SIGNET.replace("genesis_share_hash = \"", "genesis_share_hash = \"zz");
        assert!(NetworkParams::parse(&bad_hash).is_err());
        // The same values in capitals would hash to another federation's id.
        let p = NetworkParams::parse(SIGNET).unwrap();
        let upper = SIGNET
            .replace(&p.genesis_share_hash, &p.genesis_share_hash.to_uppercase())
            .replace(&p.floor_bits, &p.floor_bits.to_uppercase());
        assert_ne!(upper, SIGNET);
        assert!(NetworkParams::parse(&upper)
            .unwrap_err()
            .contains("lowercase"));
        let mut p = NetworkParams::parse(SIGNET).unwrap();
        p.window_shares = 25_920;
        assert!(p.check_build().unwrap_err().contains("window_shares"));
    }

    #[test]
    fn mainnet_is_bitcoin_to_the_node() {
        assert!(node_network_is("mainnet", "bitcoin"));
        assert!(node_network_is("signet", "signet"));
        assert!(!node_network_is("signet", "bitcoin"));
    }
}

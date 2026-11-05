//! Where the auditor reads from. The hub API is the only hub-controlled source.
//! The sharechain and chain endpoints follow the devnet read API (`hb-devnet`);
//! against a production federation they map onto a sidecar's read API and an
//! Esplora instance.

use fed_sidecar::federation::{BlockRecord, ShareBlock};
use hubledger::canon::Envelope;
use hubledger::fpps::BlockFacts;
use hubledger::nostr::Event;
use hubledger::split_auto::ShareFacts;
use hubledger::{Key32, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payment {
    pub txid: Key32,
    pub vout: u32,
    pub sats: u64,
    pub height: u32,
}

pub trait Sources {
    /// GET a signed hub endpoint. `auth` signs a NIP-98 header.
    fn hub_get(&self, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError>;
    fn fed_hub_shares(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError>;
    fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError>;
    fn chain_tip(&self) -> Result<u32, SourceError>;
    fn chain_payments(&self, script: &[u8]) -> Result<Vec<Payment>, SourceError>;
    fn publish_evidence(&self, ev: &Event) -> Result<(), SourceError>;
    /// The snapshot header events (kind 38381) by these authors, the hub's keys, that
    /// the auditor's relays hold under these `d` tags: what the hub told the world.
    /// Empty without relays.
    fn relay_headers(&self, _authors: &[Key32], _d_tags: &[String]) -> Vec<Event> {
        Vec::new()
    }
    /// The genesis hash of the share chain the auditor reads; `None` where it reads none.
    fn share_chain_genesis(&self) -> Result<Option<String>, SourceError> {
        Ok(None)
    }
    /// Blocks paying the hub that neither the hub nor the auditor's view of the share
    /// chain can explain, with what each paid it.
    fn unexplained_blocks(&self) -> Vec<(Key32, u64)> {
        Vec::new()
    }
    /// The key rotation events (kind 1382) by these authors on the auditor's relays,
    /// with the confirmations that name them.
    fn relay_rotations(&self, _authors: &[Key32]) -> Vec<Event> {
        Vec::new()
    }
    /// The payee list (TDR 05) of the sharechain share whose Bitcoin header
    /// hashes to `share`, from the sharechain; `None` where shares carry none.
    fn share_payees(&self, _share: &Key32) -> Option<Vec<fed_sidecar::payee::Payee>> {
        None
    }
    /// The share chain target (compact) of that share; `None` where unknown.
    fn share_bits(&self, _share: &Key32) -> Option<u32> {
        None
    }
    /// A hub-share's proof from `/hubshare`: the snapshot it names and the root
    /// its coinbase commits, when its header, coinbase and branch agree.
    fn prove_hub_share(&self, _hub: &Key32, _share: &Key32) -> Option<(u32, Key32)> {
        None
    }
    /// [`Self::prove_hub_share`] for many hub-shares: those that hold, with what they prove.
    fn prove_hub_shares(&self, hub: &Key32, shares: &[Key32]) -> HashMap<Key32, (u32, Key32)> {
        shares
            .iter()
            .filter_map(|s| Some((*s, self.prove_hub_share(hub, s)?)))
            .collect()
    }
    /// Save what this run read for the next one, if there is somewhere to.
    fn save_state(&self) {}
    /// Blocks older than the hub keeps hub-shares for (`[storage] hub_share_days`), which
    /// this audit left out.
    fn blocks_before_retention(&self) -> u32 {
        0
    }
    /// Blocks the hub found on upstream jobs (TDR 06 step 1), as the chain
    /// shows them: each with the root its coinbase commits and the upstream
    /// snapshot the hub names. Empty where the source reads no coinbases.
    fn upstream_blocks(&self, _hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        Ok(Vec::new())
    }
    /// The main-chain block at `height`: header time, median time past and
    /// bits (the FPPS rate, TDR 06 §5.7). `NotFound` above the tip.
    fn chain_header(&self, _height: u32) -> Result<BlockFacts, SourceError> {
        Err(SourceError::Other(
            "this source reads no block headers".into(),
        ))
    }
    /// `getblockstats`' `(subsidy, totalfee)` of the main-chain block at `height`.
    fn chain_reward(&self, _height: u32) -> Result<(u64, u64), SourceError> {
        Err(SourceError::Other(
            "this source reads no block stats".into(),
        ))
    }
    /// The share chain's main-chain tip height, `None` before its first
    /// share: what `split=auto`'s fraction is computed from (TDR 06 §5.4,
    /// rule 10).
    fn share_tip(&self) -> Result<Option<u32>, SourceError> {
        Err(SourceError::Other(
            "this source reads no share chain headers (set p2pool_api)".into(),
        ))
    }
    /// The share chain's main-chain shares at heights `from ..= to`: each
    /// one's time, Bitcoin header time, share bits and Bitcoin bits.
    fn share_facts(&self, _from: u32, _to: u32) -> Result<Vec<ShareFacts>, SourceError> {
        Err(SourceError::Other(
            "this source reads no share chain headers (set p2pool_api)".into(),
        ))
    }
}

/// One block as the devnet's `/chain/header/:height` serves it.
#[derive(Deserialize)]
struct HeaderJson {
    height: u32,
    time: u32,
    mediantime: u32,
    bits: u32,
    subsidy: u64,
    totalfee: u64,
}

pub struct HttpSources {
    pub hub_api: String,
    /// Base URL of the sharechain/chain/relay read API.
    pub network_api: String,
    pub publish: bool,
}

/// Attempts per request while the hub answers 429 (its API is rate limited per client).
const RATE_LIMIT_RETRIES: u32 = 30;

fn get_json<T: serde::de::DeserializeOwned>(
    url: &str,
    auth: Option<String>,
) -> Result<T, SourceError> {
    let call = || {
        let mut req = hub_api::http()
            .get(url)
            .timeout(std::time::Duration::from_secs(20));
        if let Some(a) = &auth {
            req = req.set("Authorization", a);
        }
        req.call()
    };
    retrying(url, call)
}

/// `call`, waited out when the hub says to slow down, and its answer as JSON.
fn retrying<T: serde::de::DeserializeOwned>(
    url: &str,
    call: impl Fn() -> Result<ureq::Response, ureq::Error>,
) -> Result<T, SourceError> {
    let mut res = call();
    for _ in 1..RATE_LIMIT_RETRIES {
        let Err(ureq::Error::Status(429, r)) = &res else {
            break;
        };
        let wait = r
            .header("Retry-After")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1);
        std::thread::sleep(std::time::Duration::from_secs(wait));
        res = call();
    }
    match res {
        Ok(r) => r
            .into_json()
            .map_err(|e| SourceError::Other(format!("{url}: {e}"))),
        Err(ureq::Error::Status(404, r)) | Err(ureq::Error::Status(410, r)) => {
            Err(SourceError::NotFound(r.into_string().unwrap_or_default()))
        }
        Err(ureq::Error::Status(code, r)) => Err(SourceError::Other(format!(
            "{url}: HTTP {code}: {}",
            r.into_string().unwrap_or_default()
        ))),
        Err(e) => Err(SourceError::Other(format!("{url}: {e}"))),
    }
}

/// POST to a signed hub endpoint under `base`.
pub fn hub_post(base: &str, path: &str, body: &serde_json::Value) -> Result<Envelope, SourceError> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    retrying(&url, || {
        hub_api::http()
            .post(&url)
            .timeout(std::time::Duration::from_secs(60))
            .send_json(body)
    })
}

/// GET a signed hub endpoint under `base`; `auth` signs a NIP-98 header.
pub fn hub_get(base: &str, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let header =
        auth.map(|k| hub_api::nip98::auth_header(k, "GET", &url, hubledger::util::now_ms() / 1000));
    get_json(&url, header)
}

impl Sources for HttpSources {
    fn hub_get(&self, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
        hub_get(&self.hub_api, path, auth)
    }

    fn fed_hub_shares(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        get_json(
            &format!(
                "{}/fed/shares?hub={}",
                self.network_api.trim_end_matches('/'),
                hub.hex()
            ),
            None,
        )
    }

    fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
        get_json(
            &format!("{}/fed/blocks", self.network_api.trim_end_matches('/')),
            None,
        )
    }

    fn chain_tip(&self) -> Result<u32, SourceError> {
        let v: serde_json::Value = get_json(
            &format!("{}/chain/tip", self.network_api.trim_end_matches('/')),
            None,
        )?;
        v["height"]
            .as_u64()
            .map(|h| h as u32)
            .ok_or_else(|| SourceError::Other("tip without height".into()))
    }

    fn chain_payments(&self, script: &[u8]) -> Result<Vec<Payment>, SourceError> {
        get_json(
            &format!(
                "{}/chain/payments/{}",
                self.network_api.trim_end_matches('/'),
                hex::encode(script)
            ),
            None,
        )
    }

    fn chain_header(&self, height: u32) -> Result<BlockFacts, SourceError> {
        let h: HeaderJson = get_json(
            &format!(
                "{}/chain/header/{height}",
                self.network_api.trim_end_matches('/')
            ),
            None,
        )?;
        Ok(BlockFacts {
            height: h.height,
            time: h.time,
            mediantime: h.mediantime,
            bits: h.bits,
        })
    }

    fn chain_reward(&self, height: u32) -> Result<(u64, u64), SourceError> {
        let h: HeaderJson = get_json(
            &format!(
                "{}/chain/header/{height}",
                self.network_api.trim_end_matches('/')
            ),
            None,
        )?;
        Ok((h.subsidy, h.totalfee))
    }

    fn publish_evidence(&self, ev: &Event) -> Result<(), SourceError> {
        if !self.publish {
            return Ok(());
        }
        let url = format!("{}/relay/events", self.network_api.trim_end_matches('/'));
        ureq::post(&url)
            .send_json(serde_json::to_value(ev).unwrap())
            .map(|_| ())
            .map_err(|e| SourceError::Other(format!("{url}: {e}")))
    }
}

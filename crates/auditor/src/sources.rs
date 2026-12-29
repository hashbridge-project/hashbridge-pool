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
    /// The hub answered, and not with an answer: a body too large, one that is not
    /// JSON or not signed by it, rate limiting without end. What a hub that wants an
    /// audit to come to nothing would do, so `auditor` reports it as the hub's doing
    /// rather than its own.
    #[error("the hub: {0}")]
    Hub(String),
    /// The hub refused the request's signature, or its lack of one (401, 403): the
    /// auditor's configuration, which the message says how to put right.
    #[error("{0}")]
    Auth(String),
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
    /// Federated blocks mined by this hub whose coinbase failed window attribution
    /// (for example, an illegal finder's cut or duplicate payee outputs):
    /// `(block_hash, height, error_message)`.
    fn malformed_blocks(&self) -> Vec<(Key32, u32, String)> {
        Vec::new()
    }
    /// The key rotation events (kind 1382) by these authors on the auditor's relays,
    /// with the confirmations that name them.
    fn relay_rotations(&self, _authors: &[Key32]) -> Vec<Event> {
        Vec::new()
    }
    /// The upstream terms events (kind 1383) by these authors on the auditor's relays.
    fn relay_terms(&self, _authors: &[Key32]) -> Vec<Event> {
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
    /// Whether this source reads the hub's share chain: without it, a federated
    /// hub's blocks pay through windows no rule here sees.
    fn reads_share_chain(&self) -> bool {
        true
    }
    /// The first height whose payments [`Self::chain_payments`] counts. Rule 5
    /// counts no upstream due whose payment could come before it.
    fn payments_from_height(&self) -> u32 {
        0
    }
    /// What the report should say of what this source cannot vouch for.
    fn notes(&self) -> Vec<String> {
        Vec::new()
    }
    /// Payments to `script` confirmed at `from_height` or later, coinbase outputs left out:
    /// rule 12(d)'s redemptions, which may pay any script of the miner's. By default what
    /// [`Sources::chain_payments`] reads.
    fn payments_since(&self, script: &[u8], from_height: u32) -> Result<Vec<Payment>, SourceError> {
        Ok(self
            .chain_payments(script)?
            .into_iter()
            .filter(|p| p.height >= from_height)
            .collect())
    }
    /// GET one of the hub's mint endpoints (`/ehash/v1/...`, NUT-01/02), which answer
    /// unsigned JSON (rule 12).
    fn mint_get(&self, _path: &str) -> Result<serde_json::Value, SourceError> {
        Err(SourceError::Other("this source reads no mint".into()))
    }
    /// POST to one (`/ehash/v1/restore`, NUT-09).
    fn mint_post(
        &self,
        _path: &str,
        _body: &serde_json::Value,
    ) -> Result<serde_json::Value, SourceError> {
        Err(SourceError::Other("this source reads no mint".into()))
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

/// Attempts per request while the hub answers 429 (its API is rate limited per client)...
const RATE_LIMIT_RETRIES: u32 = 30;
/// ...each waiting what its `Retry-After` says, up to this...
const MAX_RETRY_AFTER_SECS: u64 = 60;
/// ...and all of them together no longer than this.
const MAX_RATE_LIMIT_WAIT_SECS: u64 = 600;
/// No answer the auditor asks for comes near this; a larger one is not read.
pub const MAX_BODY_BYTES: u64 = 64 << 20;

/// How a request went wrong.
#[derive(Debug)]
enum Fetch {
    NotFound(String),
    /// 401 or 403: the request's signature, or its lack of one, refused.
    Unauthorized(String),
    /// An answer too large or not JSON, or rate limiting without end: a server that
    /// answers, and so as to stop the audit.
    Bad(String),
    /// A 5xx, or no answer at all: the server down or restarting, or the way to it.
    Unreachable(String),
    /// Any other refusal: a request this server does not take.
    Refused(String),
}

impl Fetch {
    /// As an error of a source that is not the hub.
    fn other(self) -> SourceError {
        match self {
            Fetch::NotFound(b) => SourceError::NotFound(b),
            Fetch::Unauthorized(e) | Fetch::Bad(e) | Fetch::Unreachable(e) | Fetch::Refused(e) => {
                SourceError::Other(e)
            }
        }
    }

    /// As an error of the hub's API, for a request `signed` with the miner's key or
    /// not. Only what no hub that means to be audited would answer is its doing: a
    /// hub restarting is not, and a refused signature is this auditor's settings.
    fn hub(self, signed: bool) -> SourceError {
        match self {
            Fetch::NotFound(b) => SourceError::NotFound(b),
            Fetch::Bad(e) => SourceError::Hub(e),
            Fetch::Unauthorized(e) if signed => SourceError::Auth(format!(
                "{e}. The hub refused this auditor's signed request (NIP-98): [miner] \
                 nsec_file must hold the miner's key, this machine's clock must be within \
                 60 s of the hub's, and [hub] api_base must be the origin the hub announces \
                 (its public_base_url, which its answer above may name)"
            )),
            Fetch::Unauthorized(e) => SourceError::Auth(format!(
                "{e}. The hub keeps this miner's pages private: set [miner] nsec_file to the \
                 miner's key, which signs the auditor's requests for them (NIP-98)"
            )),
            Fetch::Unreachable(e) => SourceError::Other(format!("could not reach the hub: {e}")),
            Fetch::Refused(e) => SourceError::Other(format!("the hub refused a request: {e}")),
        }
    }
}

fn get_json<T: serde::de::DeserializeOwned>(url: &str, auth: Option<String>) -> Result<T, Fetch> {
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

/// `call`, waited out when the server says to slow down (within bounds: a hub
/// that says so for ever is refusing), and its answer as JSON, read only up to
/// [`MAX_BODY_BYTES`].
fn retrying<T: serde::de::DeserializeOwned>(
    url: &str,
    call: impl Fn() -> Result<ureq::Response, ureq::Error>,
) -> Result<T, Fetch> {
    let mut res = call();
    let mut waited = 0u64;
    for _ in 1..RATE_LIMIT_RETRIES {
        let Err(ureq::Error::Status(429, r)) = &res else {
            break;
        };
        let wait = r
            .header("Retry-After")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1)
            .clamp(1, MAX_RETRY_AFTER_SECS);
        if waited + wait > MAX_RATE_LIMIT_WAIT_SECS {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(wait));
        waited += wait;
        res = call();
    }
    match res {
        Ok(r) => {
            use std::io::Read;
            let mut body = Vec::new();
            r.into_reader()
                .take(MAX_BODY_BYTES + 1)
                .read_to_end(&mut body)
                .map_err(|e| Fetch::Unreachable(format!("{url}: {e}")))?;
            if body.len() as u64 > MAX_BODY_BYTES {
                return Err(Fetch::Bad(format!(
                    "{url}: an answer larger than {MAX_BODY_BYTES} bytes"
                )));
            }
            serde_json::from_slice(&body).map_err(|e| Fetch::Bad(format!("{url}: {e}")))
        }
        Err(ureq::Error::Status(404, r)) | Err(ureq::Error::Status(410, r)) => {
            Err(Fetch::NotFound(r.into_string().unwrap_or_default()))
        }
        Err(ureq::Error::Status(429, _)) => Err(Fetch::Bad(format!(
            "{url}: still rate limited after {waited} s of waiting"
        ))),
        Err(ureq::Error::Status(code, r)) => {
            // An error's body is a message: no more than a short one is shown.
            let body: String = r
                .into_string()
                .unwrap_or_default()
                .chars()
                .take(500)
                .collect();
            let what = format!("{url}: HTTP {code}: {body}");
            Err(match code {
                401 | 403 => Fetch::Unauthorized(what),
                500.. => Fetch::Unreachable(what),
                _ => Fetch::Refused(what),
            })
        }
        Err(e) => Err(Fetch::Unreachable(format!("{url}: {e}"))),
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
    .map_err(|e| e.hub(false))
}

/// GET one of the hub's mint endpoints under `base`: unsigned JSON (NUT-01/02).
pub fn mint_get(base: &str, path: &str) -> Result<serde_json::Value, SourceError> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    get_json(&url, None).map_err(|e| e.hub(false))
}

/// POST to one of the hub's mint endpoints under `base` (NUT-09's restore).
pub fn mint_post(
    base: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, SourceError> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    retrying(&url, || {
        hub_api::http()
            .post(&url)
            .timeout(std::time::Duration::from_secs(60))
            .send_json(body)
    })
    .map_err(|e| e.hub(false))
}

/// GET a signed hub endpoint under `base`; `auth` signs a NIP-98 header.
pub fn hub_get(base: &str, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let header =
        auth.map(|k| hub_api::nip98::auth_header(k, "GET", &url, hubledger::util::now_ms() / 1000));
    get_json(&url, header).map_err(|e| e.hub(auth.is_some()))
}

/// GET from a read API that is not the hub's.
fn net_get<T: serde::de::DeserializeOwned>(url: &str) -> Result<T, SourceError> {
    get_json(url, None).map_err(Fetch::other)
}

impl Sources for HttpSources {
    fn hub_get(&self, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
        hub_get(&self.hub_api, path, auth)
    }

    fn mint_get(&self, path: &str) -> Result<serde_json::Value, SourceError> {
        mint_get(&self.hub_api, path)
    }

    fn mint_post(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, SourceError> {
        mint_post(&self.hub_api, path, body)
    }

    fn fed_hub_shares(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        net_get(&format!(
            "{}/fed/shares?hub={}",
            self.network_api.trim_end_matches('/'),
            hub.hex()
        ))
    }

    fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
        net_get(&format!(
            "{}/fed/blocks",
            self.network_api.trim_end_matches('/')
        ))
    }

    fn chain_tip(&self) -> Result<u32, SourceError> {
        let v: serde_json::Value = net_get(&format!(
            "{}/chain/tip",
            self.network_api.trim_end_matches('/')
        ))?;
        v["height"]
            .as_u64()
            .map(|h| h as u32)
            .ok_or_else(|| SourceError::Other("tip without height".into()))
    }

    fn chain_payments(&self, script: &[u8]) -> Result<Vec<Payment>, SourceError> {
        net_get(&format!(
            "{}/chain/payments/{}",
            self.network_api.trim_end_matches('/'),
            hex::encode(script)
        ))
    }

    fn chain_header(&self, height: u32) -> Result<BlockFacts, SourceError> {
        let h: HeaderJson = net_get(&format!(
            "{}/chain/header/{height}",
            self.network_api.trim_end_matches('/')
        ))?;
        Ok(BlockFacts {
            height: h.height,
            time: h.time,
            mediantime: h.mediantime,
            bits: h.bits,
        })
    }

    fn chain_reward(&self, height: u32) -> Result<(u64, u64), SourceError> {
        let h: HeaderJson = net_get(&format!(
            "{}/chain/header/{height}",
            self.network_api.trim_end_matches('/')
        ))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::serve_status;

    /// Only an answer no hub that means to be audited would give stops the audit as
    /// the hub's doing (exit 2, the webhook): not a hub restarting, not a signature it
    /// refuses because of this auditor's settings.
    #[test]
    fn only_what_the_hub_answers_to_stop_an_audit_is_its_doing() {
        let refused = br#"{"error":{"code":"unauthorized","message":"the token's u names http://127.0.0.1:8080; this hub is https://hub.example"}}"#;
        let api = serve_status(vec![
            ("/private".into(), 401, refused.to_vec()),
            (
                "/restarting".into(),
                503,
                b"upstream connect error".to_vec(),
            ),
            ("/garbage".into(), 200, b"<html>".to_vec()),
            ("/unknown".into(), 400, b"unknown query".to_vec()),
        ]);
        let fault = |e: SourceError| crate::hub_fault(&anyhow::Error::new(e));
        let key = SigningKey::from_seed("miner");

        let e = hub_get(&api, "/private", Some(&key)).unwrap_err();
        let text = e.to_string();
        assert!(matches!(e, SourceError::Auth(_)), "{text}");
        for says in ["nsec_file", "clock", "api_base", "https://hub.example"] {
            assert!(text.contains(says), "{says}: {text}");
        }
        assert!(!fault(e));
        let e = hub_get(&api, "/private", None).unwrap_err();
        assert!(e.to_string().contains("set [miner] nsec_file"), "{e}");
        assert!(!fault(e));

        let e = hub_get(&api, "/restarting", None).unwrap_err();
        assert!(e.to_string().contains("could not reach the hub"), "{e}");
        assert!(!fault(e));
        let e = hub_get("http://127.0.0.1:1", "/hub", None).unwrap_err();
        assert!(e.to_string().contains("could not reach the hub"), "{e}");
        assert!(!fault(e));
        assert!(!fault(hub_get(&api, "/unknown", None).unwrap_err()));

        assert!(fault(hub_get(&api, "/garbage", None).unwrap_err()));
    }
}

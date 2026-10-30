//! Miner-side helpers: the 38380 payout-binding event, and a CPU Stratum V1 miner.

pub mod client;

use hubledger::nostr::{kinds, tag, Event};
use hubledger::{Key32, SigningKey};

pub struct BindingSpec<'a> {
    /// The hub this binding is for; `None` publishes a `d = any` binding.
    pub hub: Option<Key32>,
    pub payout_script: &'a [u8],
    pub address: Option<&'a str>,
    pub donation_bps: Option<u16>,
    pub alias: Option<&'a str>,
    pub chain: &'a str,
    pub public: bool,
}

/// Build and sign a kind-38380 payout binding (Reference schemas).
pub fn binding_event(key: &SigningKey, spec: &BindingSpec<'_>, created_at: u64) -> Event {
    let mut tags = vec![tag(
        "d",
        spec.hub.map(|h| h.hex()).unwrap_or_else(|| "any".into()),
    )];
    if let Some(h) = spec.hub {
        tags.push(tag("p", h.hex()));
    }
    tags.push(tag("script", hex::encode(spec.payout_script)));
    if let Some(a) = spec.address {
        tags.push(tag("addr", a));
    }
    if let Some(b) = spec.donation_bps {
        tags.push(tag("donation_bps", b.to_string()));
    }
    if let Some(a) = spec.alias {
        tags.push(tag("alias", a));
    }
    tags.push(tag("chain", spec.chain));
    if spec.public {
        tags.push(tag("public", "true"));
    }
    Event::new_signed(key, kinds::PAYOUT_BINDING, tags, String::new(), created_at)
}

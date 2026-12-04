//! Miner-side helpers: the 38380 payout-binding event, a CPU Stratum V1 miner, and
//! the mode B eHash wallet (`ehash`).

pub mod client;
pub mod ehash;

use hubledger::nostr::{kinds, tag, Event, PayoutMode};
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

/// Build and sign a kind-38380 payout binding (Reference schemas), mode A.
pub fn binding_event(key: &SigningKey, spec: &BindingSpec<'_>, created_at: u64) -> Event {
    binding_event_with_mode(key, spec, PayoutMode::A, created_at)
}

/// Build and sign a kind-38380 payout binding with its payout mode (B#8). Mode A
/// writes no `mode` tag, so its event is the one [`binding_event`] always wrote; mode
/// B adds `["mode", "B"]`.
pub fn binding_event_with_mode(
    key: &SigningKey,
    spec: &BindingSpec<'_>,
    mode: PayoutMode,
    created_at: u64,
) -> Event {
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
    if mode == PayoutMode::B {
        tags.push(tag("mode", mode.as_str()));
    }
    Event::new_signed(key, kinds::PAYOUT_BINDING, tags, String::new(), created_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mode A writes the binding as it always was; mode B adds `["mode", "B"]`.
    #[test]
    fn the_mode_tag() {
        let k = SigningKey::from_seed("miner");
        let spec = BindingSpec {
            hub: Some(SigningKey::from_seed("hub").pubkey()),
            payout_script: &[0, 20, 1, 2, 3],
            address: None,
            donation_bps: Some(0),
            alias: None,
            chain: "regtest",
            public: false,
        };
        let a = binding_event(&k, &spec, 1000);
        assert_eq!(binding_event_with_mode(&k, &spec, PayoutMode::A, 1000), a);
        assert!(a.tag("mode").is_none());
        let b = binding_event_with_mode(&k, &spec, PayoutMode::B, 1000);
        assert!(b.verify());
        assert_eq!(
            b.tags.last().unwrap(),
            &vec!["mode".to_string(), "B".to_string()]
        );
        assert_eq!(PayoutMode::from_tags(&b.tags), Ok(PayoutMode::B));
        assert_eq!(PayoutMode::from_tags(&a.tags), Ok(PayoutMode::A));
    }
}

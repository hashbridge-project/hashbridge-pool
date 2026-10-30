//! NIP-98 HTTP auth: `Authorization: Nostr <base64 kind-27235 event>`.
//!
//! The `u` tag is compared on path and query only, so the hub works behind a TLS
//! proxy whose public origin differs from the listen address.

use base64::Engine as _;
use hubledger::keys::parse_pubkey;
use hubledger::nostr::{kinds, Event};
use hubledger::Key32;

pub const MAX_SKEW_SECS: u64 = 60;

pub fn path_and_query(url: &str) -> &str {
    match url.find("://") {
        Some(i) => {
            let rest = &url[i + 3..];
            rest.find('/').map(|j| &rest[j..]).unwrap_or("/")
        }
        None => url,
    }
}

pub fn verify(
    header: &str,
    expected: &Key32,
    method: &str,
    req_path_and_query: &str,
    now_secs: u64,
) -> Result<(), String> {
    let b64 = header
        .strip_prefix("Nostr ")
        .ok_or("Authorization must use the Nostr scheme")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| "Authorization is not valid base64")?;
    let ev: Event =
        serde_json::from_slice(&raw).map_err(|_| "Authorization is not a Nostr event")?;
    if ev.kind != kinds::HTTP_AUTH {
        return Err(format!("event kind must be {}", kinds::HTTP_AUTH));
    }
    if !ev.verify() {
        return Err("bad event signature".into());
    }
    if parse_pubkey(&ev.pubkey).map_err(|e| e.to_string())? != *expected {
        return Err("event is not signed by the npub in the path".into());
    }
    if ev.created_at.abs_diff(now_secs) > MAX_SKEW_SECS {
        return Err("event created_at is outside the 60 s window".into());
    }
    if !ev
        .tag("method")
        .is_some_and(|m| m.eq_ignore_ascii_case(method))
    {
        return Err("method tag does not match".into());
    }
    let u = ev.tag("u").ok_or("missing u tag")?;
    if path_and_query(u) != req_path_and_query {
        return Err("u tag does not match the request URL".into());
    }
    Ok(())
}

/// Build the header value (client side; used by the auditor and hb-miner).
pub fn auth_header(key: &hubledger::SigningKey, method: &str, url: &str, now_secs: u64) -> String {
    let ev = Event::new_signed(
        key,
        kinds::HTTP_AUTH,
        vec![
            vec!["u".into(), url.into()],
            vec!["method".into(), method.into()],
        ],
        String::new(),
        now_secs,
    );
    format!(
        "Nostr {}",
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&ev).unwrap())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let k = hubledger::SigningKey::from_seed("m");
        let h = auth_header(&k, "GET", "https://hub.example/miner/abc?x=1", 1000);
        assert!(verify(&h, &k.pubkey(), "GET", "/miner/abc?x=1", 1010).is_ok());
        assert!(verify(&h, &k.pubkey(), "GET", "/miner/abd?x=1", 1010).is_err());
        assert!(verify(&h, &k.pubkey(), "GET", "/miner/abc?x=1", 2000).is_err());
        let other = hubledger::SigningKey::from_seed("o");
        assert!(verify(&h, &other.pubkey(), "GET", "/miner/abc?x=1", 1010).is_err());
    }
}

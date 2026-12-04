//! NIP-98 HTTP auth: `Authorization: Nostr <base64 kind-27235 event>`.
//!
//! The `u` tag's path and query must be the request's. A token a miner signed for
//! another hub must not be taken here within its minute, so the token must say which
//! hub it is for. Its query may name the hub's key (`hub=<pubkey>`, which the auditor
//! and the web UI add): then it is for this hub whatever address the client reached
//! it at, and a token naming another hub's key is refused. Without one, its origin
//! must be the hub's public one (`[api] public_base_url`, which `/hub` announces),
//! whatever origin the request came in on behind a TLS proxy, or a loopback one: the
//! operator's own view of its hub, through a published local port or a tunnel.
//!
//! An origin a hub announces is no proof of whose it is (a hub could announce
//! another's), so a client does not sign for the origin a hub announces: it names
//! the key it audits.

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

/// `scheme://host[:port]` of an absolute URL, lower case, without the scheme's default
/// port; `None` for anything else.
pub fn origin(url: &str) -> Option<String> {
    let i = url.find("://")?;
    let scheme = url[..i].to_ascii_lowercase();
    let rest = &url[i + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let mut host = host.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" => ":80",
        "https" => ":443",
        _ => return None,
    };
    if let Some(h) = host.strip_suffix(default) {
        host = h.to_string();
    }
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

/// Whether an origin from [`origin`] names this machine.
pub fn is_loopback(origin: &str) -> bool {
    let host = origin.split_once("://").map_or(origin, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map_or(v6, |(h, _)| h),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Which hub a request's query names (`hub=`): none, this one, or another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Named {
    None,
    This,
    Other,
}

/// The `hub=` of a query, as a key: `named` says whether it is one of the hub's. A query
/// naming `hub=` more than once names no hub this one can be sure of: [`Named::Other`].
pub fn named_hub(query: Option<&str>, ours: impl Fn(&Key32) -> bool) -> Named {
    let mut named = query
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| kv.strip_prefix("hub="));
    let Some(v) = named.next() else {
        return Named::None;
    };
    if named.next().is_some() {
        return Named::Other;
    }
    match hubledger::keys::parse_miner_id(v) {
        Ok(k) if ours(&k) => Named::This,
        _ => Named::Other,
    }
}

/// Check a request's NIP-98 header: signed by `expected`, for `method` on
/// `req_path_and_query`, within a minute; for this hub by the hub its query
/// names, else by its origin, `public_origin` or a loopback one.
pub fn verify(
    header: &str,
    expected: &Key32,
    method: &str,
    public_origin: &str,
    named: Named,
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
    // The query is signed: what it names, the miner meant.
    match named {
        Named::This => return Ok(()),
        Named::Other => return Err("the request's hub= names another hub than this one".into()),
        Named::None => {}
    }
    let ours = origin(public_origin);
    match origin(u) {
        Some(o) if Some(&o) == ours.as_ref() || is_loopback(&o) => Ok(()),
        o => Err(format!(
            "u tag names {}, and this hub is {} ([api] public_base_url, in GET /hub): sign \
             for that origin, or add hub=<this hub's pubkey> to the query",
            o.as_deref().unwrap_or("no origin"),
            ours.as_deref().unwrap_or(public_origin)
        )),
    }
}

/// The event of a NIP-98 header, unchecked: whom it names as its signer.
pub fn header_event(header: &str) -> Result<Event, String> {
    let b64 = header
        .strip_prefix("Nostr ")
        .ok_or("Authorization must use the Nostr scheme")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| "Authorization is not valid base64")?;
    serde_json::from_slice(&raw).map_err(|_| "Authorization is not a Nostr event".into())
}

/// [`verify`] for a request with a body, signed by whoever the event names: its
/// `payload` tag must be the SHA-256 of the exact body (lowercase hex). The checked
/// event and its signer.
pub fn verify_with_payload(
    header: &str,
    method: &str,
    public_origin: &str,
    named: Named,
    req_path_and_query: &str,
    now_secs: u64,
    body: &[u8],
) -> Result<(Event, Key32), String> {
    let ev = header_event(header)?;
    let signer = parse_pubkey(&ev.pubkey).map_err(|e| e.to_string())?;
    verify(
        header,
        &signer,
        method,
        public_origin,
        named,
        req_path_and_query,
        now_secs,
    )?;
    let want = hex::encode(hubledger::sha256(body));
    match ev.tag("payload") {
        Some(p) if p == want => Ok((ev, signer)),
        Some(_) => Err("payload tag does not match the body".into()),
        None => Err("missing payload tag (the SHA-256 of the body)".into()),
    }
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

    const HUB: &str = "https://hub.example";

    fn with_payload(k: &hubledger::SigningKey, url: &str, body: Option<&[u8]>, at: u64) -> String {
        let mut tags = vec![
            vec!["u".to_string(), url.to_string()],
            vec!["method".to_string(), "POST".to_string()],
        ];
        if let Some(b) = body {
            tags.push(vec!["payload".into(), hex::encode(hubledger::sha256(b))]);
        }
        let ev = Event::new_signed(k, kinds::HTTP_AUTH, tags, String::new(), at);
        format!(
            "Nostr {}",
            base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&ev).unwrap())
        )
    }

    /// A body's request is signed with its body: another body, or none named, is refused.
    #[test]
    fn a_payload_tag_binds_the_body() {
        let k = hubledger::SigningKey::from_seed("m");
        let url = "https://hub.example/ehash/blind";
        let h = with_payload(&k, url, Some(b"{\"a\":1}"), 1000);
        let none = Named::None;
        let (ev, who) =
            verify_with_payload(&h, "POST", HUB, none, "/ehash/blind", 1010, b"{\"a\":1}").unwrap();
        assert_eq!(who, k.pubkey());
        assert_eq!(ev.tag("method"), Some("POST"));
        assert!(
            verify_with_payload(&h, "POST", HUB, none, "/ehash/blind", 1010, b"{\"a\":2}").is_err()
        );
        let bare = with_payload(&k, url, None, 1000);
        assert!(
            verify_with_payload(&bare, "POST", HUB, none, "/ehash/blind", 1010, b"{}").is_err()
        );
        assert!(
            verify_with_payload(&h, "GET", HUB, none, "/ehash/blind", 1010, b"{\"a\":1}").is_err()
        );
    }

    #[test]
    fn round_trip() {
        let k = hubledger::SigningKey::from_seed("m");
        let h = auth_header(&k, "GET", "https://hub.example/miner/abc?x=1", 1000);
        let pk = k.pubkey();
        let none = Named::None;
        assert!(verify(&h, &pk, "GET", HUB, none, "/miner/abc?x=1", 1010).is_ok());
        assert!(verify(&h, &pk, "GET", HUB, none, "/miner/abd?x=1", 1010).is_err());
        assert!(verify(&h, &pk, "GET", HUB, none, "/miner/abc?x=1", 2000).is_err());
        let other = hubledger::SigningKey::from_seed("o");
        assert!(verify(
            &h,
            &other.pubkey(),
            "GET",
            HUB,
            none,
            "/miner/abc?x=1",
            1010
        )
        .is_err());
    }

    /// A query naming this hub's key makes the token this hub's whatever origin
    /// the client reached it at (an IP, a LAN name, the default public URL left
    /// as it was); naming another hub's, it is refused, though signed for an
    /// origin this hub would take. The query is signed, so a hub that is handed
    /// a token cannot change what it names.
    #[test]
    fn a_token_names_its_hub() {
        let k = hubledger::SigningKey::from_seed("m");
        let (a, b) = (
            hubledger::SigningKey::from_seed("hub a").pubkey(),
            hubledger::SigningKey::from_seed("hub b").pubkey(),
        );
        let ours = |key: &Key32| *key == a;
        let pq = |hub: &Key32| format!("/upstream/days/x?from=0&hub={}", hub.hex());
        let named = |q: &str| named_hub(Some(q), ours);
        assert_eq!(named(&format!("from=0&hub={}", a.hex())), Named::This);
        assert_eq!(
            named(&format!("hub={}", hubledger::keys::npub_encode(&a))),
            Named::This
        );
        assert_eq!(named(&format!("from=0&hub={}", b.hex())), Named::Other);
        assert_eq!(named("hub=junk"), Named::Other);
        assert_eq!(
            named(&format!("hub={}&hub={}", a.hex(), b.hex())),
            Named::Other,
            "two hub= name no hub for sure"
        );
        assert_eq!(
            named(&format!("hub={}&hub={}", a.hex(), a.hex())),
            Named::Other
        );
        assert_eq!(named("from=0"), Named::None);
        assert_eq!(named_hub(None, ours), Named::None);
        // Signed at 192.168.1.5, a hub announcing the loopback default: taken.
        let at_a = auth_header(
            &k,
            "GET",
            &format!("http://192.168.1.5:8080{}", pq(&a)),
            1000,
        );
        let check = |h: &str, path: &str| {
            let q = path.split_once('?').map(|(_, q)| q);
            verify(
                h,
                &k.pubkey(),
                "GET",
                "http://127.0.0.1:8080",
                named_hub(q, ours),
                path,
                1000,
            )
        };
        check(&at_a, &pq(&a)).unwrap();
        // Hub B is handed one for itself, at hub A's own origin: A refuses it.
        let for_b = auth_header(&k, "GET", &format!("http://127.0.0.1:8080{}", pq(&b)), 1000);
        let e = check(&for_b, &pq(&b)).unwrap_err();
        assert!(e.contains("another hub"), "{e}");
        // And the path must still be the one signed.
        assert!(check(&at_a, &pq(&b)).is_err());
    }

    /// A token signed for one hub does not open the same page on another, whatever
    /// origin the request arrived on; the hub's own origin is matched loosely (case,
    /// default port), and a loopback origin is the operator's view of its own hub.
    #[test]
    fn the_origin_must_be_this_hubs() {
        let k = hubledger::SigningKey::from_seed("m");
        let pk = k.pubkey();
        let at = |url: &str| auth_header(&k, "GET", url, 1000);
        let ok = |url: &str, public: &str| {
            verify(&at(url), &pk, "GET", public, Named::None, "/miner/a", 1000)
        };
        let e = ok("https://other.example/miner/a", HUB).unwrap_err();
        assert!(
            e.contains("https://other.example") && e.contains("this hub is https://hub.example"),
            "the origin it expects: {e}"
        );
        assert!(
            ok("http://hub.example/miner/a", HUB).is_err(),
            "another scheme"
        );
        assert!(
            ok("https://hub.example:8443/miner/a", HUB).is_err(),
            "another port"
        );
        assert!(ok("/miner/a", HUB).is_err(), "no origin");
        ok("https://HUB.example:443/miner/a", HUB).unwrap();
        ok("https://hub.example/miner/a", "https://hub.example/").unwrap();
        ok("http://hub.example:8080/miner/a", "http://hub.example:8080").unwrap();
        for local in [
            "http://127.0.0.1:8080/miner/a",
            "http://localhost:3341/miner/a",
            "http://[::1]:8080/miner/a",
        ] {
            ok(local, HUB).unwrap();
        }
        assert!(ok("http://127.0.0.1.evil.example/miner/a", HUB).is_err());
        assert_eq!(
            origin("https://user@Hub.Example:443/x?y").unwrap(),
            "https://hub.example"
        );
        assert_eq!(origin("ftp://hub.example/x"), None);
    }
}

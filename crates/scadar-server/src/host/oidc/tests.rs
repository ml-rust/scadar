//! Unit checks of the directory sign-in pieces: URLs, base64url, JWS and JWK handling with
//! RS256 and ES256, claim checks, usernames, role mapping, MFA policy, and the pending table.

use std::collections::BTreeMap;
use std::error::Error;

use scadar_core::Role;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::claims::{CLOCK_SKEW_S, Expect, RolePolicy, check_claims};
use super::error::OidcError;
use super::jose::{parse_jwks, parse_jws};
use super::pending::{PENDING_TTL_MS, Pending, PendingTable};
use crate::config::{HttpsUrl, MfaClaim, form_encode, pct_decode};
use crate::host::tests::oidc_idp::Signer;
use crate::http::{decode_url, encode_url};

type TestResult = Result<(), Box<dyn Error>>;

const NOW: i64 = 1_800_000_000;

fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn base_claims() -> Map<String, Value> {
    object(
        json!({"iss": "https://idp.example/realms/plant", "aud": ["scadar"],
                  "exp": NOW + 300, "iat": NOW, "nonce": "n-1",
                  "preferred_username": "alice", "groups": ["ops", "viewers"]}),
    )
}

fn expect() -> Expect<'static> {
    Expect {
        issuer: "https://idp.example/realms/plant",
        client_id: "scadar",
        nonce: "n-1",
        now_s: NOW,
    }
}

fn policy(mfa: Option<MfaClaim>) -> RolePolicy {
    RolePolicy {
        username_claim: "preferred_username".into(),
        groups_claim: "groups".into(),
        role_map: BTreeMap::from([
            ("viewers".to_owned(), Role::Viewer),
            ("ops".to_owned(), Role::Operator),
            ("eng".to_owned(), Role::Engineer),
        ]),
        mfa_claim: mfa,
        mfa_roles: vec![Role::Engineer],
    }
}

#[test]
fn https_urls_parse_and_refuse_other_schemes() -> TestResult {
    let url = HttpsUrl::parse("https://idp.example:8443/realms/plant?x=1")?;
    assert_eq!((url.host.as_str(), url.port), ("idp.example", 8443));
    assert_eq!(url.target, "/realms/plant?x=1");
    assert_eq!(url.path(), "/realms/plant");
    assert_eq!(url.host_header(), "idp.example:8443");
    let v6 = HttpsUrl::parse("https://[::1]")?;
    assert_eq!(
        (v6.host.as_str(), v6.port, v6.target.as_str()),
        ("::1", 443, "/")
    );
    assert_eq!(v6.socket_authority(), "[::1]:443");
    for bad in [
        "http://idp",
        "https://",
        "https://u@idp/",
        "https://idp/#f",
        "https://idp:0/",
        "https://idp/ x",
    ] {
        assert!(HttpsUrl::parse(bad).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn percent_and_base64url_round_trip() {
    let form = form_encode(&[("redirect_uri", "https://a/b?c=d e"), ("x", "ü")]);
    assert_eq!(
        form,
        "redirect_uri=https%3A%2F%2Fa%2Fb%3Fc%3Dd%20e&x=%C3%BC"
    );
    assert_eq!(pct_decode("a%2Fb+c").as_deref(), Some("a/b c"));
    assert_eq!(pct_decode("%zz"), None);
    for len in 0..8 {
        let data: Vec<u8> = b"\xff\x00ab\x10\x80\xfe"
            .iter()
            .copied()
            .take(len)
            .collect();
        assert_eq!(decode_url(&encode_url(&data)), Some(data));
    }
    assert_eq!(decode_url("YQ=="), None);
    assert_eq!(decode_url("Y"), None);
    assert_eq!(decode_url("YR"), None, "non-zero trailing bits");
}

fn verify(token: &str, jwks: &Value) -> Result<bool, Box<dyn Error>> {
    let keys = parse_jwks(jwks.to_string().as_bytes())?;
    let jws = parse_jws(token)?;
    Ok(keys
        .iter()
        .filter(|k| k.fits(jws.alg) && k.kid.as_deref() == jws.kid.as_deref())
        .any(|k| k.verify(jws.alg, &jws.signing_input, &jws.signature)))
}

#[test]
fn rs256_and_es256_tokens_verify_and_tampering_fails() -> TestResult {
    for signer in [Signer::rs256()?, Signer::es256()?] {
        let jwks = json!({"keys": [signer.jwk("k")]});
        let token = signer.sign("k", &json!({"sub": "a"}))?;
        assert!(verify(&token, &jwks)?);
        // Swap the payload, keep the signature.
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = encode_url(br#"{"sub":"admin"}"#);
        if let Some(p) = parts.get_mut(1) {
            *p = &forged;
        }
        assert!(!verify(&parts.join("."), &jwks)?);
    }
    let es = Signer::es256()?;
    let other = Signer::es256()?;
    let token = es.sign("k", &json!({}))?;
    assert!(!verify(&token, &json!({"keys": [other.jwk("k")]}))?);
    Ok(())
}

#[test]
fn unaccepted_algorithms_and_shapes_are_refused() {
    let enc = |v: Value| encode_url(v.to_string().as_bytes());
    let none = format!("{}.{}.", enc(json!({"alg": "none"})), enc(json!({})));
    assert_eq!(
        parse_jws(&none).err(),
        Some(OidcError::Token("algorithm not accepted"))
    );
    let hs = format!("{}.{}.AA", enc(json!({"alg": "HS256"})), enc(json!({})));
    assert!(parse_jws(&hs).is_err());
    let crit = format!(
        "{}.{}.AA",
        enc(json!({"alg": "ES256", "crit": ["x"]})),
        enc(json!({}))
    );
    assert_eq!(
        parse_jws(&crit).err(),
        Some(OidcError::Token("critical header extension"))
    );
    assert!(parse_jws("a.b").is_err());
    assert!(parse_jws(&"a".repeat(20_000)).is_err());
    // Encryption keys and unknown curves are skipped.
    let keys = parse_jwks(br#"{"keys":[{"kty":"EC","crv":"P-384","x":"AA","y":"AA"},{"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"}]}"#);
    assert_eq!(keys.map(|k| k.len()), Ok(0));
}

#[test]
fn claim_checks_follow_the_core_rules() {
    assert_eq!(check_claims(&base_claims(), &expect()), Ok(()));
    type Edit = (&'static str, Value, &'static str);
    let cases: [Edit; 7] = [
        ("iss", json!("https://evil.example"), "iss"),
        ("aud", json!("other"), "aud"),
        ("azp", json!("other"), "azp"),
        ("exp", json!(NOW - CLOCK_SKEW_S), "exp"),
        ("iat", json!(NOW + CLOCK_SKEW_S + 1), "iat"),
        ("nbf", json!(NOW + CLOCK_SKEW_S + 1), "nbf"),
        ("nonce", json!("n-2"), "nonce"),
    ];
    for (key, value, failed) in cases {
        let mut c = base_claims();
        c.insert(key.to_owned(), value);
        assert_eq!(
            check_claims(&c, &expect()),
            Err(OidcError::Claim(failed)),
            "{key}"
        );
    }
    // Within the skew an expired token still passes.
    let mut c = base_claims();
    c.insert("exp".into(), json!(NOW - CLOCK_SKEW_S + 1));
    assert_eq!(check_claims(&c, &expect()), Ok(()));
    // Several audiences need azp.
    let mut c = base_claims();
    c.insert("aud".into(), json!(["scadar", "other"]));
    assert_eq!(check_claims(&c, &expect()), Err(OidcError::Claim("azp")));
    c.insert("azp".into(), json!("scadar"));
    assert_eq!(check_claims(&c, &expect()), Ok(()));
}

#[test]
fn groups_map_to_the_highest_role_and_mfa_roles_need_the_claim() {
    let p = policy(None);
    assert_eq!(p.username(&base_claims()), Ok("alice".to_owned()));
    assert_eq!(p.role(&base_claims()), Ok(Role::Operator));
    let mut c = base_claims();
    c.insert("groups".into(), json!("nobody"));
    assert_eq!(p.role(&c), Err(OidcError::NoRole));
    c.insert("groups".into(), json!(["eng", "ops"]));
    // No MFA claim configured: an MFA role cannot sign in through the provider.
    assert_eq!(p.role(&c), Err(OidcError::MfaRequired("engineer")));
    let p = policy(Some(MfaClaim {
        claim: "acr".into(),
        values: vec!["mfa".into()],
    }));
    assert_eq!(p.role(&c), Err(OidcError::MfaRequired("engineer")));
    c.insert("acr".into(), json!("mfa"));
    assert_eq!(p.role(&c), Ok(Role::Engineer));
    c.insert("preferred_username".into(), json!("a\u{7}b"));
    assert!(p.username(&c).is_err());
}

#[test]
fn usernames_with_format_characters_or_outer_whitespace_are_refused() {
    let p = policy(None);
    let mut c = base_claims();
    for bad in [
        "al\u{200B}ice",
        "\u{202E}ecila",
        "alice\u{2060}",
        "\u{FEFF}alice",
        "al\u{00AD}ice",
        " alice",
        "alice\t",
        "",
    ] {
        c.insert("preferred_username".into(), json!(bad));
        assert!(p.username(&c).is_err(), "{bad:?} accepted");
    }
    c.insert("preferred_username".into(), json!("al ice.ö"));
    assert_eq!(p.username(&c), Ok("al ice.ö".to_owned()));
}

fn entry(peer: &str, now: i64) -> Pending {
    Pending::new("n".into(), Zeroizing::new("v".into()), peer, now)
}

#[test]
fn pending_sign_ins_are_one_shot_and_expiring() {
    let table = PendingTable::new(4, 4);
    assert_eq!(table.insert("a".into(), entry("p", 0), 0), Ok(()));
    assert_eq!(table.insert("b".into(), entry("p", 0), 0), Ok(()));
    assert!(table.take("a", 1).is_ok());
    assert_eq!(table.take("a", 1).err(), Some(OidcError::State));
    assert_eq!(
        table.take("b", PENDING_TTL_MS).err(),
        Some(OidcError::State)
    );
    // Expired entries are dropped on insert.
    assert_eq!(table.insert("d".into(), entry("p", 0), 0), Ok(()));
    assert_eq!(
        table.insert("e".into(), entry("p", PENDING_TTL_MS), PENDING_TTL_MS),
        Ok(())
    );
    assert_eq!(table.len(), 1);
}

#[test]
fn one_peer_cannot_exceed_its_share_of_pending_sign_ins() {
    let table = PendingTable::new(16, 2);
    assert_eq!(table.insert("a".into(), entry("10.0.0.1", 0), 0), Ok(()));
    assert_eq!(table.insert("b".into(), entry("10.0.0.1", 1), 1), Ok(()));
    assert_eq!(
        table.insert("c".into(), entry("10.0.0.1", 2), 2),
        Err(OidcError::Busy)
    );
    // Another peer is unaffected, and the first gets room back once one finishes.
    assert_eq!(table.insert("d".into(), entry("10.0.0.2", 2), 2), Ok(()));
    assert!(table.take("a", 3).is_ok());
    assert_eq!(table.insert("e".into(), entry("10.0.0.1", 3), 3), Ok(()));
    assert_eq!(table.len(), 3);
}

#[test]
fn a_full_table_admits_a_new_sign_in_by_evicting_the_oldest() {
    let table = PendingTable::new(3, 3);
    for (i, state) in ["a", "b", "c"].into_iter().enumerate() {
        let now = i64::try_from(i).unwrap_or_default();
        let peer = format!("10.0.0.{i}");
        assert_eq!(table.insert(state.into(), entry(&peer, now), now), Ok(()));
    }
    assert_eq!(table.insert("d".into(), entry("10.0.0.9", 5), 5), Ok(()));
    assert_eq!(table.len(), 3);
    assert_eq!(table.take("a", 6).err(), Some(OidcError::State));
    for state in ["b", "c", "d"] {
        assert!(table.take(state, 6).is_ok(), "{state} evicted");
    }
}

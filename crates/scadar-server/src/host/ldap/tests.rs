//! BER framing limits, known RFC 4511 encodings, filter escaping and parsing, group
//! matching, and directory usernames.

use std::collections::BTreeMap;

use scadar_core::Role;

use super::ber::{BerError, INTEGER, MAX_MESSAGE, Reader, header, integer};
use super::error::LdapError;
use super::groups::map_role;
use super::proto::{Response, bind_request, decode, encode_filter, starttls_request};
use super::service::{canonical_actor, directory_actor};
use crate::config::{Filter, GroupMatch, escape_value, parse_filter, user_filter};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn header_rejects_malformed_and_oversized_lengths() {
    assert_eq!(header(&[0x30, 0x80]), Err(BerError::Indefinite));
    assert_eq!(
        header(&[0x30, 0x85, 1, 1, 1, 1, 1]),
        Err(BerError::LengthTooLong)
    );
    assert_eq!(header(&[0x1f, 0x01]), Err(BerError::HighTag));
    assert_eq!(
        header(&[0x30, 0x84, 0x00, 0x10, 0x00, 0x01]),
        Err(BerError::Oversized(MAX_MESSAGE.saturating_add(1)))
    );
    assert_eq!(header(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).ok(), None);
    assert_eq!(header(&[0x30]), Ok(None));
    assert_eq!(header(&[0x30, 0x82, 0x01]), Ok(None));
    assert_eq!(header(&[0x30, 0x82, 0x01, 0x00]), Ok(Some((4, 256))));
    assert_eq!(header(&[0x04, 0x05]), Ok(Some((2, 5))));
}

#[test]
fn reader_rejects_truncated_and_trailing_content() {
    assert_eq!(
        Reader::new(&[0x04, 0x05, b'a']).any(),
        Err(BerError::Truncated)
    );
    let mut r = Reader::new(&[0x02, 0x01, 0x05, 0x00]);
    assert_eq!(r.integer(INTEGER), Ok(5));
    assert_eq!(r.finish(), Err(BerError::Trailing));
    assert_eq!(
        Reader::new(&[0x02, 0x00]).integer(INTEGER),
        Err(BerError::Integer)
    );
    assert_eq!(
        Reader::new(&[0x02, 0x09, 1, 0, 0, 0, 0, 0, 0, 0, 0]).integer(INTEGER),
        Err(BerError::Integer)
    );
    assert!(matches!(
        Reader::new(&[0x04, 0x00]).expect(INTEGER),
        Err(BerError::Unexpected { .. })
    ));
}

#[test]
fn integers_use_minimal_twos_complement() -> TestResult {
    for (value, bytes) in [
        (0_i64, vec![0x02, 0x01, 0x00]),
        (127, vec![0x02, 0x01, 0x7f]),
        (128, vec![0x02, 0x02, 0x00, 0x80]),
        (256, vec![0x02, 0x02, 0x01, 0x00]),
        (-1, vec![0x02, 0x01, 0xff]),
        (-129, vec![0x02, 0x02, 0xff, 0x7f]),
    ] {
        assert_eq!(integer(INTEGER, value).to_vec(), bytes, "{value}");
        assert_eq!(Reader::new(&bytes).integer(INTEGER)?, value);
    }
    Ok(())
}

#[test]
fn requests_match_rfc_4511_encodings() {
    // Simple bind, message 1, version 3, name "cn=a", password "pw".
    assert_eq!(
        bind_request(1, "cn=a", b"pw").to_vec(),
        [
            0x30, 0x12, 0x02, 0x01, 0x01, 0x60, 0x0d, 0x02, 0x01, 0x03, 0x04, 0x04, b'c', b'n',
            b'=', b'a', 0x80, 0x02, b'p', b'w'
        ]
    );
    let starttls = starttls_request(1).to_vec();
    assert_eq!(
        starttls.get(..7),
        Some(&[0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18][..])
    );
    assert_eq!(starttls.get(7..9), Some(&[0x80, 0x16][..]));
}

#[test]
fn responses_decode_and_reject_garbage() {
    let bind_ok = [
        0x30, 0x0c, 0x02, 0x01, 0x07, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00,
    ];
    assert_eq!(decode(&bind_ok), Ok((7, Response::Bind(49))));
    let mut trailing = bind_ok.to_vec();
    trailing.push(0);
    assert_eq!(decode(&trailing), Err(BerError::Trailing));
    let unbind = [0x30, 0x05, 0x02, 0x01, 0x01, 0x42, 0x00];
    assert_eq!(decode(&unbind), Err(BerError::UnknownOperation(0x42)));
}

#[test]
fn usernames_are_escaped_into_literal_values() -> TestResult {
    assert_eq!(escape_value("*)(uid=*"), "\\2a\\29\\28uid=\\2a");
    assert_eq!(escape_value("a\\b\u{0}"), "a\\5cb\\00");
    assert_eq!(escape_value("jos\u{e9}"), "jos\\c3\\a9");
    let filter = user_filter("(&(objectClass=user)(uid={username}))", "*)(uid=*")?;
    assert_eq!(
        filter,
        Filter::And(vec![
            Filter::Equal("objectClass".to_owned(), b"user".to_vec()),
            Filter::Equal("uid".to_owned(), b"*)(uid=*".to_vec()),
        ])
    );
    Ok(())
}

#[test]
fn filters_parse_and_encode() -> TestResult {
    let filter = parse_filter("(|(!(cn=x))(age>=3)(sn~=y)(mail=*))")?;
    assert_eq!(
        encode_filter(&filter).to_vec(),
        [
            0xa1, 0x24, 0xa2, 0x09, 0xa3, 0x07, 0x04, 0x02, b'c', b'n', 0x04, 0x01, b'x', 0xa5,
            0x08, 0x04, 0x03, b'a', b'g', b'e', 0x04, 0x01, b'3', 0xa8, 0x07, 0x04, 0x02, b's',
            b'n', 0x04, 0x01, b'y', 0x87, 0x04, b'm', b'a', b'i', b'l'
        ]
    );
    for bad in [
        "uid=x",
        "(uid=a*b)",
        "(uid:dn:=x)",
        "(&)",
        "(uid=x))",
        "(uid=\\zz)",
        "(uid=\\+1)",
        "((uid=x)",
    ] {
        assert!(parse_filter(bad).is_err(), "{bad}");
    }
    let deep = format!("{}(a=b){}", "(!".repeat(20), ")".repeat(20));
    assert!(parse_filter(&deep).is_err());
    Ok(())
}

#[test]
fn cn_mode_matches_dn_or_leading_cn_and_the_highest_role_wins() {
    let role_map = BTreeMap::from([
        ("Plant Operators".to_owned(), Role::Operator),
        ("cn=admins,ou=g,dc=x".to_owned(), Role::Admin),
        ("viewers".to_owned(), Role::Viewer),
    ]);
    let groups =
        |list: &[&str]| -> Vec<Vec<u8>> { list.iter().map(|g| g.as_bytes().to_vec()).collect() };
    assert_eq!(
        map_role(
            &groups(&["CN=Plant Operators,OU=G,DC=x", "cn=viewers,ou=g"]),
            &role_map,
            GroupMatch::Cn
        ),
        Some(Role::Operator)
    );
    assert_eq!(
        map_role(
            &groups(&["CN=Admins,OU=g,DC=x", "cn=viewers"]),
            &role_map,
            GroupMatch::Cn
        ),
        Some(Role::Admin)
    );
    assert_eq!(
        map_role(&groups(&["cn=admins,ou=other"]), &role_map, GroupMatch::Cn),
        None
    );
    assert_eq!(
        map_role(&groups(&["ou=viewers,dc=x"]), &role_map, GroupMatch::Cn),
        None
    );
    assert_eq!(
        map_role(&[vec![0xff, 0xfe]], &role_map, GroupMatch::Cn),
        None
    );
}

#[test]
fn dn_mode_needs_the_exact_dn_ignoring_case_and_spaces_around_commas() {
    let role_map = BTreeMap::from([
        ("Plant Operators".to_owned(), Role::Admin),
        (
            "CN=Plant Operators, OU=Groups,DC=x".to_owned(),
            Role::Operator,
        ),
    ]);
    let groups =
        |list: &[&str]| -> Vec<Vec<u8>> { list.iter().map(|g| g.as_bytes().to_vec()).collect() };
    let dn = GroupMatch::Dn;
    assert_eq!(
        map_role(
            &groups(&["cn=plant operators ,ou=groups , dc=X"]),
            &role_map,
            dn
        ),
        Some(Role::Operator)
    );
    // A same-named group elsewhere, or a bare name, maps nothing.
    assert_eq!(
        map_role(
            &groups(&["CN=Plant Operators,OU=Rogue,DC=x"]),
            &role_map,
            dn
        ),
        None
    );
    assert_eq!(
        map_role(&groups(&["CN=Plant Operators"]), &role_map, dn),
        None
    );
    assert_eq!(
        map_role(
            &groups(&["cn=plant  operators,ou=groups,dc=x"]),
            &role_map,
            dn
        ),
        None
    );
}

#[test]
fn directory_usernames_are_checked_and_lowercased() {
    assert_eq!(directory_actor("Alice").as_deref(), Some("ldap:alice"));
    for bad in ["", " alice", "al\nice", "ldap:alice", "oidc:alice"] {
        assert_eq!(directory_actor(bad), None, "{bad:?}");
    }
    assert_eq!(directory_actor(&"a".repeat(257)), None);
}

#[test]
fn the_canonical_name_needs_one_printable_ascii_value() -> TestResult {
    let attr = |name: &str, values: &[&[u8]]| {
        (
            name.to_owned(),
            values.iter().map(|v| v.to_vec()).collect::<Vec<_>>(),
        )
    };
    let entry = [
        attr("memberOf", &[b"cn=x"]),
        attr("SAMACCOUNTNAME", &[b"ASmith"]),
    ];
    assert_eq!(canonical_actor(&entry, "sAMAccountName")?, "ldap:asmith");
    for bad in [
        vec![attr("mail", &[b"a"])],
        vec![attr("uid", &[b"a", b"b"])],
        vec![attr("uid", &[b"a"]), attr("uid", &[b"b"])],
        vec![attr("uid", &[b""])],
        vec![attr("uid", &["jos\u{e9}".as_bytes()])],
        vec![attr("uid", &[b"a smith"])],
        vec![attr("uid", &[b"a\tb"])],
        vec![attr("uid", &[b"ldap:a"])],
    ] {
        let refused = canonical_actor(&bad, "uid");
        assert!(
            matches!(refused, Err(LdapError::CanonicalName(_))),
            "{bad:?}"
        );
    }
    Ok(())
}

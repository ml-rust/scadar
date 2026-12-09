use super::phc;
use super::*;
use crate::error::{CoreError, CoreResult};

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn hmac_sha256_and_pbkdf2_match_known_answer_vectors() -> CoreResult<()> {
    // RFC 4231 / standard HMAC-SHA256 vectors (short key and >64-byte key).
    let mac_short = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
    assert_eq!(
        encode_hex(&mac_short),
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );

    let long_key = [0xaa_u8; 131];
    let mac_long = hmac_sha256(
        &long_key,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        encode_hex(&mac_long),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    // RFC 6070-adapted PBKDF2-HMAC-SHA256 known-answer vectors.
    let v1 = derive_pbkdf2_hmac_sha256(b"password", b"salt", 1)?;
    assert_eq!(
        encode_hex(&v1),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );

    let v2 = derive_pbkdf2_hmac_sha256(b"password", b"salt", 2)?;
    assert_eq!(
        encode_hex(&v2),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );

    let v3 = derive_pbkdf2_hmac_sha256(b"password", b"salt", 4_096)?;
    assert_eq!(
        encode_hex(&v3),
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );

    let v4 = derive_pbkdf2_hmac_sha256(
        b"passwordPASSWORDpassword",
        b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        4_096,
    )?;
    assert_eq!(
        encode_hex(&v4),
        "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
    );

    assert!(constant_time_eq(&v3, &v3));
    assert!(!constant_time_eq(&v3, &v4));
    assert!(matches!(
        derive_pbkdf2_hmac_sha256(b"password", b"salt", 0),
        Err(CoreError::InvalidAuthConfig { .. })
    ));
    Ok(())
}

const SALT16: &[u8] = b"0123456789abcdef";

fn phc_text(record: &CredentialRecord) -> CoreResult<&str> {
    match record {
        CredentialRecord::Phc(text) => Ok(text),
        CredentialRecord::Legacy { .. } => Err(CoreError::InvalidCredentials),
    }
}

#[test]
fn argon2id_phc_roundtrip_and_prefix() -> CoreResult<()> {
    let policy = PasswordHasherPolicy::insecure_for_tests();
    let record = policy.hash(b"hunter2", SALT16)?;
    let text = phc_text(&record)?;
    assert!(text.starts_with("$argon2id$v=19$m=8,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$"));
    let parsed = phc::parse(text)?;
    assert_eq!(
        phc::encode(parsed.params, &parsed.salt, &parsed.digest),
        text
    );
    assert_eq!(
        record.verify(b"hunter2", &policy)?,
        VerifyOutcome {
            matched: true,
            needs_rehash: false
        }
    );
    assert_eq!(
        record.verify(b"hunter3", &policy)?,
        VerifyOutcome::default()
    );
    assert_eq!(policy.kind(), KdfKind::Argon2id);
    Ok(())
}

#[test]
fn pbkdf2_phc_roundtrip_matches_raw_kdf_and_enforces_fips_floor() -> CoreResult<()> {
    let policy = PasswordHasherPolicy::insecure_pbkdf2_for_tests(4_096);
    let record = policy.hash(b"password", SALT16)?;
    let raw = derive_pbkdf2_hmac_sha256(b"password", SALT16, 4_096)?;
    let expected = format!(
        "$pbkdf2-sha256$i=4096${}${}",
        phc::b64_encode(SALT16),
        phc::b64_encode(&raw)
    );
    assert_eq!(phc_text(&record)?, expected);
    assert!(record.verify(b"password", &policy)?.matched);
    assert_eq!(policy.kind(), KdfKind::Pbkdf2Sha256);

    let fips = PasswordHasherPolicy::fips_pbkdf2(MIN_FIPS_PBKDF2_ITERATIONS)?;
    fips.validate()?;
    let fips_record = fips.hash(b"password", SALT16)?;
    assert!(phc_text(&fips_record)?.starts_with("$pbkdf2-sha256$i=600000$"));
    let outcome = fips_record.verify(b"password", &fips)?;
    assert!(outcome.matched && !outcome.needs_rehash);
    assert!(matches!(
        PasswordHasherPolicy::fips_pbkdf2(599_999),
        Err(CoreError::InvalidAuthConfig { .. })
    ));
    Ok(())
}

#[test]
fn policy_floor_and_caps_reject_weak_or_oversized_costs() -> CoreResult<()> {
    PasswordHasherPolicy::argon2id(MIN_ARGON2_M_COST_KIB, 2, 1)?;
    PasswordHasherPolicy::argon2id_default().validate()?;
    for (m, t, p) in [
        (19_455, 2, 1),
        (19_456, 1, 1),
        (19_456, 2, 0),
        (MAX_ARGON2_M_COST_KIB + 1, 2, 1),
        (19_456, MAX_ARGON2_T_COST + 1, 1),
        (19_456, 2, MAX_ARGON2_P_COST + 1),
    ] {
        assert!(matches!(
            PasswordHasherPolicy::argon2id(m, t, p),
            Err(CoreError::InvalidAuthConfig { .. })
        ));
    }
    assert!(matches!(
        PasswordHasherPolicy::fips_pbkdf2(MAX_PBKDF2_ITERATIONS + 1),
        Err(CoreError::InvalidAuthConfig { .. })
    ));
    Ok(())
}

#[test]
fn salt_length_bounds() -> CoreResult<()> {
    let policy = PasswordHasherPolicy::insecure_for_tests();
    assert!(matches!(
        policy.hash(b"pw", &[0_u8; 15]),
        Err(CoreError::InvalidPasswordSalt {
            min_len: 16,
            found_len: 15
        })
    ));
    policy.hash(b"pw", &[0_u8; 16])?;
    policy.hash(b"pw", &[0_u8; 48])?;
    assert!(matches!(
        policy.hash(b"pw", &[0_u8; 49]),
        Err(CoreError::PasswordSaltTooLong {
            max_len: 48,
            found_len: 49
        })
    ));
    Ok(())
}

#[test]
fn oversized_stored_params_are_rejected_before_hashing() {
    let policy = PasswordHasherPolicy::insecure_for_tests();
    let salt = phc::b64_encode(SALT16);
    let hash = phc::b64_encode(&[0_u8; 32]);
    for header in [
        "$argon2id$v=19$m=4194304,t=3,p=1",
        "$argon2id$v=19$m=65536,t=4096,p=1",
        "$argon2id$v=19$m=65536,t=3,p=64",
        "$pbkdf2-sha256$i=4000000000",
        "$pbkdf2-sha256$i=0",
    ] {
        let record = CredentialRecord::Phc(format!("{header}${salt}${hash}"));
        assert!(matches!(
            record.verify(b"pw", &policy),
            Err(CoreError::CredentialHash { .. })
        ));
    }
    let legacy = CredentialRecord::Legacy {
        salt: SALT16.to_vec(),
        hash: [0_u8; 32],
        iterations: u32::MAX,
    };
    assert!(matches!(
        legacy.verify(b"pw", &policy),
        Err(CoreError::CredentialHash { .. })
    ));
}

#[test]
fn malformed_phc_strings_are_rejected() -> CoreResult<()> {
    let policy = PasswordHasherPolicy::insecure_for_tests();
    let good_record = policy.hash(b"pw", SALT16)?;
    let good = phc_text(&good_record)?;
    let salt = phc::b64_encode(SALT16);
    let hash = phc::b64_encode(&[0_u8; 32]);
    let short_hash = phc::b64_encode(&[0_u8; 31]);
    let short_salt = phc::b64_encode(&[0_u8; 15]);
    let cases = [
        String::new(),
        "argon2id$v=19$m=8,t=1,p=1$x$y".to_owned(),
        format!("$argon2i$v=19$m=8,t=1,p=1${salt}${hash}"),
        format!("$argon2id$v=16$m=8,t=1,p=1${salt}${hash}"),
        format!("$argon2id$v=19$t=1,m=8,p=1${salt}${hash}"),
        format!("$argon2id$v=19$m=8,t=1${salt}${hash}"),
        format!("$argon2id$v=19$m=8,t=1,p=1,x=2${salt}${hash}"),
        format!("$argon2id$v=19$m=08,t=1,p=1${salt}${hash}"),
        format!("$argon2id$v=19$m=+8,t=1,p=1${salt}${hash}"),
        format!("$argon2id$v=19$m=8,t=1,p=1${salt}${short_hash}"),
        format!("$argon2id$v=19$m=8,t=1,p=1${short_salt}${hash}"),
        format!("$argon2id$v=19$m=8,t=1,p=1${salt}=${hash}"),
        format!("$argon2id$v=19$m=8,t=1,p=1${salt}${hash}$extra"),
        format!("$argon2id$v=19$m=8,t=1,p=1$${hash}"),
        format!("$pbkdf2-sha256$iterations=1000${salt}${hash}"),
        format!("$pbkdf2-sha256$i=1000${salt}"),
        format!("{good}A"),
        "$argon2id$v=19$m=8,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZh$AAAA".to_owned(),
        format!("$argon2id$v=19$m=8,t=1,p=1${salt}${}", "A".repeat(300)),
    ];
    for case in cases {
        assert!(
            matches!(
                CredentialRecord::Phc(case.clone()).verify(b"pw", &policy),
                Err(CoreError::CredentialHash { .. })
            ),
            "accepted malformed PHC: {case}"
        );
    }
    Ok(())
}

#[test]
fn b64_roundtrip_and_canonical_decoding() -> CoreResult<()> {
    for len in 0..8_u8 {
        let bytes: Vec<u8> = (0..len).map(|i| i.wrapping_mul(37)).collect();
        assert_eq!(phc::b64_decode(&phc::b64_encode(&bytes))?, bytes);
    }
    assert_eq!(phc::b64_encode(b"hello"), "aGVsbG8");
    assert!(phc::b64_decode("aGVsbG9").is_err());
    assert!(phc::b64_decode("A").is_err());
    assert!(phc::b64_decode("aGVs*G8").is_err());
    Ok(())
}

#[test]
fn debug_output_redacts_salt_and_hash() -> CoreResult<()> {
    let policy = PasswordHasherPolicy::insecure_for_tests();
    let record = policy.hash(b"pw", SALT16)?;
    let text = phc_text(&record)?;
    let debug = format!("{record:?}");
    assert!(debug.contains("$argon2id$v=19$m=8,t=1,p=1"));
    for secret_part in text.split('$').skip(4) {
        assert!(!debug.contains(secret_part));
    }
    let legacy = CredentialRecord::Legacy {
        salt: b"legacy-salt-0001".to_vec(),
        hash: [0xab; 32],
        iterations: 1_000,
    };
    let legacy_debug = format!("{legacy:?}");
    assert!(legacy_debug.contains("1000"));
    assert!(!legacy_debug.contains("171"));
    assert!(!legacy_debug.contains("108"));
    assert_eq!(
        format!("{:?}", CredentialRecord::Phc("garbage".to_owned())),
        "Phc { header: \"<malformed>\", .. }"
    );
    Ok(())
}

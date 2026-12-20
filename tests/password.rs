// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests for argon2id password hashing.

#![cfg(feature = "crypto")]

use argon2::password_hash::PasswordHasher;
use argon2::{Algorithm, Argon2, AssociatedData, KeyId, Params, ParamsBuilder, Version};
use krypto::password::{self, Preset, MAX_PASSWORD_BYTES, MAX_PHC_BYTES};
use krypto::{Error, SecretString};

#[test]
fn hash_and_verify_ok() {
    let pw = SecretString::from_string("correct-horse-battery-11".to_string()).unwrap();
    let phc = password::hash(&pw, Preset::Interactive).unwrap();
    assert!(phc.starts_with("$argon2id$"), "PHC string: {phc}");
    let pw_again = SecretString::from_string("correct-horse-battery-11".to_string()).unwrap();
    password::verify(&pw_again, &phc).unwrap();
}

#[test]
fn wrong_password_gives_auth() {
    let pw = SecretString::from_string("right-password-123".to_string()).unwrap();
    let phc = password::hash(&pw, Preset::Interactive).unwrap();
    let wrong = SecretString::from_string("wrong-password-123".to_string()).unwrap();
    assert!(matches!(password::verify(&wrong, &phc), Err(Error::Auth)));
}

#[test]
fn invalid_phc_gives_format() {
    let pw = SecretString::from_string("password".to_string()).unwrap();
    assert!(matches!(
        password::verify(&pw, "not-a-valid-phc-string"),
        Err(Error::Format(_))
    ));
}

#[test]
fn foreign_hash_gives_format_not_auth() {
    // A scrypt PHC parses fine as PasswordHash, but it is not Argon2id, so
    // krypto refuses it before argon2 runs → must give Format (corrupt/foreign
    // hash), NOT Auth (which would misdiagnose a database problem as "wrong
    // password").
    let pw = SecretString::from_string("password".to_string()).unwrap();
    let scrypt_phc = "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";
    assert!(matches!(
        password::verify(&pw, scrypt_phc),
        Err(Error::Format(_))
    ));
}

/// The three presets are a public contract: the parameters behind each name
/// end up in the PHC string, so a consumer can see exactly what it got.
#[test]
fn presets_encode_their_parameters_in_the_phc_string() {
    let pw = SecretString::from_string("preset-check".to_string()).unwrap();
    for (preset, m_kib) in [
        (Preset::Interactive, 65_536u32),
        (Preset::Balanced, 131_072),
        (Preset::High, 262_144),
    ] {
        let phc = password::hash(&pw, preset).unwrap();
        assert!(
            phc.contains(&format!("m={m_kib}")),
            "{preset:?} should carry m={m_kib} in the PHC string: {phc}"
        );
        // Old hashes keep verifying after a profile revision because the
        // params live in the string itself, as long as they stay within the
        // range `verify` accepts.
        let again = SecretString::from_string("preset-check".to_string()).unwrap();
        password::verify(&again, &phc).unwrap();
    }
}

// --------------------------------------------------------------------------- //
// What `verify` accepts (0.8.2): Argon2id, version 19, and parameters between
// the floor (m = 64 MiB, t = 2, p = 1) and the ceiling (High plus a margin:
// m = 320 MiB, t = 5, p = 5). Associated data is accepted; a `keyid` is not.
// Anything else is `Format`, even with the right password.
// --------------------------------------------------------------------------- //

const RANGE_PASSWORD: &str = "range-check-password";

/// A valid salt and hash field, for hand-written PHC strings that must be
/// refused before argon2 runs.
const SALT_AND_HASH: &str = "c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

/// A PHC string made by argon2 itself for `RANGE_PASSWORD`, so the only thing
/// `verify` can refuse in it is the variant, version or parameters it carries.
fn argon2_phc(algorithm: Algorithm, version: Version, m_kib: u32, t: u32, p: u32) -> String {
    let params = Params::new(m_kib, t, p, None).unwrap();
    Argon2::new(algorithm, version, params)
        .hash_password(RANGE_PASSWORD.as_bytes())
        .unwrap()
        .to_string()
}

/// Asserts that `verify` refuses `phc` with `Format` given the right password,
/// and that the message carries neither the password nor the salt and hash.
/// Returns the message.
fn assert_refused(phc: &str) -> String {
    let pw = SecretString::from_string(RANGE_PASSWORD.to_string()).unwrap();
    match password::verify(&pw, phc) {
        Err(Error::Format(msg)) => {
            assert!(
                !msg.contains(RANGE_PASSWORD),
                "message carries the password: {msg}"
            );
            for field in phc.rsplit('$').take(2) {
                assert!(
                    !msg.contains(field),
                    "message carries the salt or hash: {msg}"
                );
            }
            msg
        }
        other => panic!("expected Format for {phc}, got {other:?}"),
    }
}

#[test]
fn argon2i_hash_gives_format() {
    let phc = argon2_phc(Algorithm::Argon2i, Version::V0x13, 65_536, 2, 1);
    assert_refused(&phc);
}

#[test]
fn argon2d_hash_gives_format() {
    let phc = argon2_phc(Algorithm::Argon2d, Version::V0x13, 65_536, 2, 1);
    assert_refused(&phc);
}

/// The message names a refused algorithm only when the parser has held the
/// name to 1 to 32 characters of a to z in lower case, digits and hyphens.
/// Any other name is refused by the parser, and the message does not carry
/// the name. The strings are refused before argon2 runs.
#[test]
fn refused_algorithm_is_named_only_within_the_parser_bound() {
    let phc_for = |name: &str| format!("${name}$v=19$m=65536,t=2,p=1${SALT_AND_HASH}");
    let longest = "example-algorithm-name-012345678";
    assert_eq!(longest.len(), 32);

    for name in ["argon2i", "argon2d", "scrypt", longest] {
        let msg = assert_refused(&phc_for(name));
        assert_eq!(
            msg,
            format!("PHC algorithm {name} is not accepted, only argon2id")
        );
    }

    // The character that broke the bound is checked on its own where it
    // cannot occur in an ordinary message.
    let too_long = format!("{longest}9");
    let outside = [
        (too_long.as_str(), None),
        ("argon2Id", None),
        ("argon2\u{1b}id", Some('\u{1b}')),
        ("argon2\u{e9}d", Some('\u{e9}')),
        ("argon 2id", None),
        ("", None),
    ];
    for (name, character) in outside {
        let msg = assert_refused(&phc_for(name));
        assert!(msg.starts_with("invalid PHC string: "), "{name:?}: {msg:?}");
        if !name.is_empty() {
            assert!(!msg.contains(name), "message carries {name:?}: {msg:?}");
        }
        if let Some(character) = character {
            assert!(
                !msg.contains(character),
                "message carries {character:?}: {msg:?}"
            );
        }
    }
}

#[test]
fn version_16_gives_format() {
    let phc = argon2_phc(Algorithm::Argon2id, Version::V0x10, 65_536, 2, 1);
    assert!(phc.contains("$v=16$"), "PHC string: {phc}");
    assert_refused(&phc);
}

#[test]
fn missing_version_field_gives_format() {
    let phc = argon2_phc(Algorithm::Argon2id, Version::V0x13, 65_536, 2, 1);
    let without_version = phc.replacen("$v=19$", "$", 1);
    assert_ne!(without_version, phc, "PHC string: {phc}");
    assert_refused(&without_version);
}

#[test]
fn memory_above_the_ceiling_gives_format() {
    assert_refused(&format!("$argon2id$v=19$m=327681,t=2,p=1${SALT_AND_HASH}"));
}

#[test]
fn passes_above_the_ceiling_give_format() {
    assert_refused(&format!("$argon2id$v=19$m=65536,t=6,p=1${SALT_AND_HASH}"));
}

#[test]
fn parallelism_above_the_ceiling_gives_format() {
    assert_refused(&format!("$argon2id$v=19$m=65536,t=2,p=6${SALT_AND_HASH}"));
}

#[test]
fn memory_below_the_floor_gives_format() {
    let phc = argon2_phc(Algorithm::Argon2id, Version::V0x13, 65_535, 2, 1);
    assert_refused(&phc);
}

#[test]
fn passes_below_the_floor_give_format() {
    let phc = argon2_phc(Algorithm::Argon2id, Version::V0x13, 65_536, 1, 1);
    assert_refused(&phc);
}

/// argon2 cannot make a hash with p = 0, so the string is written by hand.
#[test]
fn parallelism_below_the_floor_gives_format() {
    assert_refused(&format!("$argon2id$v=19$m=65536,t=2,p=0${SALT_AND_HASH}"));
}

/// Asserts that `verify` accepts `phc` with the right password.
fn assert_verifies(phc: &str) {
    let pw = SecretString::from_string(RANGE_PASSWORD.to_string()).unwrap();
    if let Err(e) = password::verify(&pw, phc) {
        panic!("expected Ok for {phc}, got {e:?}");
    }
}

#[test]
fn parameters_at_the_floor_verify() {
    let phc = argon2_phc(Algorithm::Argon2id, Version::V0x13, 65_536, 2, 1);
    assert_verifies(&phc);
}

#[test]
fn parameters_at_the_ceiling_verify() {
    let phc = argon2_phc(Algorithm::Argon2id, Version::V0x13, 327_680, 5, 5);
    assert_verifies(&phc);
}

/// Associated data lives in the PHC string itself, so `verify` can use it.
#[test]
fn hash_with_associated_data_verifies() {
    let mut builder = ParamsBuilder::new();
    builder.m_cost(65_536).t_cost(2).p_cost(1);
    builder.data(AssociatedData::new(b"example-data").unwrap());
    let phc = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        builder.build().unwrap(),
    )
    .hash_password(RANGE_PASSWORD.as_bytes())
    .unwrap()
    .to_string();
    assert!(phc.contains(",data="), "PHC string: {phc}");
    assert_verifies(&phc);
}

/// A `keyid` names a secret key (a pepper) that is not in the string, and
/// krypto has no way to be given it.
#[test]
fn hash_with_keyid_gives_format() {
    let mut builder = ParamsBuilder::new();
    builder.m_cost(65_536).t_cost(2).p_cost(1);
    builder.keyid(KeyId::new(b"key-1").unwrap());
    let params = builder.build().unwrap();
    let phc = Argon2::new_with_secret(
        b"example-pepper",
        Algorithm::Argon2id,
        Version::V0x13,
        params,
    )
    .unwrap()
    .hash_password(RANGE_PASSWORD.as_bytes())
    .unwrap()
    .to_string();
    assert!(phc.contains(",keyid="), "PHC string: {phc}");
    assert_refused(&phc);
}

/// A hash made by `hash` and cut so that its hash, or its salt and its hash,
/// are gone is `Format` (0.10.0), with the right password and with a wrong
/// one: krypto cannot check it, so it is not reported as a wrong password.
#[test]
fn phc_without_its_hash_or_its_salt_gives_format() {
    let pw = SecretString::from_string(RANGE_PASSWORD.to_string()).unwrap();
    let wrong = SecretString::from_string("wrong-password-123".to_string()).unwrap();
    let phc = password::hash(&pw, Preset::Interactive).unwrap();
    let (without_hash, _) = phc.rsplit_once('$').unwrap();
    let (without_salt_and_hash, _) = without_hash.rsplit_once('$').unwrap();
    assert!(without_salt_and_hash.ends_with(",p=2"), "PHC string: {phc}");
    for (cut, missing) in [(without_hash, "hash"), (without_salt_and_hash, "salt")] {
        assert_eq!(assert_refused(cut), format!("PHC string has no {missing}"));
        match password::verify(&wrong, cut) {
            Err(Error::Format(_)) => {}
            other => panic!("expected Format for {cut} with a wrong password, got {other:?}"),
        }
    }
}

/// A PHC string with a salt and a hash of the given lengths, in bytes.
fn phc_with_lengths(salt: usize, hash: usize) -> String {
    let b64 = |n: usize| krypto::base64::encode_nopad(&vec![b'x'; n]).unwrap();
    format!("$argon2id$v=19$m=65536,t=2,p=1${}${}", b64(salt), b64(hash))
}

/// A salt is 8 to 48 bytes and a hash 10 to 64 bytes (0.10.0): one byte
/// outside either range is `Format`.
#[test]
fn salt_or_hash_one_byte_outside_its_range_gives_format() {
    for (salt, hash) in [(7, 32), (49, 32), (16, 9), (16, 65)] {
        assert_refused(&phc_with_lengths(salt, hash));
    }
}

/// A salt at either end of its range is read (0.10.0): the string does not
/// match, so it is `Auth`, not `Format`.
#[test]
fn salt_at_either_end_of_its_range_is_read() {
    let pw = SecretString::from_string(RANGE_PASSWORD.to_string()).unwrap();
    for salt in [8, 48] {
        let phc = phc_with_lengths(salt, 32);
        match password::verify(&pw, &phc) {
            Err(Error::Auth) => {}
            other => panic!("expected Auth for {phc}, got {other:?}"),
        }
    }
}

/// A hash at either end of its range is read (0.10.0): the string does not
/// match, so it is `Auth`, not `Format`.
#[test]
fn hash_at_either_end_of_its_range_is_read() {
    let pw = SecretString::from_string(RANGE_PASSWORD.to_string()).unwrap();
    for hash in [10, 64] {
        let phc = phc_with_lengths(16, hash);
        match password::verify(&pw, &phc) {
            Err(Error::Auth) => {}
            other => panic!("expected Auth for {phc}, got {other:?}"),
        }
    }
}

/// The password is bounded (0.9.0): `MAX_PASSWORD_BYTES` is taken, one byte
/// more is `Format` in `hash`, `verify` and `derive_key`, refused before
/// Argon2 runs (`verify` would otherwise answer `Auth`).
#[test]
fn password_over_max_password_bytes_gives_format() {
    let at_cap = SecretString::from_string("p".repeat(MAX_PASSWORD_BYTES)).unwrap();
    let over = SecretString::from_string("p".repeat(MAX_PASSWORD_BYTES + 1)).unwrap();
    let phc = password::hash(&at_cap, Preset::Interactive).unwrap();
    password::verify(&at_cap, &phc).unwrap();
    password::derive_key(&at_cap, &[0u8; 16], Preset::Interactive).unwrap();

    assert!(matches!(
        password::hash(&over, Preset::Interactive),
        Err(Error::Format(_))
    ));
    assert!(matches!(
        password::verify(&over, &phc),
        Err(Error::Format(_))
    ));
    assert!(matches!(
        password::derive_key(&over, &[0u8; 16], Preset::Interactive),
        Err(Error::Format(_))
    ));
}

/// The PHC string is bounded (0.9.0): one of `MAX_PHC_BYTES` reaches the
/// parser, which refuses this one; one byte more is refused before it, with
/// the limit in the message. No string krypto accepts comes near the limit.
#[test]
fn phc_over_max_phc_bytes_gives_format() {
    let pw = SecretString::from_string("password".to_string()).unwrap();
    let at_cap = "x".repeat(MAX_PHC_BYTES);
    let over = "x".repeat(MAX_PHC_BYTES + 1);
    match password::verify(&pw, &at_cap) {
        Err(Error::Format(m)) => assert!(m.starts_with("invalid PHC string"), "{m}"),
        other => panic!("expected the parser's Format, got {other:?}"),
    }
    match password::verify(&pw, &over) {
        Err(Error::Format(m)) => assert!(m.ends_with(&format!("max {MAX_PHC_BYTES}")), "{m}"),
        other => panic!("expected Format for the length, got {other:?}"),
    }
}

/// The key `derive_key` gives for a fixed password, salt and preset, byte for
/// byte: a key derived once must be derived again unchanged, or what it sealed
/// can no longer be opened.
#[test]
fn derive_key_gives_the_known_key() {
    let pw = SecretString::from_string("example-password".to_string()).unwrap();
    let key = password::derive_key(&pw, b"example-salt-016", Preset::Interactive).unwrap();
    let hex = key.expose(|k| krypto::hex::encode(k).unwrap());
    assert_eq!(
        hex,
        "46f062b91e15996b13e9722e79d312094f78271935dc9432c8d6d6fb0e6adad0"
    );
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Error messages (0.8.0): each kind says what went wrong, and none carries
//! key material or plaintext. `krypto-py` raises them with the same text.

use krypto::Error;
#[cfg(feature = "crypto")]
use krypto::{hpke, sign, Alg, MasterKey, SecretBuf, SecretStore};

#[cfg(feature = "crypto")]
const PLAINTEXT: &str = "plaintext that must never show";

#[cfg(feature = "crypto")]
fn master(byte: u8) -> MasterKey {
    MasterKey::from_bytes(SecretBuf::from_vec(vec![byte; 32]).unwrap()).unwrap()
}

#[cfg(feature = "crypto")]
#[test]
fn every_error_says_what_went_wrong_and_nothing_secret() {
    let m = master(0x5a);
    let key = m.derive(b"ctx/v1", b"salt").unwrap();
    let secret = SecretBuf::from_vec(PLAINTEXT.as_bytes().to_vec()).unwrap();
    let blob = krypto::seal(&key, &m.key_id().unwrap(), &secret, Alg::Aegis256).unwrap();
    let other = master(0xa5).derive(b"ctx/v1", b"salt").unwrap();
    let dir = std::env::temp_dir().join(format!("krypto-errors-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = SecretStore::open(dir.join("s.store"), &m).unwrap();
    let anchored = dir.join("anchored.store");
    drop(SecretStore::open(&anchored, &m).unwrap());
    // `err()`: a SecretStore has no Debug either.
    let rollback = SecretStore::open_with_min_counter(&anchored, &m, 1)
        .err()
        .unwrap();
    // An HPKE envelope of the plaintext, to a recipient whose private key is
    // the bytes 0x5a.
    let recipient = SecretBuf::from_vec(vec![0x5a; 32]).unwrap();
    let recipient_public = krypto::exchange::x25519_public(&recipient).unwrap();
    let envelope = hpke::hpke_seal(&recipient_public, b"ctx/v1", b"aad", &secret).unwrap();
    let other_recipient = SecretBuf::from_vec(vec![0xa5; 32]).unwrap();
    // The envelope's X25519 header, one byte over the limit for its KEM.
    let mut over_kem_limit = envelope[..hpke::HPKE_HEADER_LEN].to_vec();
    let kem_limit = krypto::MAX_DATA_BYTES
        + hpke::HPKE_HEADER_LEN
        + hpke::HPKE_X25519_ENC_LEN
        + hpke::HPKE_TAG_LEN;
    over_kem_limit.resize(kem_limit + 1, 0);
    // A hybrid signing key one byte short, of the bytes 0x5a.
    let short_hybrid_key = SecretBuf::from_vec(vec![0x5a; 63]).unwrap();
    // An ML-DSA-65 private key of the right length, of the bytes 0x5a, which
    // is not the seed form.
    let mldsa65_key_not_pkcs8 = SecretBuf::from_vec(vec![0x5a; 54]).unwrap();

    let cases: [(Error, &str); 16] = [
        (
            krypto::open(&other, &blob).unwrap_err(),
            "authentication failure",
        ),
        (
            krypto::open(&key, b"not a blob").unwrap_err(),
            "format error",
        ),
        (
            // `err()`: a MasterKey has no Debug, on purpose.
            MasterKey::from_secret_file(dir.join("no-such-key"))
                .err()
                .unwrap(),
            "i/o error",
        ),
        (
            krypto::random_bytes_with_limit(usize::MAX, usize::MAX).unwrap_err(),
            "hardening error",
        ),
        // (0.10.0) A secret too large to map.
        (
            SecretBuf::random_with_limit(usize::MAX, usize::MAX)
                .err()
                .unwrap(),
            "locked memory error: a secret of",
        ),
        (store.get("no-such-name").unwrap_err(), "not found"),
        // The opens of a v2 store file return it when the master key does not
        // fit; built directly here.
        (Error::WrongKey, "the key does not fit"),
        // (0.10.0) A random source that does not answer cannot be made to
        // fail here; built directly, with the start of the library's text.
        (
            Error::RandomSource("getrandom failed: example".into()),
            "random source error: getrandom failed",
        ),
        (rollback, "rollback detected"),
        (
            hpke::hpke_open(&other_recipient, b"ctx/v1", b"aad", &envelope).unwrap_err(),
            "authentication failure",
        ),
        (
            hpke::hpke_open(&recipient, b"ctx/v1", b"aad", &over_kem_limit).unwrap_err(),
            "authentication failure",
        ),
        (
            hpke::hpke_seal(&recipient_public[..31], b"ctx/v1", b"aad", &secret).unwrap_err(),
            "format error",
        ),
        (
            hpke::hpke_open_with(
                hpke::Kem::XWing,
                hpke::Aead::Aes256Gcm,
                &recipient,
                b"ctx/v1",
                b"aad",
                &envelope,
            )
            .unwrap_err(),
            "format error",
        ),
        (
            hpke::hpke_upgrade(&recipient, &recipient_public, b"ctx/v1", b"aad", &envelope)
                .unwrap_err(),
            "format error",
        ),
        (
            sign::mldsa65_ed25519_sign(&short_hybrid_key, b"ctx/v1", PLAINTEXT.as_bytes())
                .unwrap_err(),
            "format error",
        ),
        (
            sign::mldsa65_sign(&mldsa65_key_not_pkcs8, PLAINTEXT.as_bytes()).unwrap_err(),
            "format error",
        ),
    ];
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();

    for (e, says) in cases {
        let msg = e.to_string();
        assert!(msg.contains(says), "{msg:?} should say {says:?}");
        assert!(
            !msg.contains(PLAINTEXT) && !msg.to_lowercase().contains("5a5a5a5a"),
            "{msg:?} carries a secret"
        );
    }
}

/// `source()` from `std::error::Error` is the inner `io::Error` for `Io`, and
/// `None` for every other class.
#[cfg(feature = "crypto")]
#[test]
fn only_an_io_error_has_a_source() {
    use std::error::Error as _;
    let m = master(0x5a);
    let key = m.derive(b"ctx/v1", b"salt").unwrap();
    let secret = SecretBuf::from_vec(PLAINTEXT.as_bytes().to_vec()).unwrap();
    let blob = krypto::seal(&key, &m.key_id().unwrap(), &secret, Alg::Aegis256).unwrap();
    let other = master(0xa5);
    let dir = std::env::temp_dir().join(format!("krypto-errors-source-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // `err()`: a MasterKey has no Debug, on purpose.
    let io = MasterKey::from_secret_file(dir.join("no-such-key"))
        .err()
        .unwrap();
    let inner = io
        .source()
        .expect("an Io error has no source")
        .downcast_ref::<std::io::Error>()
        .expect("the source of an Io error is not an io::Error");
    assert_eq!(inner.kind(), std::io::ErrorKind::NotFound);

    let path = dir.join("s.store");
    let store = SecretStore::open(&path, &m).unwrap();
    let not_found = store.get("no-such-name").unwrap_err();
    drop(store);
    // `err()`: a SecretStore has no Debug either.
    let wrong_key = SecretStore::open(&path, &other).err().unwrap();
    let rollback = SecretStore::open_with_min_counter(&path, &m, 1)
        .err()
        .unwrap();
    let others = [
        krypto::random_bytes_with_limit(usize::MAX, usize::MAX).unwrap_err(),
        krypto::open(&key, b"not a blob").unwrap_err(),
        krypto::open(&other.derive(b"ctx/v1", b"salt").unwrap(), &blob).unwrap_err(),
        not_found,
        wrong_key,
        rollback,
    ];
    std::fs::remove_dir_all(&dir).unwrap();

    assert!(
        matches!(
            &others,
            [
                Error::Hardening(_),
                Error::Format(_),
                Error::Auth,
                Error::KeyNotFound,
                Error::WrongKey,
                Error::Rollback { .. },
            ]
        ),
        "not one error of each class: {others:?}"
    );
    for e in &others {
        assert!(e.source().is_none(), "{e:?} has a source");
    }
}

/// `hex` and `base64` decoding (0.8.2): the message about an invalid character
/// names neither the character nor its position, since the input may be a key.
/// Each probe is the invalid character as the input has it, or as a message
/// could show its byte (`Ã` for the first byte of `é`, `\u{1b}` for ESC), and
/// none of them occurs in the fixed message text.
#[test]
fn decode_errors_show_nothing_of_the_input() {
    use krypto::{base64, hex};
    const HEX: &str = "invalid hex character";
    const B64: &str = "invalid base64 character";

    let cases: [(Error, &str, &[&str]); 7] = [
        (hex::decode("ab12CDef").unwrap_err(), HEX, &["C"]),
        (hex::decode("abé").unwrap_err(), HEX, &["é", "Ã"]),
        (
            hex::decode("ab\u{1b}[31mx").unwrap_err(),
            HEX,
            &["\u{1b}", "\\u{1b}"],
        ),
        (
            base64::decode("Zm9\nYmFy").unwrap_err(),
            B64,
            &["\n", "\\n"],
        ),
        (base64::decode("Zm-vYmFy").unwrap_err(), B64, &["-"]),
        (base64::decode_nopad("Zm_v").unwrap_err(), B64, &["_"]),
        (base64::decode("Zm=vYmFy").unwrap_err(), B64, &["="]),
    ];

    let mut texts = std::collections::BTreeSet::new();
    for (e, says, probes) in cases {
        assert!(matches!(e, Error::Format(_)), "{e:?} should be Format");
        let msg = e.to_string();
        assert!(msg.contains(says), "{msg:?} should say {says:?}");
        for probe in probes {
            assert!(!msg.contains(probe), "{msg:?} shows {probe:?}");
        }
        texts.insert(msg);
    }
    // One text per decoder, wherever the invalid character is (index 2 to 4).
    assert_eq!(texts.len(), 2, "{texts:?}");

    // `decode_nopad` refuses a text holding `=` as padded (0.10.0), with a
    // message that does not show the `=`.
    let e = base64::decode_nopad("Zm=vYmFy").unwrap_err();
    assert!(matches!(e, Error::Format(_)), "{e:?} should be Format");
    let msg = e.to_string();
    assert!(!msg.contains('='), "{msg:?} shows \"=\"");
}

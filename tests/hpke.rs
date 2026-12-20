// SPDX-License-Identifier: MIT OR Apache-2.0
//! HPKE base mode: the envelope layout, roundtrips, and failure modes, and an
//! envelope sealed by code that shares no cryptographic library with krypto.
//! The published test vectors are checked in `src/hpke.rs`, at the inner steps.

#![cfg(feature = "crypto")]

use krypto::exchange::{x25519_keypair, X25519_KEY_LEN};
use krypto::hpke::{
    hpke_kem_keypair, hpke_kem_keypair_with, hpke_kem_public, hpke_open, hpke_open_with, hpke_seal,
    hpke_seal_with, hpke_upgrade, Aead, Kem, HPKE_AEAD_AES256GCM_ID, HPKE_HEADER_LEN,
    HPKE_KEM_X25519_ID, HPKE_KEM_XWING_ID, HPKE_XWING_PUBLIC_LEN, HPKE_XWING_SECRET_LEN,
    MAX_HPKE_ENVELOPE_BYTES,
};
use krypto::{Error, SecretBuf, MAX_AAD_BYTES, MAX_DATA_BYTES};

fn secret(b: &[u8]) -> SecretBuf {
    SecretBuf::from_vec(b.to_vec()).unwrap()
}

/// An X25519 and an X-Wing recipient: (private key, public key, length of `enc`).
fn recipients() -> [(SecretBuf, Vec<u8>, usize); 2] {
    let (x_secret, x_public) = x25519_keypair().unwrap();
    let (xw_secret, xw_public) = hpke_kem_keypair().unwrap();
    [
        (x_secret, x_public.to_vec(), 32),
        (xw_secret, xw_public, 1120),
    ]
}

/// A valid header for the KEM `kem_id`, with HKDF-SHA256 and AES-256-GCM.
fn header(kem_id: u16) -> Vec<u8> {
    let [k0, k1] = kem_id.to_be_bytes();
    vec![b'F', b'A', b'F', b'H', 1, k0, k1, 0x00, 0x01, 0x00, 0x02]
}

/// `envelope` with `bytes` written at `at`.
fn with(envelope: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut changed = envelope.to_vec();
    changed[at..at + bytes.len()].copy_from_slice(bytes);
    changed
}

/// The layout for both KEMs: `FAFH`, version 1, the three ids big-endian at
/// bytes 5 to 10, then `enc`, the ciphertext and the 16-byte tag; no nonce.
#[test]
fn envelope_layout_for_both_kems() {
    assert_eq!(HPKE_HEADER_LEN, 11);
    let msg = b"layout";
    for ((_, public, enc_len), kem_id) in recipients().into_iter().zip([0x0020u16, 0x647A]) {
        let envelope = hpke_seal(&public, b"ctx", b"", &secret(msg)).unwrap();
        assert_eq!(&envelope[0..4], b"FAFH");
        assert_eq!(envelope[4], 1);
        assert_eq!(&envelope[5..7], &kem_id.to_be_bytes());
        assert_eq!(&envelope[7..9], &[0x00, 0x01]);
        assert_eq!(&envelope[9..11], &[0x00, 0x02]);
        assert_eq!(envelope.len(), 11 + enc_len + msg.len() + 16);
    }
}

#[test]
fn hpke_seal_open_roundtrip() {
    let (recipient_secret, recipient_public) = x25519_keypair().unwrap();
    let info = b"example/envelope/v1";
    let aad = b"peer=node-2";
    let msg = b"meet me at the ring";

    let envelope = hpke_seal(&recipient_public, info, aad, &secret(msg)).unwrap();
    let pt = hpke_open(&recipient_secret, info, aad, &envelope).unwrap();
    pt.expose(|p| assert_eq!(p, msg));

    // A second seal of the same plaintext differs (fresh ephemeral key), and
    // both open to the same plaintext.
    let envelope2 = hpke_seal(&recipient_public, info, aad, &secret(msg)).unwrap();
    assert_ne!(envelope, envelope2);
    let pt2 = hpke_open(&recipient_secret, info, aad, &envelope2).unwrap();
    pt2.expose(|p| assert_eq!(p, msg));
}

/// A header krypto does not read is `Auth` past the magic, as for a blob:
/// version 2, AES-128-GCM (0x0001), ChaCha20Poly1305 (0x0003), HKDF-SHA384
/// (0x0002) and a KEM that is not in the list (DHKEM(P-256), 0x0010). A wrong
/// magic is `Format`: it is not an envelope.
#[test]
fn headers_krypto_does_not_read_are_auth_past_the_magic() {
    let (recipient_secret, public) = x25519_keypair().unwrap();
    let envelope = hpke_seal(&public, b"ctx", b"", &secret(b"m")).unwrap();
    let res = hpke_open(&recipient_secret, b"ctx", b"", &with(&envelope, 0, b"FAFN"));
    assert!(matches!(res, Err(Error::Format(_))), "magic: {res:?}");
    for (what, at, bytes) in [
        ("version 2", 4, &[2][..]),
        ("aead_id 0x0001", 9, &[0x00, 0x01][..]),
        ("aead_id 0x0003", 9, &[0x00, 0x03][..]),
        ("kdf_id 0x0002", 7, &[0x00, 0x02][..]),
        ("kem_id 0x0010", 5, &[0x00, 0x10][..]),
    ] {
        let res = hpke_open(&recipient_secret, b"ctx", b"", &with(&envelope, at, bytes));
        assert!(matches!(res, Err(Error::Auth)), "{what}: {res:?}");
    }
}

/// The limit is the largest plaintext with the header, X-Wing's `enc` and the
/// tag; one byte more is `Format`, behind a valid X-Wing header.
#[test]
fn an_envelope_over_the_limit_is_format() {
    assert_eq!(MAX_HPKE_ENVELOPE_BYTES, MAX_DATA_BYTES + 1147);
    let (recipient_secret, _) = hpke_kem_keypair().unwrap();
    let mut huge = vec![0u8; MAX_HPKE_ENVELOPE_BYTES + 1];
    huge[..HPKE_HEADER_LEN].copy_from_slice(&header(HPKE_KEM_XWING_ID));
    assert!(matches!(
        hpke_open(&recipient_secret, b"ctx", b"", &huge),
        Err(Error::Format(_))
    ));
}

/// Once the header names X25519, the limit is the largest plaintext with the
/// header, X25519's 32-byte `enc` and the tag: one byte more is `Auth`
/// (0.10.0), since it is within `MAX_HPKE_ENVELOPE_BYTES` and krypto seals no
/// such envelope. The limit is checked before `info`, so an empty `info`, which
/// is `Format`, still gives `Auth` here.
#[test]
fn an_x25519_envelope_over_its_limit_is_auth() {
    let limit = MAX_DATA_BYTES + 11 + 32 + 16;
    let (recipient_secret, _) = x25519_keypair().unwrap();
    let mut long = vec![0u8; limit + 1];
    long[..HPKE_HEADER_LEN].copy_from_slice(&header(HPKE_KEM_X25519_ID));
    assert!(long.len() <= MAX_HPKE_ENVELOPE_BYTES);
    for info in [&b"ctx"[..], b""] {
        let res = hpke_open(&recipient_secret, info, b"", &long);
        assert!(matches!(res, Err(Error::Auth)), "info {info:?}: {res:?}");
    }
}

/// A sealed X-Wing envelope one byte over the X25519 limit, with its `kem_id`
/// changed to X25519, is `Auth` from `hpke_open`, from `hpke_open_with` named
/// X25519 and from `hpke_upgrade` (0.10.0): the changed header cannot turn the
/// alarm into `Format`. The plaintext is zeros in locked memory, made in place.
#[test]
fn an_x_wing_envelope_named_x25519_over_its_limit_is_auth() {
    let x25519_limit = MAX_DATA_BYTES + 11 + 32 + 16;
    let (private, public) = hpke_kem_keypair().unwrap();
    let plaintext = SecretBuf::fill_with(x25519_limit + 1 - (11 + 1120 + 16), |_| Ok(())).unwrap();
    let mut envelope = hpke_seal(&public, b"ctx", b"", &plaintext).unwrap();
    drop(plaintext);
    assert_eq!(envelope.len(), x25519_limit + 1);
    assert_eq!(&envelope[5..7], &HPKE_KEM_XWING_ID.to_be_bytes());
    envelope[5..7].copy_from_slice(&HPKE_KEM_X25519_ID.to_be_bytes());

    for (what, res) in [
        (
            "hpke_open",
            hpke_open(&private, b"ctx", b"", &envelope).map(drop),
        ),
        (
            "hpke_open_with",
            hpke_open_with(
                Kem::X25519,
                Aead::Aes256Gcm,
                &private,
                b"ctx",
                b"",
                &envelope,
            )
            .map(drop),
        ),
        (
            "hpke_upgrade",
            hpke_upgrade(&private, &public, b"ctx", b"", &envelope).map(drop),
        ),
    ] {
        assert!(matches!(res, Err(Error::Auth)), "{what}: {res:?}");
    }
}

/// Cut short inside the header, inside `enc` or inside the tag is `Auth`, as
/// for a blob.
#[test]
fn cut_short_envelopes() {
    for (recipient_secret, public, enc_len) in recipients() {
        let envelope = hpke_seal(&public, b"ctx", b"", &secret(b"m")).unwrap();
        for len in [
            HPKE_HEADER_LEN - 1,
            HPKE_HEADER_LEN + enc_len - 1,
            HPKE_HEADER_LEN + enc_len + 15,
        ] {
            let res = hpke_open(&recipient_secret, b"ctx", b"", &envelope[..len]);
            assert!(matches!(res, Err(Error::Auth)), "{len}: {res:?}");
        }
    }
}

/// What is not an envelope at all is `Format`, and everything after the magic
/// is `Auth`, as for a blob (spec/SPEC-answers.md §4), for both KEMs and from
/// `hpke_open`, `hpke_open_with` and `hpke_upgrade`: data shorter than the
/// magic or with another magic is `Format`; an envelope cut short of its
/// header, of version 2, with a `kem_id`, `kdf_id` or `aead_id` krypto does not
/// know, or cut short of its `enc` is `Auth`. `hpke_open_with` given the other
/// KEM still answers `Format` for an envelope krypto can read.
#[test]
fn not_an_envelope_is_format_and_past_the_magic_is_auth() {
    let (_, new_public) = hpke_kem_keypair().unwrap();
    let kems = [(Kem::X25519, Kem::XWing), (Kem::XWing, Kem::X25519)];
    for ((private, public, enc_len), (kem, other_kem)) in recipients().into_iter().zip(kems) {
        let envelope = hpke_seal(&public, b"ctx", b"", &secret(b"m")).unwrap();
        let answers = |input: &[u8]| {
            [
                hpke_open(&private, b"ctx", b"", input).map(drop),
                hpke_open_with(kem, Aead::Aes256Gcm, &private, b"ctx", b"", input).map(drop),
                hpke_upgrade(&private, &new_public, b"ctx", b"", input).map(drop),
            ]
        };
        for (what, input) in [
            ("shorter than the magic", envelope[..3].to_vec()),
            ("another magic", with(&envelope, 0, b"FAFN")),
        ] {
            for res in answers(&input) {
                assert!(
                    matches!(res, Err(Error::Format(_))),
                    "{kem:?}, {what}: {res:?}"
                );
            }
        }
        for (what, input) in [
            (
                "cut short of the header",
                envelope[..HPKE_HEADER_LEN - 1].to_vec(),
            ),
            ("version 2", with(&envelope, 4, &[2])),
            ("kem_id 0x0010", with(&envelope, 5, &[0x00, 0x10])),
            ("kdf_id 0x0002", with(&envelope, 7, &[0x00, 0x02])),
            ("aead_id 0x0001", with(&envelope, 9, &[0x00, 0x01])),
            (
                "cut short of enc",
                envelope[..HPKE_HEADER_LEN + enc_len - 1].to_vec(),
            ),
        ] {
            for res in answers(&input) {
                assert!(matches!(res, Err(Error::Auth)), "{kem:?}, {what}: {res:?}");
            }
        }
        let res = hpke_open_with(other_kem, Aead::Aes256Gcm, &private, b"ctx", b"", &envelope);
        assert!(
            matches!(res, Err(Error::Format(_))),
            "{kem:?} envelope, {other_kem:?} named: {res:?}"
        );
    }
}

#[test]
fn hpke_open_failures() {
    let (recipient_secret, recipient_public) = x25519_keypair().unwrap();
    let info = b"ctx";
    let aad = b"aad";
    let envelope = hpke_seal(&recipient_public, info, aad, &secret(b"data")).unwrap();

    // Tampered enc, ciphertext or tag → Auth.
    for pos in [
        HPKE_HEADER_LEN,
        HPKE_HEADER_LEN + 3,
        HPKE_HEADER_LEN + 32,
        envelope.len() - 1,
    ] {
        let mut bad = envelope.clone();
        bad[pos] ^= 1;
        assert!(matches!(
            hpke_open(&recipient_secret, info, aad, &bad),
            Err(Error::Auth)
        ));
    }
    // Wrong info or aad → Auth (the key schedule or the AEAD does not fit).
    assert!(matches!(
        hpke_open(&recipient_secret, b"other", aad, &envelope),
        Err(Error::Auth)
    ));
    assert!(matches!(
        hpke_open(&recipient_secret, info, b"other", &envelope),
        Err(Error::Auth)
    ));
    // Wrong recipient key → Auth.
    let (other_secret, _) = x25519_keypair().unwrap();
    assert!(matches!(
        hpke_open(&other_secret, info, aad, &envelope),
        Err(Error::Auth)
    ));
}

#[test]
fn hpke_seal_input_limits() {
    let (recipient_secret, recipient_public) = x25519_keypair().unwrap();
    // Recipient key of neither length → Format.
    assert!(matches!(
        hpke_seal(&[0u8; 31], b"ctx", b"", &secret(b"x")),
        Err(Error::Format(_))
    ));
    // Empty info → Format (purpose binding must not vanish).
    assert!(matches!(
        hpke_seal(&recipient_public, b"", b"", &secret(b"x")),
        Err(Error::Format(_))
    ));
    // Oversized aad → Format.
    let big_aad = vec![0u8; 2048];
    assert!(matches!(
        hpke_seal(&recipient_public, b"ctx", &big_aad, &secret(b"x")),
        Err(Error::Format(_))
    ));
    // `info` over 1024 bytes → Format, at seal and at open.
    let big_info = vec![b'i'; 1025];
    assert!(matches!(
        hpke_seal(&recipient_public, &big_info, b"", &secret(b"x")),
        Err(Error::Format(_))
    ));
    let envelope = hpke_seal(&recipient_public, b"ctx", b"", &secret(b"x")).unwrap();
    assert!(matches!(
        hpke_open(&recipient_secret, &big_info, b"", &envelope),
        Err(Error::Format(_))
    ));
}

/// At open, an empty `info` and an `aad` over `MAX_AAD_BYTES` are `Format`,
/// for both KEMs; without these checks both would be `Auth`.
#[test]
fn hpke_open_refuses_an_empty_info_and_an_aad_over_its_limit() {
    let long_aad = vec![0u8; MAX_AAD_BYTES + 1];
    for (recipient_secret, public, _) in recipients() {
        let envelope = hpke_seal(&public, b"ctx", b"", &secret(b"x")).unwrap();
        let res = hpke_open(&recipient_secret, b"", b"", &envelope);
        assert!(matches!(res, Err(Error::Format(_))), "empty info: {res:?}");
        let res = hpke_open(&recipient_secret, b"ctx", &long_aad, &envelope);
        assert!(matches!(res, Err(Error::Format(_))), "long aad: {res:?}");
    }
}

/// A 32-byte recipient public key of all zeros, which `hpke_seal` takes as an
/// X25519 key, is non-contributory and so `Auth` at sealing.
#[test]
fn an_all_zero_x25519_key_is_auth_at_sealing() {
    let res = hpke_seal(&[0u8; X25519_KEY_LEN], b"ctx", b"", &secret(b"m"));
    assert!(matches!(res, Err(Error::Auth)), "{res:?}");
}

/// An X-Wing public key whose X25519 part, its last 32 bytes, is
/// non-contributory is `Auth` at sealing, as such an X25519 key is: the
/// all-zero key, and a real key with its last 32 bytes set to zero. The real
/// key still seals.
#[test]
fn an_x_wing_key_with_a_non_contributory_x25519_part_is_auth() {
    let m = secret(b"m");
    let (_, public) = hpke_kem_keypair().unwrap();
    let zeroed = with(&public, HPKE_XWING_PUBLIC_LEN - 32, &[0u8; 32]);
    for key in [vec![0u8; HPKE_XWING_PUBLIC_LEN], zeroed] {
        let res = hpke_seal(&key, b"ctx", b"", &m);
        assert!(matches!(res, Err(Error::Auth)), "{res:?}");
    }
    assert!(hpke_seal(&public, b"ctx", b"", &m).is_ok());
}

/// X-Wing (the post-quantum hybrid) is what `hpke_seal` writes for an X-Wing
/// public key, and what `hpke_open` reads back from the envelope's `kem_id`.
#[test]
fn hpke_xwing_roundtrip() {
    let (secret_key, public) = hpke_kem_keypair().unwrap();
    assert_eq!(public.len(), HPKE_XWING_PUBLIC_LEN);
    let info = b"example/envelope/v1";
    let aad = b"peer=node-2";
    let msg = b"post-quantum envelope";

    let envelope = hpke_seal(&public, info, aad, &secret(msg)).unwrap();
    let pt = hpke_open(&secret_key, info, aad, &envelope).unwrap();
    pt.expose(|p| assert_eq!(p, msg));

    // Tampered body or enc → Auth.
    let mut bad = envelope.clone();
    bad[envelope.len() - 1] ^= 1;
    assert!(matches!(
        hpke_open(&secret_key, info, aad, &bad),
        Err(Error::Auth)
    ));
    let mut bad_enc = envelope.clone();
    bad_enc[HPKE_HEADER_LEN] ^= 1;
    assert!(matches!(
        hpke_open(&secret_key, info, aad, &bad_enc),
        Err(Error::Auth)
    ));
    // Wrong info → Auth.
    assert!(matches!(
        hpke_open(&secret_key, b"other", aad, &envelope),
        Err(Error::Auth)
    ));
}

/// An X-Wing envelope with AES-256-GCM, sealed once to the published key pair
/// of draft-ietf-hpke-pq-05, Appendix A.5, opens to its plaintext. It was
/// sealed by a program written for this purpose from
/// draft-connolly-cfrg-xwing-kem and RFC 9180, on libraries krypto does not
/// use (libcrux-ml-kem, libcrux-curve25519, tiny-keccak and ring), which
/// reproduces the published values of that appendix before it seals. It
/// cannot be made again from this repository.
#[test]
fn an_x_wing_envelope_sealed_by_other_code_opens() {
    let private = SecretBuf::from_vec(
        krypto::hex::decode("b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be")
            .unwrap(),
    )
    .unwrap();
    let envelope = include_bytes!("fixtures/independent-hpke-xwing.bin");
    let pt = hpke_open(
        &private,
        b"krypto test: an envelope sealed by other code",
        b"associated data",
        envelope,
    )
    .unwrap();
    pt.expose(|p| {
        assert_eq!(
            p,
            b"This envelope was sealed by an implementation krypto did not write."
        )
    });
}

/// Cross-generation: an X25519 recipient key still seals as kem_id 0x0020, and
/// an X-Wing envelope does not open under an X25519 key and vice versa.
#[test]
fn hpke_kem_is_chosen_by_key_and_read_from_envelope() {
    let (xw_secret, xw_public) = hpke_kem_keypair().unwrap();
    let (x_secret, x_public) = x25519_keypair().unwrap();
    let info = b"ctx";

    let env_x = hpke_seal(&x_public, info, b"", &secret(b"m")).unwrap();
    assert_eq!(&env_x[5..7], &HPKE_KEM_X25519_ID.to_be_bytes());
    let env_w = hpke_seal(&xw_public, info, b"", &secret(b"m")).unwrap();
    assert_eq!(&env_w[5..7], &HPKE_KEM_XWING_ID.to_be_bytes());

    // Each opens under its own key only. Both private keys are 32 bytes, so the
    // key of the other kind is used as a key of the KEM the envelope names, and
    // the tag does not verify: `Auth`, not `Format`.
    assert!(hpke_open(&x_secret, info, b"", &env_x).is_ok());
    assert!(hpke_open(&xw_secret, info, b"", &env_w).is_ok());
    assert!(matches!(
        hpke_open(&x_secret, info, b"", &env_w),
        Err(Error::Auth)
    ));
    assert!(matches!(
        hpke_open(&xw_secret, info, b"", &env_x),
        Err(Error::Auth)
    ));

    // A recipient key of neither length → Format at seal.
    assert!(matches!(
        hpke_seal(&[0u8; 100], info, b"", &secret(b"m")),
        Err(Error::Format(_))
    ));
}

/// `hpke_kem_keypair_with` makes keys of the sizes of the named KEM, and a seal
/// to the public key opens with the private key.
#[test]
fn hpke_kem_keypair_with_makes_keys_of_the_named_kem() {
    for (kem, secret_len, public_len) in [
        (Kem::XWing, HPKE_XWING_SECRET_LEN, HPKE_XWING_PUBLIC_LEN),
        (Kem::X25519, X25519_KEY_LEN, X25519_KEY_LEN),
    ] {
        let (private, public) = hpke_kem_keypair_with(kem).unwrap();
        assert_eq!(private.len(), secret_len, "{kem:?}");
        assert_eq!(public.len(), public_len, "{kem:?}");
        let envelope = hpke_seal(&public, b"ctx", b"", &secret(b"m")).unwrap();
        let pt = hpke_open(&private, b"ctx", b"", &envelope).unwrap();
        pt.expose(|p| assert_eq!(p, b"m"));
    }
}

/// `hpke_kem_public` gives the public key the key pair function gave for the
/// same private key, and an envelope sealed to it opens with the private key.
#[test]
fn hpke_kem_public_gives_the_public_key_of_the_pair() {
    for kem in [Kem::XWing, Kem::X25519] {
        let (private, public) = hpke_kem_keypair_with(kem).unwrap();
        let derived = hpke_kem_public(kem, &private).unwrap();
        assert_eq!(derived, public, "{kem:?}");
        let envelope = hpke_seal(&derived, b"ctx", b"", &secret(b"m")).unwrap();
        let pt = hpke_open(&private, b"ctx", b"", &envelope).unwrap();
        pt.expose(|p| assert_eq!(p, b"m"));
    }
}

/// A private key of another length than 32 bytes is `Format` for each KEM,
/// with the message of this module, which names the KEM and both lengths.
#[test]
fn hpke_kem_public_refuses_a_private_key_of_another_length() {
    for (kem, name) in [(Kem::XWing, "X-Wing"), (Kem::X25519, "X25519")] {
        for len in [31, 33] {
            let says = format!("a private key for {name} must be 32 bytes, got {len}");
            match hpke_kem_public(kem, &secret(&vec![7; len])) {
                Err(Error::Format(msg)) => assert!(msg.contains(&says), "{kem:?}: {msg}"),
                other => panic!("{kem:?}, {len} bytes: expected Format, got {other:?}"),
            }
        }
    }
}

/// The private key does not say which KEM it is for, so the caller names it:
/// the same 32 bytes give a 1216-byte public key under X-Wing and a 32-byte one
/// under X25519.
#[test]
fn hpke_kem_public_takes_the_kem_from_the_caller() {
    let (private, _) = hpke_kem_keypair_with(Kem::XWing).unwrap();
    let xwing = hpke_kem_public(Kem::XWing, &private).unwrap();
    assert_eq!(xwing.len(), HPKE_XWING_PUBLIC_LEN);
    let x25519 = hpke_kem_public(Kem::X25519, &private).unwrap();
    assert_eq!(x25519.len(), X25519_KEY_LEN);
}

/// `hpke_seal_with` writes the named KEM and AEAD into the header, and the
/// envelope opens; a public key of the other KEM's length is `Format`, with a
/// message that names the KEM, the length it needs and the length given.
#[test]
fn hpke_seal_with_writes_the_named_algorithms() {
    let (x_secret, x_public) = x25519_keypair().unwrap();
    let (xw_secret, xw_public) = hpke_kem_keypair().unwrap();
    let x = (Kem::X25519, HPKE_KEM_X25519_ID, &x_secret, &x_public[..]);
    let xw = (Kem::XWing, HPKE_KEM_XWING_ID, &xw_secret, &xw_public[..]);
    let m = secret(b"m");
    for ((kem, kem_id, private, public), (_, _, _, other_public)) in [(x, xw), (xw, x)] {
        let envelope = hpke_seal_with(kem, Aead::Aes256Gcm, public, b"ctx", b"", &m).unwrap();
        assert_eq!(&envelope[5..7], &kem_id.to_be_bytes(), "{kem:?}");
        assert_eq!(&envelope[9..11], &HPKE_AEAD_AES256GCM_ID.to_be_bytes());
        let pt = hpke_open(private, b"ctx", b"", &envelope).unwrap();
        pt.expose(|p| assert_eq!(p, b"m"));
        // The whole phrase, since the X25519 key agreement's own refusal of a
        // 1216-byte key also names X25519 and both lengths.
        let name = if kem == Kem::XWing {
            "X-Wing"
        } else {
            "X25519"
        };
        let says = format!(
            "for {name} must be {} bytes, got {}",
            public.len(),
            other_public.len()
        );
        match hpke_seal_with(kem, Aead::Aes256Gcm, other_public, b"ctx", b"", &m) {
            Err(Error::Format(msg)) => assert!(msg.contains(&says), "{kem:?}: {msg}"),
            other => panic!("{kem:?}: expected Format, got {other:?}"),
        }
    }
}

/// `hpke_open_with` opens an envelope of the named KEM; an envelope of the
/// other KEM is `Format`, not `Auth`, in both directions.
#[test]
fn hpke_open_with_opens_only_the_named_kem() {
    let (x_secret, x_public) = x25519_keypair().unwrap();
    let (xw_secret, xw_public) = hpke_kem_keypair().unwrap();
    let env_x = hpke_seal(&x_public, b"ctx", b"", &secret(b"m")).unwrap();
    let env_w = hpke_seal(&xw_public, b"ctx", b"", &secret(b"m")).unwrap();
    for (kem, private, own, other) in [
        (Kem::X25519, &x_secret, &env_x, &env_w),
        (Kem::XWing, &xw_secret, &env_w, &env_x),
    ] {
        let pt = hpke_open_with(kem, Aead::Aes256Gcm, private, b"ctx", b"", own).unwrap();
        pt.expose(|p| assert_eq!(p, b"m"));
        let res = hpke_open_with(kem, Aead::Aes256Gcm, private, b"ctx", b"", other);
        assert!(matches!(res, Err(Error::Format(_))), "{kem:?}: {res:?}");
    }
}

/// `hpke_upgrade` turns an envelope sealed to an X25519 key into one that
/// names X-Wing and opens with the new private key to the same plaintext; the
/// old envelope still opens with the old key.
#[test]
fn hpke_upgrade_moves_an_x25519_envelope_to_x_wing() {
    let (old_secret, old_public) = x25519_keypair().unwrap();
    let (new_secret, new_public) = hpke_kem_keypair().unwrap();
    let old = hpke_seal(&old_public, b"ctx", b"aad", &secret(b"kept")).unwrap();

    let new = hpke_upgrade(&old_secret, &new_public, b"ctx", b"aad", &old).unwrap();
    assert_eq!(&new[5..7], &HPKE_KEM_XWING_ID.to_be_bytes());
    let pt = hpke_open(&new_secret, b"ctx", b"aad", &new).unwrap();
    pt.expose(|p| assert_eq!(p, b"kept"));
    let pt = hpke_open(&old_secret, b"ctx", b"aad", &old).unwrap();
    pt.expose(|p| assert_eq!(p, b"kept"));
}

/// A new public key that is an X25519 key is `Format`: the upgrade seals to a
/// key of the newest kind only. It is checked before the envelope is opened,
/// so a wrong old private key does not turn it into `Auth`.
#[test]
fn hpke_upgrade_refuses_a_new_key_of_an_older_kind() {
    let (_, old_public) = x25519_keypair().unwrap();
    let (wrong_secret, _) = x25519_keypair().unwrap();
    let (_, x25519_public) = x25519_keypair().unwrap();
    let old = hpke_seal(&old_public, b"ctx", b"aad", &secret(b"kept")).unwrap();
    let res = hpke_upgrade(&wrong_secret, &x25519_public, b"ctx", b"aad", &old);
    assert!(matches!(res, Err(Error::Format(_))), "{res:?}");
}

/// A 1216-byte new public key that the ML-KEM check refuses (every
/// coefficient over the modulus) is `Format`, checked before the envelope is
/// opened, so a wrong old private key does not turn it into `Auth`.
#[test]
fn hpke_upgrade_refuses_a_new_key_the_ml_kem_check_refuses() {
    let (_, old_public) = x25519_keypair().unwrap();
    let (wrong_secret, _) = x25519_keypair().unwrap();
    let old = hpke_seal(&old_public, b"ctx", b"aad", &secret(b"kept")).unwrap();
    let malformed = [0xFFu8; HPKE_XWING_PUBLIC_LEN];
    let res = hpke_upgrade(&wrong_secret, &malformed, b"ctx", b"aad", &old);
    assert!(matches!(res, Err(Error::Format(_))), "{res:?}");
}

/// The all-zero 1216-byte new public key, whose X25519 part is
/// non-contributory, is `Format` in an upgrade (it is `Auth` in `hpke_seal`),
/// and the message names the new key.
#[test]
fn hpke_upgrade_refuses_a_new_key_with_a_non_contributory_x25519_part() {
    let (old_secret, old_public) = x25519_keypair().unwrap();
    let old = hpke_seal(&old_public, b"ctx", b"aad", &secret(b"kept")).unwrap();
    let zeros = [0u8; HPKE_XWING_PUBLIC_LEN];
    match hpke_upgrade(&old_secret, &zeros, b"ctx", b"aad", &old) {
        Err(Error::Format(m)) => assert!(m.contains("new recipient public key"), "{m}"),
        other => panic!("expected Format, got {other:?}"),
    }
}

/// The opening half answers as `hpke_open` does: a wrong old private key and
/// a wrong `info` are `Auth`.
#[test]
fn hpke_upgrade_with_a_wrong_old_key_or_info_is_auth() {
    let (old_secret, old_public) = x25519_keypair().unwrap();
    let (wrong_secret, _) = x25519_keypair().unwrap();
    let (_, new_public) = hpke_kem_keypair().unwrap();
    let old = hpke_seal(&old_public, b"ctx", b"aad", &secret(b"kept")).unwrap();
    assert!(matches!(
        hpke_upgrade(&wrong_secret, &new_public, b"ctx", b"aad", &old),
        Err(Error::Auth)
    ));
    assert!(matches!(
        hpke_upgrade(&old_secret, &new_public, b"other", b"aad", &old),
        Err(Error::Auth)
    ));
}

/// An envelope that already names X-Wing is sealed again, to a second X-Wing
/// key.
#[test]
fn hpke_upgrade_seals_an_x_wing_envelope_again() {
    let (first_secret, first_public) = hpke_kem_keypair().unwrap();
    let (second_secret, second_public) = hpke_kem_keypair().unwrap();
    let first = hpke_seal(&first_public, b"ctx", b"aad", &secret(b"kept")).unwrap();

    let second = hpke_upgrade(&first_secret, &second_public, b"ctx", b"aad", &first).unwrap();
    assert_eq!(&second[5..7], &HPKE_KEM_XWING_ID.to_be_bytes());
    let pt = hpke_open(&second_secret, b"ctx", b"aad", &second).unwrap();
    pt.expose(|p| assert_eq!(p, b"kept"));
}

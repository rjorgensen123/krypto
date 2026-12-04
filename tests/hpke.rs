// SPDX-License-Identifier: MIT OR Apache-2.0
//! HPKE base mode: the envelope layout, roundtrips, and failure modes. The
//! published test vectors are checked in `src/hpke.rs`, at the inner steps.

use krypto::exchange::x25519_keypair;
use krypto::hpke::{
    hpke_kem_keypair, hpke_open, hpke_seal, HPKE_HEADER_LEN, HPKE_KEM_ID, HPKE_KEM_XWING_ID,
    HPKE_XWING_PUBLIC_LEN, MAX_HPKE_ENVELOPE_BYTES,
};
use krypto::{Error, SecretBuf, MAX_DATA_BYTES};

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
    let info = b"nettls/envelope/v1";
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

/// Every one of the 11 header bytes, changed, makes the envelope fail to open.
#[test]
fn every_header_byte_changed_fails_to_open() {
    for (recipient_secret, public, _) in recipients() {
        let envelope = hpke_seal(&public, b"ctx", b"aad", &secret(b"m")).unwrap();
        for at in 0..HPKE_HEADER_LEN {
            let mut bad = envelope.clone();
            bad[at] ^= 0x01;
            let res = hpke_open(&recipient_secret, b"ctx", b"aad", &bad);
            assert!(
                matches!(res, Err(Error::Format(_) | Error::Auth)),
                "header byte {at} changed: {res:?}"
            );
        }
    }
}

/// A header krypto does not read is `Format`: a wrong magic, version 2,
/// AES-128-GCM (0x0001), ChaCha20Poly1305 (0x0003), HKDF-SHA384 (0x0002) and a
/// KEM that is not in the list (DHKEM(P-256), 0x0010).
#[test]
fn headers_krypto_does_not_read_are_format() {
    let (recipient_secret, public) = x25519_keypair().unwrap();
    let envelope = hpke_seal(&public, b"ctx", b"", &secret(b"m")).unwrap();
    for (what, at, bytes) in [
        ("magic", 0, &b"FAFN"[..]),
        ("version 2", 4, &[2][..]),
        ("aead_id 0x0001", 9, &[0x00, 0x01][..]),
        ("aead_id 0x0003", 9, &[0x00, 0x03][..]),
        ("kdf_id 0x0002", 7, &[0x00, 0x02][..]),
        ("kem_id 0x0010", 5, &[0x00, 0x10][..]),
    ] {
        let res = hpke_open(&recipient_secret, b"ctx", b"", &with(&envelope, at, bytes));
        assert!(matches!(res, Err(Error::Format(_))), "{what}: {res:?}");
    }
}

/// The limit is the largest plaintext with the header, X-Wing's `enc` and the
/// tag; one byte more is `Format`.
#[test]
fn an_envelope_over_the_limit_is_format() {
    assert_eq!(MAX_HPKE_ENVELOPE_BYTES, MAX_DATA_BYTES + 1147);
    let (recipient_secret, _) = x25519_keypair().unwrap();
    let huge = vec![0u8; MAX_HPKE_ENVELOPE_BYTES + 1];
    assert!(matches!(
        hpke_open(&recipient_secret, b"ctx", b"", &huge),
        Err(Error::Format(_))
    ));
}

/// Cut short inside the header or inside `enc` is `Format`; a body shorter
/// than the tag is `Auth`.
#[test]
fn cut_short_envelopes() {
    for (recipient_secret, public, enc_len) in recipients() {
        let envelope = hpke_seal(&public, b"ctx", b"", &secret(b"m")).unwrap();
        for (len, format) in [
            (HPKE_HEADER_LEN - 1, true),
            (HPKE_HEADER_LEN + enc_len - 1, true),
            (HPKE_HEADER_LEN + enc_len + 15, false),
        ] {
            let res = hpke_open(&recipient_secret, b"ctx", b"", &envelope[..len]);
            if format {
                assert!(matches!(res, Err(Error::Format(_))), "{len}: {res:?}");
            } else {
                assert!(matches!(res, Err(Error::Auth)), "{len}: {res:?}");
            }
        }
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
    // Low-order enc forces a non-contributory DH → Auth, never a zero key.
    let low = with(&envelope, HPKE_HEADER_LEN, &[0u8; 32]);
    assert!(matches!(
        hpke_open(&recipient_secret, info, aad, &low),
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

/// X-Wing (the post-quantum hybrid) is what `hpke_seal` writes for an X-Wing
/// public key, and what `hpke_open` reads back from the envelope's `kem_id`.
#[test]
fn hpke_xwing_roundtrip() {
    let (secret_key, public) = hpke_kem_keypair().unwrap();
    assert_eq!(public.len(), HPKE_XWING_PUBLIC_LEN);
    let info = b"nettls/envelope/v1";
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

/// Cross-generation: an X25519 recipient key still seals as kem_id 0x0020, and
/// an X-Wing envelope does not open under an X25519 key and vice versa.
#[test]
fn hpke_kem_is_chosen_by_key_and_read_from_envelope() {
    let (xw_secret, xw_public) = hpke_kem_keypair().unwrap();
    let (x_secret, x_public) = x25519_keypair().unwrap();
    let info = b"ctx";

    let env_x = hpke_seal(&x_public, info, b"", &secret(b"m")).unwrap();
    assert_eq!(&env_x[5..7], &HPKE_KEM_ID.to_be_bytes());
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

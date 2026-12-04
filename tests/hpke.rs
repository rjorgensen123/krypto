// SPDX-License-Identifier: MIT OR Apache-2.0
//! HPKE base mode: RFC 9180 Appendix A.1.1 vector, roundtrip, and failure modes.

use krypto::exchange::x25519_keypair;
use krypto::hpke::{
    hpke_kem_keypair, hpke_open, hpke_seal, HPKE_AEAD_AES128GCM_ID, HPKE_AEAD_AES256GCM_ID,
    HPKE_HEADER_LEN, HPKE_KDF_ID, HPKE_KEM_ID, HPKE_KEM_XWING_ID, HPKE_NONCE_LEN,
    HPKE_XWING_ENC_LEN, HPKE_XWING_PUBLIC_LEN, MAX_HPKE_ENVELOPE_BYTES,
};
use krypto::{hex, Error, SecretBuf};

fn sk(s: &str) -> SecretBuf {
    SecretBuf::from_vec(hex::decode(s).unwrap()).unwrap()
}

// RFC 9180 A.1.1 (base mode; DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
// AES-128-GCM). skRm as corrected by erratum 7121; enc, base_nonce and the
// seq-0 encryption as printed in the RFC.
const SK_RM: &str = "4012c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8a48";
const ENC: &str = "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431";
const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
const AAD: &str = "436f756e742d30";
const CT: &str =
    "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a";

/// The RFC's own envelope, rebuilt from its fields: the ids, `enc`,
/// `base_nonce`, and the seq-0 `ct`. `hpke_open` with the recipient's private
/// key must return the RFC's plaintext.
#[test]
fn hpke_open_rfc9180_a_1_1_vector() {
    let mut envelope = Vec::new();
    envelope.extend_from_slice(&HPKE_KEM_ID.to_be_bytes());
    envelope.extend_from_slice(&HPKE_KDF_ID.to_be_bytes());
    envelope.extend_from_slice(&HPKE_AEAD_AES128GCM_ID.to_be_bytes());
    envelope.extend_from_slice(&hex::decode(ENC).unwrap());
    envelope.extend_from_slice(&hex::decode("56d890e5accaaf011cff4b7d").unwrap());
    envelope.extend_from_slice(&hex::decode(CT).unwrap());

    let pt = hpke_open(
        &sk(SK_RM),
        &hex::decode(INFO).unwrap(),
        &hex::decode(AAD).unwrap(),
        &envelope,
    )
    .unwrap();
    pt.expose(|p| assert_eq!(hex::encode(p).unwrap(), PT));
}

#[test]
fn hpke_seal_open_roundtrip() {
    let (recipient_secret, recipient_public) = x25519_keypair().unwrap();
    let info = b"nettls/envelope/v1";
    let aad = b"peer=node-2";
    let msg = b"meet me at the ring";

    let envelope = hpke_seal(&recipient_public, info, aad, msg).unwrap();
    // Self-describing header: our KEM/KDF, AES-256-GCM (the one we write).
    assert_eq!(&envelope[0..2], &HPKE_KEM_ID.to_be_bytes());
    assert_eq!(&envelope[2..4], &HPKE_KDF_ID.to_be_bytes());
    assert_eq!(&envelope[4..6], &HPKE_AEAD_AES256GCM_ID.to_be_bytes());
    assert_eq!(envelope.len(), HPKE_HEADER_LEN + msg.len() + 16);

    let pt = hpke_open(&recipient_secret, info, aad, &envelope).unwrap();
    pt.expose(|p| assert_eq!(p, msg));

    // A second seal of the same plaintext differs (fresh ephemeral key), and
    // both open to the same plaintext.
    let envelope2 = hpke_seal(&recipient_public, info, aad, msg).unwrap();
    assert_ne!(envelope, envelope2);
    let pt2 = hpke_open(&recipient_secret, info, aad, &envelope2).unwrap();
    pt2.expose(|p| assert_eq!(p, msg));
}

#[test]
fn hpke_open_failures() {
    let (recipient_secret, recipient_public) = x25519_keypair().unwrap();
    let info = b"ctx";
    let aad = b"aad";
    let envelope = hpke_seal(&recipient_public, info, aad, b"data").unwrap();

    // Tampered ciphertext, tag, nonce or enc → Auth.
    for pos in [HPKE_HEADER_LEN, envelope.len() - 1, 6 + 32, 6 + 32 + 3] {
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
    let mut low = envelope.clone();
    low[6..6 + 32].copy_from_slice(&[0u8; 32]);
    assert!(matches!(
        hpke_open(&recipient_secret, info, aad, &low),
        Err(Error::Auth)
    ));

    // Cut short of the header, unknown ids, body under the tag, over the
    // limit → Format (header/ids/limit) or Auth (short body), never a panic.
    assert!(matches!(
        hpke_open(
            &recipient_secret,
            info,
            aad,
            &envelope[..HPKE_HEADER_LEN - 1]
        ),
        Err(Error::Format(_))
    ));
    let mut bad_id = envelope.clone();
    bad_id[0] = 0xff;
    assert!(matches!(
        hpke_open(&recipient_secret, info, aad, &bad_id),
        Err(Error::Format(_))
    ));
    let mut bad_aead = envelope.clone();
    bad_aead[4] = 0x00;
    bad_aead[5] = 0x09;
    assert!(matches!(
        hpke_open(&recipient_secret, info, aad, &bad_aead),
        Err(Error::Format(_))
    ));
    let short_body = &envelope[..HPKE_HEADER_LEN + 4];
    assert!(matches!(
        hpke_open(&recipient_secret, info, aad, short_body),
        Err(Error::Auth)
    ));
    let huge = vec![0u8; MAX_HPKE_ENVELOPE_BYTES + 1];
    assert!(matches!(
        hpke_open(&recipient_secret, info, aad, &huge),
        Err(Error::Format(_))
    ));
}

#[test]
fn hpke_seal_input_limits() {
    let (_, recipient_public) = x25519_keypair().unwrap();
    // Recipient key not 32 bytes → Format.
    assert!(matches!(
        hpke_seal(&[0u8; 31], b"ctx", b"", b"x"),
        Err(Error::Format(_))
    ));
    // Empty info → Format (purpose binding must not vanish).
    assert!(matches!(
        hpke_seal(&recipient_public, b"", b"", b"x"),
        Err(Error::Format(_))
    ));
    // Oversized aad → Format.
    let big_aad = vec![0u8; 2048];
    assert!(matches!(
        hpke_seal(&recipient_public, b"ctx", &big_aad, b"x"),
        Err(Error::Format(_))
    ));
}

#[test]
fn hpke_header_layout() {
    // 2 + 2 + 2 + 32 (enc) + 12 (nonce) = 50 for the X25519 KEM.
    assert_eq!(HPKE_HEADER_LEN, 50);
    assert_eq!(HPKE_NONCE_LEN, 12);
    assert_eq!(HPKE_XWING_PUBLIC_LEN, 1216);
    assert_eq!(HPKE_XWING_ENC_LEN, 1120);
}

/// X-Wing (the post-quantum hybrid) is what `hpke_seal` writes for an X-Wing
/// public key, and what `hpke_open` reads back from the envelope's `kem_id`.
#[test]
fn hpke_xwing_roundtrip() {
    let (secret, public) = hpke_kem_keypair().unwrap();
    assert_eq!(public.len(), HPKE_XWING_PUBLIC_LEN);
    let info = b"nettls/envelope/v1";
    let aad = b"peer=node-2";
    let msg = b"post-quantum envelope";

    let envelope = hpke_seal(&public, info, aad, msg).unwrap();
    assert_eq!(&envelope[0..2], &HPKE_KEM_XWING_ID.to_be_bytes());
    assert_eq!(&envelope[2..4], &HPKE_KDF_ID.to_be_bytes());
    assert_eq!(&envelope[4..6], &HPKE_AEAD_AES256GCM_ID.to_be_bytes());
    // 6 (ids) + 1120 (enc) + 12 (nonce) + msg + 16 (tag).
    assert_eq!(
        envelope.len(),
        6 + HPKE_XWING_ENC_LEN + HPKE_NONCE_LEN + msg.len() + 16
    );

    let pt = hpke_open(&secret, info, aad, &envelope).unwrap();
    pt.expose(|p| assert_eq!(p, msg));

    // Tampered body or enc → Auth.
    let mut bad = envelope.clone();
    bad[envelope.len() - 1] ^= 1;
    assert!(matches!(
        hpke_open(&secret, info, aad, &bad),
        Err(Error::Auth)
    ));
    let mut bad_enc = envelope.clone();
    bad_enc[6] ^= 1;
    assert!(matches!(
        hpke_open(&secret, info, aad, &bad_enc),
        Err(Error::Auth)
    ));
    // Wrong info → Auth.
    assert!(matches!(
        hpke_open(&secret, b"other", aad, &envelope),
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

    let env_x = hpke_seal(&x_public, info, b"", b"m").unwrap();
    assert_eq!(&env_x[0..2], &HPKE_KEM_ID.to_be_bytes());
    let env_w = hpke_seal(&xw_public, info, b"", b"m").unwrap();
    assert_eq!(&env_w[0..2], &HPKE_KEM_XWING_ID.to_be_bytes());

    // Each opens under its own key only; a wrong key fails the tag/nonce
    // check (Auth) — a KEM decapsulation itself never errors (implicit
    // rejection), so a cross-KEM open is Auth, not Format.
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
        hpke_seal(&[0u8; 100], info, b"", b"m"),
        Err(Error::Format(_))
    ));
}

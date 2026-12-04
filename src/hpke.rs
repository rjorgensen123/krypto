// SPDX-License-Identifier: MIT OR Apache-2.0
//! HPKE (RFC 9180) in base mode, as a one-shot operation: [`hpke_seal`] to a
//! recipient's public key, [`hpke_open`] with the recipient's private key.
//!
//! The envelope is self-describing and standard-shaped:
//!
//! ```text
//! kem_id (2) | kdf_id (2) | aead_id (2) | enc | base_nonce | ciphertext || tag
//! ```
//!
//! Behind the ids come the RFC 9180 one-shot fields (`enc`, `ciphertext || tag`)
//! with the derived sequence-0 `base_nonce` carried explicitly, per
//! `spec/SPEC-hpke.md` §2. The algorithm ids are part of the HPKE `suite_id` and
//! are bound into the key schedule, so an envelope never opens under different
//! ids than it was sealed with.
//!
//! The KEM is a registry entry, not a constant: DHKEM(X25519, HKDF-SHA256)
//! (0x0020) today, post-quantum KEMs (ML-KEM, X-Wing) as new `kem_id`s beside
//! it later, without a format change. Base mode authenticates no one
//! (RFC 9180 §9.1): whoever holds the recipient's public key can seal; the
//! caller authenticates the peer's public key by its own means.
//!
//! Private keys and the shared secret cross the API only as [`SecretBuf`]; the
//! opened plaintext comes back as a [`SecretBuf`]. Open failure is
//! [`Error::Auth`]; a malformed envelope — cut short, unknown algorithm id,
//! over the limit — is [`Error::Format`]. No input makes the library panic.

use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::aead::MAX_AAD_BYTES;
use crate::error::Error;
use crate::exchange::{x25519_keypair, x25519_public, x25519_shared, X25519_KEY_LEN};
use crate::kdf::MAX_DERIVE_INPUT_BYTES;
use crate::secret::SecretBuf;
use crate::util::{check_data_len, ct_eq, MAX_DATA_BYTES};

/// KEM: DHKEM(X25519, HKDF-SHA256) — IANA HPKE codepoint 0x0020. The only KEM
/// this version offers; post-quantum KEMs join as new codepoints beside it.
pub const HPKE_KEM_ID: u16 = 0x0020;
/// KDF: HKDF-SHA256 — IANA HPKE codepoint 0x0001.
pub const HPKE_KDF_ID: u16 = 0x0001;
/// AEAD: AES-128-GCM — IANA HPKE codepoint 0x0001. Accepted on open, so the
/// RFC 9180 test vectors (which use it) verify against this implementation.
pub const HPKE_AEAD_AES128GCM_ID: u16 = 0x0001;
/// AEAD: AES-256-GCM — IANA HPKE codepoint 0x0002. The one [`hpke_seal`] writes.
pub const HPKE_AEAD_AES256GCM_ID: u16 = 0x0002;

/// Length of the encapsulated key `enc` (an X25519 public key).
pub const HPKE_ENC_LEN: usize = X25519_KEY_LEN;
/// Length of the `base_nonce` field (AES-GCM).
pub const HPKE_NONCE_LEN: usize = 12;
/// Length of the AEAD tag.
pub const HPKE_TAG_LEN: usize = 16;
/// `kem_id | kdf_id | aead_id | enc | base_nonce`.
pub const HPKE_HEADER_LEN: usize = 6 + HPKE_ENC_LEN + HPKE_NONCE_LEN;
/// The largest envelope [`hpke_open`] takes: the envelope of a plaintext of
/// [`MAX_DATA_BYTES`] with header and tag, so an envelope [`hpke_seal`] makes
/// always opens.
pub const MAX_HPKE_ENVELOPE_BYTES: usize = MAX_DATA_BYTES + HPKE_HEADER_LEN + HPKE_TAG_LEN;

/// Seal `plaintext` to the recipient's X25519 public key — HPKE base mode,
/// one-shot (RFC 9180 §5.1.1, `SealBase`). Returns the envelope.
///
/// `info` binds the envelope to its purpose in the key schedule; empty is
/// refused with `Format`, as in `MasterKey::derive`, so two purposes can never
/// silently share a key. `aad` is the AEAD's associated data. Limits: recipient
/// public key exactly 32 bytes, `info` at most [`MAX_DERIVE_INPUT_BYTES`],
/// `aad` at most [`MAX_AAD_BYTES`], plaintext at most [`MAX_DATA_BYTES`] — all
/// `Format`, checked before any crypto runs.
pub fn hpke_seal(
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    check_recipient_public(recipient_public)?;
    check_info(info)?;
    check_aad(aad)?;
    check_data_len("plaintext", plaintext.len())?;

    // The crypto runs in one block so the stack overwrite below covers every
    // exit after it, failures included — the shape of `seal` in aead.rs
    // (SPEC-memory §6: overwritten after sealing, not only on success).
    let res = (|recipient_public: &[u8]| {
        let (eph_secret, enc) = x25519_keypair()?;
        let dh = x25519_shared(&eph_secret, recipient_public)?;
        let shared = dhkem_shared_secret(&dh, &enc, recipient_public)?;
        let (key, base_nonce) = key_schedule(&shared, info, HPKE_AEAD_AES256GCM_ID)?;
        let ct = aead_seal(HPKE_AEAD_AES256GCM_ID, &key, &base_nonce, plaintext, aad)?;
        Ok::<([u8; HPKE_ENC_LEN], [u8; HPKE_NONCE_LEN], Vec<u8>), Error>((enc, base_nonce, ct))
    })(recipient_public);
    // The frames below held the DH, the KEM PRK, the schedule secret and the
    // AEAD key copies.
    crate::secret::scrub_stack::<HPKE_SCRUB_BYTES>();
    let (enc, base_nonce, ct) = res?;

    let mut envelope = Vec::with_capacity(HPKE_HEADER_LEN + ct.len());
    envelope.extend_from_slice(&HPKE_KEM_ID.to_be_bytes());
    envelope.extend_from_slice(&HPKE_KDF_ID.to_be_bytes());
    envelope.extend_from_slice(&HPKE_AEAD_AES256GCM_ID.to_be_bytes());
    envelope.extend_from_slice(&enc);
    envelope.extend_from_slice(&base_nonce);
    envelope.extend_from_slice(&ct);
    Ok(envelope)
}

/// Open an envelope made by [`hpke_seal`] (or by any RFC 9180 base-mode
/// sender with a supported suite) with the recipient's X25519 private key.
/// Returns the plaintext.
///
/// An envelope over [`MAX_HPKE_ENVELOPE_BYTES`] or cut short of its
/// [`HPKE_HEADER_LEN`]-byte header is `Format`, checked first; unknown
/// algorithm ids are `Format`; a body shorter than the tag, a nonce that does
/// not match the key schedule, a non-contributory `enc`, or a tag that does
/// not verify are `Auth`. `info` and `aad` must match the sealing values.
pub fn hpke_open(
    recipient_secret: &SecretBuf,
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> Result<SecretBuf, Error> {
    if envelope.len() > MAX_HPKE_ENVELOPE_BYTES {
        return Err(Error::Format(format!(
            "envelope is {} bytes — max {MAX_HPKE_ENVELOPE_BYTES}",
            envelope.len()
        )));
    }
    if envelope.len() < HPKE_HEADER_LEN {
        return Err(Error::Format(format!(
            "envelope cut short of its {HPKE_HEADER_LEN}-byte header"
        )));
    }
    let kem_id = u16::from_be_bytes([envelope[0], envelope[1]]);
    let kdf_id = u16::from_be_bytes([envelope[2], envelope[3]]);
    let aead_id = u16::from_be_bytes([envelope[4], envelope[5]]);
    if kem_id != HPKE_KEM_ID || kdf_id != HPKE_KDF_ID {
        return Err(Error::Format(format!(
            "unknown KEM or KDF id in the envelope header: kem_id={kem_id:#06x} kdf_id={kdf_id:#06x}"
        )));
    }
    if !matches!(aead_id, HPKE_AEAD_AES128GCM_ID | HPKE_AEAD_AES256GCM_ID) {
        return Err(Error::Format(format!(
            "unknown AEAD id in the envelope header: aead_id={aead_id:#06x}"
        )));
    }
    check_info(info)?;
    check_aad(aad)?;
    let enc = &envelope[6..6 + HPKE_ENC_LEN];
    let nonce = &envelope[6 + HPKE_ENC_LEN..HPKE_HEADER_LEN];
    let body = &envelope[HPKE_HEADER_LEN..];
    // A body cut short of the tag is a changed envelope: `Auth`, as for blobs.
    if body.len() < HPKE_TAG_LEN {
        return Err(Error::Auth);
    }

    // As in `hpke_seal`: one block, scrubbed on every exit after the crypto
    // starts, the shape of `open` in aead.rs (SPEC-memory §6).
    let res = (|enc: &[u8], nonce: &[u8], body: &[u8]| {
        let pk_r = x25519_public(recipient_secret)?;
        let dh = x25519_shared(recipient_secret, enc)?;
        let shared = dhkem_shared_secret(&dh, enc, &pk_r)?;
        let (key, base_nonce) = key_schedule(&shared, info, aead_id)?;
        // One-shot: sequence number 0, so the carried nonce must equal the
        // derived base_nonce. A mismatch is a changed envelope.
        if !ct_eq(nonce, &base_nonce) {
            return Err(Error::Auth);
        }
        aead_open(aead_id, &key, &base_nonce, body, aad)
    })(enc, nonce, body);
    // The frames below held the DH, the KEM PRK, the schedule secret, the AEAD
    // key and plaintext copies.
    crate::secret::scrub_stack::<HPKE_SCRUB_BYTES>();
    let pt = res?;
    SecretBuf::from_vec(pt)
}

/// How much of the stack below `hpke_seal`/`hpke_open` is overwritten after the
/// crypto (SPEC-memory §6). Sized like `AEAD_SCRUB_BYTES` in aead.rs, whose
/// measurement covers the same cipher family: below the caller of `seal`/`open`
/// the deepest of the three algorithms used about 9.9 KiB in an optimised build
/// and 55.9 KiB in a debug build. The HKDF/HMAC state of the dependencies and
/// the AEAD key copies live in the helpers' frames, so the helpers are
/// `#[inline(never)]` and the overwrite reaches them.
#[cfg(not(debug_assertions))]
const HPKE_SCRUB_BYTES: usize = 16 * 1024;
#[cfg(debug_assertions)]
const HPKE_SCRUB_BYTES: usize = 96 * 1024;

fn check_recipient_public(public: &[u8]) -> Result<(), Error> {
    if public.len() != X25519_KEY_LEN {
        return Err(Error::Format(format!(
            "a recipient public key must be {X25519_KEY_LEN} bytes, got {}",
            public.len()
        )));
    }
    Ok(())
}

fn check_info(info: &[u8]) -> Result<(), Error> {
    if info.is_empty() {
        return Err(Error::Format(
            "empty `info` passed to hpke — the purpose binding in the key schedule vanishes, \
             and two different purposes would get the same key"
                .into(),
        ));
    }
    if info.len() > MAX_DERIVE_INPUT_BYTES {
        return Err(Error::Format(format!(
            "`info` is {} bytes — max {MAX_DERIVE_INPUT_BYTES}",
            info.len()
        )));
    }
    Ok(())
}

fn check_aad(aad: &[u8]) -> Result<(), Error> {
    if aad.len() > MAX_AAD_BYTES {
        return Err(Error::Format(format!(
            "`aad` is {} bytes — max {MAX_AAD_BYTES}",
            aad.len()
        )));
    }
    Ok(())
}

/// The HPKE `suite_id` for the HPKE-level schedule: `"HPKE" || kem_id || kdf_id
/// || aead_id`.
fn hpke_suite_id(aead_id: u16) -> [u8; 10] {
    let mut s = [0u8; 10];
    s[0..4].copy_from_slice(b"HPKE");
    s[4..6].copy_from_slice(&HPKE_KEM_ID.to_be_bytes());
    s[6..8].copy_from_slice(&HPKE_KDF_ID.to_be_bytes());
    s[8..10].copy_from_slice(&aead_id.to_be_bytes());
    s
}

/// The KEM-level `suite_id`: `"KEM" || kem_id`.
fn kem_suite_id() -> [u8; 5] {
    let mut s = [0u8; 5];
    s[0..3].copy_from_slice(b"KEM");
    s[3..5].copy_from_slice(&HPKE_KEM_ID.to_be_bytes());
    s
}

/// RFC 9180 §4.1: `LabeledExtract(salt, label, ikm)` =
/// `HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm)`.
fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    // The buffer carries keying material (the raw DH on the KEM path), so it
    // is wiped on drop like every other secret-bearing buffer in the crate.
    let mut buf = Zeroizing::new(Vec::with_capacity(
        7 + suite_id.len() + label.len() + ikm.len(),
    ));
    buf.extend_from_slice(b"HPKE-v1");
    buf.extend_from_slice(suite_id);
    buf.extend_from_slice(label);
    buf.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &buf);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(prk.as_ref());
    out
}

/// RFC 9180 §4.1: `LabeledExpand(prk, label, info, L)` =
/// `HKDF-Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)`.
fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let hk =
        Hkdf::<Sha256>::from_prk(prk).map_err(|_| Error::Hardening("invalid PRK length".into()))?;
    let l = u16::try_from(out.len())
        .map_err(|_| Error::Hardening("HKDF expand output too long".into()))?;
    let mut buf = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    buf.extend_from_slice(&l.to_be_bytes());
    buf.extend_from_slice(b"HPKE-v1");
    buf.extend_from_slice(suite_id);
    buf.extend_from_slice(label);
    buf.extend_from_slice(info);
    hk.expand(&buf, out)
        .map_err(|_| Error::Hardening("HKDF expand failed".into()))
}

/// DHKEM(X25519, HKDF-SHA256) `ExtractAndExpand` (RFC 9180 §7.1.3):
/// `kem_context = enc || pkRm`, `shared_secret = LabeledExpand(eae_prk,
/// "shared_secret", kem_context, Nsecret)`.
/// Kept out of line, so the caller's `scrub_stack` reaches this frame.
#[inline(never)]
fn dhkem_shared_secret(dh: &SecretBuf, enc: &[u8], pk_r: &[u8]) -> Result<SecretBuf, Error> {
    let suite_id = kem_suite_id();
    let mut kem_context = Vec::with_capacity(enc.len() + pk_r.len());
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(pk_r);
    // The shared secret goes straight into locked memory, as key agreement's
    // result does (SPEC-hpke §3).
    dh.expose(|dh_bytes| {
        let eae_prk = labeled_extract(&suite_id, b"", b"eae_prk", dh_bytes);
        SecretBuf::fill_with(32, |out| {
            labeled_expand(&suite_id, &eae_prk, b"shared_secret", &kem_context, out)
        })
    })
}

/// RFC 9180 §5.2 key schedule, base mode (mode = 0x00, empty psk and psk_id).
/// Returns `(key, base_nonce)`; the key length `Nk` follows the AEAD.
/// Kept out of line, so the caller's `scrub_stack` reaches this frame.
#[inline(never)]
fn key_schedule(
    shared_secret: &SecretBuf,
    info: &[u8],
    aead_id: u16,
) -> Result<(SecretBuf, [u8; HPKE_NONCE_LEN]), Error> {
    let suite_id = hpke_suite_id(aead_id);
    let psk_id_hash = labeled_extract(&suite_id, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite_id, b"", b"info_hash", info);
    let mut ks_context = Vec::with_capacity(1 + 32 + 32);
    ks_context.push(0x00); // mode_base
    ks_context.extend_from_slice(&psk_id_hash[..]);
    ks_context.extend_from_slice(&info_hash[..]);
    let secret = shared_secret.expose(|s| labeled_extract(&suite_id, s, b"secret", b""));
    let nk = if aead_id == HPKE_AEAD_AES128GCM_ID {
        16
    } else {
        32
    };
    // The traffic key goes straight into locked memory (SPEC-hpke §3).
    let key = SecretBuf::fill_with(nk, |out| {
        labeled_expand(&suite_id, &secret, b"key", &ks_context, out)
    })?;
    let mut base_nonce = [0u8; HPKE_NONCE_LEN];
    labeled_expand(
        &suite_id,
        &secret,
        b"base_nonce",
        &ks_context,
        &mut base_nonce,
    )?;
    Ok((key, base_nonce))
}

/// Kept out of line, so the caller's `scrub_stack` reaches the cipher's key
/// copies, as `primitive_seal`/`primitive_open` are (aead.rs).
#[inline(never)]
fn aead_seal(
    aead_id: u16,
    key: &SecretBuf,
    nonce: &[u8; HPKE_NONCE_LEN],
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    key.expose(|key| match aead_id {
        HPKE_AEAD_AES256GCM_ID => {
            let k = <&aes_gcm::Key<Aes256Gcm>>::try_from(key)
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 32 B key".into()))?;
            let n = <&Nonce<Aes256Gcm>>::try_from(&nonce[..])
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 12 B nonce".into()))?;
            Aes256Gcm::new(k)
                .encrypt(n, Payload { msg: pt, aad })
                .map_err(|_| Error::Hardening("AEAD encryption failed".into()))
        }
        HPKE_AEAD_AES128GCM_ID => {
            let k = <&aes_gcm::Key<Aes128Gcm>>::try_from(key)
                .map_err(|_| Error::Hardening("AES-128-GCM requires a 16 B key".into()))?;
            let n = <&Nonce<Aes128Gcm>>::try_from(&nonce[..])
                .map_err(|_| Error::Hardening("AES-128-GCM requires a 12 B nonce".into()))?;
            Aes128Gcm::new(k)
                .encrypt(n, Payload { msg: pt, aad })
                .map_err(|_| Error::Hardening("AEAD encryption failed".into()))
        }
        _ => Err(Error::Format(format!(
            "AEAD id {aead_id:#06x} is not implemented"
        ))),
    })
}

/// Kept out of line, as `aead_seal`.
#[inline(never)]
fn aead_open(
    aead_id: u16,
    key: &SecretBuf,
    nonce: &[u8; HPKE_NONCE_LEN],
    body: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    key.expose(|key| match aead_id {
        HPKE_AEAD_AES256GCM_ID => {
            let k = <&aes_gcm::Key<Aes256Gcm>>::try_from(key)
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 32 B key".into()))?;
            let n = <&Nonce<Aes256Gcm>>::try_from(&nonce[..])
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 12 B nonce".into()))?;
            Aes256Gcm::new(k)
                .decrypt(n, Payload { msg: body, aad })
                .map_err(|_| Error::Auth)
        }
        HPKE_AEAD_AES128GCM_ID => {
            let k = <&aes_gcm::Key<Aes128Gcm>>::try_from(key)
                .map_err(|_| Error::Hardening("AES-128-GCM requires a 16 B key".into()))?;
            let n = <&Nonce<Aes128Gcm>>::try_from(&nonce[..])
                .map_err(|_| Error::Hardening("AES-128-GCM requires a 12 B nonce".into()))?;
            Aes128Gcm::new(k)
                .decrypt(n, Payload { msg: body, aad })
                .map_err(|_| Error::Auth)
        }
        _ => Err(Error::Format(format!(
            "AEAD id {aead_id:#06x} is not implemented"
        ))),
    })
}

#[cfg(test)]
mod vectors {
    use super::*;
    use crate::hex;

    // RFC 9180 Appendix A.1.1 (base mode, DHKEM(X25519, HKDF-SHA256),
    // HKDF-SHA256, AES-128-GCM), with the private keys as corrected by
    // erratum 7121. `enc`, `shared_secret`, `key`, `base_nonce` and the seq-0
    // encryption are as printed in the RFC.
    const SK_RM: &str = "4012c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8a48";
    const ENC: &str = "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431";
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const SHARED_SECRET: &str = "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc";
    const KEY: &str = "4531685d41d65f03dc48f6b8302c05b0";
    const BASE_NONCE: &str = "56d890e5accaaf011cff4b7d";

    #[test]
    fn dhkem_and_key_schedule_match_rfc9180_a_1_1() {
        let sk_rm = SecretBuf::from_vec(hex::decode(SK_RM).unwrap()).unwrap();
        let enc = hex::decode(ENC).unwrap();
        let info = hex::decode(INFO).unwrap();
        let pk_r = x25519_public(&sk_rm).unwrap();
        let dh = x25519_shared(&sk_rm, &enc).unwrap();
        let shared = dhkem_shared_secret(&dh, &enc, &pk_r).unwrap();
        shared.expose(|s| assert_eq!(hex::encode(s).unwrap(), SHARED_SECRET));
        let (key, base_nonce) = key_schedule(&shared, &info, HPKE_AEAD_AES128GCM_ID).unwrap();
        key.expose(|k| assert_eq!(hex::encode(k).unwrap(), KEY));
        assert_eq!(hex::encode(&base_nonce).unwrap(), BASE_NONCE);
    }
}

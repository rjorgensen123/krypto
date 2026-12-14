// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signatures: ML-DSA-65 with Ed25519 (the hybrid of RFC 10073), ML-DSA-65
//! alone (RFC 9881), Ed25519 (raw keys) and ECDSA P-256 (PKCS#8 / SEC1 / DER).
//!
//! Exists so no consumer rolls its own signature layer — nettls went straight
//! to `ring` for exactly this. The forms are chosen to
//! match the forms already in common use:
//!
//! - **ML-DSA-65 with Ed25519** (0.10.0): the signature for new use. A message
//!   carries an ML-DSA-65 signature and an Ed25519 signature, and both must
//!   verify. RFC 10073 states that, in general, a signature cannot be forged
//!   for a message that was not signed if that holds for at least one of the
//!   two and SHA-512 is collision resistant. The raw byte forms of RFC 10073:
//!   a 64-byte private key (the two seeds), a 1984-byte public key and a
//!   3373-byte signature. A context of at most 255 bytes separates uses, and
//!   signing is randomized. A key, a signature or a context of the wrong size,
//!   a message over its limit, and an Ed25519 half of the public key that is
//!   not a point or not canonically encoded are `Format`; a signature that
//!   does not hold in either half is `Auth`. The stack is overwritten after
//!   making a key pair, giving the public key of a private key and signing, a
//!   measure and not a guarantee. See [`mldsa65_ed25519_sign`] and
//!   [`mldsa65_ed25519_verify`].
//! - **ML-DSA-65 alone** (0.10.0): the signature for the key of an X.509
//!   certificate, in the forms of RFC 9881: the private key as PKCS#8 DER in
//!   the seed form (54 bytes), the 1952-byte public key as it stands in the
//!   certificate, and a 3309-byte signature. Pure ML-DSA with the empty
//!   context, and signing is randomized. A key or a signature of the wrong
//!   length, a private key that is not the seed form and a message over its
//!   limit are `Format`; a signature that does not decode or does not verify
//!   is `Auth`. The stack is overwritten after the three operations that use
//!   the private key. Where the caller is free to choose, the hybrid is the
//!   one to use. See [`mldsa65_sign`] and [`mldsa65_verify`].
//! - **Ed25519**: raw 32-byte seed and raw 32-byte public key, 64-byte
//!   signature — the form public keys are usually distributed in.
//!   [`ed25519_verify`] is strict and refuses weak (small-order) keys;
//!   [`ed25519_verify_relaxed`] accepts them, for a caller that must (0.8.2).
//!   Ed25519 used alone is on the way out and its functions are deprecated
//!   (0.10.0): it does not hold against a quantum computer; use the hybrid.
//! - **ECDSA P-256**: private key as PKCS#8 DER, public key as an uncompressed
//!   SEC1 point (65 bytes, leading `0x04`), signature as ASN.1 DER over
//!   SHA-256 — bit-compatible with `ring`'s `ECDSA_P256_SHA256_ASN1`, so a
//!   consumer can switch here without a wire change. Signing is RFC 6979
//!   deterministic; verifiers accept both deterministic and randomized
//!   signatures (the wire form is identical). ECDSA P-256 is on the way out
//!   and its functions are deprecated (0.10.0): it does not hold against a
//!   quantum computer; use the hybrid.
//!
//! Private keys cross the API only as [`SecretBuf`]: secrets cross APIs only as krypto types.
//! A key of the wrong length or encoding, a signature of the wrong length and
//! an ECDSA signature that is not DER are [`Error::Format`]; a signature that
//! does not hold is [`Error::Auth`], and for the hybrid that includes a
//! signature whose ML-DSA half does not decode, as for ML-DSA-65 alone.

use std::fmt;

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed};
use sha2::{Digest, Sha512};

use crate::error::Error;
use crate::secret::SecretBuf;
use crate::util::{check_data_len, fill_random};

/// Length of a raw Ed25519 seed (the private key in its stored form).
pub const ED25519_SEED_LEN: usize = 32;
/// Length of a raw Ed25519 public key.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;
/// The longest P-256 public key [`ecdsa_p256_verify`] takes: an uncompressed
/// SEC1 point, 65 bytes (0.9.0).
pub const MAX_ECDSA_P256_PUBLIC_BYTES: usize = 65;
/// The longest ECDSA P-256 signature [`ecdsa_p256_verify`] takes: the largest
/// ASN.1 DER form, 72 bytes (0.9.0).
pub const MAX_ECDSA_P256_SIG_BYTES: usize = 72;
/// The longest P-256 private key (PKCS#8 DER) [`ecdsa_p256_public`] and
/// [`ecdsa_p256_sign`] take, in bytes (0.9.0).
pub const MAX_ECDSA_P256_PKCS8_BYTES: usize = 512;

/// Refuses `len` above `max` with `Error::Format` (0.9.0). `what` names the
/// input; the message carries only the lengths.
fn check_len(what: &str, len: usize, max: usize) -> Result<(), Error> {
    if len > max {
        return Err(Error::Format(format!("{what} is {len} bytes — max {max}")));
    }
    Ok(())
}

/// How much of the stack below [`ed25519_public`] and [`ed25519_sign`] is
/// overwritten after their work on the seed (0.10.0). The curve arithmetic and
/// SHA-512 leave copies of the seed, and of the key expanded from it, in the
/// stack frames they used. Measured below the caller of the three functions
/// that use the seed, without the overwrite, they used at most about 3.2 KiB
/// in an optimised build and 13.5 KiB in a debug build. The size adds some to
/// spare. The work runs in `ed25519_public_key` and `ed25519_signature_of`,
/// below the caller, so the overwrite reaches it. It is a measure, not a
/// guarantee.
#[cfg(not(debug_assertions))]
const ED25519_SCRUB_BYTES: usize = 8 * 1024;
#[cfg(debug_assertions)]
const ED25519_SCRUB_BYTES: usize = 24 * 1024;

fn ed25519_signing_key(seed: &SecretBuf) -> Result<ed25519_dalek::SigningKey, Error> {
    seed.expose(|b| {
        let arr: &[u8; ED25519_SEED_LEN] = b.try_into().map_err(|_| {
            Error::Format(format!(
                "an Ed25519 seed must be {ED25519_SEED_LEN} bytes, got {}",
                b.len()
            ))
        })?;
        Ok(ed25519_dalek::SigningKey::from_bytes(arr))
    })
}

/// New Ed25519 keypair: (seed, public key), both raw 32 bytes.
///
/// Ed25519 used alone is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_keypair`].
///
/// The public key is computed by [`ed25519_public`], and the stack is
/// overwritten after it (0.10.0); that is a measure, not a guarantee.
#[deprecated(
    since = "0.10.0",
    note = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ed25519_keypair() -> Result<(SecretBuf, [u8; ED25519_PUBLIC_LEN]), Error> {
    let seed = SecretBuf::random(ED25519_SEED_LEN)?;
    // krypto offers Ed25519 alone for now; its key pair is made as before.
    #[allow(deprecated)]
    let public = ed25519_public(&seed)?;
    Ok((seed, public))
}

/// The public key that belongs to an Ed25519 seed.
///
/// Ed25519 used alone is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_public`].
///
/// The stack below this function is overwritten afterwards, on success and on
/// failure (0.10.0); that is a measure, not a guarantee.
#[deprecated(
    since = "0.10.0",
    note = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ed25519_public(seed: &SecretBuf) -> Result<[u8; ED25519_PUBLIC_LEN], Error> {
    let res = ed25519_public_key(seed);
    // The frames below held copies of the seed and of the key expanded from
    // it.
    crate::secret::scrub_stack::<ED25519_SCRUB_BYTES>();
    res
}

/// The public key of an Ed25519 seed. Kept out of line, so the caller's
/// `scrub_stack` reaches this frame and the library's work.
#[inline(never)]
fn ed25519_public_key(seed: &SecretBuf) -> Result<[u8; ED25519_PUBLIC_LEN], Error> {
    let key = ed25519_signing_key(seed)?;
    Ok(key.verifying_key().to_bytes())
}

/// Sign `message` with a raw 32-byte Ed25519 seed.
///
/// Ed25519 used alone is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_sign`].
///
/// `message` is at most [`crate::MAX_DATA_BYTES`]; more is `Error::Format`,
/// refused before anything else (0.9.0). Once signing has run, the stack
/// below this function is overwritten, on success and on failure (0.10.0);
/// that is a measure, not a guarantee.
#[deprecated(
    since = "0.10.0",
    note = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ed25519_sign(seed: &SecretBuf, message: &[u8]) -> Result<[u8; ED25519_SIG_LEN], Error> {
    check_data_len("message", message.len())?;
    let res = ed25519_signature_of(seed, message);
    // The frames below held copies of the seed, of the key expanded from it
    // and of the nonce.
    crate::secret::scrub_stack::<ED25519_SCRUB_BYTES>();
    res
}

/// The Ed25519 signature of `message` under `seed`. Kept out of line, so the
/// caller's `scrub_stack` reaches this frame and the library's work.
#[inline(never)]
fn ed25519_signature_of(seed: &SecretBuf, message: &[u8]) -> Result<[u8; ED25519_SIG_LEN], Error> {
    use ed25519_dalek::Signer;
    let key = ed25519_signing_key(seed)?;
    Ok(key.sign(message).to_bytes())
}

fn ed25519_verifying_key(public: &[u8]) -> Result<ed25519_dalek::VerifyingKey, Error> {
    let pk: &[u8; ED25519_PUBLIC_LEN] = public.try_into().map_err(|_| {
        Error::Format(format!(
            "an Ed25519 public key must be {ED25519_PUBLIC_LEN} bytes, got {}",
            public.len()
        ))
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(pk)
        .map_err(|_| Error::Format("invalid Ed25519 public key (not a curve point)".into()))
}

fn ed25519_signature(signature: &[u8]) -> Result<ed25519_dalek::Signature, Error> {
    let sig: &[u8; ED25519_SIG_LEN] = signature.try_into().map_err(|_| {
        Error::Format(format!(
            "an Ed25519 signature must be {ED25519_SIG_LEN} bytes, got {}",
            signature.len()
        ))
    })?;
    Ok(ed25519_dalek::Signature::from_bytes(sig))
}

/// Verify an Ed25519 signature against a raw 32-byte public key, strictly
/// (0.8.2). A public key of small order (a weak key, for which anyone can make
/// signatures), an R of small order in the signature, and a public key that is
/// not in its one canonical 32-byte encoding are refused, so `Ok` means the
/// signature was made with the private key that belongs to that public key.
///
/// Ed25519 used alone is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_verify`].
///
/// `Error::Auth` when the signature does not hold, or the key or R is of small
/// order; `Error::Format` when the key or signature has the wrong shape, or
/// the key is not canonically encoded.
///
/// `message` is at most [`crate::MAX_DATA_BYTES`]; more is `Error::Format`,
/// refused before anything else (0.9.0).
#[deprecated(
    since = "0.10.0",
    note = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    check_data_len("message", message.len())?;
    let key = ed25519_verifying_key(public)?;
    // The same point can have more than one 32-byte encoding; only the one
    // the point encodes back to is accepted.
    if key.to_edwards().compress().as_bytes()[..] != *public {
        return Err(Error::Format(
            "invalid Ed25519 public key (not the canonical encoding of its point)".into(),
        ));
    }
    let sig = ed25519_signature(signature)?;
    key.verify_strict(message, &sig).map_err(|_| Error::Auth)
}

/// Verify an Ed25519 signature against a raw 32-byte public key, relaxed
/// (0.8.2). It only checks that the signature equation holds: weak
/// (small-order) keys, an R of small order and non-canonical key encodings
/// are not refused, and for a weak key anyone can make signatures without a
/// private key.
///
/// Ed25519 used alone is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_verify`].
///
/// Use it only where such keys must be accepted, never to check who signed
/// with a public key that came from someone else; that is
/// [`ed25519_verify`]. `Error::Auth` when the signature does not hold;
/// `Error::Format` when the key or signature has the wrong shape.
///
/// `message` is at most [`crate::MAX_DATA_BYTES`]; more is `Error::Format`,
/// refused before anything else (0.9.0).
#[deprecated(
    since = "0.10.0",
    note = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ed25519_verify_relaxed(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    use ed25519_dalek::Verifier;
    check_data_len("message", message.len())?;
    let key = ed25519_verifying_key(public)?;
    let sig = ed25519_signature(signature)?;
    key.verify(message, &sig).map_err(|_| Error::Auth)
}

// --------------------------------------------------------------------------- //
// ECDSA P-256
// --------------------------------------------------------------------------- //

/// How much of the stack below [`ecdsa_p256_keypair`], [`ecdsa_p256_public`]
/// and [`ecdsa_p256_sign`] is overwritten after their work on the private key
/// (0.10.0). The curve arithmetic and the PKCS#8 parser leave copies of the
/// private scalar, and of the values made from it, in the stack frames they
/// used. Measured below the caller of the three functions, without the
/// overwrite, they used at most about 4.1 KiB in an optimised build and
/// 17.7 KiB in a debug build. The size adds some to spare. The first P-256
/// operation in a process also builds a table of multiples of the base point
/// on the stack, which goes deeper, about 29.5 KiB and 116.1 KiB; the table is
/// public, and the overwrite is not sized to reach it. The work runs in
/// `new_p256_keypair`, `p256_public_key` and `p256_signature`, below the
/// caller, so the overwrite reaches it. It is a measure, not a guarantee.
#[cfg(not(debug_assertions))]
const ECDSA_P256_SCRUB_BYTES: usize = 8 * 1024;
#[cfg(debug_assertions)]
const ECDSA_P256_SCRUB_BYTES: usize = 32 * 1024;

/// Parses a PKCS#8 P-256 private key. One longer than
/// [`MAX_ECDSA_P256_PKCS8_BYTES`] is `Error::Format`, before the parser is
/// called (0.9.0).
fn p256_signing_key(pkcs8: &SecretBuf) -> Result<p256::ecdsa::SigningKey, Error> {
    use p256::pkcs8::DecodePrivateKey;
    check_len("P-256 private key", pkcs8.len(), MAX_ECDSA_P256_PKCS8_BYTES)?;
    pkcs8.expose(|der| {
        p256::ecdsa::SigningKey::from_pkcs8_der(der)
            .map_err(|_| Error::Format("the private key is not ECDSA P-256 in PKCS#8 DER".into()))
    })
}

/// New ECDSA P-256 keypair: (private key as PKCS#8 DER, public key as an
/// uncompressed SEC1 point — 65 bytes, leading `0x04`).
///
/// ECDSA P-256 is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_keypair`].
///
/// The PKCS#8 encoding is copied from the library's value, which wipes it
/// when dropped, straight into locked memory, and the stack below this
/// function is overwritten afterwards, on success and on failure (0.10.0);
/// that is a measure, not a guarantee.
#[deprecated(
    since = "0.10.0",
    note = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ecdsa_p256_keypair() -> Result<(SecretBuf, Vec<u8>), Error> {
    let res = new_p256_keypair();
    // The frames below held copies of the private scalar, its PKCS#8 encoding
    // and the values made from them.
    crate::secret::scrub_stack::<ECDSA_P256_SCRUB_BYTES>();
    res
}

/// A new P-256 key pair: the PKCS#8 private key and the uncompressed SEC1
/// public point. Kept out of line, so the caller's `scrub_stack` reaches this
/// frame and the library's work.
#[inline(never)]
fn new_p256_keypair() -> Result<(SecretBuf, Vec<u8>), Error> {
    use p256::pkcs8::EncodePrivateKey;
    // Draw scalars until one is a valid key (rejection sampling; a miss is
    // astronomically unlikely, the loop exists for correctness).
    let key = loop {
        let candidate = SecretBuf::random(32)?;
        let parsed = candidate.expose(|b| p256::ecdsa::SigningKey::from_slice(b).ok());
        if let Some(k) = parsed {
            break k;
        }
    };
    let doc = key
        .to_pkcs8_der()
        .map_err(|_| Error::Hardening("PKCS#8 encoding failed".into()))?;
    let der = doc.as_bytes();
    let private = SecretBuf::fill_with(der.len(), |out| {
        out.copy_from_slice(der);
        Ok(())
    })?;
    let public = ecdsa_public_from_key(&key);
    Ok((private, public))
}

fn ecdsa_public_from_key(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_sec1_point(false) // false = uncompressed (65 bytes, 0x04 …)
        .as_bytes()
        .to_vec()
}

/// The uncompressed SEC1 public point (65 bytes) for a PKCS#8 private key.
///
/// ECDSA P-256 is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_public`].
///
/// `pkcs8` is at most [`MAX_ECDSA_P256_PKCS8_BYTES`]; a longer one is
/// `Error::Format`, refused before it is parsed (0.9.0). The stack below this
/// function is overwritten afterwards, on success and on failure (0.10.0);
/// that is a measure, not a guarantee.
#[deprecated(
    since = "0.10.0",
    note = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ecdsa_p256_public(pkcs8: &SecretBuf) -> Result<Vec<u8>, Error> {
    let res = p256_public_key(pkcs8);
    // The frames below held copies of the private scalar and the values made
    // from it.
    crate::secret::scrub_stack::<ECDSA_P256_SCRUB_BYTES>();
    res
}

/// The public point of a PKCS#8 private key. Kept out of line, so the
/// caller's `scrub_stack` reaches this frame and the library's work.
#[inline(never)]
fn p256_public_key(pkcs8: &SecretBuf) -> Result<Vec<u8>, Error> {
    Ok(ecdsa_public_from_key(&p256_signing_key(pkcs8)?))
}

/// Sign `message` (SHA-256, RFC 6979 deterministic) with a PKCS#8 private
/// key. Returns the signature as ASN.1 DER — the same wire form `ring`'s
/// `ECDSA_P256_SHA256_ASN1` verifies.
///
/// ECDSA P-256 is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_sign`].
///
/// `message` is at most [`crate::MAX_DATA_BYTES`] and `pkcs8` at most
/// [`MAX_ECDSA_P256_PKCS8_BYTES`]; a longer one is `Error::Format`, checked in
/// that order, before the key is parsed (0.9.0). Once signing has run, the
/// stack below this function is overwritten, on success and on failure
/// (0.10.0); that is a measure, not a guarantee.
#[deprecated(
    since = "0.10.0",
    note = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ecdsa_p256_sign(pkcs8: &SecretBuf, message: &[u8]) -> Result<Vec<u8>, Error> {
    check_data_len("message", message.len())?;
    let res = p256_signature(pkcs8, message);
    // The frames below held copies of the private scalar, of the nonce and of
    // the values made from them.
    crate::secret::scrub_stack::<ECDSA_P256_SCRUB_BYTES>();
    res
}

/// The ASN.1 DER ECDSA signature of `message` under a PKCS#8 private key.
/// Kept out of line, so the caller's `scrub_stack` reaches this frame and the
/// library's work.
#[inline(never)]
fn p256_signature(pkcs8: &SecretBuf, message: &[u8]) -> Result<Vec<u8>, Error> {
    use p256::ecdsa::signature::Signer;
    let key = p256_signing_key(pkcs8)?;
    let sig: p256::ecdsa::Signature = key.sign(message);
    Ok(sig.to_der().as_bytes().to_vec())
}

/// Verify an ASN.1 DER ECDSA P-256 signature (over SHA-256) against a SEC1
/// public point (uncompressed, compressed or compact). `Error::Auth` when the
/// signature does not hold; `Error::Format` on malformed key/signature.
///
/// Both `(r, s)` and `(r, n − s)` verify: anyone can make a second valid
/// signature from a first, so the bytes of a signature cannot serve as its
/// identity.
///
/// ECDSA P-256 is on the way out (0.10.0); use the hybrid,
/// [`mldsa65_ed25519_verify`].
///
/// `message` is at most [`crate::MAX_DATA_BYTES`], `public_sec1` at most
/// [`MAX_ECDSA_P256_PUBLIC_BYTES`] and `sig_der` at most
/// [`MAX_ECDSA_P256_SIG_BYTES`]; a longer one is `Error::Format`, checked in
/// that order, before the key or the signature is parsed (0.9.0).
#[deprecated(
    since = "0.10.0",
    note = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version."
)]
pub fn ecdsa_p256_verify(public_sec1: &[u8], message: &[u8], sig_der: &[u8]) -> Result<(), Error> {
    use p256::ecdsa::signature::Verifier;
    check_data_len("message", message.len())?;
    check_len(
        "P-256 public key",
        public_sec1.len(),
        MAX_ECDSA_P256_PUBLIC_BYTES,
    )?;
    check_len("ECDSA signature", sig_der.len(), MAX_ECDSA_P256_SIG_BYTES)?;
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_sec1)
        .map_err(|_| Error::Format("invalid P-256 public key (not a SEC1 point)".into()))?;
    let sig = p256::ecdsa::Signature::from_der(sig_der)
        .map_err(|_| Error::Format("invalid ECDSA signature (not ASN.1 DER)".into()))?;
    key.verify(message, &sig).map_err(|_| Error::Auth)
}

// --------------------------------------------------------------------------- //
// ML-DSA-65 with Ed25519, the hybrid (RFC 10073, id-MLDSA65-Ed25519-SHA512)
// --------------------------------------------------------------------------- //

/// Length of a hybrid private key: the 32-byte ML-DSA-65 seed, then the
/// 32-byte Ed25519 seed (0.10.0).
pub const MLDSA65_ED25519_PRIVATE_LEN: usize = 64;
/// Length of a hybrid public key: the ML-DSA-65 public key (1952 bytes), then
/// the Ed25519 public key (32 bytes) (0.10.0).
pub const MLDSA65_ED25519_PUBLIC_LEN: usize = 1984;
/// Length of a hybrid signature: the ML-DSA-65 signature (3309 bytes), then
/// the Ed25519 signature (64 bytes) (0.10.0).
pub const MLDSA65_ED25519_SIG_LEN: usize = 3373;
/// The longest context [`mldsa65_ed25519_sign`] and [`mldsa65_ed25519_verify`]
/// take, in bytes; a context may be empty (0.10.0).
pub const MLDSA65_ED25519_MAX_CONTEXT_BYTES: usize = 255;

/// Length of the ML-DSA-65 seed, the first half of a hybrid private key and
/// the last 32 bytes of an ML-DSA-65 private key.
const MLDSA65_SEED_LEN: usize = 32;
/// Length of an ML-DSA-65 public key, as FIPS 204 encodes it and as it stands
/// in an X.509 certificate; also the first part of a hybrid public key
/// (0.10.0).
pub const MLDSA65_PUBLIC_LEN: usize = 1952;
/// Length of an ML-DSA-65 signature, as FIPS 204 encodes it; also the first
/// part of a hybrid signature (0.10.0).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Length of an ML-DSA-65 private key: PKCS#8 in DER holding the 32-byte seed,
/// the seed form of RFC 9881 (0.10.0).
pub const MLDSA65_PKCS8_LEN: usize = 54;

// The parts make up the whole, and the context's length fits the one byte
// `M'` gives it.
const _: () = assert!(MLDSA65_SEED_LEN + ED25519_SEED_LEN == MLDSA65_ED25519_PRIVATE_LEN);
const _: () = assert!(MLDSA65_PUBLIC_LEN + ED25519_PUBLIC_LEN == MLDSA65_ED25519_PUBLIC_LEN);
const _: () = assert!(MLDSA65_SIG_LEN + ED25519_SIG_LEN == MLDSA65_ED25519_SIG_LEN);
const _: () = assert!(MLDSA65_ED25519_MAX_CONTEXT_BYTES == u8::MAX as usize);

/// `Prefix` of RFC 10073: the first bytes of every message the hybrid signs.
const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// `Label` of RFC 10073 for ML-DSA-65 with Ed25519: part of what both halves
/// sign, and the context string the ML-DSA half signs under.
const COMPOSITE_LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// How much of the stack below [`mldsa65_ed25519_public`] and
/// [`mldsa65_ed25519_sign`] is overwritten after their work on the private key
/// (0.10.0). ML-DSA leaves copies of the key it expands from the seed, and of
/// the values it is made from, in the stack frames it used. Measured below the
/// caller of the three functions that use the private key, signing used about
/// 187 KiB in an optimised build and 308 KiB in a debug build, and making a key
/// pair or giving the public key about 149 KiB and 272 KiB. The size adds some
/// to spare. The work runs in `hybrid_public_key` and `hybrid_signature`, below
/// the caller, so the overwrite reaches it. It is a measure, not a guarantee.
#[cfg(not(debug_assertions))]
const HYBRID_SCRUB_BYTES: usize = 288 * 1024;
#[cfg(debug_assertions)]
const HYBRID_SCRUB_BYTES: usize = 512 * 1024;

/// `bytes` as its two parts of `A` and `B` bytes, or `None` when it is not
/// exactly `A + B` bytes long.
fn split_parts<const A: usize, const B: usize>(bytes: &[u8]) -> Option<(&[u8; A], &[u8; B])> {
    let (first, rest) = bytes.split_first_chunk::<A>()?;
    Some((first, rest.try_into().ok()?))
}

/// The length of a hybrid signature's context as the one byte `M'` carries.
/// A context over [`MLDSA65_ED25519_MAX_CONTEXT_BYTES`] is `Error::Format`.
fn context_len_byte(context: &[u8]) -> Result<u8, Error> {
    u8::try_from(context.len()).map_err(|_| {
        Error::Format(format!(
            "hybrid signature context is {} bytes — max {MLDSA65_ED25519_MAX_CONTEXT_BYTES}",
            context.len()
        ))
    })
}

/// `M'` of RFC 10073, what both halves sign:
/// `Prefix || Label || len(context) || context || SHA-512(message)`.
fn composite_message(context: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let context_len = context_len_byte(context)?;
    let digest = Sha512::digest(message);
    let mut m = Vec::with_capacity(
        COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + context.len() + digest.len(),
    );
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(context_len);
    m.extend_from_slice(context);
    m.extend_from_slice(&digest);
    Ok(m)
}

/// The `Error::Format` for a hybrid private key of `len` bytes, which is not
/// [`MLDSA65_ED25519_PRIVATE_LEN`].
fn hybrid_private_len_error(len: usize) -> Error {
    Error::Format(format!(
        "an ML-DSA-65 with Ed25519 private key must be \
         {MLDSA65_ED25519_PRIVATE_LEN} bytes, got {len}"
    ))
}

/// Runs `f` inside [`SecretBuf::expose`] with the two seeds of a hybrid
/// private key, the ML-DSA-65 seed and the Ed25519 seed, as references into
/// its protected memory, so krypto makes no copy of either. A private key
/// that is not [`MLDSA65_ED25519_PRIVATE_LEN`] bytes is `Error::Format`.
fn with_hybrid_seeds<R>(
    private: &SecretBuf,
    f: impl FnOnce(&Seed, &[u8; ED25519_SEED_LEN]) -> Result<R, Error>,
) -> Result<R, Error> {
    private.expose(|b| {
        let (mldsa, ed25519) = split_parts::<MLDSA65_SEED_LEN, ED25519_SEED_LEN>(b)
            .ok_or_else(|| hybrid_private_len_error(b.len()))?;
        f(mldsa.into(), ed25519)
    })
}

/// The random source handed to ML-DSA's randomized signing: krypto's own,
/// [`fill_random`]. ML-DSA turns a failure of the source into an error of its
/// own that carries nothing, so the error `fill_random` gave is kept here, to
/// be returned in its place.
struct KryptoRandom {
    failure: Option<Error>,
}

/// What [`KryptoRandom`] answers ML-DSA when krypto's random source fails;
/// the error itself is in [`KryptoRandom::failure`].
#[derive(Debug)]
struct RandomSourceFailed;

impl fmt::Display for RandomSourceFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("krypto's random source failed")
    }
}

impl std::error::Error for RandomSourceFailed {}

impl TryRng for KryptoRandom {
    type Error = RandomSourceFailed;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        fill_random(dst).map_err(|e| {
            self.failure = Some(e);
            RandomSourceFailed
        })
    }
}

impl TryCryptoRng for KryptoRandom {}

/// The Ed25519 half of a hybrid public key under the strict rule of
/// [`ed25519_verify`]: one that is not a curve point, or not the canonical
/// encoding of its point, is `Error::Format`.
fn hybrid_ed25519_key(
    public: &[u8; ED25519_PUBLIC_LEN],
) -> Result<ed25519_dalek::VerifyingKey, Error> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(public).map_err(|_| {
        Error::Format(
            "the Ed25519 half of the public key, its last 32 bytes, is not a curve point".into(),
        )
    })?;
    if key.to_edwards().compress().as_bytes() != public {
        return Err(Error::Format(
            "the Ed25519 half of the public key, its last 32 bytes, is not the canonical \
             encoding of its point"
                .into(),
        ));
    }
    Ok(key)
}

/// New ML-DSA-65 with Ed25519 key pair (0.10.0): the private key (64 bytes,
/// as a [`SecretBuf`]) and the public key (1984 bytes).
///
/// The private key is 64 random bytes drawn straight into protected memory:
/// the ML-DSA-65 seed, then the Ed25519 seed. Both halves are generated
/// fresh, and no function of krypto builds a hybrid key from an existing key;
/// krypto cannot see what a caller puts together itself. A failure of the
/// random source is `Error::RandomSource` (0.10.0). The public key is computed
/// by [`mldsa65_ed25519_public`], and the stack is overwritten after it; that
/// is a measure, not a guarantee.
pub fn mldsa65_ed25519_keypair() -> Result<(SecretBuf, Vec<u8>), Error> {
    let private = SecretBuf::random(MLDSA65_ED25519_PRIVATE_LEN)?;
    let public = mldsa65_ed25519_public(&private)?;
    Ok((private, public))
}

/// The public key that belongs to an ML-DSA-65 with Ed25519 private key
/// (0.10.0): the ML-DSA-65 public key (1952 bytes), then the Ed25519 public
/// key (32 bytes), the same bytes [`mldsa65_ed25519_keypair`] gave.
///
/// A private key that is not [`MLDSA65_ED25519_PRIVATE_LEN`] bytes is
/// `Error::Format`. The ML-DSA key expanded from its seed is wiped when it is
/// dropped, and the stack below this function is overwritten afterwards, on
/// success and on failure; that is a measure, not a guarantee.
pub fn mldsa65_ed25519_public(private: &SecretBuf) -> Result<Vec<u8>, Error> {
    let res = hybrid_public_key(private);
    // The frames below held the expanded ML-DSA key and the values it is made
    // from.
    crate::secret::scrub_stack::<HYBRID_SCRUB_BYTES>();
    let public = res?;
    if public.len() != MLDSA65_ED25519_PUBLIC_LEN {
        return Err(Error::Hardening(format!(
            "a new ML-DSA-65 with Ed25519 public key is {} bytes, not \
             {MLDSA65_ED25519_PUBLIC_LEN}",
            public.len()
        )));
    }
    Ok(public)
}

/// The public key of a hybrid private key: the ML-DSA-65 public key, then the
/// Ed25519 public key. Kept out of line, so the caller's `scrub_stack` reaches
/// the expanded key and the libraries' work.
#[inline(never)]
fn hybrid_public_key(private: &SecretBuf) -> Result<Vec<u8>, Error> {
    with_hybrid_seeds(private, |mldsa_seed, ed25519_seed| {
        let mldsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(mldsa_seed);
        let mldsa_public: &ml_dsa::VerifyingKey<MlDsa65> = mldsa.as_ref();
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed25519_seed);
        let mut public = Vec::with_capacity(MLDSA65_ED25519_PUBLIC_LEN);
        public.extend_from_slice(&mldsa_public.encode());
        public.extend_from_slice(ed25519.verifying_key().as_bytes());
        Ok(public)
    })
}

/// Sign `message` under `context` with an ML-DSA-65 with Ed25519 private key,
/// as RFC 10073 gives it (0.10.0). Returns the signature: the ML-DSA-65
/// signature (3309 bytes), then the Ed25519 signature (64 bytes).
///
/// Both halves sign `M' = Prefix || Label || len(context) || context ||
/// SHA-512(message)`; the ML-DSA half under `Label` as its own context string.
/// The ML-DSA half is randomized, with randomness from krypto's own source,
/// so two signatures over the same message differ; the Ed25519 half is
/// deterministic.
///
/// `context` is at most [`MLDSA65_ED25519_MAX_CONTEXT_BYTES`] and may be
/// empty; `message` is at most [`crate::MAX_DATA_BYTES`]; `private` is
/// [`MLDSA65_ED25519_PRIVATE_LEN`] bytes. Otherwise `Error::Format`, checked
/// in that order, before anything is hashed. A failure of the random source
/// is `Error::RandomSource` (0.10.0), and a signing step that fails for a
/// reason no input can cause is `Error::Hardening`. The ML-DSA key expanded
/// from its seed is wiped when it is dropped, and once signing has run the
/// stack below this function is overwritten, on success and on failure; that
/// is a measure, not a guarantee.
pub fn mldsa65_ed25519_sign(
    private: &SecretBuf,
    context: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    context_len_byte(context)?;
    check_data_len("message", message.len())?;
    if private.len() != MLDSA65_ED25519_PRIVATE_LEN {
        return Err(hybrid_private_len_error(private.len()));
    }
    // Built before the seeds are exposed, so hashing a long message does not
    // run while they are.
    let m_prime = composite_message(context, message)?;
    let res = hybrid_signature(private, &m_prime);
    // The frames below held the expanded ML-DSA key, the signing randomness
    // and the values made from them.
    crate::secret::scrub_stack::<HYBRID_SCRUB_BYTES>();
    let signature = res?;
    if signature.len() != MLDSA65_ED25519_SIG_LEN {
        return Err(Error::Hardening(format!(
            "a new ML-DSA-65 with Ed25519 signature is {} bytes, not {MLDSA65_ED25519_SIG_LEN}",
            signature.len()
        )));
    }
    Ok(signature)
}

/// The two halves of a hybrid signature over `m_prime`: the ML-DSA-65
/// signature, then the Ed25519 signature. Kept out of line, so the caller's
/// `scrub_stack` reaches the expanded key and the libraries' work.
#[inline(never)]
fn hybrid_signature(private: &SecretBuf, m_prime: &[u8]) -> Result<Vec<u8>, Error> {
    use ed25519_dalek::Signer;
    with_hybrid_seeds(private, |mldsa_seed, ed25519_seed| {
        let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(mldsa_seed);
        let mut random = KryptoRandom { failure: None };
        let mldsa_signature = mldsa.sign_randomized(m_prime, COMPOSITE_LABEL, &mut random);
        // A failure of the source comes out as the error the source gave,
        // whatever ML-DSA made of it.
        if let Some(failure) = random.failure.take() {
            return Err(failure);
        }
        let mldsa_signature = mldsa_signature.map_err(|_| {
            Error::Hardening("the ML-DSA half of the hybrid signature could not be made".into())
        })?;
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed25519_seed);
        let ed25519_signature = ed25519.sign(m_prime);
        let mut signature = Vec::with_capacity(MLDSA65_ED25519_SIG_LEN);
        signature.extend_from_slice(&mldsa_signature.encode());
        signature.extend_from_slice(&ed25519_signature.to_bytes());
        Ok(signature)
    })
}

/// Verify an ML-DSA-65 with Ed25519 signature over `message` under `context`
/// against a public key (0.10.0). `Ok` only if both halves verify over the
/// same `M'`.
///
/// Checked in this order, each before anything is hashed: `context` at most
/// [`MLDSA65_ED25519_MAX_CONTEXT_BYTES`], `message` at most
/// [`crate::MAX_DATA_BYTES`], `public` [`MLDSA65_ED25519_PUBLIC_LEN`] bytes
/// and `signature` [`MLDSA65_ED25519_SIG_LEN`] bytes, each `Error::Format`
/// otherwise; then the Ed25519 half of the public key under the strict rule
/// of [`ed25519_verify`], `Error::Format` when it is not a curve point or not
/// canonically encoded. Then the halves: an ML-DSA half that does not decode
/// or does not verify is `Error::Auth`, and so is an Ed25519 half that fails
/// the strict check (a key or an R of small order, an R that is not a point,
/// an S not below the group order, an equation that does not hold). Which
/// half failed is not said.
pub fn mldsa65_ed25519_verify(
    public: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    context_len_byte(context)?;
    check_data_len("message", message.len())?;
    let (mldsa_public, ed25519_public) =
        split_parts::<MLDSA65_PUBLIC_LEN, ED25519_PUBLIC_LEN>(public).ok_or_else(|| {
            Error::Format(format!(
                "an ML-DSA-65 with Ed25519 public key must be {MLDSA65_ED25519_PUBLIC_LEN} \
                 bytes, got {}",
                public.len()
            ))
        })?;
    let (mldsa_signature, ed25519_signature) =
        split_parts::<MLDSA65_SIG_LEN, ED25519_SIG_LEN>(signature).ok_or_else(|| {
            Error::Format(format!(
                "an ML-DSA-65 with Ed25519 signature must be {MLDSA65_ED25519_SIG_LEN} bytes, \
                 got {}",
                signature.len()
            ))
        })?;
    let ed25519_key = hybrid_ed25519_key(ed25519_public)?;
    let m_prime = composite_message(context, message)?;

    let mldsa_public: &EncodedVerifyingKey<MlDsa65> = mldsa_public.into();
    let mldsa_signature: &EncodedSignature<MlDsa65> = mldsa_signature.into();
    let mldsa_key = ml_dsa::VerifyingKey::<MlDsa65>::decode(mldsa_public);
    let mldsa_signature =
        ml_dsa::Signature::<MlDsa65>::decode(mldsa_signature).ok_or(Error::Auth)?;
    if !mldsa_key.verify_with_context(&m_prime, COMPOSITE_LABEL, &mldsa_signature) {
        return Err(Error::Auth);
    }
    ed25519_key
        .verify_strict(
            &m_prime,
            &ed25519_dalek::Signature::from_bytes(ed25519_signature),
        )
        .map_err(|_| Error::Auth)
}

// --------------------------------------------------------------------------- //
// ML-DSA-65 alone, for the key of an X.509 certificate (RFC 9881)
// --------------------------------------------------------------------------- //

/// The first 22 bytes of an ML-DSA-65 private key in the PKCS#8 seed form of
/// RFC 9881: PKCS#8 version 1, the algorithm id-ml-dsa-65 with no parameters,
/// and the private key as a `[0]` of 32 bytes. The seed follows.
const MLDSA65_PKCS8_PREFIX: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x12, 0x04, 0x22, 0x80, 0x20,
];

// The prefix and the seed make up the whole private key.
const _: () = assert!(MLDSA65_PKCS8_PREFIX.len() + MLDSA65_SEED_LEN == MLDSA65_PKCS8_LEN);

/// How much of the stack below [`mldsa65_public`] and [`mldsa65_sign`] is
/// overwritten after their work on the private key (0.10.0). ML-DSA leaves
/// copies of the seed, of the key it expands from it, and of the values it is
/// made from, in the stack frames it used. Measured below the caller of the
/// three functions that use the private key, without the overwrite, signing
/// used about 190 KiB in an optimised build and 308 KiB in a debug build, and
/// making a key pair or giving the public key about 148 KiB and 272 KiB. The
/// size adds some to spare. The work runs in `mldsa65_public_key` and
/// `mldsa65_signature`, below the caller, so the overwrite reaches it. It is a
/// measure, not a guarantee.
#[cfg(not(debug_assertions))]
const MLDSA65_SCRUB_BYTES: usize = 288 * 1024;
#[cfg(debug_assertions)]
const MLDSA65_SCRUB_BYTES: usize = 464 * 1024;

/// Runs `f` inside [`SecretBuf::expose`] with the seed of an ML-DSA-65
/// private key, as a reference into its protected memory, so krypto makes no
/// copy of it. A private key that is not [`MLDSA65_PKCS8_LEN`] bytes is
/// `Error::Format`, before it is read; one whose first 22 bytes are not
/// [`MLDSA65_PKCS8_PREFIX`], so not the seed form for ML-DSA-65, is
/// `Error::Format` too.
fn with_mldsa65_seed<R>(
    pkcs8: &SecretBuf,
    f: impl FnOnce(&Seed) -> Result<R, Error>,
) -> Result<R, Error> {
    if pkcs8.len() != MLDSA65_PKCS8_LEN {
        return Err(Error::Format(format!(
            "an ML-DSA-65 private key must be {MLDSA65_PKCS8_LEN} bytes, got {}",
            pkcs8.len()
        )));
    }
    pkcs8.expose(|der| {
        let not_the_seed_form = || {
            Error::Format(
                "an ML-DSA-65 private key must be PKCS#8 DER holding its 32-byte seed, the \
                 seed form of RFC 9881"
                    .into(),
            )
        };
        let (prefix, seed) = split_parts::<{ MLDSA65_PKCS8_PREFIX.len() }, MLDSA65_SEED_LEN>(der)
            .ok_or_else(not_the_seed_form)?;
        if *prefix != MLDSA65_PKCS8_PREFIX {
            return Err(not_the_seed_form());
        }
        f(seed.into())
    })
}

/// New ML-DSA-65 key pair (0.10.0): the private key as PKCS#8 DER in the seed
/// form of RFC 9881 ([`MLDSA65_PKCS8_LEN`] bytes, as a [`SecretBuf`]) and the
/// public key ([`MLDSA65_PUBLIC_LEN`] bytes).
///
/// krypto writes the private key itself, straight into protected memory: the
/// fixed PKCS#8 prefix, then a 32-byte seed drawn from krypto's random source
/// into place. A failure of the random source is `Error::RandomSource`. The
/// public key is computed by [`mldsa65_public`], and the stack is overwritten
/// after it; that is a measure, not a guarantee.
pub fn mldsa65_keypair() -> Result<(SecretBuf, Vec<u8>), Error> {
    let private = SecretBuf::fill_with(MLDSA65_PKCS8_LEN, |out| {
        let (prefix, seed) = out.split_at_mut(MLDSA65_PKCS8_PREFIX.len());
        prefix.copy_from_slice(&MLDSA65_PKCS8_PREFIX);
        fill_random(seed)
    })?;
    let public = mldsa65_public(&private)?;
    Ok((private, public))
}

/// The public key that belongs to an ML-DSA-65 private key (0.10.0): the
/// [`MLDSA65_PUBLIC_LEN`] bytes FIPS 204 encodes, as they stand in an X.509
/// certificate.
///
/// `pkcs8` is PKCS#8 DER in the seed form of RFC 9881, [`MLDSA65_PKCS8_LEN`]
/// bytes; a key of another length is `Error::Format`, and so is one that is
/// not that form for ML-DSA-65, the expanded form and the form with both
/// included. The key expanded from the seed is wiped when it is dropped, and
/// the stack below this function is overwritten afterwards, on success and on
/// failure; that is a measure, not a guarantee.
pub fn mldsa65_public(pkcs8: &SecretBuf) -> Result<Vec<u8>, Error> {
    let res = mldsa65_public_key(pkcs8);
    // The frames below held the seed, the expanded key and the values it is
    // made from.
    crate::secret::scrub_stack::<MLDSA65_SCRUB_BYTES>();
    let public = res?;
    if public.len() != MLDSA65_PUBLIC_LEN {
        return Err(Error::Hardening(format!(
            "a new ML-DSA-65 public key is {} bytes, not {MLDSA65_PUBLIC_LEN}",
            public.len()
        )));
    }
    Ok(public)
}

/// The public key of an ML-DSA-65 private key. Kept out of line, so the
/// caller's `scrub_stack` reaches the expanded key and the library's work.
#[inline(never)]
fn mldsa65_public_key(pkcs8: &SecretBuf) -> Result<Vec<u8>, Error> {
    with_mldsa65_seed(pkcs8, |seed| {
        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(seed);
        let public: &ml_dsa::VerifyingKey<MlDsa65> = key.as_ref();
        Ok(public.encode().to_vec())
    })
}

/// Sign `message` with an ML-DSA-65 private key (0.10.0): pure ML-DSA with the
/// empty context, as RFC 9881 gives it for X.509. Returns the
/// [`MLDSA65_SIG_LEN`] bytes FIPS 204 encodes.
///
/// Signing is randomized, with randomness from krypto's own source, so two
/// signatures over the same message differ.
///
/// `message` is at most [`crate::MAX_DATA_BYTES`]; `pkcs8` is
/// [`MLDSA65_PKCS8_LEN`] bytes, then PKCS#8 DER in the seed form of RFC 9881
/// for ML-DSA-65. Otherwise `Error::Format`, checked in that order. A failure
/// of the random source is `Error::RandomSource`, and a signing step that
/// fails for a reason no input can cause is `Error::Hardening`. The key
/// expanded from the seed is wiped when it is dropped, and once the key has
/// been read the stack below this function is overwritten, on success and on
/// failure; that is a measure, not a guarantee.
pub fn mldsa65_sign(pkcs8: &SecretBuf, message: &[u8]) -> Result<Vec<u8>, Error> {
    check_data_len("message", message.len())?;
    let res = mldsa65_signature(pkcs8, message);
    // The frames below held the seed, the expanded key, the signing
    // randomness and the values made from them.
    crate::secret::scrub_stack::<MLDSA65_SCRUB_BYTES>();
    let signature = res?;
    if signature.len() != MLDSA65_SIG_LEN {
        return Err(Error::Hardening(format!(
            "a new ML-DSA-65 signature is {} bytes, not {MLDSA65_SIG_LEN}",
            signature.len()
        )));
    }
    Ok(signature)
}

/// The ML-DSA-65 signature of `message` with the empty context. Kept out of
/// line, so the caller's `scrub_stack` reaches the expanded key and the
/// library's work.
#[inline(never)]
fn mldsa65_signature(pkcs8: &SecretBuf, message: &[u8]) -> Result<Vec<u8>, Error> {
    with_mldsa65_seed(pkcs8, |seed| {
        let key = ExpandedSigningKey::<MlDsa65>::from_seed(seed);
        let mut random = KryptoRandom { failure: None };
        let signature = key.sign_randomized(message, &[], &mut random);
        // A failure of the source comes out as the error the source gave,
        // whatever ML-DSA made of it.
        if let Some(failure) = random.failure.take() {
            return Err(failure);
        }
        let signature = signature
            .map_err(|_| Error::Hardening("an ML-DSA-65 signature could not be made".into()))?;
        Ok(signature.encode().to_vec())
    })
}

/// Verify an ML-DSA-65 signature over `message` against a public key
/// (0.10.0): pure ML-DSA with the empty context, as RFC 9881 gives it for
/// X.509. `public` is the [`MLDSA65_PUBLIC_LEN`] bytes FIPS 204 encodes, as
/// they stand in the certificate.
///
/// Checked in this order: `message` at most [`crate::MAX_DATA_BYTES`],
/// `public` [`MLDSA65_PUBLIC_LEN`] bytes and `signature` [`MLDSA65_SIG_LEN`]
/// bytes, each `Error::Format` otherwise. Then a signature that does not
/// decode or does not verify is `Error::Auth`. A weak public key is accepted:
/// whose key it is belongs to the caller.
pub fn mldsa65_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    check_data_len("message", message.len())?;
    let public: &[u8; MLDSA65_PUBLIC_LEN] = public.try_into().map_err(|_| {
        Error::Format(format!(
            "an ML-DSA-65 public key must be {MLDSA65_PUBLIC_LEN} bytes, got {}",
            public.len()
        ))
    })?;
    let signature: &[u8; MLDSA65_SIG_LEN] = signature.try_into().map_err(|_| {
        Error::Format(format!(
            "an ML-DSA-65 signature must be {MLDSA65_SIG_LEN} bytes, got {}",
            signature.len()
        ))
    })?;
    let public: &EncodedVerifyingKey<MlDsa65> = public.into();
    let signature: &EncodedSignature<MlDsa65> = signature.into();
    let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(public);
    let signature = ml_dsa::Signature::<MlDsa65>::decode(signature).ok_or(Error::Auth)?;
    if !key.verify_with_context(message, &[], &signature) {
        return Err(Error::Auth);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9881, Appendix C.1.2.1: the private key of the seed 00 01 … 1f in
    /// the seed form is, byte for byte, the prefix krypto writes followed by
    /// the seed.
    #[test]
    fn mldsa65_pkcs8_prefix_and_seed_are_rfc9881s_private_key() {
        let rfc9881 = crate::hex::decode(
            "3034020100300b060960864801650304031204228020\
             000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap();
        let seed: Vec<u8> = (0u8..32).collect();
        assert_eq!([&MLDSA65_PKCS8_PREFIX[..], &seed].concat(), rfc9881);
    }

    /// ML-DSA's own PKCS#8 encoder gives, for the seed 00 01 … 1f of RFC 9881,
    /// exactly the prefix krypto writes followed by the seed.
    #[test]
    fn mldsa65_pkcs8_prefix_and_seed_are_the_librarys_encoding() {
        use ml_dsa::pkcs8::EncodePrivateKey;
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let library = ml_dsa::SigningKey::<MlDsa65>::from_seed(&Seed::from(seed))
            .to_pkcs8_der()
            .unwrap();
        assert_eq!(
            library.as_bytes(),
            [&MLDSA65_PKCS8_PREFIX[..], &seed].concat()
        );
    }
}

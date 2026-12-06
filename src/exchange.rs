// SPDX-License-Identifier: MIT OR Apache-2.0
//! X25519 key agreement (RFC 7748) — the primitive under sealed envelopes.
//!
//! krypto provides the *primitive*; the envelope **format** (header, AAD
//! layout, magic) belongs to the consumer — nettls's `NETENV` envelope is
//! built from exactly this plus krypto's HKDF and AEAD — with one exception
//! (0.10.0): krypto's own envelope is [`crate::hpke`]. Private keys cross
//! the API only as [`SecretBuf`]; the shared
//! secret comes back as a [`SecretBuf`] and should be fed through
//! [`crate::MasterKey::derive`] (HKDF) before use — never used raw as a key.

use zeroize::Zeroizing;

use crate::error::Error;
use crate::secret::SecretBuf;

/// Length of a raw X25519 private or public key.
pub const X25519_KEY_LEN: usize = 32;

/// How much of the stack below [`x25519_public`] and [`x25519_shared`] is
/// overwritten after their work on the private key (0.10.0). The curve
/// arithmetic leaves copies of the private key, and of the values made from
/// it, in the stack frames it used. Measured below the caller of the three
/// functions that use the private key, without the overwrite, they used at
/// most about 2.4 KiB in an optimised build and 5.5 KiB in a debug build. The
/// size adds some to spare. The work runs in `x25519_public_unscrubbed` and
/// `x25519_shared_unscrubbed`, below the caller, so the overwrite reaches it.
/// It is a measure, not a guarantee.
#[cfg(not(debug_assertions))]
const X25519_SCRUB_BYTES: usize = 4 * 1024;
#[cfg(debug_assertions)]
const X25519_SCRUB_BYTES: usize = 12 * 1024;

/// The private key as x25519-dalek's type, which wipes it when dropped. The
/// copy krypto makes on the way is wiped by krypto (0.10.0).
fn static_secret(secret: &SecretBuf) -> Result<x25519_dalek::StaticSecret, Error> {
    secret.expose(|b| {
        if b.len() != X25519_KEY_LEN {
            return Err(Error::Format(format!(
                "an X25519 private key must be {X25519_KEY_LEN} bytes, got {}",
                b.len()
            )));
        }
        let mut arr = Zeroizing::new([0u8; X25519_KEY_LEN]);
        arr.copy_from_slice(b);
        Ok(x25519_dalek::StaticSecret::from(*arr))
    })
}

/// New X25519 keypair: (private, public), both raw 32 bytes.
///
/// The public key is computed by [`x25519_public`], and the stack is
/// overwritten after it (0.10.0); that is a measure, not a guarantee.
pub fn x25519_keypair() -> Result<(SecretBuf, [u8; X25519_KEY_LEN]), Error> {
    let secret = SecretBuf::random(X25519_KEY_LEN)?;
    let public = x25519_public(&secret)?;
    Ok((secret, public))
}

/// [`x25519_keypair`] without the stack overwrite, for a caller in the crate
/// that overwrites a larger area itself once its work is done (`hpke`).
pub(crate) fn x25519_keypair_unscrubbed() -> Result<(SecretBuf, [u8; X25519_KEY_LEN]), Error> {
    let secret = SecretBuf::random(X25519_KEY_LEN)?;
    let public = x25519_public_unscrubbed(&secret)?;
    Ok((secret, public))
}

/// The public key that belongs to an X25519 private key.
///
/// The stack below this function is overwritten afterwards, on success and on
/// failure (0.10.0); that is a measure, not a guarantee.
pub fn x25519_public(secret: &SecretBuf) -> Result<[u8; X25519_KEY_LEN], Error> {
    let res = x25519_public_unscrubbed(secret);
    // The frames below held copies of the private key and the values made
    // from it.
    crate::secret::scrub_stack::<X25519_SCRUB_BYTES>();
    res
}

/// The work of [`x25519_public`] without the stack overwrite. Kept out of
/// line, so the caller's `scrub_stack` reaches this frame; a caller in the
/// crate that overwrites a larger area itself (`hpke`) calls it directly.
#[inline(never)]
pub(crate) fn x25519_public_unscrubbed(secret: &SecretBuf) -> Result<[u8; X25519_KEY_LEN], Error> {
    let s = static_secret(secret)?;
    Ok(*x25519_dalek::PublicKey::from(&s).as_bytes())
}

/// Diffie-Hellman: our private key × the peer's public key → shared secret.
///
/// Rejects a non-contributory result (an all-zero shared secret from a
/// low-order peer point) with `Error::Auth` — accepting it would let a
/// malicious peer force a predictable key. The result is keying *material*:
/// run it through HKDF ([`crate::MasterKey::derive`]) before use.
///
/// The shared secret is copied from x25519-dalek's value, which wipes it when
/// dropped, straight into locked memory, and the stack below this function is
/// overwritten afterwards, on success and on failure (0.10.0); that is a
/// measure, not a guarantee.
pub fn x25519_shared(secret: &SecretBuf, peer_public: &[u8]) -> Result<SecretBuf, Error> {
    let res = x25519_shared_unscrubbed(secret, peer_public);
    // The frames below held copies of the private key, the shared secret and
    // the values made from them.
    crate::secret::scrub_stack::<X25519_SCRUB_BYTES>();
    res
}

/// The work of [`x25519_shared`] without the stack overwrite. Kept out of
/// line, so the caller's `scrub_stack` reaches this frame; a caller in the
/// crate that overwrites a larger area itself (`hpke`) calls it directly.
#[inline(never)]
pub(crate) fn x25519_shared_unscrubbed(
    secret: &SecretBuf,
    peer_public: &[u8],
) -> Result<SecretBuf, Error> {
    let s = static_secret(secret)?;
    let pk: [u8; X25519_KEY_LEN] = peer_public.try_into().map_err(|_| {
        Error::Format(format!(
            "an X25519 public key must be {X25519_KEY_LEN} bytes, got {}",
            peer_public.len()
        ))
    })?;
    let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(pk));
    if !shared.was_contributory() {
        return Err(Error::Auth);
    }
    let bytes = shared.as_bytes();
    SecretBuf::fill_with(bytes.len(), |out| {
        out.copy_from_slice(bytes);
        Ok(())
    })
}

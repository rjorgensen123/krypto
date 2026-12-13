// SPDX-License-Identifier: MIT OR Apache-2.0
//! HPKE (RFC 9180) in base mode, as a one-shot operation: [`hpke_seal`] to a
//! recipient's public key, [`hpke_open`] with the recipient's private key.
//!
//! The envelope (`spec/SPEC-hpke.md` §2):
//!
//! ```text
//! magic "FAFH" (4) | version (1) | kem_id (2) | kdf_id (2) | aead_id (2) | enc
//!   | ciphertext || tag
//! ```
//!
//! The 11 bytes in front of `enc` are the header: krypto's magic, the layout
//! version 1, and the IANA HPKE codepoints of the suite, big-endian. `enc` and
//! `ciphertext || tag` are RFC 9180's single-shot output for that suite; the
//! length of `enc` follows the KEM. The whole header goes first in the
//! associated data given to the AEAD, before the caller's `aad`, and the three
//! ids are part of the HPKE `suite_id` in the key schedule, so an envelope with
//! any header byte changed does not open. No nonce is carried: both sides
//! derive it in the key schedule, with sequence number 0. krypto reads the
//! envelopes it makes; reading what other HPKE implementations write is not a
//! goal.
//!
//! [`Kem`] and [`Aead`] are the lists of the algorithms a header can name, and
//! HKDF-SHA256 is the only KDF. An algorithm is chosen in one of three ways:
//!
//! - By default: [`hpke_kem_keypair`] makes a key pair for the default KEM,
//!   X-Wing (MLKEM768-X25519, post-quantum hybrid); [`hpke_seal`] writes the
//!   KEM the recipient's public key is for, told by its length, with
//!   AES-256-GCM; [`hpke_open`] takes the algorithms from the header.
//! - By an upgrade: [`hpke_upgrade`] opens an envelope as `hpke_open` does and
//!   seals its content again to an X-Wing public key with AES-256-GCM, in one
//!   call.
//! - By name: [`hpke_kem_keypair_with`], [`hpke_seal_with`] and
//!   [`hpke_open_with`] take the KEM and the AEAD from the caller, and
//!   `hpke_open_with` opens only an envelope that names them.
//!
//! [`hpke_kem_public`] gives the public key of a private key for the KEM the
//! caller names, so only the private key has to be stored.
//!
//! A magic, a version or an id krypto does not know is a hard failure, never a
//! guess.
//!
//! Base mode authenticates no one (RFC 9180 §9.1.2, §9.8): whoever holds the
//! recipient's public key can seal, and an envelope carries no protection
//! against replay; the caller authenticates the peer's public key by its own
//! means.
//!
//! Private keys and the plaintext cross the API only as [`SecretBuf`]; the
//! shared secret and the traffic key are held in locked memory. Data that is
//! not an envelope at all, shorter than the 4-byte magic or not starting with
//! `FAFH`, is [`Error::Format`], and so is an envelope larger than an envelope
//! can be: over [`MAX_HPKE_ENVELOPE_BYTES`]. Past the magic, every other fault
//! of an envelope is [`Error::Auth`], as for a blob: cut short of its header,
//! its `enc` or its tag, an unknown version or algorithm id, over the limit for
//! the KEM its header names (0.10.0), or any changed byte; so is the wrong
//! private key. The caller's own input out of bounds is `Format`, and so is an
//! envelope that names other algorithms krypto knows than [`hpke_open_with`]
//! is given. No input makes the library panic.

use aes_gcm::aead::{Aead as _, KeyInit, Nonce, Payload};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use sha2::Sha256;
use x_wing::kem::common::array::Array;
use x_wing::kem::consts::U64;
use x_wing::kem::{Decapsulator, KeyExport, TryDecapsulate, TryKeyInit};
use x_wing::{DecapsulationKeyRejectNonContrib, EncapsulationKey};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::MAX_AAD_BYTES;
use crate::error::Error;
use crate::exchange::{
    x25519_keypair_unscrubbed, x25519_public_unscrubbed, x25519_shared_unscrubbed, X25519_KEY_LEN,
};
use crate::kdf::MAX_DERIVE_INPUT_BYTES;
use crate::secret::SecretBuf;
use crate::util::{check_data_len, fill_random, MAX_DATA_BYTES};

/// The first four bytes of every envelope: it is krypto's HPKE envelope.
const MAGIC: &[u8; 4] = b"FAFH";
/// The layout version of the envelope.
const FORMAT_VER: u8 = 1;

/// KEM: DHKEM(X25519, HKDF-SHA256) — IANA HPKE codepoint 0x0020, the `kem_id`
/// of [`Kem::X25519`].
pub const HPKE_KEM_X25519_ID: u16 = 0x0020;
/// KEM: X-Wing (MLKEM768-X25519), post-quantum hybrid — IANA HPKE codepoint
/// 0x647A, the `kem_id` of [`Kem::XWing`].
pub const HPKE_KEM_XWING_ID: u16 = 0x647A;
/// KDF: HKDF-SHA256 — IANA HPKE codepoint 0x0001, the only KDF.
pub const HPKE_KDF_ID: u16 = 0x0001;
/// AEAD: AES-256-GCM — IANA HPKE codepoint 0x0002, the `aead_id` of
/// [`Aead::Aes256Gcm`].
pub const HPKE_AEAD_AES256GCM_ID: u16 = 0x0002;

/// Length of `enc` for the X25519 KEM (an X25519 public key).
pub const HPKE_X25519_ENC_LEN: usize = X25519_KEY_LEN;
/// Length of `enc` for the X-Wing KEM (an ML-KEM-768 ciphertext plus an X25519
/// public key).
pub const HPKE_XWING_ENC_LEN: usize = 1120;
/// Length of an X-Wing public key (an ML-KEM-768 encapsulation key plus an
/// X25519 public key).
pub const HPKE_XWING_PUBLIC_LEN: usize = 1216;
/// Length of an X-Wing private key.
pub const HPKE_XWING_SECRET_LEN: usize = 32;
/// Length of the AEAD tag.
pub const HPKE_TAG_LEN: usize = 16;
/// Length of the header in front of `enc`: the magic (4 bytes), the version
/// (1), and `kem_id`, `kdf_id` and `aead_id` (2 each).
pub const HPKE_HEADER_LEN: usize = 11;
/// The largest envelope [`hpke_open`] takes: a plaintext of [`MAX_DATA_BYTES`]
/// with the header, the longest `enc` (X-Wing's) and the tag, so an envelope
/// [`hpke_seal`] makes always opens.
pub const MAX_HPKE_ENVELOPE_BYTES: usize =
    MAX_DATA_BYTES + HPKE_HEADER_LEN + HPKE_XWING_ENC_LEN + HPKE_TAG_LEN;

/// How an entry of a list is offered (`spec/SPEC-krypto.md`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Standing {
    /// The default: written when the caller names nothing.
    Default,
    /// Offered by name: written, but never chosen as the default.
    ByName,
    /// Read only: still opened, never written.
    // No entry is read only; the standing is there for the day one is retired.
    #[allow(dead_code)]
    ReadOnly,
}

/// Refuses an entry that is read only, for a new key pair and for a seal.
fn check_written(standing: Standing, name: &str) -> Result<(), Error> {
    match standing {
        Standing::Default | Standing::ByName => Ok(()),
        Standing::ReadOnly => Err(Error::Format(format!(
            "{name} is no longer written; what was sealed with it still opens"
        ))),
    }
}

/// What an entry of a list is used for, as far as its standing decides.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Operation {
    /// Making a key pair.
    KeyPair,
    /// Sealing an envelope.
    Seal,
    /// Opening an envelope, also as the first half of an upgrade.
    Open,
}

/// Whether an entry with `standing` may be used for `operation`: a read-only
/// entry is refused for a key pair and for a seal, and never for an open.
fn check_use(standing: Standing, name: &str, operation: Operation) -> Result<(), Error> {
    match operation {
        Operation::KeyPair | Operation::Seal => check_written(standing, name),
        Operation::Open => Ok(()),
    }
}

/// The entry of `entries` whose standing is `Default`.
fn default_entry<T: Copy>(
    entries: &[T],
    standing: fn(T) -> Standing,
    list: &str,
) -> Result<T, Error> {
    entries
        .iter()
        .copied()
        .find(|e| standing(*e) == Standing::Default)
        .ok_or_else(|| Error::Hardening(format!("the {list} list has no default entry")))
}

/// The KEMs an envelope can name, one entry per IANA HPKE codepoint (the value
/// is stored as `kem_id` in the header). The length of a public key says which
/// KEM it is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Kem {
    /// X-Wing (MLKEM768-X25519), post-quantum hybrid — `kem_id` 0x647A. The
    /// default: [`hpke_kem_keypair`] makes its key pairs, and a 1216-byte
    /// public key is sealed to with it.
    XWing,
    /// DHKEM(X25519, HKDF-SHA256) — `kem_id` 0x0020. Offered by name: a 32-byte
    /// X25519 public key, as [`crate::exchange::x25519_keypair`] makes, is
    /// sealed to with it.
    X25519,
}

impl Kem {
    /// Every entry of the list.
    const ALL: [Kem; 2] = [Kem::XWing, Kem::X25519];

    fn id(self) -> u16 {
        match self {
            Kem::XWing => HPKE_KEM_XWING_ID,
            Kem::X25519 => HPKE_KEM_X25519_ID,
        }
    }
    fn from_id(id: u16) -> Option<Kem> {
        Kem::ALL.into_iter().find(|kem| kem.id() == id)
    }
    /// The name the messages use.
    fn name(self) -> &'static str {
        match self {
            Kem::XWing => "X-Wing",
            Kem::X25519 => "X25519",
        }
    }
    /// Length of `enc`.
    fn enc_len(self) -> usize {
        match self {
            Kem::XWing => HPKE_XWING_ENC_LEN,
            Kem::X25519 => HPKE_X25519_ENC_LEN,
        }
    }
    /// Length of a public key.
    fn public_len(self) -> usize {
        match self {
            Kem::XWing => HPKE_XWING_PUBLIC_LEN,
            Kem::X25519 => X25519_KEY_LEN,
        }
    }
    /// Length of a private key.
    fn secret_len(self) -> usize {
        match self {
            Kem::XWing => HPKE_XWING_SECRET_LEN,
            Kem::X25519 => X25519_KEY_LEN,
        }
    }
    fn standing(self) -> Standing {
        match self {
            Kem::XWing => Standing::Default,
            Kem::X25519 => Standing::ByName,
        }
    }
    /// Refuses a recipient public key that does not have this KEM's length.
    fn check_public_key(self, public: &[u8]) -> Result<(), Error> {
        if public.len() != self.public_len() {
            return Err(self.public_len_error(public.len()));
        }
        Ok(())
    }
    /// The `Format` error of a seal for a recipient public key of `len` bytes
    /// that does not have this KEM's length.
    fn public_len_error(self, len: usize) -> Error {
        Error::Format(format!(
            "a recipient public key for {} must be {} bytes, got {len}",
            self.name(),
            self.public_len()
        ))
    }
    /// The KEM a recipient public key is for, told by its length.
    fn for_public_key(public: &[u8]) -> Result<Kem, Error> {
        Kem::ALL
            .into_iter()
            .find(|kem| kem.public_len() == public.len())
            .ok_or_else(|| {
                let lengths: Vec<String> = Kem::ALL
                    .iter()
                    .map(|kem| format!("{} ({})", kem.public_len(), kem.name()))
                    .collect();
                Error::Format(format!(
                    "a recipient public key must be {} bytes, got {}",
                    lengths.join(" or "),
                    public.len()
                ))
            })
    }
}

/// The KDFs an envelope can name (the value is stored as `kdf_id` in the
/// header).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kdf {
    /// HKDF-SHA256 — `kdf_id` 0x0001, the default.
    HkdfSha256,
}

impl Kdf {
    /// Every entry of the list.
    const ALL: [Kdf; 1] = [Kdf::HkdfSha256];

    fn id(self) -> u16 {
        match self {
            Kdf::HkdfSha256 => HPKE_KDF_ID,
        }
    }
    fn from_id(id: u16) -> Option<Kdf> {
        Kdf::ALL.into_iter().find(|kdf| kdf.id() == id)
    }
    /// The name the messages use.
    fn name(self) -> &'static str {
        match self {
            Kdf::HkdfSha256 => "HKDF-SHA256",
        }
    }
    fn standing(self) -> Standing {
        match self {
            Kdf::HkdfSha256 => Standing::Default,
        }
    }
}

/// The AEADs an envelope can name, one entry per IANA HPKE codepoint (the value
/// is stored as `aead_id` in the header).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Aead {
    /// AES-256-GCM — `aead_id` 0x0002. The default: every envelope is sealed
    /// with it.
    Aes256Gcm,
}

impl Aead {
    /// Every entry of the list.
    const ALL: [Aead; 1] = [Aead::Aes256Gcm];

    fn id(self) -> u16 {
        match self {
            Aead::Aes256Gcm => HPKE_AEAD_AES256GCM_ID,
        }
    }
    fn from_id(id: u16) -> Option<Aead> {
        Aead::ALL.into_iter().find(|aead| aead.id() == id)
    }
    /// The name the messages use.
    fn name(self) -> &'static str {
        match self {
            Aead::Aes256Gcm => "AES-256-GCM",
        }
    }
    /// Length of the key (`Nk`).
    fn key_len(self) -> usize {
        match self {
            Aead::Aes256Gcm => 32,
        }
    }
    /// Length of the nonce (`Nn`).
    fn nonce_len(self) -> usize {
        match self {
            Aead::Aes256Gcm => 12,
        }
    }
    /// Length of the tag (`Nt`).
    fn tag_len(self) -> usize {
        match self {
            Aead::Aes256Gcm => HPKE_TAG_LEN,
        }
    }
    fn standing(self) -> Standing {
        match self {
            Aead::Aes256Gcm => Standing::Default,
        }
    }
}

/// The three algorithms of one envelope, as its header names them.
#[derive(Clone, Copy, Debug)]
struct Suite {
    kem: Kem,
    kdf: Kdf,
    aead: Aead,
}

impl Suite {
    /// The header of an envelope with this suite.
    fn header(self) -> [u8; HPKE_HEADER_LEN] {
        let mut h = [0u8; HPKE_HEADER_LEN];
        h[0..4].copy_from_slice(MAGIC);
        h[4] = FORMAT_VER;
        h[5..7].copy_from_slice(&self.kem.id().to_be_bytes());
        h[7..9].copy_from_slice(&self.kdf.id().to_be_bytes());
        h[9..11].copy_from_slice(&self.aead.id().to_be_bytes());
        h
    }
    /// The HPKE `suite_id` of the key schedule: `"HPKE" || kem_id || kdf_id ||
    /// aead_id` (RFC 9180 §5.1).
    fn suite_id(self) -> [u8; 10] {
        let mut s = [0u8; 10];
        s[0..4].copy_from_slice(b"HPKE");
        s[4..6].copy_from_slice(&self.kem.id().to_be_bytes());
        s[6..8].copy_from_slice(&self.kdf.id().to_be_bytes());
        s[8..10].copy_from_slice(&self.aead.id().to_be_bytes());
        s
    }
    /// Whether each of the three entries may be used for `operation`.
    fn check_use(self, operation: Operation) -> Result<(), Error> {
        check_use(self.kem.standing(), self.kem.name(), operation)?;
        check_use(self.kdf.standing(), self.kdf.name(), operation)?;
        check_use(self.aead.standing(), self.aead.name(), operation)
    }
}

/// The associated data given to the AEAD: the header, then the caller's `aad`.
/// The header has a fixed length, so the concatenation is unambiguous.
fn associated_data(header: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(header.len() + aad.len());
    ad.extend_from_slice(header);
    ad.extend_from_slice(aad);
    ad
}

/// New key pair for the default KEM, X-Wing (MLKEM768-X25519). Returns the
/// private key (32 bytes, as a [`SecretBuf`]) and the public key (1216 bytes).
/// An envelope sealed to the public key with [`hpke_seal`] names
/// [`Kem::XWing`]. It is [`hpke_kem_keypair_with`] with the default KEM.
pub fn hpke_kem_keypair() -> Result<(SecretBuf, Vec<u8>), Error> {
    hpke_kem_keypair_with(default_entry(&Kem::ALL, Kem::standing, "KEM")?)
}

/// New key pair for the named KEM. Returns the private key, as a
/// [`SecretBuf`], and the public key, with the sizes of `kem`: 32 and 1216
/// bytes for [`Kem::XWing`], 32 and 32 bytes for [`Kem::X25519`].
///
/// A KEM that is read only is refused with `Format`. A failure of the random
/// source is `RandomSource` (0.10.0), and a key pair without the sizes of
/// `kem` is `Hardening`.
pub fn hpke_kem_keypair_with(kem: Kem) -> Result<(SecretBuf, Vec<u8>), Error> {
    check_use(kem.standing(), kem.name(), Operation::KeyPair)?;
    let res = new_keypair(kem);
    // The frames below held the seed and the expanded key.
    crate::secret::scrub_stack::<HPKE_SCRUB_BYTES>();
    let (secret, public) = res?;
    if secret.len() != kem.secret_len() || public.len() != kem.public_len() {
        return Err(Error::Hardening(format!(
            "a new {} key pair has a {}-byte private key and a {}-byte public key, not {} and {}",
            kem.name(),
            secret.len(),
            public.len(),
            kem.secret_len(),
            kem.public_len()
        )));
    }
    Ok((secret, public))
}

/// A new key pair for `kem`. Kept out of line, so the caller's `scrub_stack`
/// reaches this frame.
#[inline(never)]
fn new_keypair(kem: Kem) -> Result<(SecretBuf, Vec<u8>), Error> {
    match kem {
        Kem::XWing => {
            // The randomness comes through krypto's own source, so a failure is
            // `RandomSource` — the KEM crates' own system-RNG entry points panic
            // on failure, which this crate never does.
            let mut seed = Zeroizing::new([0u8; HPKE_XWING_SECRET_LEN]);
            fill_random(&mut seed[..])?;
            xwing_keypair_from_seed(&seed)
        }
        Kem::X25519 => {
            let (secret, public) = x25519_keypair_unscrubbed()?;
            Ok((secret, public.to_vec()))
        }
    }
}

/// The X-Wing key pair whose private key is `seed`.
fn xwing_keypair_from_seed(
    seed: &[u8; HPKE_XWING_SECRET_LEN],
) -> Result<(SecretBuf, Vec<u8>), Error> {
    let dk = DecapsulationKeyRejectNonContrib::from(*seed);
    let public = dk.encapsulation_key().to_bytes().to_vec();
    let secret = SecretBuf::from_vec(dk.to_bytes().to_vec())?;
    Ok((secret, public))
}

/// The public key of the private key `recipient_secret` for the named KEM
/// (0.10.0): 1216 bytes for [`Kem::XWing`], 32 bytes for [`Kem::X25519`], the
/// same bytes the key pair function gave when the pair was made, so a caller
/// that keeps the private key need not store the public key.
///
/// The caller names the KEM the key was made for. The private key does not
/// say which KEM it is for: both are 32 bytes, and any 32 bytes are a private
/// key of either. Naming another KEM than the key was made for is therefore
/// not an error; it gives a valid public key that is not the one that was
/// handed out. Every KEM in the list can be named, a read-only one included,
/// since nothing is written.
///
/// A private key that does not have the private-key length of `kem` (32 bytes
/// for both) is `Format`, before anything is computed. A result that does not
/// have the public-key length of `kem` is `Hardening`; no input causes it. The
/// stack below this function is overwritten afterwards, on success and on
/// failure; that is a measure, not a guarantee.
pub fn hpke_kem_public(kem: Kem, recipient_secret: &SecretBuf) -> Result<Vec<u8>, Error> {
    let res = public_key_of(kem, recipient_secret);
    // The frames below held the private key copies and, for X-Wing, the
    // expanded key.
    crate::secret::scrub_stack::<HPKE_SCRUB_BYTES>();
    let public = res?;
    if public.len() != kem.public_len() {
        return Err(Error::Hardening(format!(
            "the {} public key of a private key is {} bytes, not {}",
            kem.name(),
            public.len(),
            kem.public_len()
        )));
    }
    Ok(public)
}

/// The public key of `recipient_secret` for `kem`. A private key of the wrong
/// length for `kem` is `Format`. Kept out of line, so the caller's
/// `scrub_stack` reaches this frame.
#[inline(never)]
fn public_key_of(kem: Kem, recipient_secret: &SecretBuf) -> Result<Vec<u8>, Error> {
    let wrong_length = |len: usize| {
        Error::Format(format!(
            "a private key for {} must be {} bytes, got {len}",
            kem.name(),
            kem.secret_len()
        ))
    };
    if recipient_secret.len() != kem.secret_len() {
        return Err(wrong_length(recipient_secret.len()));
    }
    match kem {
        Kem::XWing => {
            // Copied straight into a buffer that is wiped when dropped.
            let mut seed = Zeroizing::new([0u8; HPKE_XWING_SECRET_LEN]);
            recipient_secret.expose(|b| {
                if b.len() != seed.len() {
                    return Err(wrong_length(b.len()));
                }
                seed.copy_from_slice(b);
                Ok(())
            })?;
            let dk = DecapsulationKeyRejectNonContrib::from(*seed);
            Ok(dk.encapsulation_key().to_bytes().to_vec())
        }
        Kem::X25519 => Ok(x25519_public_unscrubbed(recipient_secret)?.to_vec()),
    }
}

/// Seal `plaintext` to the recipient's public key — HPKE base mode, one-shot
/// (RFC 9180 §5.1.1, `SealBase`). Returns the envelope.
///
/// The KEM is the one the recipient public key is for, told by its length: 1216
/// bytes is X-Wing ([`Kem::XWing`], from [`hpke_kem_keypair`]), 32 bytes is
/// X25519 ([`Kem::X25519`]); anything else is `Format`. The AEAD is AES-256-GCM.
/// `info` binds the envelope to its purpose in the key schedule; empty is
/// refused with `Format`, as in `MasterKey::derive`, so two purposes can never
/// silently share a key. `aad` is the caller's associated data; the AEAD
/// authenticates the envelope's header and then `aad`. Limits: `info` at most
/// [`MAX_DERIVE_INPUT_BYTES`], `aad` at most [`MAX_AAD_BYTES`], plaintext at
/// most [`MAX_DATA_BYTES`] — all `Format`, checked before any crypto runs, in
/// that order and before the public key's length. A non-contributory X25519
/// public key is `Auth`, and so is an X-Wing public key whose X25519 part (its
/// last 32 bytes) is non-contributory: that part would add nothing secret, and
/// an envelope sealed to the X-Wing key of all zeros could be opened by anyone.
pub fn hpke_seal(
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &SecretBuf,
) -> Result<Vec<u8>, Error> {
    seal_envelope(None, None, recipient_public, info, aad, plaintext)
}

/// Seal `plaintext` with the named KEM and AEAD: [`hpke_seal`], with the
/// algorithms the caller names instead of the default ones. Returns the
/// envelope, whose header names `kem` and `aead`.
///
/// `info`, `aad` and the plaintext have the limits of `hpke_seal` and are
/// checked first, in the same order; then a `recipient_public` that does not
/// have the public-key length of `kem` (1216 bytes for X-Wing, 32 for X25519)
/// is `Format`, and so is a `kem` or `aead` that is read only. All of it comes
/// before any crypto runs. A non-contributory X25519 public key, or an X-Wing
/// public key whose X25519 part is non-contributory, is `Auth`.
pub fn hpke_seal_with(
    kem: Kem,
    aead: Aead,
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &SecretBuf,
) -> Result<Vec<u8>, Error> {
    seal_envelope(
        Some(kem),
        Some(aead),
        recipient_public,
        info,
        aad,
        plaintext,
    )
}

/// The seal of [`hpke_seal`], [`hpke_seal_with`] and [`hpke_upgrade`]. A `kem`
/// or `aead` of `None` is chosen by default: the KEM the recipient public key
/// is for, told by its length, and the default AEAD.
fn seal_envelope(
    kem: Option<Kem>,
    aead: Option<Aead>,
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &SecretBuf,
) -> Result<Vec<u8>, Error> {
    check_info(info)?;
    check_aad(aad)?;
    check_data_len("plaintext", plaintext.len())?;
    let kem = match kem {
        Some(kem) => {
            kem.check_public_key(recipient_public)?;
            kem
        }
        None => Kem::for_public_key(recipient_public)?,
    };
    let aead = match aead {
        Some(aead) => aead,
        None => default_entry(&Aead::ALL, Aead::standing, "AEAD")?,
    };
    let suite = Suite {
        kem,
        kdf: default_entry(&Kdf::ALL, Kdf::standing, "KDF")?,
        aead,
    };
    suite.check_use(Operation::Seal)?;

    let header = suite.header();
    let ad = associated_data(&header, aad);
    let res = seal_parts(suite, recipient_public, info, &ad, plaintext);
    // The frames below held the KEM randomness, the shared secret, the
    // schedule secret and the AEAD key copies (SPEC-memory §6: overwritten
    // after sealing, not only on success).
    crate::secret::scrub_stack::<HPKE_SCRUB_BYTES>();
    let (enc, ct) = res?;

    let mut envelope = Vec::with_capacity(HPKE_HEADER_LEN + enc.len() + ct.len());
    envelope.extend_from_slice(&header);
    envelope.extend_from_slice(&enc);
    envelope.extend_from_slice(&ct);
    Ok(envelope)
}

/// Open an envelope made by [`hpke_seal`] with the recipient's private key.
/// The algorithms are taken from the envelope's header, so an envelope sealed
/// with an older KEM opens as it is. Returns the plaintext.
///
/// The checks, in this order: an envelope over [`MAX_HPKE_ENVELOPE_BYTES`] is
/// `Format`; shorter than 4 bytes or not starting with `FAFH`, `Format`; cut
/// short of the 11-byte header, `Auth`; a version other than 1, `Auth`; a
/// `kem_id`, `kdf_id` or `aead_id` not in its list, `Auth`; longer than
/// [`MAX_DATA_BYTES`] with the header, the `enc` of the named KEM and the tag,
/// `Auth` (0.10.0); `info` empty or over [`MAX_DERIVE_INPUT_BYTES`], or `aad`
/// over [`MAX_AAD_BYTES`], `Format`; cut short of the `enc` of the named KEM,
/// `Auth`; a body after `enc` shorter than the tag, `Auth`. Then a private key
/// of the wrong length for the named KEM is `Format`, and a wrong key, a
/// non-contributory `enc`, a changed header, `enc` or body, or an `info` or
/// `aad` other than at sealing is `Auth`. Past the magic, every fault of an
/// envelope within [`MAX_HPKE_ENVELOPE_BYTES`] is `Auth`, as for a blob.
pub fn hpke_open(
    recipient_secret: &SecretBuf,
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> Result<SecretBuf, Error> {
    open_envelope(None, recipient_secret, info, aad, envelope)
}

/// Open an envelope only if its header names `kem` and `aead`: [`hpke_open`],
/// with one more check right after the ids in the header have been found in
/// their lists, where a `kem_id` or `aead_id` krypto knows but other than the
/// named one is `Format`; an id that is not in its list is `Auth` before that,
/// as in `hpke_open`. A read-only algorithm can be named, since reading is
/// never refused. Every other check and error is that of `hpke_open`, in its
/// order.
pub fn hpke_open_with(
    kem: Kem,
    aead: Aead,
    recipient_secret: &SecretBuf,
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> Result<SecretBuf, Error> {
    open_envelope(Some((kem, aead)), recipient_secret, info, aad, envelope)
}

/// Upgrade an envelope to the default KEM and AEAD, X-Wing and AES-256-GCM:
/// open it with `old_recipient_secret`, the algorithms taken from its header
/// as in [`hpke_open`], and seal the content again to `new_recipient_public`,
/// in one call. Returns the new envelope. The content stays in a
/// [`SecretBuf`] in between, and `info` and `aad` are the same for both
/// halves. An envelope that already names X-Wing and AES-256-GCM is sealed
/// again all the same.
///
/// The checks of `hpke_open` on the envelope, `info` and `aad` that come
/// before any crypto run first, in its order. Then, before the envelope is
/// opened, `new_recipient_public` is checked completely, and each refusal of
/// it is `Format`, with a message about the new recipient public key: a key
/// that is not an X-Wing public key (1216 bytes), a key the ML-KEM check of an
/// encapsulation key refuses, and a key whose X25519 part, its last 32 bytes,
/// is non-contributory. The errors of the opening are then those of
/// `hpke_open`, so `Auth` from an upgrade is always about the old envelope,
/// the old private key, `info` or `aad`.
pub fn hpke_upgrade(
    old_recipient_secret: &SecretBuf,
    new_recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, Error> {
    let parts = read_envelope(None, info, aad, envelope)?;
    let new_kem = default_entry(&Kem::ALL, Kem::standing, "KEM")?;
    let checked = check_recipient_public(new_kem, new_recipient_public);
    // The frames below held the throwaway X25519 key of the check and the
    // values made from it.
    crate::secret::scrub_stack::<HPKE_SCRUB_BYTES>();
    checked.map_err(|fault| fault.upgrade_error(new_kem, new_recipient_public))?;
    let content = open_parts_of(&parts, old_recipient_secret, info, aad)?;
    seal_envelope(
        Some(new_kem),
        None,
        new_recipient_public,
        info,
        aad,
        &content,
    )
}

/// The open of [`hpke_open`] and [`hpke_open_with`]; `named` is the KEM and
/// AEAD the caller names, if it names them.
fn open_envelope(
    named: Option<(Kem, Aead)>,
    recipient_secret: &SecretBuf,
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> Result<SecretBuf, Error> {
    let parts = read_envelope(named, info, aad, envelope)?;
    open_parts_of(&parts, recipient_secret, info, aad)
}

/// An envelope that has passed the checks of an open that come before any
/// crypto: its suite, its header, `enc`, and the body after `enc`.
struct EnvelopeParts<'a> {
    suite: Suite,
    header: &'a [u8],
    enc: &'a [u8],
    body: &'a [u8],
}

/// The checks of an open that come before any crypto, in the order
/// [`hpke_open`] documents. With `named`, an envelope whose `kem_id` or
/// `aead_id` is not the named one is `Format`, checked right after the ids
/// have been found in their lists and before the limit for the named KEM.
fn read_envelope<'a>(
    named: Option<(Kem, Aead)>,
    info: &[u8],
    aad: &[u8],
    envelope: &'a [u8],
) -> Result<EnvelopeParts<'a>, Error> {
    if envelope.len() > MAX_HPKE_ENVELOPE_BYTES {
        return Err(Error::Format(format!(
            "envelope is {} bytes — max {MAX_HPKE_ENVELOPE_BYTES}",
            envelope.len()
        )));
    }
    if envelope.len() < MAGIC.len() || &envelope[..MAGIC.len()] != MAGIC {
        return Err(Error::Format(
            "not a krypto HPKE envelope: wrong magic (not FAFH)".into(),
        ));
    }
    // Past the magic, a header cut short, an unknown version or id, an
    // envelope over the limit for its KEM (0.10.0), and an `enc` cut short are
    // changes to an envelope: `Auth`, as for a blob, so whoever made them does
    // not choose the answer.
    if envelope.len() < HPKE_HEADER_LEN {
        return Err(Error::Auth);
    }
    let (header, rest) = envelope.split_at(HPKE_HEADER_LEN);
    if header[4] != FORMAT_VER {
        return Err(Error::Auth);
    }
    let kem_id = u16::from_be_bytes([header[5], header[6]]);
    let kdf_id = u16::from_be_bytes([header[7], header[8]]);
    let aead_id = u16::from_be_bytes([header[9], header[10]]);
    let suite = Suite {
        kem: Kem::from_id(kem_id).ok_or(Error::Auth)?,
        kdf: Kdf::from_id(kdf_id).ok_or(Error::Auth)?,
        aead: Aead::from_id(aead_id).ok_or(Error::Auth)?,
    };
    if let Some((kem, aead)) = named {
        if suite.kem != kem {
            return Err(Error::Format(format!(
                "the envelope names kem_id={kem_id:#06x} ({}), not the kem_id={:#06x} ({}) \
                 the caller named",
                suite.kem.name(),
                kem.id(),
                kem.name()
            )));
        }
        if suite.aead != aead {
            return Err(Error::Format(format!(
                "the envelope names aead_id={aead_id:#06x} ({}), not the aead_id={:#06x} ({}) \
                 the caller named",
                suite.aead.name(),
                aead.id(),
                aead.name()
            )));
        }
    }
    // The limit for the named KEM: an envelope longer than the largest
    // plaintext allows is refused before anything is decrypted. No envelope
    // krypto seals is over it, so one within `MAX_HPKE_ENVELOPE_BYTES` that is
    // over it has been changed, its `kem_id` or its length: `Auth` (0.10.0).
    let kem_limit = MAX_DATA_BYTES + HPKE_HEADER_LEN + suite.kem.enc_len() + suite.aead.tag_len();
    if envelope.len() > kem_limit {
        return Err(Error::Auth);
    }
    suite.check_use(Operation::Open)?;
    check_info(info)?;
    check_aad(aad)?;
    let enc_len = suite.kem.enc_len();
    if rest.len() < enc_len {
        return Err(Error::Auth);
    }
    let (enc, body) = rest.split_at(enc_len);
    // A body cut short of the tag is a changed envelope: `Auth`, as for blobs.
    if body.len() < suite.aead.tag_len() {
        return Err(Error::Auth);
    }
    Ok(EnvelopeParts {
        suite,
        header,
        enc,
        body,
    })
}

/// The crypto of an open, on an envelope [`read_envelope`] has checked.
/// Returns the plaintext.
fn open_parts_of(
    parts: &EnvelopeParts<'_>,
    recipient_secret: &SecretBuf,
    info: &[u8],
    aad: &[u8],
) -> Result<SecretBuf, Error> {
    let ad = associated_data(parts.header, aad);
    let res = open_parts(
        parts.suite,
        recipient_secret,
        info,
        &ad,
        parts.enc,
        parts.body,
    );
    // The frames below held the private key copies, the shared secret, the
    // schedule secret, the AEAD key and plaintext copies.
    crate::secret::scrub_stack::<HPKE_SCRUB_BYTES>();
    let pt = res?;
    SecretBuf::from_vec(pt)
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

/// The KEM step, the key schedule and the AEAD of a seal. `ad` is the whole
/// associated data. Returns `enc` and `ciphertext || tag`. Kept out of line, so
/// the caller's `scrub_stack` reaches this frame.
#[inline(never)]
fn seal_parts(
    suite: Suite,
    recipient_public: &[u8],
    info: &[u8],
    ad: &[u8],
    plaintext: &SecretBuf,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (enc, shared) = encapsulate(suite.kem, recipient_public)?;
    let (key, base_nonce) = key_schedule(&shared, suite, info)?;
    let ct = plaintext.expose(|pt| aead_seal(suite.aead, &key, &base_nonce, pt, ad))?;
    Ok((enc, ct))
}

/// The KEM step, the key schedule and the AEAD of an open, the counterpart of
/// `seal_parts`. Returns the plaintext. Kept out of line, as `seal_parts`.
#[inline(never)]
fn open_parts(
    suite: Suite,
    recipient_secret: &SecretBuf,
    info: &[u8],
    ad: &[u8],
    enc: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    let shared = decapsulate(suite.kem, recipient_secret, enc)?;
    let (key, base_nonce) = key_schedule(&shared, suite, info)?;
    aead_open(suite.aead, &key, &base_nonce, body, ad)
}

/// The KEM's `Encap` to `recipient_public`: returns `enc` and the shared
/// secret, in locked memory. An X-Wing public key the ML-KEM check refuses is
/// `Format`; a non-contributory X25519 public key, or a non-contributory
/// X25519 part of an X-Wing public key, is `Auth`. Kept out of line, so the
/// caller's `scrub_stack` reaches this frame.
#[inline(never)]
fn encapsulate(kem: Kem, recipient_public: &[u8]) -> Result<(Vec<u8>, SecretBuf), Error> {
    match kem {
        Kem::XWing => {
            check_recipient_public(kem, recipient_public)
                .map_err(|fault| fault.seal_error(kem, recipient_public))?;
            // The key has passed the ML-KEM check above; it is parsed again
            // here to encapsulate to it.
            let ek = EncapsulationKey::new_from_slice(recipient_public)
                .map_err(|_| PublicKeyFault::MlKem.seal_error(kem, recipient_public))?;
            // Deterministic entry point with randomness drawn through krypto's
            // own source: the system-RNG `encapsulate()` panics on RNG failure;
            // here a failure is `RandomSource` like everywhere else in the crate.
            // The randomness stays in a buffer that is wiped when dropped; X-Wing
            // borrows it there.
            let mut rand = Zeroizing::new([0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE]);
            fill_random(&mut rand[..])?;
            let (ct, ss) = ek.encapsulate_deterministic(<&Array<u8, U64>>::from(&*rand));
            // X-Wing's value does not wipe itself; held here, it is wiped when
            // it goes out of scope, after it is copied straight into locked
            // memory.
            let ss = Zeroizing::new(ss);
            let shared = SecretBuf::fill_with(ss.len(), |out| {
                out.copy_from_slice(&ss);
                Ok(())
            })?;
            Ok((ct.to_vec(), shared))
        }
        Kem::X25519 => {
            let (eph_secret, enc) = x25519_keypair_unscrubbed()?;
            let dh = x25519_shared_unscrubbed(&eph_secret, recipient_public)?;
            let shared = dhkem_shared_secret(&dh, &enc, recipient_public)?;
            Ok((enc.to_vec(), shared))
        }
    }
}

/// What [`check_recipient_public`] finds wrong with a recipient public key.
/// The seal and the upgrade each turn it into their own answer.
#[derive(Debug)]
enum PublicKeyFault {
    /// The key does not have the public-key length of the KEM.
    Length,
    /// The ML-KEM check of an encapsulation key refuses the ML-KEM part of an
    /// X-Wing key.
    MlKem,
    /// The key's X25519 part (the whole key for X25519, the last 32 bytes for
    /// X-Wing) is non-contributory.
    NonContributory,
    /// The check could not be made; the error is that of the step that failed.
    Unchecked(Error),
}

impl PublicKeyFault {
    /// The answer of [`hpke_seal`] and [`hpke_seal_with`]: `Format` for a key
    /// of the wrong length or one the ML-KEM check refuses, `Auth` for a
    /// non-contributory X25519 part.
    fn seal_error(self, kem: Kem, public: &[u8]) -> Error {
        match self {
            PublicKeyFault::Length => kem.public_len_error(public.len()),
            PublicKeyFault::MlKem => Error::Format("malformed X-Wing public key".into()),
            PublicKeyFault::NonContributory => Error::Auth,
            PublicKeyFault::Unchecked(e) => e,
        }
    }

    /// The answer of [`hpke_upgrade`] about its new key: `Format` for every
    /// refusal, so that `Auth` from an upgrade is always about what it opens.
    fn upgrade_error(self, kem: Kem, public: &[u8]) -> Error {
        match self {
            PublicKeyFault::Length => Error::Format(format!(
                "the upgrade seals to a key of the newest kind, {}: the new recipient public key \
                 must be {} bytes, got {}",
                kem.name(),
                kem.public_len(),
                public.len()
            )),
            PublicKeyFault::MlKem => Error::Format(format!(
                "the new recipient public key is a malformed {} public key: the ML-KEM check of \
                 an encapsulation key refuses its ML-KEM part",
                kem.name()
            )),
            PublicKeyFault::NonContributory => Error::Format(
                "the X25519 part of the new recipient public key, its last 32 bytes, is \
                 non-contributory"
                    .into(),
            ),
            PublicKeyFault::Unchecked(e) => e,
        }
    }
}

/// Checks `public` completely as a recipient public key for `kem`: its
/// length, for X-Wing the ML-KEM check of an encapsulation key on its ML-KEM
/// part, and that its X25519 part (the whole key for X25519, the last 32 bytes
/// for X-Wing) is contributory. The X25519 part is checked by a key agreement
/// with a throwaway key, whose result is dropped. Kept out of line, so the
/// caller's `scrub_stack` reaches this frame.
#[inline(never)]
fn check_recipient_public(kem: Kem, public: &[u8]) -> Result<(), PublicKeyFault> {
    if public.len() != kem.public_len() {
        return Err(PublicKeyFault::Length);
    }
    let x25519_part = match kem {
        Kem::XWing => {
            EncapsulationKey::new_from_slice(public).map_err(|_| PublicKeyFault::MlKem)?;
            &public[HPKE_XWING_PUBLIC_LEN - X25519_KEY_LEN..]
        }
        Kem::X25519 => public,
    };
    let (throwaway, _) = x25519_keypair_unscrubbed().map_err(PublicKeyFault::Unchecked)?;
    match x25519_shared_unscrubbed(&throwaway, x25519_part) {
        Ok(_) => Ok(()),
        Err(Error::Auth) => Err(PublicKeyFault::NonContributory),
        Err(e) => Err(PublicKeyFault::Unchecked(e)),
    }
}

/// The KEM's `Decap` of `enc` with the recipient's private key: returns the
/// shared secret, in locked memory. A private key of the wrong length for
/// `kem` is `Format`; a non-contributory X25519 result is `Auth`. Kept out of
/// line, so the caller's `scrub_stack` reaches this frame.
#[inline(never)]
fn decapsulate(kem: Kem, recipient_secret: &SecretBuf, enc: &[u8]) -> Result<SecretBuf, Error> {
    let wrong_length = |len: usize| {
        Error::Format(format!(
            "a private key for {} must be {} bytes, got {len}",
            kem.name(),
            kem.secret_len()
        ))
    };
    if recipient_secret.len() != kem.secret_len() {
        return Err(wrong_length(recipient_secret.len()));
    }
    match kem {
        Kem::XWing => {
            // Copied straight into a buffer that is wiped when dropped.
            let mut sk = Zeroizing::new([0u8; HPKE_XWING_SECRET_LEN]);
            recipient_secret.expose(|b| {
                if b.len() != sk.len() {
                    return Err(wrong_length(b.len()));
                }
                sk.copy_from_slice(b);
                Ok(())
            })?;
            let dk = DecapsulationKeyRejectNonContrib::from(*sk);
            let ct = x_wing::Ciphertext::try_from(enc).map_err(|_| {
                Error::Format(format!(
                    "an X-Wing `enc` must be {HPKE_XWING_ENC_LEN} bytes, got {}",
                    enc.len()
                ))
            })?;
            // Rejects a non-contributory X25519 component with `Auth`. X-Wing's
            // value does not wipe itself; held here, it is wiped when it goes
            // out of scope, after it is copied straight into locked memory.
            let ss = Zeroizing::new(dk.try_decapsulate(&ct).map_err(|_| Error::Auth)?);
            SecretBuf::fill_with(ss.len(), |out| {
                out.copy_from_slice(&ss);
                Ok(())
            })
        }
        Kem::X25519 => {
            let pk_r = x25519_public_unscrubbed(recipient_secret)?;
            let dh = x25519_shared_unscrubbed(recipient_secret, enc)?;
            dhkem_shared_secret(&dh, enc, &pk_r)
        }
    }
}

/// The KEM-level `suite_id` for DHKEM: `"KEM" || kem_id`.
fn kem_suite_id(kem: Kem) -> [u8; 5] {
    let mut s = [0u8; 5];
    s[0..3].copy_from_slice(b"KEM");
    s[3..5].copy_from_slice(&kem.id().to_be_bytes());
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
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(salt), &buf);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(prk.as_ref());
    prk.zeroize();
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
/// "shared_secret", kem_context, Nsecret)`. Only for the DHKEM; a plain KEM
/// like X-Wing returns its shared secret directly from `Encap`.
/// Kept out of line, so the caller's `scrub_stack` reaches this frame.
#[inline(never)]
fn dhkem_shared_secret(dh: &SecretBuf, enc: &[u8], pk_r: &[u8]) -> Result<SecretBuf, Error> {
    let suite_id = kem_suite_id(Kem::X25519);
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

/// The RFC 9180 §5.2 key schedule for a suite krypto offers. Returns `(key,
/// base_nonce)`, sized for the suite's AEAD.
fn key_schedule(
    shared_secret: &SecretBuf,
    suite: Suite,
    info: &[u8],
) -> Result<(SecretBuf, Zeroizing<Vec<u8>>), Error> {
    match suite.kdf {
        Kdf::HkdfSha256 => key_schedule_for_suite_id(
            shared_secret,
            &suite.suite_id(),
            info,
            suite.aead.key_len(),
            suite.aead.nonce_len(),
        ),
    }
}

/// RFC 9180 §5.2 key schedule with HKDF-SHA256, base mode (mode 0x00, empty
/// psk and psk_id), for the 10-byte `suite_id` given. Returns the key of
/// `key_len` bytes and the `base_nonce` of `nonce_len` bytes. It takes the
/// suite as bytes so that a published vector for an AEAD krypto does not offer
/// can be checked at this step. Kept out of line, so the caller's
/// `scrub_stack` reaches this frame.
#[inline(never)]
fn key_schedule_for_suite_id(
    shared_secret: &SecretBuf,
    suite_id: &[u8; 10],
    info: &[u8],
    key_len: usize,
    nonce_len: usize,
) -> Result<(SecretBuf, Zeroizing<Vec<u8>>), Error> {
    let psk_id_hash = labeled_extract(suite_id, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(suite_id, b"", b"info_hash", info);
    let mut ks_context = Vec::with_capacity(1 + 32 + 32);
    ks_context.push(0x00); // mode_base
    ks_context.extend_from_slice(&psk_id_hash[..]);
    ks_context.extend_from_slice(&info_hash[..]);
    let secret = shared_secret.expose(|s| labeled_extract(suite_id, s, b"secret", b""));
    // The traffic key goes straight into locked memory (SPEC-hpke §3).
    let key = SecretBuf::fill_with(key_len, |out| {
        labeled_expand(suite_id, &secret, b"key", &ks_context, out)
    })?;
    // The base nonce is derived from the shared secret, so it is wiped when
    // dropped, as `secret` is.
    let mut base_nonce = Zeroizing::new(vec![0u8; nonce_len]);
    labeled_expand(
        suite_id,
        &secret,
        b"base_nonce",
        &ks_context,
        &mut base_nonce,
    )?;
    Ok((key, base_nonce))
}

/// How much of the stack is overwritten after the crypto of each operation
/// of this module that uses a key: a key pair, the public key of a private
/// key, a seal and an open, the halves of an upgrade included, and the check
/// of an upgrade's new public key, which agrees on a secret with a throwaway
/// X25519 key (SPEC-memory §6). The KEMs, HKDF and the AEAD leave copies of
/// the keys and secrets they work on in the stack frames they used.
/// Measured below the caller of the public functions, without the overwrite,
/// the X-Wing paths used about 30.2 KiB (a key pair), 30.0 KiB (the public key
/// of a private key), 30.6 KiB (a seal), 34.3 KiB (an open, that succeeds or
/// fails) and 34.4 KiB (an upgrade) in an optimised build, and about 86.1,
/// 84.8, 87.2, 92.1 and 92.6 KiB in a debug build; the X25519 paths used at
/// most about 10.4 KiB and 31.1 KiB. The size adds some to spare. The
/// HKDF/HMAC state of the dependencies and the AEAD key copies live in the
/// helpers' frames, so the helpers are `#[inline(never)]` and the overwrite
/// reaches them. The helpers call the X25519 functions of
/// [`crate::exchange`] that leave out their own overwrite, so this one covers
/// their work too (0.10.0). It is a measure, not a guarantee.
#[cfg(not(debug_assertions))]
const HPKE_SCRUB_BYTES: usize = 56 * 1024;
#[cfg(debug_assertions)]
const HPKE_SCRUB_BYTES: usize = 152 * 1024;

/// Kept out of line, so the caller's `scrub_stack` reaches the cipher's key
/// copies, as `primitive_seal`/`primitive_open` are (aead.rs).
#[inline(never)]
fn aead_seal(
    aead: Aead,
    key: &SecretBuf,
    nonce: &[u8],
    pt: &[u8],
    ad: &[u8],
) -> Result<Vec<u8>, Error> {
    key.expose(|key| match aead {
        Aead::Aes256Gcm => {
            let k = <&aes_gcm::Key<Aes256Gcm>>::try_from(key)
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 32 B key".into()))?;
            let n = <&Nonce<Aes256Gcm>>::try_from(nonce)
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 12 B nonce".into()))?;
            Aes256Gcm::new(k)
                .encrypt(n, Payload { msg: pt, aad: ad })
                .map_err(|_| Error::Hardening("AEAD encryption failed".into()))
        }
    })
}

/// Kept out of line, as `aead_seal`.
#[inline(never)]
fn aead_open(
    aead: Aead,
    key: &SecretBuf,
    nonce: &[u8],
    body: &[u8],
    ad: &[u8],
) -> Result<Vec<u8>, Error> {
    key.expose(|key| match aead {
        Aead::Aes256Gcm => {
            let k = <&aes_gcm::Key<Aes256Gcm>>::try_from(key)
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 32 B key".into()))?;
            let n = <&Nonce<Aes256Gcm>>::try_from(nonce)
                .map_err(|_| Error::Hardening("AES-256-GCM requires a 12 B nonce".into()))?;
            Aes256Gcm::new(k)
                .decrypt(n, Payload { msg: body, aad: ad })
                .map_err(|_| Error::Auth)
        }
    })
}

#[cfg(test)]
mod lists {
    use super::*;

    /// Each list has exactly one default entry, gives every entry back from its
    /// id, and gives nothing for an id that is not in it.
    #[test]
    fn each_list_has_one_default_and_reads_its_ids() {
        let defaults = |standings: &[Standing]| {
            standings
                .iter()
                .filter(|s| **s == Standing::Default)
                .count()
        };
        assert_eq!(defaults(&Kem::ALL.map(Kem::standing)), 1, "KEM");
        assert_eq!(defaults(&Kdf::ALL.map(Kdf::standing)), 1, "KDF");
        assert_eq!(defaults(&Aead::ALL.map(Aead::standing)), 1, "AEAD");

        for kem in Kem::ALL {
            assert_eq!(Kem::from_id(kem.id()), Some(kem));
        }
        for kdf in Kdf::ALL {
            assert_eq!(Kdf::from_id(kdf.id()), Some(kdf));
        }
        for aead in Aead::ALL {
            assert_eq!(Aead::from_id(aead.id()), Some(aead));
        }

        // DHKEM(P-256), HKDF-SHA384 and AES-128-GCM: registered, not offered.
        assert_eq!(Kem::from_id(0x0010), None);
        assert_eq!(Kdf::from_id(0x0002), None);
        assert_eq!(Aead::from_id(0x0001), None);
    }

    /// A read-only entry is refused for a key pair and for a seal, and not for
    /// an open. No entry is read only, so the decision is tested here.
    #[test]
    fn a_read_only_entry_is_refused_for_writing_only() {
        for operation in [Operation::KeyPair, Operation::Seal] {
            assert!(
                matches!(
                    check_use(Standing::ReadOnly, "Retired", operation),
                    Err(Error::Format(_))
                ),
                "{operation:?}"
            );
        }
        assert!(check_use(Standing::ReadOnly, "Retired", Operation::Open).is_ok());
    }

    /// The variants given, as an array, after a `match` that names each of
    /// them and has no catch-all arm: a variant of the enum that is not given
    /// does not compile.
    macro_rules! every_variant {
        ($list:ident: $($variant:ident),+) => {{
            let variants = [$($list::$variant),+];
            for v in variants {
                match v {
                    $($list::$variant => {})+
                }
            }
            variants
        }};
    }

    /// `all` holds each of `variants` once, and nothing else.
    fn holds_exactly<T: PartialEq + std::fmt::Debug>(all: &[T], variants: &[T]) {
        assert_eq!(all.len(), variants.len(), "{all:?} against {variants:?}");
        for v in variants {
            assert_eq!(all.iter().filter(|a| *a == v).count(), 1, "{v:?}");
        }
    }

    /// `Kem::ALL` holds every variant of `Kem`.
    #[test]
    fn kem_all_holds_every_variant() {
        holds_exactly(&Kem::ALL, &every_variant!(Kem: XWing, X25519));
    }

    /// `Kdf::ALL` holds every variant of `Kdf`.
    #[test]
    fn kdf_all_holds_every_variant() {
        holds_exactly(&Kdf::ALL, &every_variant!(Kdf: HkdfSha256));
    }

    /// `Aead::ALL` holds every variant of `Aead`.
    #[test]
    fn aead_all_holds_every_variant() {
        holds_exactly(&Aead::ALL, &every_variant!(Aead: Aes256Gcm));
    }
}

#[cfg(test)]
mod envelope {
    use super::*;
    use crate::exchange::x25519_keypair;

    /// The whole header is in the associated data: an envelope whose AEAD was
    /// given the caller's `aad` alone does not open, while the same parts
    /// sealed with the header in front of `aad` do.
    #[test]
    fn the_header_is_in_the_associated_data() {
        let (secret, public) = x25519_keypair().unwrap();
        let suite = Suite {
            kem: Kem::X25519,
            kdf: Kdf::HkdfSha256,
            aead: Aead::Aes256Gcm,
        };
        let header = suite.header();
        let pt = SecretBuf::from_vec(b"message".to_vec()).unwrap();

        let (enc, ct) = seal_parts(suite, &public, b"ctx", b"aad", &pt).unwrap();
        let without_header = [&header[..], &enc, &ct].concat();
        assert!(matches!(
            hpke_open(&secret, b"ctx", b"aad", &without_header),
            Err(Error::Auth)
        ));

        let ad = associated_data(&header, b"aad");
        let (enc, ct) = seal_parts(suite, &public, b"ctx", &ad, &pt).unwrap();
        let with_header = [&header[..], &enc, &ct].concat();
        let opened = hpke_open(&secret, b"ctx", b"aad", &with_header).unwrap();
        opened.expose(|p| assert_eq!(p, b"message"));
    }
}

#[cfg(test)]
mod vectors {
    use super::*;
    use crate::hex;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn secret(s: &str) -> SecretBuf {
        SecretBuf::from_vec(unhex(s)).unwrap()
    }

    fn hex_of(b: &SecretBuf) -> String {
        b.expose(|b| hex::encode(b).unwrap())
    }

    /// RFC 9180's machine-readable test vectors (github.com/cfrg/draft-irtf-cfrg-hpke,
    /// commit 5f503c564da00b0687b3de75f1dfbdfc4079ad31, test-vectors.json): base
    /// mode, DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001, AES-256-GCM
    /// 0x0002 — the suite krypto writes for an X25519 key. The DHKEM step with
    /// `skRm` and `enc` gives `shared_secret`, the key schedule gives `key` and
    /// `base_nonce`, and the first encryption (sequence number 0) seals and
    /// opens as the vector says.
    #[test]
    fn x25519_suite_matches_the_rfc9180_vector() {
        const SK_RM: &str = "497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d";
        const ENC: &str = "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256";
        const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
        const SHARED_SECRET: &str =
            "3101c54c3a4f87439eaac080699ed9bbcc726ffe44e860c0424ccb7e3e2ead7b";
        const KEY: &str = "f50b0609186798729ed0564b36ef2ef8044f1f9d05636874d1f46c819c7a669f";
        const BASE_NONCE: &str = "151d9929e2449747889bc923";
        const AAD: &str = "436f756e742d30";
        const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
        const CT: &str = "e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a";

        let shared = decapsulate(Kem::X25519, &secret(SK_RM), &unhex(ENC)).unwrap();
        assert_eq!(hex_of(&shared), SHARED_SECRET);

        let suite = Suite {
            kem: Kem::X25519,
            kdf: Kdf::HkdfSha256,
            aead: Aead::Aes256Gcm,
        };
        let (key, base_nonce) = key_schedule(&shared, suite, &unhex(INFO)).unwrap();
        assert_eq!(hex_of(&key), KEY);
        assert_eq!(hex::encode(&base_nonce).unwrap(), BASE_NONCE);

        let ct = aead_seal(Aead::Aes256Gcm, &key, &base_nonce, &unhex(PT), &unhex(AAD)).unwrap();
        assert_eq!(hex::encode(&ct).unwrap(), CT);
        let pt = aead_open(Aead::Aes256Gcm, &key, &base_nonce, &ct, &unhex(AAD)).unwrap();
        assert_eq!(hex::encode(&pt).unwrap(), PT);
    }

    /// draft-ietf-hpke-pq-05, Appendix A.5 (github.com/hpkewg/hpke-pq, tag
    /// draft-ietf-hpke-pq-05, test-vectors.json): base mode, MLKEM768-X25519
    /// (X-Wing) 0x647A, HKDF-SHA256 0x0001, ChaCha20Poly1305 0x0003. No
    /// published vector has X-Wing with AES-256-GCM, so this one covers the KEM
    /// and the key schedule: the public key made from `skRm` is `pkRm`, from
    /// the key pair helper and from `hpke_kem_public`, decapsulating `enc`
    /// with `skRm` gives `shared_secret`, and the key
    /// schedule with the vector's `suite_id` gives `key` and `base_nonce`. It
    /// does not cover the AEAD step, since krypto offers no ChaCha20Poly1305
    /// for HPKE, nor the `suite_id` krypto writes for X-Wing. Both are checked
    /// against code that shares no cryptographic library with krypto, by
    /// `an_x_wing_envelope_sealed_by_other_code_opens` in `tests/hpke.rs`.
    #[test]
    fn xwing_kem_and_key_schedule_match_the_hpke_pq_vector() {
        const SK_RM: &str = "b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be";
        const PK_RM: &str = "\
            d3d102410970b8bab2984008669914490c95dea2c2ae331ca229aaf3609a6d5acbd60a9ecdd71cd462c08300c474e318\
            b554675679b6d4e1bb1a76269a7a87e68335ba54593239290f35b65e5aa0d3352933339336e83260125e10ac21c97b40\
            cff8385a18b2b7d62436377a13b00c27d22fea4176ff76ab80970ff0e26101c245b7c33dcaa420da8ab4df41b88985c6\
            f3845e5a5364e7d7a74ae764c175bd462017cbbc5f684a7e4494391d050b83ba9ba66347774c707658c5cfe481a8c20e\
            fc670314d7569a4793625abfd6579435b31886f80924c88c9a4011a0c58b6fe85c5330ca27aa80ffcc58d3ac6a759897\
            b44893bf8b520802b4d7d56bc24976ba32c070f0cc7fd88c19e958de0b8fe93a7669b5bb8cf80a88e6aa827924cb1659\
            fe6177023611ddd30eb913ad8b2c08fc8209bb9719c61450518881ca5b12b8c73ba3c27824773b5ec6571df41b277555\
            d9aa8f566444614a8473d3b1a5e997af066ae1f355338302952281c82ba94f50a22e9ba55a56193d1a3f4b5365f7eb2c\
            a81cb4573c33d1d9861cac8d4cf327c0393ab0c0b02572bbc3821bedb45d40257e1f7643796786fcf50126eb136b3573\
            7794168a15643973639f6b6f3dd945d3ac6a5ab96e5d4b8fdcc54809053828610ee3a56bf4c84447147a9ca5745d5c05\
            e3d9cfa659bb4c4c8f2e006826c27633a120c32151deaa2a98bc9578232b518604a5186fc7ac6a1e594b09106418eb1a\
            a1ec6b44fabeae5105d75531b9279b07f6277ab297a5ea77d2383154bcb9db8a08fbb10522987d63c99958a774160333\
            f5f208567a311464b59ebb8cc8375a1f02470de68bad55c8e5184c8c4a0dcd45bfb59995f4c48ecf947896126830818a\
            ca48c0749c057b6591d381922d8bb593e09d4bb7b6b046179c16a1d6b4149fb1cee31b6b9a015cca526cfac8bf060c69\
            9e751c9456c26d832d58926032bb78ffa44d0d024f7a417e1b452f1f779d49c86e0784ab97686acb025c90f9893cc13b\
            fc9186f0e9946ba498eb15a6684828bc0ca91482ce91dc4c12d0ce4b936e2556aebdc48cede6adcc066e78895086b493\
            16725d9a0987ca75a7e00b0bbe909397389fead7a8ff73bf94bb4272b27b9354bdbf3777a978024d074a45077ed0435b\
            8b845e4481139b39ad1276973fd1cd8b1cc6e27b16998a7d6295c98347998d6669b15270dba7c098f16136015bd3b1c5\
            897b1312f230e49bc07476cf4deb5bf0c971d5ac37f980283940c4e52999c549aed09681a7f350f5a1bb1dd5a3b8837a\
            22d506eb2029146817ec955d9dbc2939514ecf468c4eeb85198230effac612fb73348b42bcb9b27d9816a16596fb3618\
            e71bcc321a4523a66ca248ac032c06b9e24cb084c59bc489868639ae7533f8f03a4eeb56f8a3568f687f38f83fbe1636\
            73eb76275b79d7f32a9109c30eaa96a0f622503c0337801fd9b2007603ce73c0378b250c35b634b6c8ac2cec1fbb2456\
            1a7a7812e77b4844bf9c6a299b409303c85199ca5dc6eac4e4f85ff10a464d96c71382760af67fdf006c4eb6b627861d\
            5bf1978588c02825ac70206274742af05a0dd136c2d465ac90b4293d05381d5911dcf48a878a6cf8d971d62c14700867\
            e91dd050f85d68c32e227e5be68d3de029608179f6f83b95e5deb6263fc01c80641763ebe08e7add5686b0ed1d1e7053\
            982aa616130939d0a09462df7dc74d05";
        const ENC: &str = "\
            ab354dd589f74ee0eab7718a630cbec5df1d09058e177cd6dd141d883450ddd70c050d88bed3d07cce23415cab411108\
            cc30906482a71adcb134a56e978a6152a8e063b24acd1534f264f10458152a9ed4f1f32b3d480c4f2453b7fdea772014\
            6b3ee92cf8a13a4840076f68c911c65fa3db5053fb0aabf79e64cd5e7aa71b2b9641e713ec7df552e17d5020f8721ee4\
            49b42c888e2a3f87cfd96e3a98c3e7c4cd8f647f899570f596bf17d2b6fa2cad19706d9cc3cf09493e1c7ffa0eb2a455\
            9ae1d940fdbef97bed383e6ccfdb448d9f1a81805166b32c2af2e16878c6dc46ab43323ed9c136b925239782e3c329c3\
            1a5cf2a80faf025a80766e244605c27afe4b624d9d8ca99b6ef5439ed1ad044b518c434385acd49f1369ded6624a2832\
            a571ccdd70d08b3c04cb1cd3136166f9a485f536f69ec66f0293e840025ccaac42f8e5f7c9cb818076c272797047f5e5\
            0c1e9f1dab81cfb48fe4c4998b2427f009702b145f34ad8dbc3e7ad4e4023057ba31cd02c4c0545ebf71eb02533e8eaa\
            2b2f2690ee1407bf1f66dc5f4d836c45b82f10b720df72d237488a9af1b6dfb4741fd613379c2e211e77f7fae6b3734a\
            d81de2d452005334857c4a3cbc82afc7428fe510495969b296d24e1a7431f557d48578cf92ae86c0392f0ba73755a9e5\
            465c8e3495e4cd2a82d463244341e39414e26c9b242f31d2cf0e46b2aeb11dd5e56ec44834350d151344229e410faff2\
            b2ace5c9b3fa12571db1d28da2c7133492781dac41b7a7e2bac2260fd12f56939033587824c9dfb17d41b3bceea53763\
            193abe0c7c184d5de161ef5312f31fab42478c9a193b868e4d29b2b7624f3ebe740f393d03d843cd5327286a579fd2a6\
            e37aca5b64f9316115d612c7781e704ea7d182701c5019975cad14fbf4ab3904d4a35acaf0be32d716a1ef5d7188fc41\
            8ae9e60744325a3e8001655b756df94c24031c3ce32bd90c0ecdac52ca140fdad7f44d04bd0a7e2a726c54cf9793f878\
            4a23296f65da3fd1cbc18300d503c5b27be99b9b0e32d20b3614dc8a999f30c2779dd7886cfd486dc1c93ebcf517b521\
            0a4359d9fa1805381f0f2261ff47de01de555d98bc1a30dda557a83007b61636abaf9041f96890f0f565eefc45859fbc\
            d32d91b203215541227a4fcc3d95be2ddb0702878caa20f2da62c4ff9fe33af591ba1ec241fbe2208e0480f8b1cca167\
            9c096f8f5a02a33e9df445b3274ac112b43d51510135cd3f532a3379e90bb7f0cb43717e90555bb1a80924cc69577455\
            687cceb9b1610c05839541e87ad83d79ef3ff24ace1934cfbe989691959d93ac48c716b672b370dd4c144ca1e3250870\
            7a6ef8aa29b55759b3d054c56bee1baa6f41b84b9fc3fd681a1a1528eac578141529836a29dda1501a49ba2455367256\
            d2fe6f74ebb74ef9a49a94a4c6cd1dd09810f0e9bffa69dd8c94d226d0b2977b11a35382888961004a44c60fd602e9ff\
            4271287e9240ba96146515b9db9da60375aeeafeac1eeb764faebacd197df27817c35fe4c5c802e43349d7bc95c8b40c\
            001449d3251c1d92ff6d5c3b08c4b27c";
        const INFO: &str =
            "34663634363532303666366532303631323034373732363536333639363136653230353537323665";
        const SHARED_SECRET: &str =
            "e059d39125d1f09a7232413a13ec5cb18a37417675442c962700d59da46d105a";
        const SUITE_ID: &str = "48504b45647a00010003";
        const KEY: &str = "100a6260ae1a2660dd575fd4f8bf8ebddda22b8bdb0f1bca9fcb26c0aa12418e";
        const BASE_NONCE: &str = "b55542ef5c7fc75d075bbfde";

        let seed: [u8; HPKE_XWING_SECRET_LEN] = unhex(SK_RM).try_into().unwrap();
        let (sk_rm, pk_rm) = xwing_keypair_from_seed(&seed).unwrap();
        assert_eq!(hex::encode(&pk_rm).unwrap(), PK_RM);
        let pk_rm = hpke_kem_public(Kem::XWing, &secret(SK_RM)).unwrap();
        assert_eq!(hex::encode(&pk_rm).unwrap(), PK_RM);

        let shared = decapsulate(Kem::XWing, &sk_rm, &unhex(ENC)).unwrap();
        assert_eq!(hex_of(&shared), SHARED_SECRET);

        let suite_id: [u8; 10] = unhex(SUITE_ID).try_into().unwrap();
        let (key, base_nonce) =
            key_schedule_for_suite_id(&shared, &suite_id, &unhex(INFO), 32, 12).unwrap();
        assert_eq!(hex_of(&key), KEY);
        assert_eq!(hex::encode(&base_nonce).unwrap(), BASE_NONCE);
    }

    /// An X-Wing `enc` whose X25519 part, its last 32 bytes, is a low-order
    /// point (all zeros) is `Auth` at decapsulation; its ML-KEM part comes
    /// from a real encapsulation.
    #[test]
    fn xwing_decapsulation_refuses_a_non_contributory_enc() {
        let (secret, public) = hpke_kem_keypair_with(Kem::XWing).unwrap();
        let (mut enc, _) = encapsulate(Kem::XWing, &public).unwrap();
        let x25519_part = enc.len() - X25519_KEY_LEN;
        enc[x25519_part..].fill(0);
        let res = decapsulate(Kem::XWing, &secret, &enc);
        assert!(matches!(res, Err(Error::Auth)), "{res:?}");
    }

    /// An X25519 `enc` that is a low-order point (all zeros) is `Auth` at
    /// decapsulation.
    #[test]
    fn x25519_decapsulation_refuses_a_non_contributory_enc() {
        let (secret, _) = hpke_kem_keypair_with(Kem::X25519).unwrap();
        let res = decapsulate(Kem::X25519, &secret, &[0u8; HPKE_X25519_ENC_LEN]);
        assert!(matches!(res, Err(Error::Auth)), "{res:?}");
    }
}

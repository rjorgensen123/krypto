// SPDX-License-Identifier: MIT OR Apache-2.0
//! Master key and key derivation (HKDF-SHA256).
//!
//! The master key comes from OUTSIDE krypto: read from a file, or made from
//! bytes already in memory, such as a key derived from a password. It is never
//! used directly on data — only to derive purpose-specific working keys.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::secret::SecretBuf;

/// How much of the stack below `derive` is overwritten after HKDF (0.7.2).
/// HKDF, through HMAC-SHA256, leaves copies of the derived key and of its own
/// state (the HMAC midstates keyed with the PRK) in the stack frames it used;
/// that state lives in `hkdf_derive`, below `derive`, so the overwrite reaches
/// it (0.8.2). Measured with HKDF still in `derive`'s own frame, it used about
/// 1.3 KiB in an optimised build and 6.9 KiB in a debug build. The size adds a
/// little to spare, and in a debug build a wider margin for the extra frame.
#[cfg(not(debug_assertions))]
const HKDF_SCRUB_BYTES: usize = 2 * 1024;
#[cfg(debug_assertions)]
const HKDF_SCRUB_BYTES: usize = 16 * 1024;

/// How much of the stack below `hmac_sha256` is overwritten after the MAC
/// (0.8.2). HMAC-SHA256 leaves copies of its state (the midstates keyed with
/// the key) in the stack frames it used; that state lives in
/// `hmac_sha256_raw`, below `hmac_sha256`, so the overwrite reaches it.
/// Measured with the MAC still in `hmac_sha256`'s own frame, it used about
/// 0.6 KiB in an optimised build and 6.3 KiB in a debug build. The size adds
/// some to spare, and in a debug build a wider margin for the extra frame.
#[cfg(not(debug_assertions))]
const HMAC_SCRUB_BYTES: usize = 2 * 1024;
#[cfg(debug_assertions)]
const HMAC_SCRUB_BYTES: usize = 16 * 1024;

/// How much of the stack below [`MasterKey::key_id`] is overwritten after the
/// key id. `derive` and `hmac_sha256` overwrite the stack below their own
/// frames. `derive` writes its key into locked memory, but the frame of
/// `hmac_sha256` holds the MAC too; it lies in `key_id_of`, below `key_id`,
/// so the overwrite reaches it. Measured with the work still in
/// `key_id`'s own frame, it used about 2.5 KiB in an optimised build and
/// 17.7 KiB in a debug build. The size adds some to spare.
#[cfg(not(debug_assertions))]
const KEY_ID_SCRUB_BYTES: usize = 4 * 1024;
#[cfg(debug_assertions)]
const KEY_ID_SCRUB_BYTES: usize = 24 * 1024;

/// Upper bound on a master key, from a file or from bytes. A key is 32–64
/// bytes in practice; 4 KiB is generous slack and prevents OOM on
/// `/dev/zero`/a bloated file (bounded input).
pub const MAX_MASTER_KEY_BYTES: usize = 4096;

/// Upper bound on `info` and `salt` handed to [`MasterKey::derive`].
///
/// Bounded input is the rule across the crate — `from_secret_file`,
/// `SecretStore::open` and the CLI's stdin all have a cap. `derive` did not,
/// so a value arriving from a command line or a config file could be any
/// length. The longest real `info` is the store's `krypto/store/v1|` prefix
/// plus a key name: 16 + 512 bytes. The cap keeps ample room over that.
///
/// It is also the upper bound on the salt of [`crate::password::derive_key`]
/// (0.8.2).
pub const MAX_DERIVE_INPUT_BYTES: usize = 1024;

/// The root key (KEK). Injected from outside; derives DEKs via HKDF.
pub struct MasterKey {
    key: SecretBuf,
}

impl MasterKey {
    /// From a key already in memory — typically derived from a password with
    /// [`crate::password::derive_key`].
    ///
    /// Exists because unlock of data at rest takes the root from a **human**,
    /// not from a file on the same disk as the ciphertext. A file next to what
    /// it locks is obfuscation, not protection.
    pub fn from_bytes(key: SecretBuf) -> Result<Self, Error> {
        let len = key.expose(|b| b.len());
        if len < 32 {
            return Err(Error::Format(format!(
                "master key must be at least 32 bytes, got {len}"
            )));
        }
        // The same cap `from_secret_file` applies: two ways into one type must
        // not mean two different rules about what the type accepts.
        if len > MAX_MASTER_KEY_BYTES {
            return Err(Error::Format(format!(
                "master key is {len} bytes — max {MAX_MASTER_KEY_BYTES}"
            )));
        }
        Ok(Self { key })
    }

    /// Read the master key (raw bytes) from a file (typically a Docker secret,
    /// mode 400). Requires 32..=`MAX` bytes. The upper cap (`MAX_MASTER_KEY_BYTES`)
    /// prevents a symlink to `/dev/zero` or a bloated file from causing unbounded
    /// allocation/OOM (bounded input) — never reads more than one byte past the
    /// cap, the byte that shows the file is too big. A path that names a pipe is
    /// accepted: the call waits until a writer has delivered the key and closed.
    pub fn from_secret_file(path: impl AsRef<std::path::Path>) -> Result<Self, Error> {
        use std::io::Read;
        let mut f = std::fs::File::open(path)?;
        // Read up to MAX+1 bytes to detect "too big" without reading an
        // enormous file. The bytes go into a buffer of krypto's own with a
        // fixed size, read by read, so nothing can move them to a bigger
        // buffer and leave the old one behind, and `Zeroizing` wipes it on
        // every way out, a failed read included (0.10.0).
        let mut buf = Zeroizing::new(vec![0u8; MAX_MASTER_KEY_BYTES + 1].into_boxed_slice());
        let mut len = 0usize;
        while len < buf.len() {
            match f.read(&mut buf[len..]) {
                Ok(0) => break,
                Ok(n) => len = len.saturating_add(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        if len < 32 {
            return Err(Error::Format(format!(
                "master key must be at least 32 bytes, got {len}"
            )));
        }
        if len > MAX_MASTER_KEY_BYTES {
            return Err(Error::Format(format!(
                "master key file is too big (> {MAX_MASTER_KEY_BYTES} bytes)"
            )));
        }
        let key = SecretBuf::fill_with(len, |out| {
            out.copy_from_slice(&buf[..len]);
            Ok(())
        })?;
        Ok(MasterKey { key })
    }

    /// Derive a 256-bit working key for a named context.
    ///
    /// `info` is a consumer-chosen context string (krypto does not know the
    /// purpose names); `salt` is per store/context (not secret).
    pub fn derive(&self, info: &[u8], salt: &[u8]) -> Result<DerivedKey, Error> {
        // `info` is the entire purpose separation in HKDF: it is what makes the
        // audit-MAC key and the token-sealing key different. If it is empty,
        // the separation vanishes — two different purposes get the **same**
        // derived key, without a peep. That is one of those failures that is
        // impossible to see after the fact, so it must not be able to happen.
        //
        // Realistic path in: a missing config value, and a caller passing `""`
        // along without noticing.
        // It is the caller's input, so the error is `Format` (0.7.3).
        if info.is_empty() {
            return Err(Error::Format(
                "empty `info` passed to derive() — the HKDF purpose separation vanishes, \
                 and two different purposes would get the same key"
                    .into(),
            ));
        }
        // Bounded input, the same rule as everywhere else in the crate. These
        // values reach the API from command lines and config files, and an
        // unbounded one is work an attacker chooses the size of.
        for (what, len) in [("info", info.len()), ("salt", salt.len())] {
            if len > MAX_DERIVE_INPUT_BYTES {
                return Err(Error::Format(format!(
                    "`{what}` passed to derive() is {len} bytes — max {MAX_DERIVE_INPUT_BYTES}"
                )));
            }
        }
        let res = self.key.expose(|ikm| hkdf_derive(ikm, salt, info));
        crate::secret::scrub_stack::<HKDF_SCRUB_BYTES>();
        res
    }

    /// The key id of this master key: which key generation a blob was sealed
    /// under, safe to publish (0.8.0). HMAC-SHA256 over `key-id`, keyed with
    /// the key derived for the context `krypto/key-id/v1` and an empty salt;
    /// the first 16 bytes. One-way, and kept apart from every working key by
    /// its own context. The value is frozen: blobs carry it.
    pub fn key_id(&self) -> Result<[u8; 16], Error> {
        let res = key_id_of(self);
        crate::secret::scrub_stack::<KEY_ID_SCRUB_BYTES>();
        res
    }
}

/// The work of [`MasterKey::key_id`]. Kept out of line, so this frame and the
/// frames of `derive` and `hmac_sha256` lie below the caller's, where the
/// caller's `scrub_stack` reaches them. The array that holds the MAC is wiped
/// when it is dropped, so only the 16 bytes of the id leave it.
#[inline(never)]
fn key_id_of(master: &MasterKey) -> Result<[u8; 16], Error> {
    let dk = master.derive(KEY_ID_CONTEXT, b"")?;
    let mac = Zeroizing::new(hmac_sha256(&dk, b"key-id")?);
    let mut id = [0u8; 16];
    id.copy_from_slice(&mac[..16]);
    Ok(id)
}

/// HKDF-SHA256 from `ikm` into a new key in locked memory. Kept out of line
/// (0.8.2), so the HKDF state lives in this frame, below the caller's, where
/// the caller's `scrub_stack` reaches it.
#[inline(never)]
fn hkdf_derive(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<DerivedKey, Error> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    // The key is written straight into locked memory (0.7.2).
    SecretBuf::fill_with(32, |okm| {
        hk.expand(info, okm)
            .map_err(|_| Error::Hardening("HKDF expand failed".into()))
    })
    .map(|key| DerivedKey { key })
}

/// The HKDF context of [`MasterKey::key_id`] (0.8.0; frozen).
const KEY_ID_CONTEXT: &[u8] = b"krypto/key-id/v1";

/// HMAC-SHA256 over `data` with a derived key — an audit chain's MAC, say.
/// Keyed MAC, not a plain hash, so someone who can edit the data
/// cannot simply recompute the chain without the key.
///
/// `data` is at most [`crate::MAX_DATA_BYTES`]; more is `Error::Format`,
/// refused before the key is used (0.9.0).
pub fn hmac_sha256(key: &DerivedKey, data: &[u8]) -> Result<[u8; 32], Error> {
    crate::util::check_data_len("HMAC data", data.len())?;
    let res = key.with_key(|k| hmac_sha256_raw(k, data));
    crate::secret::scrub_stack::<HMAC_SCRUB_BYTES>();
    res?
}

/// HMAC-SHA256 over `data` with a raw 32-byte key. Kept out of line (0.8.2),
/// so the HMAC state lives in this frame, below the caller's, where the
/// caller's `scrub_stack` reaches it.
#[inline(never)]
fn hmac_sha256_raw(key: &[u8; 32], data: &[u8]) -> Result<[u8; 32], Error> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| Error::Hardening("invalid HMAC key length".into()))?;
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

/// A derived 256-bit working key. The AEAD layer encrypts with it, and
/// `hmac_sha256` keys its MAC with it.
pub struct DerivedKey {
    key: SecretBuf,
}

impl DerivedKey {
    /// Internal: run `f` with the key as `[u8; 32]`. Fails if the length is not 32.
    pub(crate) fn with_key<R>(&self, f: impl FnOnce(&[u8; 32]) -> R) -> Result<R, Error> {
        self.key.expose(|b| {
            let arr: &[u8; 32] = b
                .try_into()
                .map_err(|_| Error::Hardening("derived key must be 32 bytes".into()))?;
            Ok(f(arr))
        })
    }
}

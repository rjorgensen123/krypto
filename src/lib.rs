// SPDX-License-Identifier: MIT OR Apache-2.0
//! # krypto
//!
//! Secure handling of secrets in memory and at rest. A thin, opinionated
//! wrapper around established primitives — no algorithm of our own: every
//! algorithm comes from a library, and where krypto puts them together it
//! follows a published standard.
//!
//! Built for a set of programs in Rust and Python that had to agree on one way
//! of doing this. That is why the crate has a canon rather than options: hex
//! for keys and signatures on the wire, one blob format, one set of password
//! profiles. Where an alternative exists, it is there for a format that demands
//! it — not as a choice.
//!
//! From Python, the same API is the package `krypto-py`, imported as
//! `krypto_py` (0.8.0): the same functions, types and modules, running this
//! code. What one seals, the other opens.
//!
//! ## Invariants
//! - Plaintext is only ever exposed through [`SecretBuf::expose`] / [`SecretString::expose_str`].
//! - `Debug`/`Display` are always redacted (`[REDACTED]`), never contents.
//! - No `Clone`, no `Serialize`.
//! - All `unsafe` lives in the private `ffi` module; the rest of the crate is `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "crypto")]
mod aead;
mod ffi;
#[cfg(feature = "crypto")]
mod kdf;
mod secret;
#[cfg(feature = "crypto")]
mod store;
mod util;

pub mod base64;
pub mod error;
#[cfg(feature = "crypto")]
pub mod exchange;
pub mod harden;
pub mod hex;
#[cfg(feature = "crypto")]
pub mod hpke;
#[cfg(feature = "crypto")]
pub mod password;
#[cfg(feature = "crypto")]
pub mod sign;

/// The crate version, for consumers that surface component versions
/// (e.g. an About page). Mirrors `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "crypto")]
pub use aead::{
    blob_key_id, open, open_with_aad, reseal, reseal_with_aad, seal, seal_with_aad, Alg,
    MAX_AAD_BYTES,
};
pub use error::Error;
pub use harden::{close_inherited_fds, drop_filesystem, harden_process, no_new_privs};
// 0.5.0: MAX_MASTER_KEY_BYTES and MAX_STORE_BYTES are now re-exported — they were
// named in the contract but unreachable (`pub` in private modules).
#[cfg(feature = "crypto")]
pub use kdf::{hmac_sha256, DerivedKey, MasterKey, MAX_DERIVE_INPUT_BYTES, MAX_MASTER_KEY_BYTES};
pub use secret::{SecretBuf, SecretString};
#[cfg(feature = "crypto")]
pub use store::{SecretStore, MAX_STORE_BYTES, MAX_STORE_ENTRIES};
// 0.5.0 (§8d.1): the utilities every consumer was rolling on its own.
// 0.9.0: MAX_DATA_BYTES, the shared limit on an amount of data.
#[cfg(feature = "crypto")]
pub use util::sha256;
pub use util::{ct_eq, random_bytes, random_bytes_with_limit, MAX_DATA_BYTES, MAX_RANDOM_BYTES};

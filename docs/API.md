# API — reference (v0.10.1)

**The version is a floor: v0.10.1 is the LOWEST krypto this contract describes.** Every krypto from
0.10.1 onwards has what is written here. The number is raised only when the public surface itself
changes — to the crate version at that moment. Each part also carries the version it applies from,
as *(x.y.z)*, so a part can be added, changed or phased out on its own timeline.

Every public type and function in `krypto`.

This is a **reference**. To get started, or to understand why things are done the way they are,
read **[How to use krypto](Usage.md)** first. What the crate is and is not lives in
**[Home](Home.md)**.

Everything that can fail returns `Result<_, Error>`. The crate does not panic on input.

**This document is the contract** for the surface: every public type and function, and what each
answers in every case. It ships with the module. Why krypto is built as it is, what it protects
against, and its stored formats are in the [specification](../spec/README.md). Three rules bind
whoever *changes* the surface:

- **Verify input and output.** Input is validated (type, range, character set and length —
  fail-closed; unknown values are rejected, not ignored), and output never carries secrets or
  unexpected structure. *(0.9.0)* Every input has an upper bound, stated in this document, with
  these exceptions: `sha256` and `ct_eq`, which cannot fail and reserve no memory; paths, which
  the operating system bounds (a path it refuses gives `Io`); and `random_bytes_with_limit`,
  `SecretBuf::random_with_limit` and *(0.10.0)* `SecretBuf::fill_with_limit`, whose limit is the
  caller's own. An uncovered case → update this document.
- **The feedback contract.** What the crate answers — success, errors and status — lives HERE: the
  library through `Result` and [`Error`](#error--error) (the crate never logs — logging belongs to
  the consumer), *(0.8.0)* Python through the same values and one exception per `Error` variant. No
  error path carries key material or plaintext. An answer not written here is a gap in the contract
  and should be reported — not interpreted.
- **What has been written stays readable.** An algorithm or a format version krypto has written
  is read from then on, by what the data names, without the caller choosing anything. What is
  written is the caller's choice where krypto offers one: every `seal` names its algorithm, and
  a new store is version 2 unless version 1 is named with `SecretStore::open_with_version`.
  *(0.10.0)* An HPKE envelope is opened by what its header names; a new key pair is for the
  newest KEM, `hpke_upgrade` seals an older envelope again to a key of the newest kind, and
  `hpke_kem_keypair_with`, `hpke_seal_with` and `hpke_open_with` name the algorithm.
  Existing data keeps what it was made with until the caller
  upgrades it. An algorithm or version is never taken out of reading; the two exceptions from
  earlier versions are in [Home](Home.md#maturity).

---

## Root

```rust
pub const VERSION: &str = env!("CARGO_PKG_VERSION");  // new in 0.6.0 — the crate version (mirrors Cargo.toml), for About pages

pub use secret::{SecretBuf, SecretString};
pub use kdf::{MasterKey, DerivedKey, hmac_sha256, MAX_MASTER_KEY_BYTES, MAX_DERIVE_INPUT_BYTES};
pub use aead::{seal, open, reseal, blob_key_id, Alg, seal_with_aad, open_with_aad, reseal_with_aad, MAX_AAD_BYTES};  // reseal: 0.6.0; seal_with_aad, open_with_aad, reseal_with_aad and MAX_AAD_BYTES: 0.9.0
pub use store::{SecretStore, MAX_STORE_BYTES, MAX_STORE_ENTRIES};  // MAX_STORE_ENTRIES: 0.10.1
pub use error::Error;
pub use harden::{close_inherited_fds, drop_filesystem, harden_process, no_new_privs};
pub use util::{ct_eq, random_bytes, random_bytes_with_limit, sha256, MAX_DATA_BYTES, MAX_RANDOM_BYTES};  // random_bytes_with_limit and MAX_RANDOM_BYTES: 0.7.3; MAX_DATA_BYTES: 0.9.0

pub mod error;
pub mod exchange;
pub mod harden;
pub mod hex;
pub mod hpke;
pub mod base64;   // 0.5.1
pub mod password;
pub mod sign;
```

That is the entire root surface. If something is listed here and not exported, this document is
wrong.

**Features *(0.10.1)*.** krypto has one Cargo feature, `crypto`, on by default. Without it
(`default-features = false`) the crate is the part that holds secrets: at the root `VERSION`,
`SecretBuf`, `SecretString`, `Error`, `harden_process`, `no_new_privs`, `close_inherited_fds`,
`drop_filesystem`, `ct_eq`, `random_bytes`, `random_bytes_with_limit`, `MAX_DATA_BYTES` and
`MAX_RANDOM_BYTES`, and the modules `error`, `harden`, `hex` and `base64`. Everything else in this
document needs the feature. The test tool `krypto-cli` is built only with it, and `krypto-py`
always has it. Without it `close_inherited_fds` has no store lock to look for.

The size caps: `MAX_MASTER_KEY_BYTES` (4 KiB) and `MAX_STORE_BYTES` (16 MiB) *(0.5.0)*;
`MAX_STORE_ENTRIES` (65 536) *(0.10.1)* for the number of entries in a store file;
`MAX_DERIVE_INPUT_BYTES` (1 KiB) *(0.7.0)* for the `info` and `salt` of `derive`, *(0.8.2)* for
the salt of `password::derive_key`, and *(0.10.0)* for the `info` of the `hpke` functions;
`MAX_RANDOM_BYTES` (1 MiB) *(0.7.3)* for `random_bytes` and `SecretBuf::random`; `MAX_AAD_BYTES`
(1 KiB) *(0.9.0)* for the AAD functions, and *(0.10.0)* for the `aad` of the `hpke`
functions. *(0.9.0)*
`MAX_DATA_BYTES` (64 MiB) for every amount of data: the plaintext of `seal` and *(0.10.0)* of
`hpke::hpke_seal` and `hpke::hpke_seal_with`, a blob (`MAX_DATA_BYTES` + 86 bytes, its header and
longest tag), the data of `hmac_sha256`, a message to
sign or verify, the bytes `hex` and `base64` encode or decode to, the content of
`SecretBuf::from_vec` and `SecretString::from_string`, and *(0.10.0)* the size of
`SecretBuf::fill_with`. *(0.9.0)* `password::MAX_PASSWORD_BYTES`
(1 KiB) and `password::MAX_PHC_BYTES` (512 bytes), and `sign::MAX_ECDSA_P256_PUBLIC_BYTES` (65),
`sign::MAX_ECDSA_P256_SIG_BYTES` (72) and `sign::MAX_ECDSA_P256_PKCS8_BYTES` (512), and *(0.10.0)*
`hpke::MAX_HPKE_ENVELOPE_BYTES` (`MAX_DATA_BYTES` + 1147 bytes: the 11-byte header, X-Wing's
1120-byte `enc` and the 16-byte tag) for an envelope `hpke_open`, `hpke_open_with` and
`hpke_upgrade` take. *(0.10.0)* The hybrid signature's sizes are exact:
`sign::MLDSA65_ED25519_PRIVATE_LEN` (64), `sign::MLDSA65_ED25519_PUBLIC_LEN` (1984) and
`sign::MLDSA65_ED25519_SIG_LEN` (3373) bytes, and another length is `Format`; its context is at
most `sign::MLDSA65_ED25519_MAX_CONTEXT_BYTES` (255) bytes. *(0.10.0)* The sizes of
ML-DSA-65 alone are exact too: `sign::MLDSA65_PKCS8_LEN` (54), `sign::MLDSA65_PUBLIC_LEN` (1952) and
`sign::MLDSA65_SIG_LEN` (3309) bytes, and another length is `Format`. Store names have their own rules (below). An input over its cap is `Format`. ⚠ *(0.9.0)* That holds also for
what was accepted before: a blob over the limit that an older krypto sealed does not open, and a
password over 1024 bytes is not hashed, verified or used to derive a key.

---

## The secret types

The foundation. Anything secret crosses a boundary as one of these. It comes in as a `Vec<u8>` or
`String` only through `from_vec` and `from_string`, which zeroize the source, and otherwise never
as `String`, `&str` or `Vec<u8>`. *(0.10.0)* `SecretBuf::fill_with` and `fill_with_limit` make one
in place: the caller's code writes it straight into locked memory.

### `SecretBuf`

Owned byte buffer in locked memory. Zeroized when dropped.

*(0.7.2)* Each buffer has whole memory pages of its own, shared with nothing else: they are locked
in RAM and, on Linux, excluded from core dumps, with an inaccessible guard page on each side. A
non-empty buffer therefore counts at least one page (usually 4 KiB) against `RLIMIT_MEMLOCK`,
however short it is; an empty one counts none. If the pages cannot be mapped, locked or excluded
from dumps, construction fails with `Error::LockedMemory` *(0.10.0)*. Plaintexts from `open` and
`SecretStore::get`, and keys such as `MasterKey` and `DerivedKey`, hold a buffer too and count
while they live. A call that returns no secret can hold one while it works, and fail with
`Error::LockedMemory` *(0.10.0)* too: `MasterKey::key_id`, `SecretStore::put`, `rotate` and
`upgrade`, on a v2 file also its opens and `delete`, and `hpke_seal`, `hpke_seal_with` and
`hpke_upgrade`. The limit is set outside krypto, and its default differs between systems: at
64 KiB, a common default, and with 4 KiB pages, about 16 non-empty buffers of up to one page each
can be alive at once. When it is reached, locking fails, and so does construction, with
`Error::LockedMemory` *(0.10.0)*. Raise it outside krypto, with `ulimit -l` or in the service
manager; on Linux, a process with `CAP_IPC_LOCK` is not limited by it. Outside Linux the pages are
locked, fenced and wiped, but not excluded from core dumps, and no error says so.

Derived keys, the key of `password::derive_key`, the bytes of `SecretBuf::random` and *(0.10.0)*
what `fill` writes in `SecretBuf::fill_with` and `fill_with_limit` are written straight into
locked memory. Two secrets are made in an ordinary buffer first, copied into locked
memory, and the buffer is wiped: the plaintext of `open` (and of `SecretStore::get`), and the key
`MasterKey::from_secret_file` reads. *(0.10.0)* The same holds for the plaintext an HPKE
envelope is opened to (`hpke_open`, `hpke_open_with`, `hpke_upgrade`) and for the X-Wing private
key of a new key pair. *(0.10.0)* The shared secret of `x25519_shared` and the PKCS#8 private key
of `ecdsa_p256_keypair` are made by their library in a value of its own, which the library wipes
when it is dropped, and krypto copies them from there straight into locked memory. *(0.10.0)*
When an envelope is opened or upgraded with an X-Wing private
key, or `hpke_kem_public` gives the public key of one, the 32-byte key is copied out of locked
memory onto the stack, and X-Wing expands it into the ML-KEM decapsulation key and an X25519
secret in ordinary memory; X-Wing wipes these when they are dropped, and the stack is
overwritten afterwards. *(0.10.0)* For the hybrid signature, the ML-DSA key is expanded from its
seed in ordinary memory, to make a key pair, to give the public key of a private key and to
sign; it is there for the length of the call and is wiped when it is dropped. *(0.10.0)* The
same holds for ML-DSA-65 alone, whose new private key krypto writes straight into locked memory.
[SPEC-memory](../spec/SPEC-memory.md) says where a secret is at each step, and what the
protection does not reach.

```rust
impl SecretBuf {
    pub fn from_vec(v: Vec<u8>) -> Result<Self, Error>;   // copies in, zeroizes the source; at most MAX_DATA_BYTES (0.9.0)
    pub fn random(len: usize) -> Result<Self, Error>;     // from the OS CSPRNG, at most MAX_RANDOM_BYTES (0.7.3)
    pub fn random_with_limit(len: usize, limit: usize) -> Result<Self, Error>; // your own cap (0.7.3)
    pub fn fill_with(len: usize, fill: impl FnOnce(&mut [u8]) -> Result<(), Error>) -> Result<Self, Error>; // written in place, at most MAX_DATA_BYTES (0.10.0)
    pub fn fill_with_limit(len: usize, limit: usize, fill: impl FnOnce(&mut [u8]) -> Result<(), Error>) -> Result<Self, Error>; // your own cap (0.10.0)
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R;
}
```

`expose` is the **only** path to the plaintext, and the reference cannot escape the closure.

*(0.9.0)* `from_vec` takes at most `MAX_DATA_BYTES` (64 MiB); more is `Format`, refused before any
memory is locked, and the source is zeroized on that path too, and when locked memory cannot be
had (`LockedMemory` *(0.10.0)*). `from_string` has the same limit,
counted in bytes.

*(0.10.0)* **A secret made in place.** `fill_with` gives a buffer of `len` bytes in locked memory,
all zeros, and calls `fill` with it; what `fill` writes there is the secret. It is for a secret
the caller puts together itself, such as two joined with a nested `expose`, a part cut out of one,
or a text built around one, without the secret lying in an ordinary buffer on the way. `len` is at
most `MAX_DATA_BYTES` (64 MiB) for `fill_with`, and at most `limit` for `fill_with_limit`, whose
limit is the caller's own for that call; more is `Format`, refused before any memory is locked and
before `fill` runs. Memory that cannot be had or locked is `LockedMemory`, also refused before
`fill` runs. `fill` is called once when the bound is passed and the memory is had, also for `len`
0; on either refusal it is not called. An error `fill` returns is the answer, as it is, and no
secret is made; if `fill` returns an error or panics, what it wrote is wiped. What `fill` does not
write stays zero, so a buffer filled in part is a secret with zeros in the rest. `fill` is the
caller's code: what it leaves on its stack, or copies elsewhere, krypto does not reach.

### `SecretString`

Like `SecretBuf`, but guaranteed valid UTF-8.

```rust
impl SecretString {
    pub fn from_string(s: String) -> Result<Self, Error>;   // zeroizes the source; at most MAX_DATA_BYTES bytes (0.9.0)
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn expose_str<R>(&self, f: impl FnOnce(&str) -> R) -> R;
}
```

### What they do *not* have

The absences are part of the contract:

| | `SecretBuf` | `SecretString` |
|---|---|---|
| `Clone` | ❌ | ❌ |
| `Serialize` | ❌ | ❌ |
| `PartialEq` | ❌ | ❌ |
| `Default` | ❌ | ❌ |
| `Debug` / `Display` | ✅ — always `SecretBuf([REDACTED], len=N)` | ✅ — always `SecretString([REDACTED], len=N)` |
| `Drop` | ✅ | *(through the inner buffer)* |

The length is the one thing the printed form shows, so a secret printed by mistake, such as a
password, gives away how long it is.

### What is left on the stack *(0.8.2)*

The libraries krypto uses for encryption, HMAC, HKDF and Argon2 leave copies of the key, and of
their own state, in the stack memory they used. After `seal`, `open` and `reseal` (and their
`_with_aad` variants), `MasterKey::derive` and `key_id`, `hmac_sha256`, and `password::hash`,
`verify` and `derive_key`, krypto overwrites that stack with zeros. *(0.10.0)* It does the same
after `hpke::hpke_kem_keypair`, `hpke_kem_keypair_with`, `hpke_kem_public`, `hpke_seal`,
`hpke_seal_with`, `hpke_open`, `hpke_open_with` and `hpke_upgrade`. *(0.10.0)* ML-DSA
leaves copies of the key it expands from the seed of a hybrid private key in the same way, and
krypto overwrites the stack after `sign::mldsa65_ed25519_keypair`, `mldsa65_ed25519_public` and
`mldsa65_ed25519_sign` too. With the overwrite these three use about 290 KiB of stack in an
optimised build and about 515 KiB in a debug build, as measured on x86-64 Linux, and a thread
that calls them needs a little more: measured there, they run on a thread with a stack of
320 KiB in an optimised build and 576 KiB in a debug build, and not on one of 290 KiB or
515 KiB. *(0.10.0)* The same holds for ML-DSA-65 alone: krypto overwrites the stack after
`sign::mldsa65_keypair`, `mldsa65_public` and `mldsa65_sign`. With the overwrite these three use about 289 KiB of stack in an
optimised build and about 466 KiB in a debug build, as measured on x86-64 Linux, and they run on a
thread with a stack of 296 KiB in an optimised build and 472 KiB in a debug build, and not on one
of 288 KiB or 464 KiB. The HPKE operations, with their overwrite, run on a thread with a stack of 96 KiB in an
optimised build and 192 KiB in a debug build. *(0.10.0)* The curve arithmetic of X25519, Ed25519
and ECDSA P-256 leaves copies of the private key in the same way, and krypto overwrites the stack
after `exchange::x25519_keypair`, `x25519_public` and `x25519_shared`, `sign::ed25519_keypair`,
`ed25519_public` and `ed25519_sign`, and `ecdsa_p256_keypair`, `ecdsa_p256_public` and
`ecdsa_p256_sign` too; verifying a signature uses no secret and is not followed by an overwrite.
With their overwrite, the X25519 functions run on a thread with a stack of 24 KiB, the smallest a
thread was given there, in both builds; the Ed25519 functions on one of 24 KiB in an optimised
build and 32 KiB in a debug build; and the ECDSA P-256 functions on one of 36 KiB and 123 KiB.
Most of what ECDSA P-256 needs is for its first operation in a process, which builds a table of
multiples of the base point on the stack. A thread whose stack is too small ends the whole
process with a stack overflow, which is not an error krypto can return.

Where a library has a `zeroize` feature, krypto turns it on, so its types wipe what they hold when
they are dropped: AES-256-GCM, XChaCha20-Poly1305 (except the Poly1305 state it makes for each
message), HMAC and SHA-256, and *(0.10.0)* for X-Wing and ML-DSA the types that hold a private
key. For X25519 and Ed25519 the feature is among the library's default features, which krypto
keeps, so the private key of X25519 and its shared secret, and the seed of Ed25519 and the key
expanded from it, are wiped when they are dropped. The ECDSA P-256 library has no such feature:
it always wipes the private key its types hold when they are dropped, and the PKCS#8 encoding of
a new key comes in a buffer that is wiped when it is dropped. AEGIS-256 and HKDF have no such
feature: for AEGIS-256 only the overwrite removes its copy of the key, and HKDF's state is an HMAC
over SHA-256, which is wiped.
Argon2 wipes only its initial and final hash. Its working memory, 64 to 320 MiB per call, is
ordinary memory: not locked and not excluded from core dumps. `password::derive_key` *(0.9.0)*
holds that memory itself and overwrites it with zeros before releasing it. In `password::hash` and
`verify` the Argon2 library holds it and releases it without wiping, and what is released unwiped
can be read from the machine's memory until it is reused.

This is a measure, not a guarantee. What is left on the stack depends on the compiler, the build
and the platform, and how much is overwritten was set from measurements on x86-64 Linux.

---

## Keys

### `MasterKey`

The root key. Comes from outside — the crate does not create it. It must be unpredictable: krypto
takes any 32 to 4096 bytes and cannot tell a random key from a passphrase in a file. With a key
that can be guessed, every blob under it and its `key_id` are a check for a guess; a key from a
password goes through `password::derive_key` first.

```rust
pub const MAX_MASTER_KEY_BYTES: usize = 4096;
pub const MAX_DERIVE_INPUT_BYTES: usize = 1024;   // 0.7.0

impl MasterKey {
    pub fn from_secret_file(path: impl AsRef<std::path::Path>) -> Result<Self, Error>;
    pub fn from_bytes(key: SecretBuf) -> Result<Self, Error>;   // consumes the buffer
    pub fn derive(&self, info: &[u8], salt: &[u8]) -> Result<DerivedKey, Error>; // empty info: Format (0.7.3)
    pub fn key_id(&self) -> Result<[u8; 16], Error>;   // 0.8.0
}
```

`derive` is HKDF-SHA256. `info` is your own context string — the crate does not know your purpose
names. Different `info` gives different keys, and that is how you keep purposes apart. **An
empty `info` is rejected** — it IS the purpose separation — with `Format` *(0.7.3)*. An empty
`salt` is allowed, as RFC 5869 permits. Both `info` and `salt` are capped *(0.7.0)* at
`MAX_DERIVE_INPUT_BYTES` (1024), and a longer one is `Format`; they reach the API from command
lines and config files, and the longest real one is the store's prefix plus a key name — 16 + 512
bytes. The checks run in this order: an empty `info`, the length of `info`, the length of `salt`.

Contexts that begin with `krypto/` are krypto's own: `krypto/key-id/v1` for `key_id`, and
`krypto/store/v1|` and `krypto/store/v2|…` for the keys of a `SecretStore`. `derive` does not
refuse them, so begin your own otherwise. A store's salt is public, so a caller that lets a sender
of input choose a context or a salt can be made to derive a store's entry keys or the key of its
MAC. Nor does krypto stop one working key from being used with every cipher and with
`hmac_sha256`: keeping uses apart is done with contexts, and is yours.

The key must be 32..=`MAX_MASTER_KEY_BYTES` (4096) bytes, on **both** ways in *(0.7.0)*; a shorter
or longer one is `Format`. File reads are bounded (never OOM). The file's bytes are the key as they
are, a line break at the end included. A pipe is an accepted source of the key for
`from_secret_file`, for example a shell's process substitution, or `/dev/stdin` fed from a pipe:
the call waits until the writer has delivered the key and closed. Other kinds of path answer like
this: a directory is `Io`; an empty source such as `/dev/null` is `Format`; an endless one such as
`/dev/zero` is `Format`, and never more than one byte past the cap is read; a symbolic link is
followed. The file's mode and owner are not checked, and that is deliberate: who may read the key
file is the caller's to arrange.
`from_bytes` **consumes** the buffer (the key cannot be read back out) and is the path for a
key that must never touch disk.

*(0.8.0)* `key_id` is the master key's key id: which key generation a blob was sealed under, safe to
publish. HMAC-SHA256 over `key-id`, keyed with the key `derive` gives for the context
`krypto/key-id/v1` and an empty salt; the first 16 bytes. It is frozen, because blobs carry it.
It depends on the master key alone, so it is the same wherever that key is used, and shows that
blobs carrying it belong to one master key, also across installations.

### `DerivedKey`

A working key of 32 bytes. Opaque — no public methods. Used by `seal`, `open`, `reseal`, their
`_with_aad` variants and `hmac_sha256`.

### `hmac_sha256`

```rust
pub fn hmac_sha256(key: &DerivedKey, data: &[u8]) -> Result<[u8; 32], Error>;
```

*(0.9.0)* `data` is at most `MAX_DATA_BYTES` (64 MiB); more is `Format`, refused before the key is
used.

---

## Encryption

```rust
pub enum Alg { Aegis256, XChaCha20Poly1305, Aes256Gcm }   // #[non_exhaustive]
pub const MAX_AAD_BYTES: usize = 1024;                    // 0.9.0

pub fn seal(key: &DerivedKey, key_id: &[u8; 16], plaintext: &SecretBuf, alg: Alg)
    -> Result<Vec<u8>, Error>;
pub fn open(key: &DerivedKey, blob: &[u8]) -> Result<SecretBuf, Error>;   // any change past FAFN: Auth (0.7.3); header cut short: Auth (0.9.0)
pub fn blob_key_id(blob: &[u8]) -> Result<[u8; 16], Error>;   // unknown version or alg: Auth (0.7.3); header cut short: Auth (0.9.0)
pub fn reseal(old: &DerivedKey, new: &DerivedKey, new_key_id: &[u8; 16], blob: &[u8])
    -> Result<Vec<u8>, Error>;   // 0.6.0 — key rotation; reads the header as open (0.7.3)
pub fn seal_with_aad(key: &DerivedKey, key_id: &[u8; 16], plaintext: &SecretBuf, alg: Alg, aad: &[u8])
    -> Result<Vec<u8>, Error>;   // 0.9.0 — caller AAD appended after the 54-byte header; aad over MAX_AAD_BYTES (1024): Format
pub fn open_with_aad(key: &DerivedKey, blob: &[u8], aad: &[u8])
    -> Result<SecretBuf, Error>;   // 0.9.0 — wrong or missing aad: Auth; aad over MAX_AAD_BYTES (1024): Format
pub fn reseal_with_aad(old: &DerivedKey, new: &DerivedKey, new_key_id: &[u8; 16], blob: &[u8],
    old_aad: &[u8], new_aad: &[u8]) -> Result<Vec<u8>, Error>;   // 0.9.0 — rotation with AAD; either aad over MAX_AAD_BYTES (1024): Format
```

There is no default: every seal names its algorithm, so the choice stands in your code and in the
blob. `Alg::Aegis256` is the first choice. The other two exist for compatibility with systems that
require them.

`blob_key_id` reads which key a blob was made with — **without opening it**. Useful when you hold
several keys and must find the right one first. Note that the value is a *hint about where to
look*, not proof: tampering is discovered when `open` is called, as `Error::Auth`. *(0.7.3)*
`blob_key_id` reads the header as `open` does: a version or algorithm krypto does not know is
`Auth` already there, and data that is not a krypto blob is `Format`. *(0.9.0)* A blob that starts
with `FAFN` but is cut short of the 54-byte header is `Auth` there too.

`reseal` *(0.6.0)* is the rotation **action**: open with the old key, seal with the new one
under a new generation id — the blob's algorithm is preserved. Both keys come from you (krypto
is stateless and never owns keys); a wrong old key or tampering gives `Auth`, and nothing is
produced.

`seal_with_aad`, `open_with_aad` and `reseal_with_aad` *(0.9.0)* add **caller-supplied associated
data**: the AEAD's AAD is the 54-byte header followed by `aad` — the header has a fixed length,
so the concatenation is unambiguous, and an empty `aad` is exactly the AAD `seal`/`open` use.
The blob format is unchanged and every existing blob opens as before. The `aad` is **not stored
in the blob**: supply the same value at open, and a missing or different one fails with `Auth`
like any other tampering. Use it to bind a blob to a context the plaintext should not carry — a
record id, a channel, a timestamp. `reseal_with_aad` takes the old AAD (to open) and the new AAD
(to seal under); the algorithm is preserved as in `reseal`.

*(0.9.0)* Each AAD is at most `MAX_AAD_BYTES` (1024) bytes; a longer one is `Format`, refused
before a nonce is drawn, the blob is read or a key is used. The AAD is public data to krypto: it is
held in ordinary memory, not locked and not wiped, so nothing secret belongs in it. The blob does
not record whether an AAD was used, so a blob sealed with an AAD and opened without it, by `open`
or by a krypto older than 0.9.0, fails with `Auth`. AAD binds one blob to a context you give at
each call, under one key; `derive(info, …)` gives a key per context, as `SecretStore` does per
name.

krypto promises no binding of a blob to one key: with AES-256-GCM and XChaCha20-Poly1305, someone
who knows two keys can make one blob that opens under both. A caller that opens blobs from others
under a key derived from a password, and shows whether that worked, takes this into account.

*(0.9.0)* **The size of the plaintext and the blob.** The plaintext of `seal` and `seal_with_aad`
is at most `MAX_DATA_BYTES` (64 MiB); more is `Format`, refused before a nonce is drawn or the key
is used (after the AAD check in `seal_with_aad`). The blob given to `open`, `open_with_aad`,
`reseal`, `reseal_with_aad` and `blob_key_id` is at most `MAX_DATA_BYTES` + 86 bytes — the 54-byte
header and the longest tag, AEGIS-256's 32 bytes — so every blob `seal` makes opens. A longer blob
is `Format`, refused before its magic is looked at (after the AAD checks in the `_with_aad`
functions). A blob within that limit can still hold a plaintext up to 16 bytes longer than
`MAX_DATA_BYTES`, with a 16-byte tag; `seal` never makes one, and `open` refuses it with `Format`
after it has been authenticated, when the plaintext is placed in locked memory.

Sealing and opening also need ordinary memory of about the size of the data, in the cipher
implementations. If the system cannot give it, the process is ended, not answered with an error,
so how many large operations run at once is yours to limit.

> **Tampering gives `Auth`, never wrong plaintext.** The whole blob header is part of the
> authentication, so changing the algorithm id, key id or version makes the open fail with `Auth`
> — *(0.7.3)* a version or algorithm krypto does not know included. Only data that is not a krypto
> blob at all gives `Format`. *(0.9.0)* That is data shorter than its 4-byte magic, or not starting
> with `FAFN`; a blob starting with `FAFN` but cut short of the 54-byte header is a changed blob
> and gives `Auth` too, so past the magic the alarm class is not the tamperer's choice. The one
> exception there is size: data longer than the blob limit above gives `Format`, whatever it starts
> with. Never wrong plaintext is an absolute guarantee, not a detail.

### The blob format (`FAFN`, format_ver 1)

The format is specified in [SPEC-blob](../spec/SPEC-blob.md), exact enough to make and read a blob
without krypto. In brief:

```text
magic "FAFN" (4) | format_ver (1) | alg_id (1) | key_id (16) | nonce (32) | ciphertext | tag
```

- `alg_id`: 1 = AEGIS-256 (256-bit tag) · 2 = XChaCha20-Poly1305 · 3 = AES-256-GCM.
- **The AAD contract (absolute):** the whole header up to and including the nonce (**54 bytes**)
  is associated data — the "key-id swap test": a changed header never yields a mis-decrypt.
  *(0.9.0)* `seal_with_aad` appends caller-supplied AAD after that fixed-length header; an empty
  caller AAD is identical to before, so the format does not change.
  *(0.7.3)* A changed version, alg_id, key_id or nonce, or a body cut short, yields `Auth` when
  the blob is opened, in `open` and `reseal` (and, from 0.9.0, their `_with_aad` variants).
  `blob_key_id` authenticates nothing: a version or alg_id krypto does not know yields `Auth`
  there too; a changed key_id or nonce, an alg_id changed to another one krypto knows, or a body
  cut short does not. *(0.9.0)* A blob longer than `MAX_DATA_BYTES` + 86 bytes yields `Format`
  first. Then the magic is checked before the length: data shorter
  than the 4-byte magic, or not starting with `FAFN`, yields `Format`; a blob that starts with
  `FAFN` but is cut short of the 54-byte header yields `Auth`, in `blob_key_id` too.
- The nonce is random per blob from the OS CSPRNG. The 32-byte field is used partially:
  AEGIS-256 all 32, XChaCha 24, AES-GCM 12 — the rest zero when krypto seals. Those unused bytes
  are authenticated with the header and not otherwise checked: a blob with other bytes there opens
  if its tag holds.
- A format version or `alg_id` krypto does not know is `Auth`, so a blob of a newer format reads
  as a changed blob to an older krypto: readers are updated before writers.
- *(0.7.2)* **AES-256-GCM: at most 2³² blobs per key.** With a 12-byte random nonce, NIST SP 800-38D
  (§8.3) allows one key at most 2³² encryptions. Beyond that a repeated nonce becomes too likely, and
  one lets an attacker read the XOR of two plaintexts and forge blobs. krypto keeps no count — the
  caller knows its volume. AEGIS-256 (32-byte nonce) and XChaCha (24-byte) have no limit that matters
  in practice.
- **Verified against official vectors** (0.5.0): AEGIS-256 against RFC 10032 (Appendix A.3),
  XChaCha against draft-arciszewski A.1, AES-256-GCM against NIST CAVS.

---

## `SecretStore` — encrypted store on file

```rust
pub const MAX_STORE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STORE_ENTRIES: usize = 65_536;   // 0.10.1
pub struct SecretStore<'a>;   // borrows &MasterKey for its lifetime

impl<'a> SecretStore<'a> {
    pub fn open(path: impl AsRef<Path>, master: &'a MasterKey) -> Result<Self, Error>;   // reads v1 and v2; a new store is v2 (0.9.0)
    pub fn open_with_version(path: impl AsRef<Path>, master: &'a MasterKey, version: u8) -> Result<Self, Error>;   // 0.9.0: only that version
    pub fn open_with_min_counter(path: impl AsRef<Path>, master: &'a MasterKey, min_counter: u64) -> Result<Self, Error>;   // 0.9.0: v2 only
    pub fn put(&mut self, name: &str, secret: &SecretBuf) -> Result<(), Error>;
    pub fn get(&self, name: &str) -> Result<SecretBuf, Error>;   // Auth if the key id does not match the store's (0.7.3); a name that breaks the rules: Format (0.9.0)
    pub fn delete(&mut self, name: &str) -> Result<(), Error>;   // a name that breaks the rules: Format (0.9.0)
    pub fn contains(&self, name: &str) -> bool;   // a name that breaks the rules: false
    pub fn list(&self, prefix: &str) -> Vec<String>;   // a prefix no name can start with: empty
    pub fn version(&self) -> u8;    // 0.9.0: the file's format version, 1 or 2
    pub fn counter(&self) -> u64;   // 0.9.0: the write counter, 0 on a v1 store
    pub fn key_id(&self) -> [u8; 16];   // 0.9.0: the store's key_id, not secret
    pub fn key_id_from_file(path: impl AsRef<Path>) -> Result<[u8; 16], Error>;   // 0.9.0: without the master key; not authenticated
    pub fn upgrade(self) -> Result<Self, Error>;   // 0.9.0: v1 → v2, one-way
    pub fn rotate<'b>(self, new_master: &'b MasterKey) -> Result<SecretStore<'b>, Error>;  // 0.6.0
}
```

Each entry gets its own key derived from its name (`info = "krypto/store/v1|" + name`). A blob
therefore cannot be moved to another name — the open fails. Writes are atomic (tmp + fsync +
rename), and the file is private (0600). *(0.7.2)* The tmp file is new, with an unpredictable name,
so nothing planted at that name is followed or reused, and the directory is synced after the
rename. A crash after the tmp file is written and before the rename, or a failed rename whose tmp
file cannot be removed, leaves that tmp file (`.tmp-…` beside the store): a complete store file.
*(0.9.0)* In a v2 store it carries the next counter, and the next write uses that counter again,
so two different states of a v2 store can carry one counter, and whoever can write in the
directory can put the leftover file in place past an anchor at that counter.
The tmp file is named `.tmp-<pid>-<16 random hex digits>-<name>`, where `<name>` is the store's
file name, or `store` for one that is not valid UTF-8, as in the lock file's name. *(0.10.0)* A
name longer than 200 bytes goes in as at most its first 200 bytes, cut at a character boundary,
so where file names may be 255 bytes long, the tmp file's name fits for every store whose lock
file's name does.
*(0.7.2)* An existing file with any other mode, *(0.10.0)* a setuid, setgid or sticky bit
included, gets 0600 when opened. If the process may
not change it — it does not own the file, or *(0.8.2)* the file system is read-only — the file is
left as it is and `open` goes on. *(0.8.2)* The mode is changed only once `open` has read the file
as a store, so a file that is not a store keeps its mode.
*(0.8.2)* If what is at the store path is not a regular file, such as a FIFO, a device or a
directory, `open` fails with `Format`. *(0.10.0)* This is looked at before the lock is taken, and
whether it can be opened plays no part: a socket is `Format` too. Otherwise, what cannot be opened,
for example for lack of permission, gives the `Error::Io` from opening it. A FIFO at the store
path does not make `open` wait. A symbolic link at the store path is followed, so a link to a store
file is read through; the first write replaces the link with a regular file, and the file the link
pointed to keeps its old contents.
File reads are capped at `MAX_STORE_BYTES` (16 MiB), and *(0.7.2)* so are writes: a `put` that would
grow the file past it fails with `Format`, so the store always opens again. The cap counts the
whole file, header included — 37 bytes in v1, 109 in v2 — and *(0.9.0)* `put` checks it on the
prospective file size before the value is sealed.
*(0.10.1)* The number of entries is capped too, at `MAX_STORE_ENTRIES` (65 536), on read and on
write: a file with more entries is `Format`, and a `put` of a new name into a store that already
holds that many fails with `Format` before the value is sealed, so the store always opens again.
Replacing the value of an existing name works as before.
Name rules: non-empty, ≤ 512 bytes, printable ASCII only (`[\x20-\x7e]`) — names are
addresses, not secrets, and get listed out. Checked on read as well as on write
*(0.7.0)*: a store file need not have come from `put`, so `contains` gives `false` for a name that
breaks them, and `list` gives an empty list for a prefix longer than 512 bytes or with a character
outside printable ASCII, since no name can start with it.

*(0.9.0)* `put` checks in this order: the name, then the size cap, then *(0.10.1)* the entry cap —
all `Format` — then it seals
the value, and last the counter (below). The name rules hold at lookup too, checked first: `get`
and `delete` give `Format` for a name that breaks them, and `delete` then writes nothing.
A legal name that is not in
the store is `KeyNotFound` from `get`. An entry whose blob is not a krypto blob gives `Format` from
`get`, and stops `rotate` and `upgrade` with the same error. `delete` of a legal name that is not
in the store returns `Ok`, writes nothing and leaves the counter where it was. `list` gives the
names sorted, and an empty prefix lists them all.

*(0.9.0)* **The store file: format versions 1 and 2.** The format is specified in
[`spec/SPEC-secretstore.md`](../spec/SPEC-secretstore.md); what follows is the contract in brief.
The 4 bytes at offset 0 are the magic `FST1` in every version, and the byte at offset 4 is the
format version. An entry is `name_len (u16 LE) | name | blob_len (u32 LE) | blob`, where `blob` is
a FAFN blob — identical in both versions, as are the per-name key context `krypto/store/v1|` +
name and the blob's AAD: its 54-byte header, which carries the store's `key_id`. krypto seals each
blob with `Alg::Aegis256` under the entry's key (derived with the store's salt), and writes the
entries sorted by name.

| Offset | Size | Version 1 (frozen) | Version 2 *(0.9.0)* |
|---|---|---|---|
| 0 | 4 | magic `FST1` | magic `FST1` |
| 4 | 1 | version = 1 | version = 2 |
| 5 | 16 | salt | salt |
| 21 | 16 | key_id | key_id |
| 37 | 32 | — | `key_check` = HMAC-SHA256(K_check, `"FST1" \|\| ver \|\| salt`) |
| 69 | 8 | — | `counter`, u64 LE: starts at 0, +1 on every write, reset to 0 on `rotate` |
| 77 | 32 | — | `container_mac` = HMAC-SHA256(K_mac, `header[0..77] \|\| entries`) |
| 37 / 109 | … | entries | entries |

`K_check` = HKDF-SHA256(master, salt, info = `krypto/store/v2|key-check`) and `K_mac` =
HKDF-SHA256(master, salt, info = `krypto/store/v2|container-mac`); both context strings are
frozen. MACs are compared in constant time. The v2 header is 109 bytes.

*(0.9.0)* **What `open` verifies.** *(0.10.0)* First, before anything is made, the path is looked
at (below): a path with no file name, or one that does not end in its file name, such as `sub/` or
`dir/.`, is `Format`; then something at the path that is not a regular file, a symbolic link
followed, is `Format`. If there is no file at the path, a new store is created and
the checks below do not apply, except that an open anchored above counter 0 fails with `Io`
(below). The lock is taken before the file is opened (below; a failure there is `Io`); an open
anchored above counter 0 first looks only whether there is a file (below).
Otherwise the checks run in this order, under the lock: the path opens, else `Io`, and is a
regular file, else `Format`; the size is within `MAX_STORE_BYTES` (the whole file, header
included, on read and on write), else `Format`; the file holds the magic `FST1` and the version byte, else `Format`; the
version byte is 1 or 2, anything else is `Format` with `unsupported store version N`, and a
version other than the one the open names is `Format` too, with the version the file is. A v1
file shorter than its 37-byte header is `Format`. On a **v2** file three checks then run,
before anything else in the file is interpreted: the file holds the whole 109-byte header, else
`Auth`; `key_check` matches, else `WrongKey` — the master key does not fit the file;
`container_mac` matches over `header[0..77]` followed by every byte after the header, else `Auth`
— the key fits, and the file is not what was written. Last, the structure parses — checked length
arithmetic, no panic on any input, valid UTF-8, legal names, no duplicate names, *(0.10.1)* at most `MAX_STORE_ENTRIES`
entries, else `Format`; in
a v2 file whose MAC holds, an invalid structure was written that way. So on a v2 file `open` itself
proves the master key and the file as a whole: a wrong key fails at `open` with `WrongKey`, and a
file cut short after its version byte, or a removed, swapped or injected entry, with `Auth`. A
changed salt or `key_check` gives `WrongKey` too and cannot be told from a wrong key, so a caller
that knows its key is the right one treats `WrongKey` as a changed file. On a **v1** file nothing extra is verified: `open`
still does not check the master key, and a wrong key shows as `Auth` from `get`.

*(0.9.0)* **Sticky versioning; new stores are v2.** A store is always written in the version it was
loaded in: every `put`, `delete` and `rotate` writes that same version, and `upgrade` is the one
operation that changes it. A store created new by `open` is **version 2** by default. Version 1
files remain readable and, once opened as v1, stay v1 until upgraded. A v2 file read by a pre-0.9.0
krypto is `Format` (`unsupported store version 2`). `open` reads both versions and says which one it
read (`version()`). An open that names a version accepts only a file of that version, and creates
one of that version when there is none: `open_with_version(path, master, version)` names 1 or 2 —
anything else is `Format`, before the path is looked at or the lock is taken — and
`open_with_min_counter` names 2. A file of another version is
refused with `Format`, and the error says which version the file is. `open` cannot tell a v1 file
from a v2 file that has been made into one: it reads it as v1, with what v1 protects and no more. A
caller that relies on what v2 adds names version 2.

*(0.9.0)* **`upgrade`: v1 → v2, one-way.** `upgrade(self)` consumes the handle and turns a
version 1 store into a version 2 one. All entries are decrypted and verified FIRST — any `Auth`
aborts with the file untouched and the error. The file is then written as version 2 in a single
atomic write. Salt, `key_id` and the per-name key context are unchanged, so the existing blobs
are re-wrapped, not re-encrypted. There is no way back: after an upgrade, binaries that accept
only version 1 report `unsupported store version 2`. On a store already at version 2 there is
nothing to upgrade: `upgrade` returns `Ok` with the store as it was and writes nothing. The v2
header is 72 bytes longer than the v1 header, so a v1 file within 72 bytes of `MAX_STORE_BYTES`
does not fit as v2: `upgrade` fails with `Format` and the file is untouched.

*(0.9.0)* **Rollback detection, anchored by the caller.** krypto is stateless — it stores nothing
outside the store file, so the anchor is yours. The v2 `counter` is covered by `container_mac`,
so it cannot be lowered without breaking the MAC; what remains is putting back an older,
still-valid copy of the whole file, and that is what the counter detects:
`open_with_min_counter(path, master, min_counter)` names version 2, so a v1 file is `Format` for
every `min_counter`, 0 included. It loads the store as `open` does and then fails with
`Error::Rollback { file_counter, min_counter }` when the file's `counter` is below `min_counter`.
The counter is compared only after the file has passed the checks above, so a counter that cannot
be trusted is never compared. Without an anchor, no freshness check is performed — on a v2 file,
`key_check` and `container_mac` are verified either way. A missing file is not a rollback: with
`min_counter` above 0 the open creates no store and fails with `Error::Io`, saying that the store
file is missing; the file is looked for before the lock is taken, so no lock file is made either,
unless the file is removed while the open runs. With 0 it creates an empty v2 store, as `open`
does.

*(0.9.0)* `version()`, `counter()` and `key_id()` are there for an anchor of your own: after each write,
keep the store's `key_id` and `counter` outside the file; when you open it, pass that counter as
`min_counter` and check that `key_id()` is the one you kept. The anchor is only as good as its
protection: keep it where whoever can write the store file cannot write it too. Someone who can
replace both can put back an older file and lower the anchor with it. A rotation starts a new generation,
with a new `key_id` and the counter at 0, and an upgrade starts version 2 at counter 0; start your
anchor again from there. A caller that names version 2 and does this knows that the file is a
state of that store that it wrote itself, and no older than the counter it kept. The anchored open
compares only the counter, never the `key_id`: without your comparison of `key_id()`, another
store's file under the same master key opens and passes, and so does a copy from before a rotation
to the same master key.

*(0.9.0)* The counter never wraps: a v2 store whose counter is at the maximum of a u64 refuses to
write.
`put`, and `delete` of a name that is in the store, fail with `Error::Hardening`, the error says that the counter is at its maximum
and that the store must be rotated, and nothing is written.

*(0.9.0)* **`key_id`.** 16 random bytes that krypto draws when a store is created and again at each
`rotate`. It names the store's current generation and is not secret. `key_id()` gives it from an
open store. `SecretStore::key_id_from_file(path)` reads it from the file without the master key:
it takes no lock, creates nothing and reads no more than the header, and the value is what the
file says and is **not authenticated**. It fails with `Io` if the file cannot be opened, a missing
file or a socket included, and with `Format` if it is not a store file: not a regular file, larger than
`MAX_STORE_BYTES`, the wrong magic, an unknown version, or shorter than the header of its version.
A FIFO at the path does not make it wait.
krypto keeps no record of which master key a store is under; a caller that wants that overview
keeps it, and can use `key_id` as the store's id in it. A store file is not tied to its path:
which file belongs where is the caller's to know, and `key_id` is what tells two stores apart.

*(0.8.2)* **A write that fails.** The directory is opened before the rename, so a directory that
cannot be opened fails the write while the old file still stands. A write that fails before the
rename leaves the file as it was, and `put` and `delete` leave the handle as it was. If only the
sync of the directory after the rename fails, `put`, `delete`, `rotate`, `upgrade`, and an `open`
that creates a new store return `Error::Io` although the change is in the file, and the error says
so; `put` and `delete` keep the change in the handle too. After `rotate` the file is then under
the new master key, and after `upgrade` it is version 2.

**What the store protects.** krypto protects the contents, in both versions: without the master
key nobody can read a value, or make or change one that `get` accepts. Who may write to the file
is the caller's to decide.

A **v1** file is not authenticated as a whole: whoever can write to it can remove an entry, or put
back an older copy of an entry or of the file, and `get` then answers `KeyNotFound` or returns the
older value (a copy from before a `rotate` gives `Auth`).

*(0.9.0)* A **v2** file is authenticated as a whole: `container_mac` covers the header and every
entry, and `key_check` proves the master key — both at `open`. Removing, swapping or injecting an
entry, or changing the key id or the counter, fails with `Auth` there; changing the salt or
`key_check` fails with `WrongKey`, as a wrong master key does. Two things remain. Putting back an
older, still-valid copy of the whole file is what the `counter` and `open_with_min_counter` answer
(above). And a v2 file made into a v1 file is read by `open` as v1, and stays v1 through the
writes that follow; only an open that names version 2 refuses it (above).

Writes go by path, and only the file's own name is guarded: whoever can write in the store's
directory, or in a directory above it, can redirect a write between its steps, so those
directories are yours to keep. A reader of the file learns more than names and sizes: from two
copies, which entry changed and, on a v2 file, how many writes lie between them; and the lock file
shows that a store is there. What krypto protects, against whom, and what it leaves to you is in
the [threat model](../spec/THREAT-MODEL.md).

On a **v1** file `open` does not check the master key: it reads the file and decrypts nothing, and
neither do `contains` and `list`. A wrong master key shows as `Auth` from `get`. A `put` under a
wrong master key stores that entry under that key (and replaces an entry of the same name, as
`put` always does): each key then reads only its own entries, and `rotate` fails with `Auth` and
leaves the file untouched. *(0.9.0)* On a v2 file `key_check` makes `open` itself fail with
`WrongKey` on a wrong master key.

*(0.7.2)* **One handle per file.** A `SecretStore` reads the whole file into memory and writes the
whole file back, so two handles on one file would overwrite each other's writes, and a change made
to the file by anything else while a handle is open is overwritten by that handle's next write.
Keeping to one handle per file is the caller's responsibility. krypto also guards it on its side:
`open` takes an exclusive lock for as long as the handle lives, and a second `open` of the same
file through the same path, in this or another process, fails at once with `Error::Io`
(`WouldBlock`). You can rely on that guard, or keep to one handle in your own code as well — your
choice. The lock is the kernel's (`flock`) on an empty `.<name>.lock` beside the path given to
`open`: it goes with the handle or the process, also after a crash, so it never goes stale. The
same file opened through another name, such as a link, takes another lock. *(0.10.0)* A path with
no file name, such as `/`, `.`, an empty path or one that ends in `..`, is refused with `Format`
before anything is made, the lock file included. So is a path that does not end in its file name,
such as `sub/` or `dir/.`, and a path at which something other than a regular file is found, such
as a directory or a FIFO; only if what is at the path changes while the open runs can such an
open leave a lock file. If the file name is not valid UTF-8, the lock
file is `.store.lock`, so two such stores in one directory, or one beside a store named `store`,
share one lock. If the lock file is replaced
or removed each time right after `open` has locked it, `open` gives up after three tries with
`Error::Io`. *(0.8.2)* A symbolic link at the lock file's
name is not followed, and something there that is not a regular file, such as a FIFO, is not used
as the lock: `open` fails with `Error::Io` either way, and a FIFO there does not make it wait.
`open` goes ahead without a lock only on a read-only file system, or when there is no lock file and
the process may not create one in the directory, where a write could not create its tmp file
either. The lock does not keep out someone who can write in the directory: they can remove or
replace the lock file. Whoever can open the lock file, also only for reading, can hold the lock
and make every `open` fail with `Io`. On a network filesystem the lock may not hold between
machines. *(0.9.0)* `close_inherited_fds` does not close the lock: while a store in the process
holds its lock, it refuses with `Error::Hardening` and closes nothing, so call it before opening a
store, or after every open store is dropped. Nor does the guard hold in one case inside the
program, and it gives no error: after a `fork` without `exec`, parent and child share the lock, and
it is held until both copies of the handle are gone. Both can write through their copies, and the
last to write overwrites what the other wrote: open the store after the fork, or use it in one
process only.

`rotate` *(0.6.0)* re-encrypts the whole store under a new master key: everything is decrypted
with the old one FIRST (if anything fails, the file is untouched), and a completely new file
with a fresh salt and a fresh generation id replaces the old one in a single atomic rename —
never a half-rotated store. `rotate` consumes the handle (it is bound to the old key) and gives a
new one back, bound to the new key. When it fails, the handle is consumed all the same and there
is no new one. Open the file again; it is unchanged, except in one case *(0.8.2)*: if only the
sync of the directory after the rename failed, the file is under the new master key, and the
`Error::Io` says so; reopen it with the new master key then.

*(0.9.0)* `rotate` keeps the file's version — a v2 store stays v2, a v1 store stays v1 — with a
fresh salt and a fresh key id, all entries re-sealed, and on a v2 file the `counter` reset to 0
with `key_check` and `container_mac` recomputed.

`rotate` holds every value of the store in locked memory at once, so the locked-memory limit
bounds how many entries a store can rotate; *(0.9.0)* `upgrade` decrypts them one at a time.

---

## `password` — passwords

Argon2id, in **two roles that must not be confused**:

| Role | Function | What you store |
|---|---|---|
| Is the password correct? | `hash` / `verify` | the PHC string |
| Give me the key this password unlocks | `derive_key` | **nothing** — only the salt |

```rust
pub enum Preset { Interactive, Balanced, High }
pub const MAX_PASSWORD_BYTES: usize = 1024;   // 0.9.0
pub const MAX_PHC_BYTES: usize = 512;         // 0.9.0

pub fn hash(password: &SecretString, preset: Preset) -> Result<String, Error>;
pub fn verify(password: &SecretString, phc: &str) -> Result<(), Error>;
pub fn derive_key(password: &SecretString, salt: &[u8], preset: Preset)
    -> Result<SecretBuf, Error>;
```

- `verify` is constant-time. `Auth` means the password does not match: a **wrong password**, or a
  PHC string that was cut short or altered but is still whole and inside the accepted ranges.
  `Format` means the PHC string cannot be read, is foreign, *(0.10.0)* lacks its salt or its hash,
  or lies outside the accepted ranges. Do not merge them.
- `hash` gives a PHC string for Argon2id, version 19 (`v=19`), with the preset's parameters, a
  random salt of 16 bytes and a hash of 32 bytes.
- *(0.8.2)* `verify` accepts **Argon2id, version 19** with the `v=19` field present, and parameters
  between the floor and a ceiling a little above `High`: `65 536 ≤ m ≤ 327 680` KiB (64–320 MiB),
  `2 ≤ t ≤ 5`, `1 ≤ p ≤ 5`. The ceiling is `High` plus a margin (m + 25 %, t + 1, p + 1) and moves
  with it. That is wider than what krypto writes: the parameters may come in any order, a string
  that leaves out `t` or `p` is read with Argon2's defaults (`t=2`, `p=1`), the salt may be 8 to 48
  bytes and the hash 10 to 64 bytes, and the length of the stored hash is the length of the output
  compared. Associated data (`data=`) of up to 32 bytes is accepted and given to Argon2; krypto
  never writes it. Anything else — Argon2i, Argon2d, version 16, a string without `v=`, a `keyid`
  (it names a secret key krypto does not have), parameters outside the range, *(0.10.0)* a string
  without its salt or without its hash — is `Format`,
  refused before Argon2 runs, so a stored string cannot make one call use more memory or time than
  that. *(0.10.0)* The message of such a `Format` never carries the salt or the hash, and names a
  refused algorithm as the string gives it.
- When the working memory of Argon2 cannot be had, `hash` and, *(0.9.0)*, `derive_key` answer
  `Hardening`, while `verify` answers `Format`; *(0.10.0)* when Argon2 cannot draw the salt for
  `hash` from the random source, `hash` answers `RandomSource`; when Argon2 fails in another way,
  `hash` answers `Hardening`, and `verify` and `derive_key` answer `Format`.
- `derive_key` requires a salt of **at least 16 bytes** and, *(0.8.2)*, at most
  `MAX_DERIVE_INPUT_BYTES` (1024); a shorter or longer salt is `Format`. The key it gives is 32
  bytes. The salt is not secret and is stored in plaintext next to the encrypted data.
- *(0.9.0)* The password of `hash`, `verify` and `derive_key` is at most `MAX_PASSWORD_BYTES`
  (1024) bytes, and the PHC string of `verify` at most `MAX_PHC_BYTES` (512) bytes; a longer one is
  `Format`, refused before Argon2 runs. The password is checked first, then the salt or the PHC
  string, and the PHC string before it is parsed. No string krypto accepts comes near 512 bytes.
  The password is already a `SecretString` in locked memory, up to `MAX_DATA_BYTES`, when its
  length is checked, so bound what you take from outside before you make it one.

> **Never store a verification hash next to the ciphertext.** If the password is wrong, the open
> fails by itself. A stored hash would additionally hand an attacker with the disk a separate
> oracle to guess against.

### The presets

The crate owns the numbers. You pick a profile and store its **name**, not the numbers.

| Preset | Memory | Intended for |
|---|---|---|
| `Interactive` | 64 MiB (t=3, p=2) | login |
| `Balanced` | 128 MiB (t=3, p=3) | the middle ground *(0.5.0; p = 3 from 0.6.0)* |
| `High` | 256 MiB (t=4, p=4) | high value, or anything an attacker can attack offline |

The floor is `m ≥ 64 MiB, t ≥ 2, p ≥ 1` — every preset sits on or above it, and *(0.8.2)*
`verify` refuses a PHC string below it. The numbers may be tuned: old PHC strings keep verifying
unchanged as long as they stay within the range `verify` accepts (the parameters live in the
string; *rehash on login* is the consumer's part of a raise), but **`derive_key` is
parameter-dependent** — a preset adjustment changes the key it yields.

---

## `sign` — signatures *(new in 0.5.0)*

*(0.10.0)* **Ed25519 and ECDSA P-256, used alone, are on the way out.** Neither holds against a
quantum computer. They work as before in this version and are marked as deprecated: a program that
uses them gets a warning when it is built. They are not removed at once: the removal comes some
time in 2027. At least two versions before the version that removes them, krypto adds a countdown
that names that version: in the deprecation note, in the documents and in the CHANGELOG. Move to the
hybrid signature, ML-DSA-65 with Ed25519 (`sign::mldsa65_ed25519_*`): make a new key pair, hand out
the new public key, and sign with it. A program that does not move stays on the version of krypto
it has.

*(0.10.0)* The old key may vouch for the new one during the move: its holder signs the new hybrid
public key with it, as a message, with the functions below. That reuses no key material, and no
function of krypto is made for it. Such a signature is no stronger than the old scheme, and the old
schemes have no context, so what the old key signs for this must not be mistakable for anything
else it signs; what that is, and whether to take a new key on such a signature, is for the caller to
decide ([Usage](Usage.md#signing-and-verifying)).

*(0.10.0)* ML-DSA-65 with Ed25519, the hybrid of RFC 10073 (`id-MLDSA65-Ed25519-SHA512`), is the
signature for new use, in the RFC's raw byte forms: a 64-byte private key (the ML-DSA-65 seed,
then the Ed25519 seed), a 1984-byte public key (the ML-DSA-65 public key, 1952 bytes, then the
Ed25519 public key) and a 3373-byte signature (the ML-DSA-65 signature, 3309 bytes, then the
Ed25519 signature).

*(0.10.0)* ML-DSA-65 alone (`sign::mldsa65_*`) is the signature for the key of an X.509
certificate: RFC 9881 gives that key and its signature, and TLS 1.3 signs its handshake with the
key. It is for a program whose certificate holds an ML-DSA-65 key and that signs or verifies with
the same key outside the handshake; where the caller is free to choose, what is new is signed with
the hybrid. Its forms are those of RFC 9881: the private key is PKCS#8 DER holding the 32-byte
seed, the seed form, 54 bytes; the public key is the 1952 bytes FIPS 204 encodes, as they stand in
the certificate; a signature is the 3309 bytes FIPS 204 encodes. The certificate itself is the
caller's.

Ed25519 with **raw** keys (32-byte seed/public, 64-byte signature) and ECDSA P-256 with a
**PKCS#8** private key, a **SEC1** public point (65 bytes, leading `0x04`; verification also takes
the 33-byte forms: compressed, leading `0x02` or `0x03`, and compact, leading `0x05`) and an
**ASN.1 DER** signature over SHA-256 — the same wire form as `ring`'s `ECDSA_P256_SHA256_ASN1`.
*(0.10.0)* Both are on the way out, and their nine functions, `ed25519_*` and `ecdsa_p256_*`, are
deprecated: each carries `#[deprecated(since = "0.10.0")]` with a note that says what to use, so a
build that calls one gets a warning, and from Python each call gives a `DeprecationWarning` with
the same note, after the arguments are converted and before the function runs: where warnings are
turned into errors, the call raises `DeprecationWarning` and krypto's function does not run. They
answer as before. The constants are not deprecated.

```rust
pub const ED25519_SEED_LEN: usize = 32;
pub const ED25519_PUBLIC_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MAX_ECDSA_P256_PUBLIC_BYTES: usize = 65;    // 0.9.0
pub const MAX_ECDSA_P256_SIG_BYTES: usize = 72;       // 0.9.0
pub const MAX_ECDSA_P256_PKCS8_BYTES: usize = 512;    // 0.9.0
pub const MLDSA65_ED25519_PRIVATE_LEN: usize = 64;    // 0.10.0
pub const MLDSA65_ED25519_PUBLIC_LEN: usize = 1984;   // 0.10.0
pub const MLDSA65_ED25519_SIG_LEN: usize = 3373;      // 0.10.0
pub const MLDSA65_ED25519_MAX_CONTEXT_BYTES: usize = 255;   // 0.10.0
pub const MLDSA65_PUBLIC_LEN: usize = 1952;   // 0.10.0
pub const MLDSA65_SIG_LEN: usize = 3309;      // 0.10.0
pub const MLDSA65_PKCS8_LEN: usize = 54;      // 0.10.0

pub fn mldsa65_ed25519_keypair() -> Result<(SecretBuf, Vec<u8>), Error>;   // 0.10.0
pub fn mldsa65_ed25519_public(private: &SecretBuf) -> Result<Vec<u8>, Error>;   // 0.10.0
pub fn mldsa65_ed25519_sign(private: &SecretBuf, context: &[u8], message: &[u8]) -> Result<Vec<u8>, Error>;   // 0.10.0
pub fn mldsa65_ed25519_verify(public: &[u8], context: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>;   // 0.10.0

pub fn mldsa65_keypair() -> Result<(SecretBuf, Vec<u8>), Error>;   // (PKCS#8 seed form, 1952B); 0.10.0
pub fn mldsa65_public(pkcs8: &SecretBuf) -> Result<Vec<u8>, Error>;   // 0.10.0
pub fn mldsa65_sign(pkcs8: &SecretBuf, message: &[u8]) -> Result<Vec<u8>, Error>;   // 0.10.0
pub fn mldsa65_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>;   // 0.10.0

pub fn ed25519_keypair() -> Result<(SecretBuf, [u8; ED25519_PUBLIC_LEN]), Error>;   // deprecated (0.10.0)
pub fn ed25519_public(seed: &SecretBuf) -> Result<[u8; ED25519_PUBLIC_LEN], Error>;   // deprecated (0.10.0)
pub fn ed25519_sign(seed: &SecretBuf, message: &[u8]) -> Result<[u8; ED25519_SIG_LEN], Error>;   // deprecated (0.10.0)
pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>;   // strict (0.8.2); deprecated (0.10.0)
pub fn ed25519_verify_relaxed(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>;   // 0.8.2; deprecated (0.10.0)

pub fn ecdsa_p256_keypair() -> Result<(SecretBuf, Vec<u8>), Error>;   // (PKCS#8, SEC1 65B); deprecated (0.10.0)
pub fn ecdsa_p256_public(pkcs8: &SecretBuf) -> Result<Vec<u8>, Error>;   // deprecated (0.10.0)
pub fn ecdsa_p256_sign(pkcs8: &SecretBuf, message: &[u8]) -> Result<Vec<u8>, Error>;  // DER; deprecated (0.10.0)
pub fn ecdsa_p256_verify(public_sec1: &[u8], message: &[u8], sig_der: &[u8]) -> Result<(), Error>;   // deprecated (0.10.0)
```

*(0.10.0)* **The hybrid.** `mldsa65_ed25519_keypair` draws the 64-byte private key straight into
locked memory and gives it with its public key; `mldsa65_ed25519_public` gives the public key of
a private key, the same bytes. `mldsa65_ed25519_sign` signs, as RFC 10073 gives it,
`M' = Prefix || Label || len(context) || context || SHA-512(message)`: the ML-DSA-65 half under
`Label` as its own context string and randomized, with randomness from krypto's own source, so
two signatures over the same message differ in that half; the Ed25519 half is deterministic.
`mldsa65_ed25519_verify` gives `Ok` only if both halves verify over the same `M'`. The context, at
most `MLDSA65_ED25519_MAX_CONTEXT_BYTES` (255) bytes and possibly empty, is part of what is
signed, so a signature made under one context does not verify under another; a key that signs
more than one kind of thing gives each its own context. A hybrid key pair is new: both halves are
generated fresh, and no function builds one from an existing Ed25519 key.

The checks come in this order, each before anything is hashed. `mldsa65_ed25519_sign`: a context
over 255 bytes, a message over `MAX_DATA_BYTES` and a private key that is not 64 bytes → `Format`;
then a failure of the random source → `RandomSource`, and a signing step that fails for a reason
no input can cause → `Hardening`. `mldsa65_ed25519_public`: a private key that is not 64 bytes →
`Format`. `mldsa65_ed25519_keypair`: locked memory that cannot be had → `LockedMemory`, and a
failure of the random source → `RandomSource`. `mldsa65_ed25519_public` and
`mldsa65_ed25519_keypair`: a public key that does not come out at 1984 bytes → `Hardening`, which
no input causes. `mldsa65_ed25519_verify`: a context over 255 bytes, a message over
`MAX_DATA_BYTES`, a public key
that is not 1984 bytes and a signature that is not 3373 bytes → `Format`, so an Ed25519 key or
signature handed to it is `Format`; then the Ed25519 half of the public key, its last 32 bytes,
under the strict rule of `ed25519_verify`: not a point, or not the canonical encoding of its
point → `Format`; then the halves: an ML-DSA-65 half that does not decode or does not verify →
`Auth`, and an Ed25519 half that fails the strict check (a key or an R of small order, an R that
is not a point, an S not below the group order, an equation that does not hold) → `Auth`, with
the same condition on S as for `ed25519_verify` (below). Which half failed is not said. The
ML-DSA-65 half of the public key, its first 1952 bytes, is taken as it is: any 1952 bytes decode
as a key, as at `mldsa65_verify`. The last
64 bytes of a hybrid signature are an Ed25519 signature over `M'`, not over the message, under the
Ed25519 half of the key, as RFC 10073 describes; the halves of a hybrid key are for that key only.

Signing is randomized, so the bytes of a hybrid signature do not identify it; RFC 10073 also says
the hybrid is not strongly unforgeable against an adversary with a quantum computer. Tested
against RFC 10073, Appendix E: the two published signatures verify with the published public key,
and a signature krypto makes with the published private key verifies with it.

*(0.10.0)* **ML-DSA-65 alone.** Pure ML-DSA with the empty context, as RFC 9881 prescribes: no
pre-hash, and no context of the caller's. `mldsa65_keypair` writes the private key itself, straight
into locked memory: the fixed 22-byte PKCS#8 prefix, then a 32-byte seed drawn from krypto's random
source into place; it gives the key with its public key. `mldsa65_public` gives the public key of
a private key, the same bytes. `mldsa65_sign` signs randomized, with randomness from krypto's own
source, so two signatures over the same message differ; a verifier cannot tell such a signature
from a deterministic one. Only the seed form is taken: inside `SecretBuf::expose`, krypto checks
that the first 22 bytes are that fixed prefix and hands ML-DSA the seed that follows, without a
copy. The expanded form, the form with both, and any other algorithm or parameters are `Format`. The bytes of a signature do not say which scheme
made them; the caller says so by the function it calls.

The checks come in this order. `mldsa65_sign`: a message over `MAX_DATA_BYTES` and a private key
that is not 54 bytes → `Format`; then a private key that is not the seed form for ML-DSA-65 →
`Format`; then a failure of the random source → `RandomSource`, and a signing step that fails for
a reason no input can cause → `Hardening`. `mldsa65_public`: a private key that is not 54 bytes,
then one that is not the seed form → `Format`. `mldsa65_keypair`: locked memory that cannot be had
→ `LockedMemory`, and a failure of the random source → `RandomSource`. `mldsa65_public` and
`mldsa65_keypair`: a public key that does not come out at 1952 bytes → `Hardening`, which no input
causes. `mldsa65_verify`: a message over `MAX_DATA_BYTES`, a public key that is not 1952
bytes and a signature that is not 3309 bytes → `Format`; then a signature that does not decode or
does not verify → `Auth`. A weak public key is accepted: whose key it is belongs to the caller.
Tested against RFC 9881, Appendix C: the published private key gives the published public key and
is, byte for byte, the prefix krypto writes followed by its seed, and the signature of the
self-signed certificate verifies; and against NIST's ACVP vectors: three key generation cases, and
the verification case with the empty context, which does not verify.

A signature that does not hold → `Auth`. For Ed25519, a seed that is not 32 bytes, a public key
that is not 32 bytes or not a point on the curve, and a signature that is not 64 bytes, are
`Format`; in a signature of 64 bytes,
an S that is not below the group order or an R that is not the canonical encoding of a point is
`Auth` (see below). For P-256, a private key that is not ECDSA P-256 in PKCS#8 DER is `Format`, and
a public key is `Format` unless it is a point on the curve other than
the identity, given as 65 bytes starting with `0x04` or as 33 bytes starting with `0x02`, `0x03` or
`0x05`; and a signature is `Format` unless it is ASN.1 DER of two integers r and s, each from 1 to
below the group order. Signing is RFC 6979 deterministic; the verifier also accepts randomized
signatures (same wire form). Tested against RFC 8032 (TEST 1+2) and RFC 6979 A.2.5.

An ECDSA signature is given as RFC 6979 computes it, with no rule on S, and `ecdsa_p256_verify`
accepts both (r, s) and (r, n − s): anyone can make a second valid signature from a first, so the
bytes of a signature cannot serve as its identity. Neither Ed25519 nor ECDSA P-256 separates one
use of a key from another: both sign the message as given, so a signing key serves one purpose;
the hybrid has its context for this.

*(0.9.0)* **Sizes.** The message of every sign and verify function is at most `MAX_DATA_BYTES`
(64 MiB); more is `Format`, checked first (*(0.10.0)* for the hybrid, right after the context).
For P-256, the public key is at most
`MAX_ECDSA_P256_PUBLIC_BYTES` (65), the signature at most `MAX_ECDSA_P256_SIG_BYTES` (72) and the
PKCS#8 private key at most `MAX_ECDSA_P256_PKCS8_BYTES` (512) bytes; a longer one is `Format`,
refused before it is parsed. `ecdsa_p256_verify` checks the message, the public key and the
signature in that order; `ecdsa_p256_sign` the message, then the key.

*(0.8.2)* **Two Ed25519
verifiers.** `ed25519_verify` is strict: a public key of small order (a *weak* key) or an R of
small order in the signature → `Auth`, and a public key that is not the canonical 32-byte encoding
of its point → `Format`. So `Ok` means the signature was made with the private key that belongs to
that public key. `ed25519_verify_relaxed` checks that the signature equation holds and, as
`ed25519_verify` does, refuses with `Auth` an R that is not the canonical encoding of a point; it
does not refuse weak keys, an R of small order or non-canonical key encodings, and for a weak key
anyone can make signatures that hold, without a private key. Use it only where such keys must be
accepted, never to check who signed with a public key that came from someone else. Keys from
`ed25519_keypair` and signatures from `ed25519_sign` verify with both. Both refuse, with `Auth`,
an S that is not below the group order, as long as no crate in your build turns on the
`legacy_compatibility` feature of `ed25519-dalek`; Cargo merges features across a build, and with
that feature both accept such an S if its top three bits are clear.

---

## `exchange` — X25519 key agreement *(new in 0.5.0)*

```rust
pub const X25519_KEY_LEN: usize = 32;

pub fn x25519_keypair() -> Result<(SecretBuf, [u8; X25519_KEY_LEN]), Error>;
pub fn x25519_public(secret: &SecretBuf) -> Result<[u8; X25519_KEY_LEN], Error>;
pub fn x25519_shared(secret: &SecretBuf, peer_public: &[u8]) -> Result<SecretBuf, Error>;
```

The primitive under sealed envelopes (RFC 7748) — the envelope **format** belongs to the
consumer, *(0.10.0)* with one exception: krypto's own envelope is `hpke`. `x25519_shared` rejects
a non-contributory result (a low-order peer point) with
`Auth`, and the result is keying *material*: run it through HKDF (`MasterKey::derive`) before
use. A private key or a peer public key that is not exactly 32 bytes is `Format`, checked before
the shared secret is computed. Tested against RFC 7748 §6.1.

The all-zero result is the only one refused, and key agreement authenticates no one. Different
peer public keys can give the same secret, since the top bit of a public key is ignored and
small-order components drop out. Authenticate the peer's public key by your own means, and bind
both public keys into the derivation, in the context or the salt.

---

## `hpke` — HPKE (RFC 9180) base mode, one-shot *(new in 0.10.0)*

```rust
pub const HPKE_KEM_X25519_ID: u16 = 0x0020;
pub const HPKE_KEM_XWING_ID: u16 = 0x647A;
pub const HPKE_KDF_ID: u16 = 0x0001;
pub const HPKE_AEAD_AES256GCM_ID: u16 = 0x0002;
pub const HPKE_X25519_ENC_LEN: usize = X25519_KEY_LEN;
pub const HPKE_XWING_ENC_LEN: usize = 1120;
pub const HPKE_XWING_PUBLIC_LEN: usize = 1216;
pub const HPKE_XWING_SECRET_LEN: usize = 32;
pub const HPKE_TAG_LEN: usize = 16;
pub const HPKE_HEADER_LEN: usize = 11;
pub const MAX_HPKE_ENVELOPE_BYTES: usize = MAX_DATA_BYTES + HPKE_HEADER_LEN + HPKE_XWING_ENC_LEN + HPKE_TAG_LEN;

pub enum Kem { XWing, X25519 }   // #[non_exhaustive]
pub enum Aead { Aes256Gcm }      // #[non_exhaustive]

pub fn hpke_kem_keypair() -> Result<(SecretBuf, Vec<u8>), Error>;
pub fn hpke_seal(recipient_public: &[u8], info: &[u8], aad: &[u8], plaintext: &SecretBuf) -> Result<Vec<u8>, Error>;
pub fn hpke_open(recipient_secret: &SecretBuf, info: &[u8], aad: &[u8], envelope: &[u8]) -> Result<SecretBuf, Error>;

pub fn hpke_upgrade(old_recipient_secret: &SecretBuf, new_recipient_public: &[u8], info: &[u8], aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, Error>;

pub fn hpke_kem_keypair_with(kem: Kem) -> Result<(SecretBuf, Vec<u8>), Error>;
pub fn hpke_seal_with(kem: Kem, aead: Aead, recipient_public: &[u8], info: &[u8], aad: &[u8], plaintext: &SecretBuf) -> Result<Vec<u8>, Error>;
pub fn hpke_open_with(kem: Kem, aead: Aead, recipient_secret: &SecretBuf, info: &[u8], aad: &[u8], envelope: &[u8]) -> Result<SecretBuf, Error>;

pub fn hpke_kem_public(kem: Kem, recipient_secret: &SecretBuf) -> Result<Vec<u8>, Error>;
```

Seal to a recipient's public key, open with the recipient's private key — HPKE base mode as a
one-shot operation (RFC 9180 §5.1.1). The envelope:

```text
magic "FAFH" (4) | version (1) | kem_id (2) | kdf_id (2) | aead_id (2) | enc | ciphertext || tag
```

The 11 bytes in front of `enc` (`HPKE_HEADER_LEN`) are the header: `FAFH`, version 1, and the
IANA HPKE codepoints of the suite, big-endian. `enc` and `ciphertext || tag` are RFC 9180's
single-shot output for that suite; `enc` is 1120 bytes for X-Wing and 32 for X25519, and the tag
is 16 bytes. The whole header is authenticated: it goes first in the associated data given to
the AEAD, before `aad`, and the three ids are also bound into the key schedule, so an envelope
with any header byte changed does not open. No nonce is carried: both sides derive it in the key
schedule. The AEAD is AES-256-GCM, the only one krypto offers for HPKE. krypto reads the
envelopes it makes; reading what other HPKE implementations write is not a goal.

`Kem` and `Aead` are the lists of the algorithms a header can name; HKDF-SHA256 is the only KDF.
Inside the crate the lists hold each entry's id, sizes and standing; none of these can be read
through `Kem` or `Aead`. The ids, and the sizes of `enc`, of an X-Wing key and of the tag, are
public as the `HPKE_*` constants above; an X25519 key is `exchange::X25519_KEY_LEN` (32) bytes.
The ids and the standings:

| Kind | Algorithm | Id | Standing |
|---|---|---|---|
| KEM | X-Wing (MLKEM768-X25519), `Kem::XWing` | 0x647A | the default |
| KEM | DHKEM(X25519, HKDF-SHA256), `Kem::X25519` | 0x0020 | offered by name |
| KDF | HKDF-SHA256 | 0x0001 | the default |
| AEAD | AES-256-GCM, `Aead::Aes256Gcm` | 0x0002 | the default |

The default is what is written when the caller names nothing; an entry offered by name is
written when the caller names it. For a KEM the recipient's public key carries the choice, so
`hpke_seal`, which names nothing, writes X25519 for a 32-byte key; the default KEM is the one
`hpke_kem_keypair` makes key pairs for and `hpke_upgrade` seals to. An entry is never removed: an
algorithm that is no longer good enough becomes read only, and is then still opened and upgraded
but not written, so a key pair or a seal for it is `Format`, also when the caller names it.

An algorithm is chosen in one of three ways:

- **By default, the newest.** `hpke_kem_keypair` makes a key pair for the default KEM, X-Wing: a
  32-byte private key and a 1216-byte public key. `hpke_seal` writes the KEM the recipient public
  key is for, told by its length — 1216 bytes is X-Wing, 32 bytes is X25519 (a key from
  `exchange::x25519_keypair`) — with HKDF-SHA256 and AES-256-GCM. `hpke_open` takes the
  algorithms from the header, so an envelope sealed with an older KEM opens as it is, and a magic,
  a version or an id krypto does not know fails hard, never silently: a magic with `Format`, a
  version or an id past it with `Auth`, as for a blob. The caller never migrates data to read it.
- **An upgrade.** `hpke_upgrade` opens an envelope with the private key it was sealed to, the
  algorithms taken from its header as in `hpke_open`, and seals the content again to a public key
  of the default KEM with the default AEAD, in one call. The caller does not say what it upgrades
  from or to.
- **By name.** `hpke_kem_keypair_with`, `hpke_seal_with` and `hpke_open_with` take the KEM and the
  AEAD from the caller as a `Kem` and an `Aead`, so a caller can hold its whole use to one
  algorithm.

`info` binds the envelope to its purpose in the key schedule; empty is `Format`, as in
`MasterKey::derive`. `aad` is the caller's associated data, authenticated after the header; it is
not stored in the envelope, so the same value must be given at open. Limits, all `Format`: `info`
at most `MAX_DERIVE_INPUT_BYTES` (1024), `aad` at most `MAX_AAD_BYTES` (1024), the plaintext at
most `MAX_DATA_BYTES`, and an envelope at most `MAX_HPKE_ENVELOPE_BYTES`. `hpke_seal` checks
`info`, `aad` and the plaintext, in that order, before any crypto runs, then the recipient public
key, which must be exactly 1216 or 32 bytes. A 1216-byte public key that the ML-KEM check of an
encapsulation key refuses is `Format` ("malformed X-Wing public key"). A non-contributory X25519
public key is `Auth`: an envelope sealed to it could be opened by anyone. So is an X-Wing public
key whose X25519 part, its last 32 bytes, is non-contributory: that part would add nothing
secret, and an envelope sealed to the X-Wing key of all zeros could be opened by anyone.

`hpke_open` checks, in this order: an envelope over `MAX_HPKE_ENVELOPE_BYTES` is `Format`;
shorter than 4 bytes or not starting with `FAFH`, `Format`; cut short of the 11-byte header,
`Auth`; a version other than 1, `Auth`; a `kem_id`, `kdf_id` or `aead_id` not in its list —
AES-128-GCM (0x0001) and ChaCha20Poly1305 (0x0003) among them — `Auth`; longer than
`MAX_DATA_BYTES` with the header, the `enc` of the named KEM and the tag, *(0.10.0)* `Auth`, since
krypto seals no such envelope and one within `MAX_HPKE_ENVELOPE_BYTES` has been changed, its
`kem_id` or its length (the largest X25519 envelope is 1088 bytes below
`MAX_HPKE_ENVELOPE_BYTES`, and a longer one is refused); `info` empty or over its limit, or `aad` over its limit, `Format`; cut
short of the `enc` of the named KEM, `Auth`; a body after `enc` shorter than the tag, `Auth`.
After those, a private key of the wrong length for the named KEM is `Format`, and a
non-contributory `enc`, a changed header, `enc` or body, a wrong key, or an `info` or `aad` other
than at sealing is `Auth`. So what is not an envelope at all, or is over
`MAX_HPKE_ENVELOPE_BYTES`, is `Format`, and past the magic every other fault of the envelope is
`Auth`, as for a blob: whoever changes an envelope past its magic, and leaves it within
`MAX_HPKE_ENVELOPE_BYTES`, cannot choose an answer that raises no alarm, except at
`hpke_open_with`, where an id changed to another algorithm krypto knows is `Format`. `Auth`
carries no message, so it does not say which fault it was;
`krypto-cli inspect` shows what a header names. The messages of `Format` carry lengths, ids and
algorithm names only.

`hpke_kem_keypair_with` makes a key pair for the named KEM: for `Kem::XWing` a 32-byte private key
and a 1216-byte public key, for `Kem::X25519` a 32-byte private key and a 32-byte public key. A
named KEM that is read only is `Format`, a failure of the random source is `RandomSource`, locked
memory that cannot be had is `LockedMemory`, and a key pair without the sizes of the named KEM is
`Hardening`, which no input causes.
`hpke_kem_keypair` is `hpke_kem_keypair_with` with the default KEM. `hpke_seal_with` seals as
`hpke_seal` does, with the named KEM and AEAD written into the header; after the checks of
`info`, `aad` and the plaintext, a recipient public key that does not have the length of the
named KEM is `Format`, and so is a named KEM or AEAD that is read only, all before any crypto
runs. `hpke_open_with` opens as `hpke_open` does, with one more check right after the ids in the
header have been found in their lists: an envelope whose `kem_id` or `aead_id` krypto knows but
is not the named one is `Format`, not `Auth`; an id krypto does not know is `Auth` before that
check, as in `hpke_open`. A read-only algorithm can be named there, since reading is never
refused.

*(0.10.0)* `hpke_kem_public` gives the public key of a private key for the named KEM: 1216
bytes for `Kem::XWing`, 32 bytes for `Kem::X25519`, the same bytes the key pair function gave
when the pair was made, so only the private key needs to be kept. The caller names the KEM the
key was made for, since the private key does not say: both private keys are 32 bytes, and any 32
bytes are a private key of either KEM. Naming another KEM than the key was made for is therefore
not an error; it gives a valid public key that is not the one that was handed out. Every KEM in
the list can be named, a read-only one included, since nothing is written. A private key that is
not 32 bytes is `Format`, with a message that names the KEM and both lengths, before anything is
computed; a result without the public-key length of the named KEM is `Hardening`, which no input
causes. The stack is overwritten afterwards, on success and on failure.

`hpke_upgrade` uses the same `info` and `aad` for the opening and for the new seal, and the
content stays in a `SecretBuf` in between. The checks of `hpke_open` on the envelope, `info` and
`aad` that come before any crypto run first, in its order. Then, before the envelope is opened,
the new public key is checked completely, and it is refused with `Format` in three ways, each
with a message about the new recipient public key: when it is not an X-Wing key (1216 bytes),
when the ML-KEM check of an encapsulation key refuses it, and when its X25519 part, its last 32
bytes, is non-contributory (which `hpke_seal` answers with `Auth`). Only then is the envelope
opened, with the errors of `hpke_open`: a wrong old private key, a changed envelope, or an `info`
or `aad` other than at sealing is `Auth`. So `Auth` from an upgrade is always about what was
opened, never about the new key. An envelope that already names X-Wing and AES-256-GCM is sealed
again all the same. The KEM belongs to the key, so an upgrade needs a new key pair, and the old
private key still opens the old envelope. An upgrade protects the copy that is kept from then on;
a copy of the old envelope that someone has already recorded is as exposed as it was.

Base mode authenticates no one (RFC 9180 §9.1.2, §9.8): authenticate the recipient's public key
by your own means.

Tested against two published vectors, at the inner steps. RFC 9180's machine-readable vectors,
base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM: the DHKEM step gives the
shared secret, the key schedule gives the key and the base nonce, and the first encryption gives
the ciphertext, which opens again. draft-ietf-hpke-pq-05, Appendix A.5, base mode with X-Wing,
HKDF-SHA256 and ChaCha20Poly1305: the public key made from the private key, the shared secret
from decapsulation, and the key and base nonce from the key schedule with that vector's suite id.
No published vector has X-Wing with AES-256-GCM, and krypto offers no ChaCha20Poly1305 for HPKE,
so the AEAD step of the X-Wing suite is not checked against a vector. *(0.10.0)* It is checked
against other code: an X-Wing envelope with AES-256-GCM, sealed once to that vector's key pair
by code that shares no cryptographic library with krypto (`tests/hpke.rs` says what it is), is
kept as a fixed test file and opens with `hpke_open`. Two envelopes made once by
this code, one for each KEM, must open for as long as the format is frozen.

---

## `hex` — canonical hex *(new in 0.5.0)*

```rust
pub fn encode(bytes: &[u8]) -> Result<String, Error>;  // lowercase; a Result from 0.9.0
pub fn decode(s: &str) -> Result<Vec<u8>, Error>;      // fail-closed: [0-9a-f] only, even length
```

One canonical form: `decode` rejects UPPERCASE on purpose — two spellings of the same bytes must
not be able to exist in signed forms and fingerprint comparisons. What `decode` rejects is
`Error::Format`; *(0.8.2)* the message for an invalid character names neither the character nor
where it is. *(0.9.0)* The output buffer is reserved with `try_reserve_exact`: a failed
reservation is `Error::Hardening` instead of an abort; a length the system promises but cannot back
still fills the memory.

`hex` and `base64` are for public values: their time depends on the data, and they work in
ordinary memory, which is not wiped when decoding fails.

*(0.9.0)* The limit is on the bytes: `encode` takes at most `MAX_DATA_BYTES` (64 MiB), and `decode`
a text of at most twice that, the hex of `MAX_DATA_BYTES` bytes, so `decode` takes whatever
`encode` makes. More is `Format`, refused before any memory is reserved; for `decode` it is the
first check. `encode` reserves its output with `try_reserve_exact` too, and a failed reservation
is `Hardening`.

---

## `base64` — canonical base64 *(0.5.1)*

```rust
pub fn encode(bytes: &[u8]) -> Result<String, Error>;        // STANDARD, padded (PEM body); a Result from 0.9.0
pub fn encode_nopad(bytes: &[u8]) -> Result<String, Error>;  // the ssh fingerprint form; a Result from 0.9.0
pub fn decode(s: &str) -> Result<Vec<u8>, Error>;            // fail-closed, requires padding
pub fn decode_nopad(s: &str) -> Result<Vec<u8>, Error>;      // fail-closed, rejects padding
```

Same philosophy as `hex`: one spelling — whitespace, wrong padding and non-canonical trailing
bits are rejected, as `Error::Format`. *(0.8.2)* The message for an invalid character names
neither the character nor where it is. Keys and signatures on the wire are still HEX; base64 exists
only for formats that ARE base64 by nature (`SHA256:<base64-no-pad>` fingerprints, PEM).
*(0.9.0)* `decode` and `decode_nopad` reserve the output buffer with `try_reserve_exact`: a failed
reservation is `Error::Hardening` instead of an abort; a length the system promises but cannot back
still fills the memory.

*(0.9.0)* The limit is on the bytes: `encode` and `encode_nopad` take at most `MAX_DATA_BYTES`
(64 MiB), and `decode` and `decode_nopad` decode to at most that many, so they take whatever the
encoders make. A text longer than the encoding of `MAX_DATA_BYTES` bytes (padded for `decode`,
unpadded for `decode_nopad`) is `Format`, the first check; so is a padded text of that length that
would decode to more, with one `=` or none where the encoding of `MAX_DATA_BYTES` bytes has two.
Both are refused before any memory is reserved. The encoders reserve their output with
`try_reserve_exact`, and a failed reservation is `Hardening`.

---

## Root utilities *(new in 0.5.0)*

```rust
pub fn sha256(data: &[u8]) -> [u8; 32];                     // FIPS 180-4 — fingerprints
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool;                   // constant-time; length mismatch → false
pub fn random_bytes(len: usize) -> Result<Vec<u8>, Error>;  // OS CSPRNG for NON-secrets, at most MAX_RANDOM_BYTES (0.7.3)
pub fn random_bytes_with_limit(len: usize, limit: usize) -> Result<Vec<u8>, Error>; // 0.7.3
pub const MAX_RANDOM_BYTES: usize = 1 << 20;                // 0.7.3
pub const MAX_DATA_BYTES: usize = 64 * 1024 * 1024;         // 0.9.0 — the shared limit on an amount of data
```

`sha256` is not authentication (use `hmac_sha256`) and not passwords (use `password`).
*(0.9.0)* `sha256` and `ct_eq` have no size limit: they cannot fail and reserve no memory.
`random_bytes` is for salts/ids/jitter — secrets go in `SecretBuf::random`.

*(0.7.3)* **The size of one call is capped.** `random_bytes` and `SecretBuf::random` give at most
`MAX_RANDOM_BYTES` (1 MiB) per call; more is `Format`. A program that needs more in one call states
its own cap with `random_bytes_with_limit(len, limit)` or `SecretBuf::random_with_limit(len, limit)`:
`len` above `limit` is `Format`. The cap is per call, never a setting for the process. Memory that
cannot be had is `Hardening` for `random_bytes` and *(0.10.0)* `LockedMemory` for
`SecretBuf::random`, never a crash; a random source that does not answer is *(0.10.0)*
`RandomSource` for both; a high `limit` is your choice, and a length the system
promises but cannot back still fills the memory.

---

## `harden` — process hardening

```rust
pub fn harden_process() -> Result<(), Error>;       // core dumps off + non-dumpable (Linux)
pub fn no_new_privs() -> Result<(), Error>;         // never gain privileges (PR_SET_NO_NEW_PRIVS)
pub fn close_inherited_fds() -> Result<(), Error>;  // closes EVERYTHING above stderr (close_range, Linux 5.9+, glibc 2.34+)
pub fn drop_filesystem(dir: impl AsRef<Path>) -> Result<(), Error>; // chroot into an EMPTY dir, the process inside it
```

On Linux, the platform krypto supports, all of them are **fail-closed**: if the call cannot
deliver, you get `Err` — never silent degradation. On other systems `no_new_privs` and
`close_inherited_fds` fail with `Hardening`, and so does `drop_filesystem` once it has checked the
directory; `harden_process` only sets the core-dump limit to zero and reports success, and fails
with `Hardening` only if it cannot set that limit. Each step
is its own deliberate choice. Recommended order: `harden_process()` and
`no_new_privs()` first in `main` · `close_inherited_fds()` early, before opening your own files
and before starting other threads, since a descriptor another thread has open is closed under it
(NB: it also kills deliberately inherited sockets, e.g. socket activation — hence a separate
call) · `drop_filesystem(dir)` **after** key material is read — irreversible, needs privileges
(root or `CAP_SYS_CHROOT`), and the directory must be empty (verified before the chroot).
*(0.7.3)* Use a directory only root can write to, such as `/var/empty`. The chroot applies to the
directory that was checked, and the root changes as the last step, with the process already
inside; on `Err` the root has not changed and the process stands where it stood, unless stepping
back out of the directory fails too; then it stays in the directory, and the error says so. After
the chroot krypto needs no filesystem, with two exceptions. An open `SecretStore` can no longer
write its file, since writes go by path and the path now resolves inside the new root. And
randomness comes from the `getrandom` syscall (Linux 3.17 and later), but where that call is
unavailable or blocked (`ENOSYS`, or `EPERM` from a seccomp filter), the `getrandom` crate reads
`/dev/urandom` instead on most Linux targets, x86-64 and AArch64 among them, through a descriptor
it keeps open; if it had not opened it before the chroot, random calls fail with `RandomSource`
*(0.10.0)*.
AEAD, KDF, signing and passwords touch no files. A directory that is missing or cannot be opened
or read is `Io`; one that is not a directory or is not empty, and any failure from the step into
it up to the change of root, are `Hardening`.

*(0.9.0)* While a [`SecretStore`](#secretstore--encrypted-store-on-file) in the process holds its
lock, `close_inherited_fds` refuses with `Hardening` and closes nothing, since closing the lock
would let a second `open` of that file succeed: call it before opening a store, or after every
open store is dropped. A store opened without a lock, on a read-only file system or where no lock
file can be made, does not count. Call it before anything has asked for random bytes, too (see
what the steps leave open, below).

What the steps leave open: a later change of user or group id resets the mark `harden_process` sets
to the machine's setting, so call it again after one, and crash handlers inside the process are not
reached by it. `close_inherited_fds` also closes descriptors libraries hold, and the `/dev/urandom`
descriptor where the `getrandom` crate has fallen back to it. Where `close_inherited_fds` works at
all (Linux 5.9 and later, with glibc 2.34 or later), the kernel has the `getrandom` call (Linux 3.17), so that fallback is in
use in two cases: where a seccomp filter blocks the call (`ENOSYS` or `EPERM`), and in a program
linked statically against glibc, where the `getrandom` crate does not find the function at run time.
*(0.9.0)* After closing, `close_inherited_fds` asks the random source for one byte. Where the
`/dev/urandom` descriptor was open before the call, the source no longer answers: the call returns
`RandomSource` *(0.10.0)*, with the descriptors closed, and krypto hands out no random bytes for
the rest of the process's life, also once another file has the descriptor's number. Everything
that needs them answers `RandomSource`: drawing random bytes, making a secret or a key, sealing,
hashing a password, and creating or writing a store, and *(0.10.0)* making a hybrid, an
ML-DSA-65 or an HPKE key pair, signing with the hybrid or with ML-DSA-65, `hpke_seal`, `hpke_seal_with` and `hpke_upgrade`. A test that
fails for another reason, such as a `/dev/urandom` that cannot be opened, is answered the same
way. A later `close_inherited_fds` closes again and answers `RandomSource` again. So the call
must still come before anything has asked for random bytes. Where the fallback is in use and
nothing had asked for random bytes before, the test itself makes the
`getrandom` crate open `/dev/urandom`, so one descriptor is open above stderr when the call returns
`Ok`. The test covers krypto's own requests for random bytes: not other code in the program that
reads random bytes, through the `getrandom` crate or a descriptor of its own, nor a file another
thread opens between the closing and the test. Such other code can read, without an error, from
whatever is opened next under the closed number. `drop_filesystem` does not hold against a process
that keeps the privilege to change its root, so giving that up afterwards is yours, and descriptors
opened before it stay usable. The steps, and what each leaves open, are in
[SPEC-memory](../spec/SPEC-memory.md).

Hardening is process-local: it protects the process that calls it. *(0.8.0)* From Python,
`krypto-py` hardens the Python process with these same functions.

One protection lies outside the process, and krypto cannot turn it on: the Linux kernel setting
`init_on_free=1`, set on the kernel command line by whoever runs the machine, makes the kernel
overwrite memory with zeros when it is released to it. krypto recommends turning it on, so that
ordinary memory a secret has passed through, above all the Argon2 working memory of
`password::hash` and `verify`, is not left readable once it has gone back to the kernel. With
glibc's allocator at its default settings, a block as large as that working memory goes back as
soon as it is released; another allocator, or other settings, can keep it in the process. See
[What is left on the stack](#what-is-left-on-the-stack-082).

---

## `error` — `Error`

```rust
pub enum Error { Io(std::io::Error), Hardening(String), Format(String), Auth, KeyNotFound, WrongKey, Rollback { file_counter: u64, min_counter: u64 }, LockedMemory(String), RandomSource(String) }   // Rollback: 0.9.0; LockedMemory, RandomSource: 0.10.0
```
`#[non_exhaustive]`. Implements `Display`, `std::error::Error` (its `source()` is the inner
`io::Error` for `Io`, and `None` for the others) and `From<std::io::Error>`.

| Variant | Means |
|---|---|
| `Io` | file or directory: also a store that is already open through another handle, a lock file that is a symbolic link or not a regular file, and a store write whose file is replaced but whose directory could not be synced afterwards, so the change is in the file; *(0.9.0)* also a store file that `open_with_min_counter` with `min_counter` above 0 did not find |
| `Hardening` | a protection step or the environment failed: process hardening, ordinary memory that cannot be reserved, Argon2 failing in `password::hash` other than in drawing the salt, and an internal step no input can cause — never a verdict on the data; treated fail-closed. *(0.9.0)* Also `password::derive_key` when the working memory for Argon2 cannot be had. *(0.9.0)* Also a `SecretStore` write refused because the store's counter is at its maximum: rotate the store. *(0.9.0)* Also `close_inherited_fds` while a `SecretStore` in the process holds its lock: call it before opening a store. *(0.10.0)* Locked memory and the random source have answers of their own, `LockedMemory` and `RandomSource` |
| `LockedMemory` | *(0.10.0)* locked memory for a secret could not be had: its pages could not be mapped, fenced, locked or excluded from dumps, it is too large to map, or the page size could not be read; the usual cause is `RLIMIT_MEMLOCK` (see `SecretBuf`). The secret is not made — never a verdict on the data; treated fail-closed |
| `RandomSource` | *(0.10.0)* the random source did not answer: a request to the operating system for random bytes failed, krypto's own or the one Argon2 makes for the salt of `password::hash`, or `close_inherited_fds` found the source closed, after which every request for random bytes answers `RandomSource`: call it before anything asks for random bytes. Never a verdict on the data; treated fail-closed |
| `Format` | the input had the wrong shape. *(0.7.3)* Data that is not a krypto blob, a key of the wrong length or encoding, a signature of the wrong length, or a malformed PHC string, encoding or parameter, such as an empty `info`. *(0.9.0)* Not a krypto blob means shorter than its 4-byte magic, or not starting with `FAFN`. *(0.9.0)* An input over its size limit, a blob over its limit included. *(0.10.0)* Data that is not a krypto HPKE envelope: shorter than its 4-byte magic, or not starting with `FAFH`; an envelope over `MAX_HPKE_ENVELOPE_BYTES`; and at `hpke_open_with`, an envelope that names a KEM or AEAD krypto knows but not the named one. For a `SecretStore`: *(0.10.0)* at an open, a store path with no file name or one that does not end in its file name, and something other than a regular file at the store path, a socket included; not a store file, an unknown version, an invalid structure, or *(0.9.0)* another version than the open names, and a name that breaks the name rules at `get` or `delete` |
| `Auth` | **wrong key, wrong password, or someone tampered** — *(0.7.3)* any change to a blob past its `FAFN` magic, a header cut short past the magic included *(0.9.0)*, that leaves the blob within its size limit *(0.9.0)*, and a key id in a `SecretStore` that does not match. *(0.9.0)* At the open of a v2 store file: the file is not what was written — cut short of its header, or the master key fits and something else was changed, added or removed. *(0.10.0)* Any change to an HPKE envelope past its `FAFH` magic — cut short of its header, its `enc` or its tag, a version or an algorithm id krypto does not know, or longer than the KEM its header names allows, included — that leaves it within `MAX_HPKE_ENVELOPE_BYTES`, except at `hpke_open_with` an id changed to another algorithm krypto knows; and the wrong private key |
| `KeyNotFound` | the name does not exist in the store |
| `WrongKey` | the key does not fit *(0.5.0)*. *(0.9.0)* At the open of a v2 store file: the master key does not fit the file; a changed salt or `key_check` gives the same answer, so a caller that knows its key is the right one treats it as a changed file. No blob function returns it: a blob opened with a key of another generation is `Auth`. It is also the answer for a caller's own code that routes blobs between key generations |
| `Rollback { file_counter, min_counter }` | *(0.9.0)* only from `SecretStore::open_with_min_counter`: a v2 store file whose `counter` (`file_counter`) is below the caller's minimum (`min_counter`) — an older copy of the file may have been put back. Distinct from `Auth`, which means the content itself does not verify |

No variant carries key material or plaintext.

*(0.9.0)* In a blob every change past the magic is `Auth`, except a blob made larger than its
limit. *(0.10.0)* So it is in an HPKE envelope, except an envelope made larger than
`MAX_HPKE_ENVELOPE_BYTES` and, at `hpke_open_with`, an id changed to another algorithm krypto
offers, which are `Format`. Outside
these two, a writer of stored data can sometimes get another answer: `Format` for a store file with
a changed magic or version byte, or cut to less than those five bytes, or made larger than `MAX_STORE_BYTES`, or replaced by something that is not a regular file, a v1 file cut short,
broken or *(0.10.1)* given more than `MAX_STORE_ENTRIES` entries, or a PHC string changed until it no longer reads; `WrongKey` for a changed salt or
`key_check` of a v2 file; `Io` for a store file made unreadable. A caller
that stores krypto's data where others can write treats an unexpected `Format`, `WrongKey` or `Io`
on data it wrote itself as a warning.
[SPEC-answers](../spec/SPEC-answers.md) gives every class, and where a writer can choose one.

**The distinction that is the whole point:** `Auth` means that what was given does not verify —
tampering, or for a blob a wrong key — and **should be alarmed on**. `WrongKey` means that the key
is not the one for this data, and says nothing against the data. *(0.9.0)* At the open of a v2
store file the library gives both: `WrongKey` when the master key does not fit the file, `Auth` when the file
is not what was written. For a blob the library gives `Auth` in both cases, so a caller that holds
several key generations reads `blob_key_id` and picks the key before it opens; then a blob from
another generation is routed, not alarmed on.

---

## Trait implementations

Part of the contract on equal footing with the functions — especially the **absent** ones:

| Type | Impls |
|---|---|
| `SecretBuf` | `Drop`, `Debug`, `Display` *(always redacted)*, `Send`, `Sync` |
| `SecretString` | `Debug`, `Display`, `Send`, `Sync` *(no own `Drop` — the inner buffer carries it)* |
| `Error` | `Debug`, `Display`, `std::error::Error`, `From<std::io::Error>` |
| `Alg` | `Clone`, `Copy`, `PartialEq`, `Eq`, `Debug` |
| `hpke::Kem`, `hpke::Aead` | `Clone`, `Copy`, `PartialEq`, `Eq`, `Debug` |
| `Preset` | `Clone`, `Copy`, `Debug` |
| `MasterKey`, `DerivedKey`, `SecretStore<'a>` | `Send`, `Sync` and the other auto traits; **no written or derived impl** |

No secret-bearing type has `Clone`, `Serialize`, `PartialEq` or `Default` — absence is
enforcement. The modules `sign`/`exchange`/`hex`/`base64` are free functions + constants.

---

## Python — `krypto-py` *(0.8.0)*

The same API from Python 3.11 or newer: `pip install krypto-py`, then `import krypto_py`. Every
function, type, constant and module in this document exists there, with the same name, and does the
same thing; there is no function that only one of them has, and a test fails the build if a name is
on one side only. What differs is what can be guaranteed (below). What one seals, stores, signs or
hashes, the other opens, reads and verifies. How to use it, with examples: **[Python](Python.md)**.

How the Rust forms read in Python:

| Rust | Python |
|---|---|
| `krypto::seal`, `krypto::sign::ed25519_sign`, … | `krypto_py.seal`, `krypto_py.sign.ed25519_sign`, … — the modules `sign`, `exchange`, `hpke`, `password`, `hex`, `base64`, `harden` and `error` too |
| `&[u8]`, `Vec<u8>`, `[u8; N]` | `bytes`; a wrong length for `[u8; N]` is `FormatError` |
| `&str`, `String` | `str`; a `str` with no UTF-8 form (a lone surrogate) is Python's `UnicodeEncodeError`, raised before krypto runs |
| `impl AsRef<Path>` | `str` or a path object |
| `usize`, `u8`, `u64` | `int`; a negative number, or one too large for the Rust type, is Python's `OverflowError`, raised before krypto runs |
| A function on a type without `self`: `SecretBuf::from_vec`, `MasterKey::from_bytes`, `SecretStore::open`, … | A static method on the class: `SecretBuf.from_vec(…)`, `MasterKey.from_bytes(…)`, `SecretStore.open(…)`, … |
| `Result<T, Error>` | `T`, or an exception; *(0.9.0)* so `hex.encode`, `base64.encode` and `base64.encode_nopad` return a `str` or raise |
| `Error::Io`, `Hardening`, `Format`, `Auth`, `KeyNotFound`, `WrongKey`, `Rollback` *(0.9.0)*, `LockedMemory` *(0.10.0)*, `RandomSource` *(0.10.0)* | `IoError`, `HardeningError`, `FormatError`, `AuthError`, `KeyNotFoundError`, `WrongKeyError`, `RollbackError`, `LockedMemoryError`, `RandomSourceError`, all subclasses of `krypto_py.Error`, which is a subclass of `Exception`; `LockedMemoryError` and `RandomSourceError` are subclasses of `HardeningError`, so a program that catches `HardeningError` catches them too; they are at the module root and in `krypto_py.error`. `RollbackError` has the attributes `file_counter` and `min_counter` |
| `VERSION` | `VERSION`; `__version__` is the same version as Python spells it (`0.10.0-rc1` is `0.10.0rc1`), the same value for a release |
| `SecretBuf::len`, `SecretString::len` | `len()`, and also Python's `len(secret)` |
| `Alg::Aegis256`, `Preset::High`, `hpke::Kem::XWing`, `hpke::Aead::Aes256Gcm`, … | `Alg.Aegis256`, `password.Preset.High`, `hpke.Kem.XWing`, `hpke.Aead.Aes256Gcm`, …; all four compare with `==`, though Rust's `Preset` has no `PartialEq`. They also compare equal to their position as an `int` (0, 1, 2 — not the blob's `alg_id` or the HPKE id), and they are not hashable |
| A value taken by value: `MasterKey::from_bytes(SecretBuf)`, `SecretStore::rotate(self, …)`, `SecretStore::upgrade(self)` | The object is consumed, also when the operation itself fails, and also when `upgrade` on a v2 store writes nothing; using it afterwards is a `ValueError`. An argument of the wrong type is rejected with `TypeError` before anything is consumed |
| `expose(\|b\| …)`, `expose_str(\|s\| …)` | `expose(f)`, `expose_str(f)`: `f` is called with a copy, and what it returns is returned |
| *(0.10.0)* `SecretBuf::fill_with(len, \|out\| …)`, `SecretBuf::fill_with_limit(len, limit, \|out\| …)` | `SecretBuf.fill_with(len, fill)`, `SecretBuf.fill_with_limit(len, limit, fill)`: over the limit is `FormatError` and locked memory that cannot be had is `LockedMemoryError`, and on either `fill` is not called; nor is it when Python cannot make the `bytearray`, which raises Python's own exception; otherwise `fill` is called once with a `bytearray` of `len` zero bytes, also for `len` 0, and what it returns is ignored; an exception from `fill` comes through as it is, also when `fill` changed the length too, and no secret is made; a `bytearray` whose length `fill` changed is `FormatError` |
| `SecretStore<'a>` borrows the `MasterKey` | `SecretStore` keeps the `MasterKey` object alive |
| `Debug` (redacted, where the type has it) | `repr()` on every class, and so printing, never the contents: `SecretBuf([REDACTED], len=N)` (`SecretBuf(<consumed>)` once consumed), `SecretString([REDACTED], len=N)`, `MasterKey([REDACTED])`, `DerivedKey([REDACTED])`, `SecretStore` |

### What is guaranteed, and where Python differs

| | Rust | Python |
|---|---|---|
| `SecretBuf`, `SecretString`, `MasterKey`, `DerivedKey`, and in a `SecretStore` the keys and the plaintext it returns | In locked memory, kept out of core dumps on Linux, guard pages, wiped on drop; a store's names and sealed blobs are in ordinary memory | The same: the objects hold Rust memory |
| What goes in | Moved in, or zeroized by `from_vec`; *(0.10.0)* or written by `fill_with` and `fill_with_limit` straight into locked memory | Copied in. The `bytes` or `str` passed stays as Python keeps it, neither locked nor wiped; a `bytearray` given to `SecretBuf.from_vec` is zeroed, also when the call fails. *(0.10.0)* `SecretBuf.from_vec` and `SecretString.from_string` compare the length (of a `str`, in UTF-8 bytes) with `MAX_DATA_BYTES` before krypto copies anything; over it is `FormatError`. For a `str` with characters outside ASCII the interpreter first makes the UTF-8 form, inside the `str` object, to give that length. *(0.10.0)* `SecretBuf.fill_with` and `fill_with_limit` have the same names as in Rust, not the same protection: the buffer `fill` writes into is a `bytearray` in ordinary memory; what it holds when `fill` returns is copied into locked memory, by way of one more copy in ordinary memory that krypto wipes, and the `bytearray` is then overwritten with zeros, also when `fill` raises or changed its length. So in Python they protect no more than `SecretBuf.from_vec` with a `bytearray` does. The overwrite covers the `bytearray` as it is when `fill` is done. If `fill` changed its size, the interpreter may have moved or cut its storage, and what it left behind there krypto cannot reach: one more reason the protection in Python is not that of the library |
| What comes out | Seen inside the closure, in locked memory | `expose` and `expose_str` hand `f` a Python copy, neither locked nor wiped. `open` and `get` return a `SecretBuf`, so plaintext stays locked until exposed. *(0.10.0)* When Python has no memory for the `bytes` or `str` of the answer, `SecretBuf.expose` and `SecretString.expose_str` (before `f` is called), `seal`, `seal_with_aad`, `reseal`, `reseal_with_aad`, `random_bytes`, `random_bytes_with_limit`, `hpke.hpke_seal`, `hpke.hpke_seal_with`, `hpke.hpke_upgrade`, `hex.encode`, `hex.decode`, `base64.encode`, `base64.encode_nopad`, `base64.decode` and `base64.decode_nopad` raise Python's own exception, `MemoryError`. The other answers in `bytes` are small (a key id, a MAC, a hash, a public key, a signature); when Python has no memory even for one, the call raises `pyo3_runtime.PanicException` |
| Locked memory | Counted against `RLIMIT_MEMLOCK` of the process | The same, in the Python process |
| `fork` | The child's copies of locked pages are not locked | The same |
| `harden` | Applies to the process | Applies to the Python process; `close_inherited_fds` closes the interpreter's own descriptors too |
| The GIL | — | *(0.8.2)* The module declares that it needs the GIL (`gil_used = true`): krypto-py is built and tested only with Python that has the GIL, not on a free-threaded Python. Apart from the calls and the waits the next row names, which release it, krypto's own code keeps the GIL while it runs, so other threads wait; a function passed in, as to `expose` or `fill_with`, is Python code, and Python switches threads during it as usual |
| Long calls | — | `password::hash`, `verify` and `derive_key` release the GIL, so threads that run them at once each take Argon2's memory, 64 to 320 MiB per call; the salt of `derive_key` must be `bytes` (a `bytearray` or `memoryview` is a `TypeError`), so it cannot change while Argon2 runs; *(0.9.0)* `MasterKey.from_secret_file` releases the GIL too, so other threads keep running while it waits for the writer of a pipe; *(0.10.0)* so do the calls of `SecretStore` that read or write its file, `open`, `open_with_version`, `open_with_min_counter`, `put`, `delete`, `rotate`, `upgrade` and `key_id_from_file`, while krypto does the work; `get`, `contains`, `list`, `version`, `counter` and `key_id` work in memory and keep the GIL. *(0.10.0)* A thread that calls a store while another call on the same store runs waits for its turn, with the GIL released while it waits, and then finds the store as that call left it: after `rotate` or `upgrade`, consumed. A call on the `SecretBuf` that `put` is storing waits for the `put` in the same way |
| A panic inside krypto | Unwinds to the caller | Becomes `pyo3_runtime.PanicException`, which derives from `BaseException`, so `except Exception` does not catch it |

---

## Further

- **[Home](Home.md)** — what krypto is, and what it does not do
- **[Usage](Usage.md)** — how to do it, with examples in Rust
- **[Python](Python.md)** — the same, with examples in Python

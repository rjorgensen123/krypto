# How to use krypto from Python

**In short:** `krypto-py` is krypto in Python *(0.8.0)*. It has the same functions, types,
constants and modules as the Rust crate, with the same names, and the same Rust code runs inside
it. What you seal in Rust, you open in Python, and the other way round.

This page shows the Python code. The *why* behind each part is the same in both languages and
lives in **[How to use krypto](Usage.md)**, the Rust how-to; each section here links to its
counterpart there. **[API](API.md)** is the reference for both, and its section on
[what differs](API.md#what-is-guaranteed-and-where-python-differs) says exactly what Python cannot
guarantee.

---

## Getting started

```sh
pip install krypto-py
```

It needs Python 3.11 or newer, and is tested with 3.12. *(0.8.2)* Until 2026-12-13 we tested
with Python 3.11; from that day we test with Python 3.12. We keep to a recent Python on purpose,
and do not hold on to an older one for backward compatibility. The module declares that
it needs the GIL (`gil_used = true`), because krypto-py is built and tested only with Python that
has the GIL; it is not tested on a free-threaded Python. In most calls krypto's own code keeps
the GIL while it runs, so other threads wait; a function you pass in, as to `expose` or
`fill_with`, is Python code, and Python switches threads during it as usual.
`MasterKey.from_secret_file`, the `SecretStore` calls that read or write its file and the three
`password` functions release it while krypto works, and a call that waits for another call on
the same `SecretBuf` or `SecretStore` releases it while it waits.

```python
import krypto_py as krypto

krypto.harden_process()   # first thing, as in Rust's main
```

Hardening works on the whole Python process. The optional steps are the same as in Rust:

```python
krypto.no_new_privs()
krypto.close_inherited_fds()            # the interpreter's own descriptors too: call it before anything is opened
# … read your key material …
krypto.drop_filesystem("/var/empty")    # irreversible; needs privileges
```

*(0.9.0)* While a `SecretStore` holds its lock, `close_inherited_fds` raises `HardeningError` and
closes nothing: call it before opening a store, or after every open store is gone. *(0.9.0)* Where
krypto reads `/dev/urandom` and had opened it before the call, `close_inherited_fds` raises
`RandomSourceError` *(0.10.0)*, with the descriptors closed, and krypto hands out no random bytes
for the rest of the process's life: call it before anything asks krypto for random bytes.

Why, and in what order: [Getting started](Usage.md#getting-started).

---

## Secrets in memory

```python
password = krypto.SecretString.from_string("correct horse battery staple")
key = krypto.SecretBuf.random(32)
token = krypto.SecretBuf.from_vec(bytearray(b"api-token"))   # the bytearray is zeroed after the copy

length = password.expose_str(len)    # the function gets the text and its result comes back
```

The secret itself lives in Rust's locked memory, as in Rust. Three things are Python's own:

- What you pass in stays as Python keeps it. A `str` or `bytes` cannot be wiped; a `bytearray`
  given to `SecretBuf.from_vec` is zeroed, also when the call fails, so prefer that.
- `expose` and `expose_str` hand the function a Python copy, which is neither locked nor wiped.
  Expose only where you must, and do not keep what you get.
- *(0.10.0)* The buffer `fill_with` and `fill_with_limit` hand your function is a `bytearray` in
  Python's ordinary memory, zeroed afterwards (below).

Printing gives `SecretBuf([REDACTED], len=32)`. The locked-memory limit counts in the Python
process: [Secrets in memory](Usage.md#secrets-in-memory). *(0.9.0)* `from_vec` and `from_string`
take at most `krypto.MAX_DATA_BYTES` (64 MiB); more raises `FormatError`, and a `bytearray` is
zeroed then too. *(0.10.0)* The length (of a `str`, in UTF-8 bytes) is compared with the limit
before krypto copies anything. For a `str` with characters outside ASCII, Python first makes its
UTF-8 form, inside the `str` object, to give that length.

*(0.10.0)* A secret you put together yourself, here two joined into one:

```python
first = krypto.SecretBuf.from_vec(bytearray(b"user:"))
second = krypto.SecretBuf.from_vec(bytearray(b"hunter2"))

def join(buffer):                       # a bytearray of len(first) + len(second) zero bytes
    buffer[:len(first)] = first.expose(bytes)
    buffer[len(first):] = second.expose(bytes)

joined = krypto.SecretBuf.fill_with(len(first) + len(second), join)
```

`fill_with` and `fill_with_limit` have the same names as in Rust, not the same protection. The
buffer the function writes into is a `bytearray` in Python's ordinary memory; what it holds when
the function returns is copied into locked memory, by way of one more copy in ordinary memory
that krypto wipes, and the `bytearray` is then overwritten with
zeros, also when the function raises or changed its length. So in Python they protect no more
than `from_vec` with a `bytearray` does, and the copies `expose` hands the function are Python's,
as always. The overwrite covers the `bytearray` as it is when the function is done. If the
function changed its size, the interpreter may have moved or cut its storage, and what it left
behind there krypto cannot reach: one more reason the protection in Python is not that of the
library.

More than `MAX_DATA_BYTES`, or than the limit given to `fill_with_limit`, raises `FormatError`,
and locked memory that cannot be had raises `LockedMemoryError`; on either the function is not
called, nor when Python cannot make the `bytearray`, which raises Python's own exception.
Otherwise the function is called once, also for a length of 0, and what it returns is ignored.
An exception from the function comes through as it is; a `bytearray` whose length the function
changed raises `FormatError`. If the function raises and has also changed the length, you get the
exception it raised.

---

## The master key

```python
master = krypto.MasterKey.from_secret_file("/run/secrets/master_key")

key = krypto.SecretBuf.random(32)
master = krypto.MasterKey.from_bytes(key)   # consumes `key`, also when it fails: using it afterwards is a ValueError
```

A pipe at the path of `from_secret_file` is accepted, and the call waits until the writer has
delivered the key and closed. *(0.9.0)* It releases the GIL while it waits, so other threads keep
running. The call itself still does not return before then, and when it is made on the main thread,
Ctrl-C is not acted on until then: the `KeyboardInterrupt` comes as the call returns. Made in
another thread, the call leaves the main thread free, and Ctrl-C is acted on there at once; the
thread that still waits keeps the process from ending unless it is a daemon thread.

### Derive one key per purpose

```python
salt = b"per-store-salt"
log_key = master.derive(b"my-app/log/v1", salt)
store_key = master.derive(b"my-app/store/v1", salt)
key_id = master.key_id()   # 16 bytes: which key generation this is
```

The context and the salt are `bytes`, as in Rust. Why one key per purpose:
[Derive one key per purpose](Usage.md#derive-one-key-per-purpose).

---

## Encrypt and decrypt

```python
secret = krypto.SecretBuf.from_vec(bytearray(b"api-token"))
blob = krypto.seal(log_key, key_id, secret, krypto.Alg.Aegis256)   # bytes: store it wherever you like

back = krypto.open(log_key, blob)   # a SecretBuf: the plaintext stays locked until exposed
assert krypto.blob_key_id(blob) == key_id
```

*(0.9.0)* To bind a blob to a context without putting it in the plaintext, pass AAD — it is not
stored in the blob, so supply the same value when opening (a wrong one raises `AuthError`):

```python
aad_blob = krypto.seal_with_aad(log_key, key_id, secret, krypto.Alg.Aegis256, b"record/42")
back = krypto.open_with_aad(log_key, aad_blob, b"record/42")
```

The AAD is at most `krypto.MAX_AAD_BYTES` (1024) bytes; a longer one raises `FormatError`. It is
public data to krypto — held in ordinary memory, not locked and not wiped — so nothing secret
belongs in it. *(0.9.0)* The plaintext is at most `krypto.MAX_DATA_BYTES` (64 MiB) and a blob at
most that plus 86 bytes; more raises `FormatError`.

A changed blob, or the wrong key, raises `AuthError`:

```python
tampered = blob[:-1] + bytes([blob[-1] ^ 1])
try:
    krypto.open(log_key, tampered)
except krypto.AuthError:
    pass   # tampering or the wrong key: alarm
```

*(0.9.0)* A blob that starts with `FAFN` but is cut short of its 54-byte header raises
`AuthError` too, not `FormatError` — past the magic, the alarm class is no longer the tamperer's
choice. Only data that cannot carry the magic (shorter than 4 bytes, or not starting with `FAFN`)
is `FormatError`, and data longer than the blob limit above, whatever it starts with.

The algorithms and the tampering rules: [Encrypt and decrypt](Usage.md#encrypt-and-decrypt).

---

## A small encrypted store on disk

```python
store = krypto.SecretStore.open("/data/secrets", master)   # reads v1 and v2; a new store is v2

store.put("api-token", krypto.SecretBuf.from_vec(bytearray(b"token")))
token = store.get("api-token")

store.contains("api-token")   # does it exist?
store.list("api-")            # all names with this prefix
store.delete("api-token")
store.key_id()                # the store's key_id, 16 bytes, not secret (0.9.0)
```

`contains` gives `False` for a name that breaks the name rules, and `list` gives `[]` for a prefix
no name can start with. *(0.9.0)* Such a name raises `FormatError` from `get` and `delete` as it
does from `put`.

In Rust the store borrows the master key; here it keeps the `MasterKey` object alive for as long as
it lives. One handle per file holds as in Rust, with the same limits: a second `open` of the same
file through the same path fails with `IoError` while the first lives, and the lock goes when the
handle does (`del store`). *(0.9.0)* While the handle holds the lock, `close_inherited_fds` raises
`HardeningError` and closes nothing. The lock does not protect against one thing, and it gives no
error. After `os.fork()`, also in `multiprocessing` with the fork start method, parent and child
share the lock, and it is held until both copies of the handle are gone. Both can write through
their copies, and the last to write overwrites what the other wrote. Open the store after the
fork, or use it in one process only.

*(0.10.0)* The calls that read or write the store's file, `open`, `open_with_version`,
`open_with_min_counter`, `put`, `delete`, `rotate`, `upgrade` and `key_id_from_file`, release the
GIL while krypto does the work, so other threads keep running; `get`, `contains`, `list`,
`version`, `counter` and `key_id` work in memory and keep it. A thread that calls a handle while
another call on it runs waits for its turn, with the GIL released while it waits, and then finds
the store as that call left it: after `rotate` or `upgrade`, consumed. A call on the `SecretBuf`
that `put` is storing waits for the `put` in the same way.

`rotate` returns the new handle and consumes the old one:

```python
new_master = krypto.MasterKey.from_bytes(krypto.SecretBuf.random(32))
store = store.rotate(new_master)
```

When the rotation itself fails, the old handle is consumed all the same: using it is a `ValueError`.
Open the file again; it is unchanged, still under the old master key, except in one case
*(0.8.2)*: if only the sync of the directory after the rename failed, the `IoError` says the file
is under the new master key; reopen it with that key. *(0.9.0)* `rotate` keeps the file's version,
and on a v2 file resets the write counter to 0 with a fresh salt and key id.

*(0.9.0)* **Store file version 2.** The store file has a format version, 1 or 2. `open` reads both
and creates a **v2** store when the file is new; krypto before 0.9.0 cannot read a v2 file, so name
version 1 (below) where such readers must keep working. On a v2 file the whole file is authenticated
(a container MAC over the header and all entries) and the master key is checked at `open`, so a
master key that does not fit raises `WrongKeyError` from `open` itself, and a file that is not what
was written, such as one with a removed, swapped or injected entry, raises `AuthError`. A changed
salt or key check raises `WrongKeyError` too, so if you know your key is the right one, treat it as
a changed file. On a v1 file the old rule stands: `open` does not check the master key, and a wrong
key raises `AuthError` from `get`.

```python
store.version()          # 1 or 2 — the file's format version
seen = store.counter()   # the write counter (v2); 0 on a v1 store

del store   # one handle per file: an open raises IoError while another handle on the file lives
store = krypto.SecretStore.open_with_min_counter("/data/secrets", new_master, seen)  # v2 only; RollbackError if the file is older

old_store = krypto.SecretStore.open_with_version("/data/old-secrets", master, 1)     # v1 only, created as v1 when new; a v2 file is FormatError
old_store = old_store.upgrade()                                                      # v1 → v2, one-way; consumes the handle
krypto.SecretStore.key_id_from_file("/data/secrets")                                 # the key_id the file says it has, not authenticated
```

Older data is read as it is, and written only by your choice, as in Rust: see
[Older algorithms and versions](Usage.md#older-algorithms-and-versions).

Writes keep the file's version. An open that names a version accepts only a file of that version;
`open` cannot tell a v1 file from a v2 file that has been made into one, so if you rely on what v2
adds, name version 2. `upgrade` verifies every entry first (any failure leaves the file untouched,
and the handle is consumed all the same) and rewrites the file as v2 in one atomic write — the
values are re-wrapped, not re-encrypted. For rollback detection, keep the store's `key_id()` and
`counter()` outside the file after each write; when you open it, pass that counter to
`open_with_min_counter` and check that `key_id()` is the one you kept, since the anchored open
compares only the counter. `RollbackError` means an older copy of the file may have been put back. A
rotation or an upgrade starts the counter at 0; start your anchor again from there. With an anchor
above 0, a missing file raises `IoError` and nothing is created. Without an anchor, no freshness
check runs — the key check and the MAC always do on a v2 file. At its maximum the counter does not
wrap: `put` and `delete` raise `HardeningError` and write nothing, and the store must be rotated.
`key_id_from_file` reads the header only, without the master key: `IoError` if the file cannot be
opened, `FormatError` if it is not a store file.

As in Rust, on a v1 file the store protects its contents and not the file as a whole, and `open`
does not check the master key: a wrong one raises `AuthError` from `get`.

The rest of the rules: [A small encrypted store on disk](Usage.md#a-small-encrypted-store-on-disk).

---

## Passwords

```python
from krypto_py import password
from krypto_py.password import Preset

attempt = krypto.SecretString.from_string("correct horse battery staple")
stored = password.hash(attempt, Preset.Interactive)    # this is what you store
password.verify(attempt, stored)                       # AuthError if the password is wrong

salt = krypto.random_bytes(16)
key = password.derive_key(attempt, salt, Preset.High)
master = krypto.MasterKey.from_bytes(key)
```

The three functions let other Python threads run while Argon2 works, so threads that run them at
once each take Argon2's memory, 64 to 320 MiB per call. The two jobs, and the presets:
[Passwords](Usage.md#passwords).

*(0.8.2)* `password.verify` accepts Argon2id, version 19, with parameters within the range in
[Passwords](Usage.md#passwords), and associated data (`data=`) of up to 32 bytes if the string
carries it; within that it takes
somewhat more than krypto writes, as [API](API.md#password--passwords) says. Any other stored
string, such as an Argon2i hash from another tool or one made with a secret key (`keyid=`), raises
`FormatError`, before Argon2 runs.

`password.derive_key` takes a salt of at least 16 bytes and, *(0.8.2)*, at most 1024; outside that
it raises `FormatError`. The salt must be `bytes`: a `bytearray` or a `memoryview` raises
`TypeError`, so the salt cannot change while Argon2 runs.

*(0.9.0)* The password is at most `password.MAX_PASSWORD_BYTES` (1024) bytes and the stored string
at most `password.MAX_PHC_BYTES` (512); a longer one raises `FormatError`, before Argon2 runs.

---

## Putting a seal on something

```python
seal = krypto.hmac_sha256(log_key, b"a log line")
```

*(0.9.0)* The data is at most `krypto.MAX_DATA_BYTES` (64 MiB); more raises `FormatError`.

How a chain of seals works: [Putting a seal on something](Usage.md#putting-a-seal-on-something).

---

## Signing and verifying

```python
from krypto_py import sign

# ML-DSA-65 with Ed25519 — the hybrid, the signature for new use (0.10.0)
private, public = sign.mldsa65_ed25519_keypair()
sig = sign.mldsa65_ed25519_sign(private, b"my-app/release/v1", b"message")
sign.mldsa65_ed25519_verify(public, b"my-app/release/v1", b"message", sig)   # AuthError if it does not hold
```

*(0.10.0)* The hybrid verifies only if both its halves, ML-DSA-65 and Ed25519, hold. The context,
at most `sign.MLDSA65_ED25519_MAX_CONTEXT_BYTES` (255) bytes and possibly empty, is part of what is
signed, so a key that signs more than one kind of thing uses a different context for each. A
hybrid key pair is new: an existing Ed25519 key is not taken into one. The private key is 64
bytes, the public key 1984 and a signature 3373. A Python thread whose stack is too small for
these calls, as one set with `threading.stack_size` can be, ends the interpreter; [API](API.md)
gives the stack they need.

*(0.10.0)* **ML-DSA-65 alone**, for the key of an X.509 certificate, is `sign.mldsa65_keypair()`,
`sign.mldsa65_public(pkcs8)`, `sign.mldsa65_sign(pkcs8, message)` and
`sign.mldsa65_verify(public, message, signature)`, with no context and no warning. The private key
is PKCS#8 in the seed form of RFC 9881, `sign.MLDSA65_PKCS8_LEN` (54) bytes in a `SecretBuf`; the
public key is `sign.MLDSA65_PUBLIC_LEN` (1952) bytes, as in the certificate, and a signature
`sign.MLDSA65_SIG_LEN` (3309). Another form or length raises `FormatError`, a signature that does
not hold `AuthError`. The same thread stack note holds; when to use it rather than the hybrid:
[ML-DSA-65 alone](Usage.md#ml-dsa-65-alone-for-the-key-of-an-x509-certificate).

*(0.10.0)* **Ed25519 and ECDSA P-256, used alone, are on the way out.** Neither holds against a
quantum computer. They work as before in this version, and each call of one of their nine
functions in `sign` gives a `DeprecationWarning` with the same note as in Rust. They are not
removed at once: the removal comes some time in 2027. At least two versions before the version that
removes them, krypto adds a countdown that names that version: in the deprecation note, in the
documents and in the CHANGELOG. Python shows the warning by default only when the call is in
`__main__`;
`python -W default::DeprecationWarning`, or pytest, shows it wherever the call is. Move to the
hybrid: a new key pair, the new public key handed out, and signatures made with it
([Moving to the hybrid](Usage.md#signing-and-verifying)).

```python
from krypto_py import sign

seed, public = sign.ed25519_keypair()
sig = sign.ed25519_sign(seed, b"message")
sign.ed25519_verify(public, b"message", sig)       # AuthError if it does not hold

pkcs8, sec1_public = sign.ecdsa_p256_keypair()
der = sign.ecdsa_p256_sign(pkcs8, b"message")
sign.ecdsa_p256_verify(sec1_public, b"message", der)
```

*(0.8.2)* `sign.ed25519_verify` is strict: a weak (small-order) public key, for which anyone can
make signatures, is an `AuthError`, and a public key that is not canonically encoded is a
`FormatError`. `sign.ed25519_verify_relaxed` takes the same arguments and only checks that the
signature equation holds, so it accepts weak keys; use it only when you must accept such keys,
never to check who signed with a public key you got from someone else.

*(0.9.0)* A message is at most `krypto.MAX_DATA_BYTES` (64 MiB), and for P-256 the public key at
most `sign.MAX_ECDSA_P256_PUBLIC_BYTES` (65), the signature `sign.MAX_ECDSA_P256_SIG_BYTES` (72) and
the private key `sign.MAX_ECDSA_P256_PKCS8_BYTES` (512) bytes; more raises `FormatError`.

The key forms, and which verifier to use: [Signing and verifying](Usage.md#signing-and-verifying).

---

## Agreeing on a key with a peer (X25519)

```python
from krypto_py import exchange

my_priv, my_pub = exchange.x25519_keypair()
peer_priv, peer_pub = exchange.x25519_keypair()   # in real use, peer_pub comes from the peer

material = exchange.x25519_shared(my_priv, peer_pub)
master = krypto.MasterKey.from_bytes(material)
salt = b"my-app-salt"                              # the same on both sides
key = master.derive(b"my-app/envelope/v1", salt)   # always derive before use
```

Why the material is not a key: [Agreeing on a key with a peer](Usage.md#agreeing-on-a-key-with-a-peer-x25519).

## Sealing a message to a public key (HPKE)

```python
from krypto_py import exchange, hpke

recipient_priv, recipient_pub = exchange.x25519_keypair()
secret = krypto.SecretBuf.from_vec(bytearray(b"secret"))
envelope = hpke.hpke_seal(recipient_pub, b"my-app/envelope/v1", b"aad", secret)
pt = hpke.hpke_open(recipient_priv, b"my-app/envelope/v1", b"aad", envelope)
```

*(0.10.0)* A changed envelope raises `AuthError`, as a changed blob does: one cut short, one whose
header names a version or an algorithm krypto does not know, or one longer than the KEM its header
names allows, too. Data that is not an envelope at all (shorter than 4 bytes, or not starting with
`FAFH`) raises `FormatError`, and so does an envelope over `hpke.MAX_HPKE_ENVELOPE_BYTES`, the size
limit of every envelope.

*(0.10.0)* A new key pair is for X-Wing, the newest KEM; an upgrade seals an envelope again to such
a key. Continuing the first example:

```python
new_priv, new_pub = hpke.hpke_kem_keypair()       # X-Wing
upgraded = hpke.hpke_upgrade(recipient_priv, new_pub, b"my-app/envelope/v1", b"aad", envelope)
pt = hpke.hpke_open(new_priv, b"my-app/envelope/v1", b"aad", upgraded)
```

*(0.10.0)* To hold to one algorithm, name it; `hpke_open_with` raises `FormatError` for an envelope
that names another algorithm krypto knows, and `AuthError` for one with an id krypto does not know,
as `hpke_open` does. Again continuing the first example:

```python
info = b"my-app/envelope/v1"
priv_key, pub_key = hpke.hpke_kem_keypair_with(hpke.Kem.XWing)
envelope = hpke.hpke_seal_with(hpke.Kem.XWing, hpke.Aead.Aes256Gcm, pub_key, info, b"aad", secret)
pt = hpke.hpke_open_with(hpke.Kem.XWing, hpke.Aead.Aes256Gcm, priv_key, info, b"aad", envelope)
```

*(0.10.0)* Only the private key needs to be stored: `hpke_kem_public` gives its public key again,
for the KEM the key was made for, which the caller names because the private key does not say.

```python
again = hpke.hpke_kem_public(hpke.Kem.XWing, priv_key)   # the same bytes as pub_key
```

Same contract as Rust, and why an upgrade needs a new key pair and protects only the copy kept from
then on: [Sealing a message to a public key](Usage.md#sealing-a-message-to-a-public-key-hpke).

---

## The small utilities

```python
fp = krypto.sha256(b"certificate bytes")    # fingerprint
equal = krypto.ct_eq(fp, fp)                # constant-time comparison
hexs = krypto.hex.encode(fp)                # lowercase, one canonical form; may raise (0.9.0)
raw = krypto.hex.decode(hexs)               # rejects uppercase
salt = krypto.random_bytes(16)              # for values that are NOT secrets
```

*(0.9.0)* `hex.encode`, `base64.encode` and `base64.encode_nopad` take at most
`krypto.MAX_DATA_BYTES` (64 MiB) and raise `FormatError` over it, or `HardeningError` when the
output cannot be reserved; the decoders give at most that many bytes. `sha256` and `ct_eq` have no
limit.

The caps on random bytes, and your own cap: [The small utilities](Usage.md#the-small-utilities).

---

## Errors you can get

Each kind is an exception, all under `krypto.Error`:

| Rust | Python | What it means for you |
|---|---|---|
| `Error::Auth` | `AuthError` | tampering, wrong key, wrong password; at the open of a v2 store, a file that is not what was written — **alert on it** |
| `Error::WrongKey` | `WrongKeyError` | the key does not fit: krypto raises it only at the open of a v2 store whose master key does not fit the file; a blob under another key generation raises `AuthError` from `open`, so read `blob_key_id` first and pick the key |
| `Error::Format` | `FormatError` | the input has the wrong shape, such as a file that is not a store file or a store of another version than the open names |
| `Error::KeyNotFound` | `KeyNotFoundError` | the name does not exist in the store |
| `Error::Rollback` *(0.9.0)* | `RollbackError` | `SecretStore.open_with_min_counter`: the file's counter is below your minimum — an older copy may be back; the attributes `file_counter` and `min_counter` hold both |
| `Error::Io` | `IoError` | file or disk trouble; a missing store file for `open_with_min_counter` above 0 |
| `Error::Hardening` | `HardeningError` | a protection step or the environment failed; or a store whose counter is at its maximum, which must be rotated |
| `Error::LockedMemory` *(0.10.0)* | `LockedMemoryError` | locked memory for a secret could not be had, usually because of the locked-memory limit (`ulimit -l`); a subclass of `HardeningError` |
| `Error::RandomSource` *(0.10.0)* | `RandomSourceError` | the random source did not answer, or `close_inherited_fds` found it closed; a subclass of `HardeningError` |

```python
try:
    krypto.open(log_key, blob)
except krypto.AuthError:
    ...   # alarm
except krypto.Error:
    ...   # everything else krypto raises
```

Besides these, using a consumed object (after `MasterKey.from_bytes`, `rotate` or `upgrade`, also
when the operation itself failed) is a `ValueError`; an argument of the wrong type is rejected with
`TypeError` before anything is consumed. None of the messages carry key material or plaintext.

*(0.10.0)* When Python has no memory for the `bytes` or `str` of the answer, `SecretBuf.expose`
and `SecretString.expose_str` (before your function is called), `seal`, `seal_with_aad`, `reseal`, `reseal_with_aad`,
`random_bytes`, `random_bytes_with_limit`, `hpke.hpke_seal`, `hpke.hpke_seal_with`,
`hpke.hpke_upgrade`, `hex.encode`, `hex.decode`, `base64.encode`, `base64.encode_nopad`,
`base64.decode` and `base64.decode_nopad` raise Python's own exception, `MemoryError`.

A panic in the Rust code surfaces as `pyo3_runtime.PanicException`. It derives from
`BaseException`, not `Exception`, so neither `except krypto.Error` nor `except Exception` catches it.

When each kind comes, and what it means: [Errors you can get](Usage.md#errors-you-can-get).

---

## Further

- **[How to use krypto](Usage.md)** — the how-to, with the reasons, in Rust
- **[API](API.md)** — the reference for both, and what Python cannot guarantee
- **[Home](Home.md)** — what krypto is

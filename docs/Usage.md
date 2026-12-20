# How to use krypto

**In short:** this is the how-to, with the examples in Rust. **[Home](Home.md)** tells you what
krypto is and what you can use it for; this page shows **how** you actually do it. If you need to
look up a specific type or function, **[API](API.md)** is the reference.

From Python, the same API is **`krypto-py`**: **[How to use krypto from Python](Python.md)** has the
same sections with the Python code, and each section here links to it.

---

## Getting started

```toml
[dependencies]
krypto = "0.10"
```

A program that only needs secrets held in locked memory, hardening, random bytes, the encodings and
`ct_eq` can leave the cryptography out (from 0.10.1):

```toml
[dependencies]
krypto = { version = "0.10.1", default-features = false }
```

That leaves out the default feature `crypto`, and with it all but a handful of krypto's
dependencies; [`docs/API.md`](API.md) says what needs the feature.

And first of all in `main`, before anything else:

```rust
krypto::harden_process()?;
```

It disables core dumps and, on Linux, stops other processes without privileges from reading your
memory; root still can. Call it once, early. It is safe to call again, but there is no reason to.

If you want to tighten further, there are three more optional steps — each one call, each
failing hard if it cannot deliver:

```rust
krypto::no_new_privs()?;          // never gain privileges — safe for everyone, call it early
krypto::close_inherited_fds()?;   // close everything above stderr — BEFORE opening your own files
// … read your key material …
krypto::drop_filesystem("/var/empty")?; // chroot: the disk "disappears" — AFTER key reading
```

`drop_filesystem` is irreversible, needs privileges, and the directory must be empty; use one only
root can write to. If it fails, the root is as it was, and so is the working directory, unless
stepping back out of the directory fails too; then the process stays in it, and the error says so.
After it krypto needs no filesystem, with two exceptions: a store you have open can no longer write
its file, and randomness comes from the kernel's `getrandom` call, except where that call is
unavailable or blocked; there krypto reads `/dev/urandom` on most Linux systems, which it cannot
open after the chroot if it had not opened it before. And `close_inherited_fds` also closes
sockets you inherited *on purpose* (e.g. socket activation) — which is why it is its own choice
and not part of `harden_process`. *(0.9.0)* While a [store](#a-small-encrypted-store-on-disk) you
have opened holds its lock, it refuses with `Hardening` and closes nothing, so call it before
opening a store, or after every open store is dropped. *(0.9.0)* Where krypto reads `/dev/urandom`
and had opened it before the call, `close_inherited_fds` closes that too: it then answers
`RandomSource` *(0.10.0)*, with the descriptors closed, and krypto hands out no random bytes for
the rest of the process's life, so call it before anything asks for random bytes. What each step
leaves open is in [API](API.md#harden--process-hardening).

*In Python: [Getting started](Python.md#getting-started).*

---

## Secrets in memory

Anything secret goes into one of the two types immediately, and is never kept in an ordinary
`String` along the way.

```rust
use krypto::{SecretBuf, SecretString};

let password = SecretString::from_string(input)?;   // `input` is zeroized
let key      = SecretBuf::random(32)?;              // from the OS randomness source
```

If you actually need to *see* the contents, you have to ask — and you only get them inside a
closed block:

```rust
let length = password.expose_str(|s| s.len());
```

The reference cannot slip out of the block. That is the whole point: plaintext exists in a bounded
region, not in a variable that lives on.

**Note:** the types cannot be copied and cannot be serialized, and printing them gives you
`SecretBuf([REDACTED], len=32)`. That is not something you can turn off.

*(0.9.0)* A secret made with `from_vec` or `from_string` holds at most `MAX_DATA_BYTES` (64 MiB);
more gives `Format`, before any memory is locked, and the source is zeroized all the same.

*(0.10.0)* **A secret you put together yourself** is made in place: `SecretBuf::fill_with` gives
your closure a buffer of the size you ask for, already in locked memory and all zeros, and the
closure writes the secret there, so it does not lie in an ordinary buffer on the way. Two secrets
joined into one:

```rust
let joined = SecretBuf::fill_with(first.len() + second.len(), |out| {
    first.expose(|a| {
        second.expose(|b| {
            out[..a.len()].copy_from_slice(a);
            out[a.len()..].copy_from_slice(b);
        })
    });
    Ok(())
})?;
```

The size is at most `MAX_DATA_BYTES`, or the limit you give `SecretBuf::fill_with_limit` for the
call; more gives `Format` before the closure runs. An error the closure returns comes back as it
is, and what it wrote is wiped. What it does not cover: the closure is your code, and what it
leaves on its stack, or copies elsewhere, krypto does not reach; what the closure does not write
stays zero, so a buffer filled only in part is a secret with zeros in the rest; and `hex` and
`base64` are for public values and work in ordinary memory, so a secret decoded with them has
been in ordinary memory first.

**Locked memory has a limit.** Each secret has memory pages of its own that are locked in RAM, so
every non-empty secret alive at the same time counts at least one page (usually 4 KiB) against the
process's locked-memory limit (`RLIMIT_MEMLOCK`, `ulimit -l`), decrypted plaintexts and derived
keys included; an empty one counts none. At a limit of 8 MiB that is about 2000 at once; at
64 KiB, a common default, about 16. The default differs between systems. When the limit is
reached, creating a secret fails with `LockedMemory` *(0.10.0)*: raise the limit, which is set
outside krypto (`ulimit -l`, the service manager, or in Docker `--ulimit memlock=…`), or keep fewer
secrets alive at once. On Linux, a process with `CAP_IPC_LOCK` is not limited by it.

*(0.8.2)* **What is left on the stack.** The libraries krypto uses for encryption, HMAC, HKDF and
Argon2 leave copies of keys in the stack memory they used. krypto overwrites that stack after
`seal`, `open`, `reseal` (and their `_with_aad` variants), `derive`, `key_id`, `hmac_sha256` and
the password functions. Where a
library has a `zeroize` feature, krypto turns it on, so its types wipe what they hold when they are
dropped: AES-256-GCM, XChaCha20-Poly1305 (except the Poly1305 state it makes for each message),
HMAC and SHA-256, and *(0.10.0)* for X-Wing and ML-DSA the types that hold a private key. The
libraries for X25519, Ed25519 and ECDSA P-256 also wipe the private key their types hold when
they are dropped.
AEGIS-256 and HKDF have no such feature: for AEGIS-256 only the overwrite removes
its copy of the key, and HKDF's state is an HMAC over SHA-256, which is wiped. Argon2 wipes only
its initial and final hash; its working memory is 64 to 320 MiB of ordinary memory per call, not
locked and not kept out of core dumps. *(0.9.0)* `password::derive_key` overwrites it with zeros
before releasing it, while `hash` and `verify` release it unwiped. It is a measure, not a
guarantee: what is left depends on the compiler, the build and the platform. *(0.10.0)* The stack
is also overwritten after making an HPKE key pair, giving the public key of an HPKE private key,
and sealing, opening or upgrading an HPKE envelope, and after making a hybrid key pair, giving
the public key of a hybrid private key and signing with one, and the same three for ML-DSA-65
alone. *(0.10.0)* The same holds for X25519
key agreement and for Ed25519 and ECDSA P-256: after making a key pair, giving the public key of
a private key, agreeing on a secret and signing; verifying a signature uses no secret and is not
followed by an overwrite. krypto recommends the Linux kernel setting `init_on_free=1`, which
wipes memory when it goes back to the kernel; whoever runs the machine sets it on the kernel command
line, and krypto cannot set it ([API](API.md#harden--process-hardening)).

*In Python: [Secrets in memory](Python.md#secrets-in-memory).*

---

## The master key

Everything else hangs off one master key. It comes **from outside** — never from the code — and it
must be unpredictable: krypto takes any 32 to 4096 bytes and cannot tell a random key from a
passphrase in a file. A key from a password goes through `password::derive_key` first (see
[Passwords](#passwords)).

```rust
use krypto::MasterKey;

// From a file (e.g. a Docker secret)
let master = MasterKey::from_secret_file("/run/secrets/master_key")?;

// Or from something already in memory — unpacked from a database,
// derived from a password, anything that never touches disk
let master = MasterKey::from_bytes(key)?;
```

`from_bytes` **consumes** the buffer you give it. The key cannot be read back out afterwards — not
by you, and not by anyone else.

The key file must be at least 32 bytes, and is never read more than one byte past
`MAX_MASTER_KEY_BYTES` (4 KiB), the byte that shows it is too big — a symlink to `/dev/zero` or a
bloated file cannot eat the memory. Its bytes are the key as they are, a line break at the end
included. A pipe at the path is accepted, and the read waits until the writer has delivered the key
and closed.

### Derive one key per purpose

Never use the master key directly. Make a separate key for each thing you protect:

```rust
let salt      = b"per-store-salt";
let log_key   = master.derive(b"my-app/log/v1",   salt)?;
let store_key = master.derive(b"my-app/store/v1", salt)?;
```

The first argument is a **context string you make up yourself**. Krypto does not know what it
means — it only guarantees that two different strings give two different keys, and that none of
them can be computed back to the master key.

Put a version number in the string (`/v1`). Then you can change it later without colliding with
old data. Fix your contexts in your code, keep them apart, and do not begin them with `krypto/`,
which krypto uses for its own keys; `derive` does not refuse such a context, and a sender of input
who can choose a context or a salt could make you derive one of a store's keys.

*In Python: [The master key](Python.md#the-master-key).*

---

## Encrypt and decrypt

```rust
use krypto::{seal, open, Alg};

let key_id = master.key_id()?;
let blob = seal(&log_key, &key_id, &secret, Alg::Aegis256)?;
// blob is a plain Vec<u8> — store it wherever you like

let back = open(&log_key, &blob)?;   // gives you a SecretBuf
```

*(0.9.0)* To bind a blob to a context — a record id, a channel, a timestamp — without putting it
in the plaintext, use `seal_with_aad` and `open_with_aad`. The AAD is not stored in the blob;
supply the same value when opening, and a missing or different one fails like any tampering:

```rust
use krypto::{seal_with_aad, open_with_aad, Alg};

let blob = seal_with_aad(&log_key, &key_id, &secret, Alg::Aegis256, b"record/42")?;
let back = open_with_aad(&log_key, &blob, b"record/42")?;   // wrong AAD: Error::Auth
```

The blob format is unchanged — an empty AAD is exactly what `seal`/`open` have always used. The
AAD is at most `MAX_AAD_BYTES` (1024) bytes; a longer one is `Error::Format`. It is public data to
krypto — held in ordinary memory, not locked and not wiped — so nothing secret belongs in it.

*(0.9.0)* The plaintext is at most `MAX_DATA_BYTES` (64 MiB), and a blob at most that plus 86 bytes
(its header and the longest tag), so every blob `seal` makes opens. More gives `Error::Format`,
before anything else is done with it.

`key_id` is 16 bytes you choose yourself, carried in the blob in plaintext; here it is the master
key's own key id, which is safe to publish. It exists so you can see **which key generation** a
blob belongs to, without opening it:

```rust
let id = krypto::blob_key_id(&blob)?;   // which key do I need?
```

Note that the value is a **hint about where to look**, not proof. If someone tampered with it,
that is discovered when you call `open` — as an authentication failure, never as wrong data.

### About the algorithm choice

There is no default: every seal names its algorithm, so the choice stands in your code.
`Alg::Aegis256` is the first choice and what you should use. The other two exist because:

- `XChaCha20Poly1305` — an exit if the analysis of AEGIS-256 should ever turn. Same format, so
  you can switch without converting anything.
- `Aes256Gcm` — to talk to systems that require exactly that one. One key should seal at most
  2³² (about 4.3 billion) blobs with it, because its nonce is only 12 bytes; krypto does not count
  for you. If you seal more than that, use `Alg::Aegis256` or derive a new key in time.

The blob says for itself which one was used, so the reader does not need to know in advance.

### The important part about tampering

The whole blob header — version, algorithm, key id and nonce — is **authenticated**. If anyone
changes a single byte of it, or of what follows, you get `Error::Auth`. Only data that is not a
krypto blob at all gives `Error::Format`. *(0.9.0)* That is data shorter than the 4-byte magic, or
not starting with `FAFN`; a blob that starts with `FAFN` but is cut short of the 54-byte header
gives `Auth` too. Data longer than the blob limit above gives `Format`, whatever it starts with.
You **never** get wrong plaintext back instead.

That includes someone swapping the key id to trick you into the wrong key. That case has its own
test in the crate.

*In Python: [Encrypt and decrypt](Python.md#encrypt-and-decrypt).*

---

## A small encrypted store on disk

If you need to keep a handful of secrets under names:

```rust
use krypto::SecretStore;

let mut store = SecretStore::open("/data/secrets", &master)?;   // reads v1 and v2; a NEW store is v2 (0.9.0)

store.put("api-token", &token)?;
let token = store.get("api-token")?;

store.contains("api-token");        // does it exist?
store.list("api-");                 // all names with this prefix
store.delete("api-token")?;

store.version();                    // 1 or 2 — the file's format version (0.9.0)
store.counter();                    // the write counter (v2); 0 on a v1 store (0.9.0)
store.key_id();                     // the store's key_id, 16 bytes, not secret (0.9.0)
```

The store file is never read more than one byte past `MAX_STORE_BYTES` (16 MiB) — the same guard
against bloated files — and never written past it either: a `put` that would cross it fails with
`Format`. Each value is encrypted with **its own key derived from its name**. If someone moves a
value to another name in the file, `get` fails with `Auth`, and on a v2 file `open` already does.
Writes are atomic — either the old file is there, or the new one, never half of one. The file gets
mode 0600, and an existing one with any other mode is set to 0600 when you open it, unless the
process may not change it — it does not own the file, or *(0.8.2)* the file system is read-only;
then it is left as it is. *(0.8.2)* That happens only once `open` has read the file as a store, so a
file that is not a store keeps its mode. If what is at the store path is not a regular file — a
FIFO, a device, a directory, a socket — `open` fails with `Format`, *(0.10.0)* before the lock file
is made and whether or not it could be opened; a store file that cannot be opened, for example for
lack of permission, gives the `Io` error from opening it.
A FIFO at the store path does not make `open` wait. A symbolic link at the store path is followed,
so a link to a store file is read through; the first write replaces the link with a regular file,
and the file the link pointed to keeps its old contents.

*(0.8.2)* **A write that fails.** A write that fails before the new file is in place leaves the
file as it was, and `put` and `delete` leave the handle as it was. If only the sync of the
directory after the rename fails, `put`, `delete`, `rotate`, `upgrade`, and an `open` that creates
a new store return `Io` although the change is in the file, and the error says so; `put` and
`delete` keep the change in the handle too. After `rotate` the file is then under the new master
key, so reopen it with that key; after `upgrade` it is version 2.

*(0.9.0)* **Store file version 2: the file as a whole is authenticated.** Version 1 authenticates
each entry but not the file: someone who can write it can remove an entry or put back an older
copy, and `open` notices neither, nor does it check the master key. Version 2 adds three fields to
the header — a `key_check` (the master key, proven at `open`), a write `counter`, and a
`container_mac` over the header and all entries — so on a v2 file `open` fails with `WrongKey`
when the master key does not fit, and with `Auth` when the file is not what was written: cut
short, or an entry removed, swapped or injected. A changed salt or key check gives
`WrongKey` too, so if you know your key is the right one, treat `WrongKey` as a changed file. The
format is specified in [`spec/SPEC-secretstore.md`](../spec/SPEC-secretstore.md).

Writes keep the version the file was opened in (sticky): a v1 file stays v1, a v2 file stays v2.
`open` reads both, and creates a new store as v2. krypto before 0.9.0 cannot read a v2 file
(`unsupported store version 2`), so where such readers must keep working, create the store with
version 1 named. To name the version, so that the open accepts only a file of that version and
creates one of that version when there is none:

```rust
let store = SecretStore::open_with_version("/data/secrets", &master, 1)?;   // 1 or 2; a file of the other version is Format (0.9.0)
```

`open` cannot tell a v1 file from a v2 file that has been made into one, and reads it as v1, with
what v1 protects and no more. If you rely on what v2 adds, name version 2.

**Upgrading a v1 store** is explicit and one-way: every entry is decrypted and verified
first (any failure leaves the file untouched), then the file is rewritten as v2 in one atomic
write — the values are re-wrapped, not re-encrypted, because the per-name keys do not change.
Afterwards pre-0.9.0 binaries report `unsupported store version 2`.

```rust
let store = SecretStore::open("/data/secrets", &master)?;   // a v1 file
let store = store.upgrade()?;                                // v1 → v2, one-way; consumes the handle (0.9.0)
```

**Rollback detection** needs an anchor of your own — krypto is stateless and stores nothing
outside the file. The v2 `counter` rises by 1 on every write and is covered by the MAC, so it
cannot be lowered without breaking it; putting back an older copy of the whole file is what
remains, and that is what the counter catches. After each write, keep the store's `key_id()` and
`counter()` outside the file (a file, a database row, your own state); when you open it, pass that
counter and check that `key_id()` is the one you kept:

```rust
let store = SecretStore::open_with_min_counter("/data/secrets", &master, min_counter)?;
// Err(Error::Rollback { file_counter, min_counter }) when the file's counter is lower:
// an older copy of the file may have been put back (0.9.0)
```

The anchored open compares only the counter, so your check of `key_id()` is what tells you the file
is your store's: without it, another store's file under the same master key opens and passes, and
so does a copy from before a rotation to the same master key. The anchor is only as good as its
protection: keep it where whoever can write the store file cannot write it too. Someone who can
replace both can put back an older file and lower the anchor with it.

`open_with_min_counter` names version 2: a v1 file is `Format`, whatever the anchor. A missing
file is not a rollback: with an anchor above 0 the open creates nothing and fails with `Io`, saying
that the store file is missing; with 0 it creates an empty store. Without an anchor, no freshness
check runs — the key check and the MAC always do on a v2 file. `rotate` keeps the file's version,
and on a v2 file resets the counter to 0 with a fresh salt and key id; `upgrade` starts v2 at
counter 0. Start your anchor again from there. The counter never wraps: at its maximum, `put` and
`delete` fail with `Hardening` and write nothing, and the store must be rotated.

`SecretStore::key_id_from_file(path)` reads the `key_id` from the file without the master key. It
takes no lock, creates nothing and reads only the header; the value is what the file says and is
not authenticated. `Io` if the file cannot be opened, `Format` if it is not a store file. A store
file is not tied to its path: which file belongs where is yours to know, and `key_id` is what
tells two stores apart.

**What the store protects.** The store protects what is in it, in both versions: without the
master key nobody can read a value, or make one that `get` accepts. Who may write to the file is
yours to decide. A **v1** file is not authenticated as a whole: someone who can write to it can
remove an entry or put back an older copy. On a v1 file `open` does not check the master key — it
decrypts nothing. Open with the wrong key and `get` fails with `Auth`; a `put` with the wrong key
stores that value under that key, where only that key reads it, and `rotate` then fails with
`Auth` until that entry is deleted. *(0.9.0)* A **v2** file is authenticated as a whole
(`container_mac`) and `open` checks the master key (`key_check`), so a wrong key fails at `open`
with `WrongKey`, and removing or swapping an entry with `Auth`. Two things remain: putting back an
older copy of the whole file — see the counter above — and a v2 file made into a v1 file, which
only an open that names version 2 refuses. Writes go by path, so whoever can write in the store's
directory, or a directory above it, can redirect a write: keep those directories to yourself. What
krypto protects, against whom, and what it leaves to you is in the
[threat model](../spec/THREAT-MODEL.md).

**One handle per file.** The store reads the whole file into memory and writes the whole file
back, so two handles on the same file would overwrite each other's writes. Making sure you open a
file only once at a time is your job. krypto also guards against it: while a handle lives, a second
`open` of the same file through the same path — in your process or another — fails with `Io`
(`WouldBlock`). You can rely on that, or also keep to one handle in your own code; that is your
choice. Drop the handle to let the next one in. The guard is a lock on an empty `.<name>.lock`
beside the path you open, which the kernel releases when the handle or the process goes, so it
never gets stuck. The same file opened through another name, such as a link, takes another lock.
*(0.8.2)* A symbolic link at the lock file's name is not followed, and something there that is not
a regular file, such as a FIFO, is not used as the lock: `open` fails with `Io` either way, and a
FIFO there does not make it wait. There is no lock only on a read-only file system, or when there
is no lock file and you may not create one in the directory. The lock does not keep out someone
who can write in the directory: they can remove or replace the lock file. *(0.9.0)*
`close_inherited_fds` does not close it: while a handle holds the lock, the call refuses with
`Hardening`. Nor does the lock hold in one case inside your program, and it gives no error: after
a `fork` without `exec`, parent and child share the lock, and it is held until both copies of the
handle are gone. Both can write through their copies, and the last to write overwrites what the
other wrote: open the store after the fork, or use it in one process only.

**Rules for names:** non-empty, at most 512 bytes, printable ASCII only (`[\x20-\x7e]`). Names are
not secret — they are listed by `list()` and may end up in the caller's log. A name with a newline
could have shifted lines in someone else's log, and an empty name is nothing you can look up
again. Break the rules and you get `Format`; `contains` gives `false` for such a name, and `list`
an empty list for a prefix that no name can start with. *(0.9.0)* `get` and `delete` give
`Format` for such a name too, and `delete` writes nothing.

**When not to use the store:** if your secrets live in a database rather than in a file, build
directly on `derive` + `seal`/`open` instead. The store solves the file problem; it is not a
general layer.

*In Python: [A small encrypted store on disk](Python.md#a-small-encrypted-store-on-disk).*

---

## Older algorithms and versions

krypto reads what krypto has written, and you do nothing for it: a blob says which algorithm
sealed it and a store file says which format version it has, and opening goes by that.

Writing with an older one is a choice you make yourself, from what krypto offers. Every `seal`
names its algorithm from `Alg`. A new store is version 2; version 1 for a new store is named
with `SecretStore::open_with_version`.

What exists keeps what it was made with until you upgrade it. A version 1 store stays version 1
through every write until you call `upgrade`. A blob stays as it was sealed; to move it to
another algorithm, open it and seal it again. Nothing is upgraded behind your back.

*(0.10.0)* An HPKE envelope goes the same way: `hpke_open` takes the algorithms from what the
envelope's header names. A new key pair from `hpke_kem_keypair` is for the newest KEM, X-Wing;
`hpke_upgrade` opens an older envelope and seals it again to a key of the newest kind, in one
call; and `hpke_kem_keypair_with`, `hpke_seal_with` and `hpke_open_with` name the algorithm.

Two things from earlier versions do not open; they are listed under
[Maturity](Home.md#maturity).

---

## Passwords

There are **two completely different jobs** here, and mixing them up is the most common mistake.

### Is the password correct? (login)

```rust
use krypto::password::{self, Preset};

let stored = password::hash(&password, Preset::Interactive)?;   // this is what you store
password::verify(&attempt, &stored)?;                           // Ok(()) = correct
```

The check takes the same time regardless of outcome, so nobody can guess their way in by
measuring the response time.

You get `Error::Auth` when the password does not match: when it is wrong, and also when the stored
string was cut short or altered but is still whole and inside the accepted ranges. If the stored
string cannot be read at all, is from another scheme, *(0.10.0)* lacks its salt or its hash, or lies
outside the accepted ranges, you get `Error::Format` — so a string krypto cannot check is not taken
for a wrong password.

*(0.8.2)* `verify` accepts Argon2id, version 19 (`v=19` in the string), with parameters from the
floor up to a little above `High` — memory 64–320 MiB, t from 2 to 5, p from 1 to 5. Within that it
takes somewhat more than krypto writes, such as the parameters in another order, or a salt and a
hash of other lengths; [API](API.md#password--passwords) has the details. Associated data (`data=`)
in the string is accepted and used. Anything else, such as an Argon2i or Argon2d hash from another
tool, version 16, a hash made with a secret key (`keyid=`, which krypto does not have), or numbers
outside that range, also gives `Error::Format`, before Argon2 runs. A stored string therefore
cannot make one check use more memory or time than that.

*(0.9.0)* A password is at most `password::MAX_PASSWORD_BYTES` (1024) bytes, in `hash`, `verify`
and `derive_key`, and the stored string at most `password::MAX_PHC_BYTES` (512) bytes; a longer one
gives `Format`, before Argon2 runs.

### Give me the key this password unlocks (encryption at rest)

```rust
let salt = krypto::random_bytes(16)?;   // made once, stored in the open next to the data
let key = password::derive_key(&password, &salt, Preset::High)?;
let master = MasterKey::from_bytes(key)?;
```

The salt must be **at least 16 bytes** and, *(0.8.2)*, at most 1024 bytes; a longer salt gives
`Format`. It is stored in plaintext next to the data. It is not a secret — its job is to make
precomputed tables useless, and it does that just as well in the open.

> **Never store a hash next to the ciphertext here.** If the password is wrong, decryption fails
> by itself. Put a hash there too and you hand an attacker with the disk **something separate to
> guess against** — next to the data he had to crack anyway. You made his job easier, not harder.

### About the presets

You pick a **profile**, not numbers. The numbers live in krypto and must not be repeated in your
code or your documentation — that makes two places to keep in sync, and sooner or later one lies.

- `Interactive` — for login, where someone is waiting for an answer.
- `Balanced` — the middle ground: worth more than a login, not worth 256 MiB per concurrent call.
- `High` — for what is worth the most, or sits on a disk someone can walk away with.

**Store the profile's name** with the data where it is not self-evident. Then profiles can be
tuned later without old data becoming unreadable. For password hashing you do not need to think
about it — the parameters live in the stored string, and `verify` reads them from there, within
the range it accepts *(0.8.2)*.

*In Python: [Passwords](Python.md#passwords).*

---

## Putting a seal on something

If you want to prove a log line was not changed afterwards:

```rust
let seal = krypto::hmac_sha256(&log_key, line.as_bytes())?;
```

Without the key nobody can produce a valid seal, and therefore nobody can change the line
unnoticed. The usual pattern is to include the previous line's seal in the next computation — then
the whole log hangs together as a chain. *(0.9.0)* The data is at most `MAX_DATA_BYTES` (64 MiB);
more gives `Format`.

*In Python: [Putting a seal on something](Python.md#putting-a-seal-on-something).*

---

## Signing and verifying

If your service needs to prove a message came from it — or check someone else's proof — the
signature layer lives here, so you do not pull in a separate crypto library:

```rust
use krypto::sign;

// ML-DSA-65 with Ed25519 — the hybrid, the signature for new use (0.10.0)
let (private, public) = sign::mldsa65_ed25519_keypair()?;
let sig = sign::mldsa65_ed25519_sign(&private, b"my-app/release/v1", message)?;
sign::mldsa65_ed25519_verify(&public, b"my-app/release/v1", message, &sig)?;   // Auth if it does not hold
```

*(0.10.0)* **The hybrid** carries an ML-DSA-65 signature and an Ed25519 signature, and verifies
only if both hold. RFC 10073 states that, in general, a signature cannot be forged for a message
that was not signed if that holds for at least one of the two and SHA-512 is collision resistant.
The context, at most 255 bytes and possibly empty, is part of what is signed: a signature made for
one use does not verify for another, so a key that signs more than one kind of thing uses a
different context for each. A hybrid key pair is new: both halves are made fresh, and an existing
Ed25519 key is not taken into one. The private key is 64 bytes, the public key 1984 and a
signature 3373 (`sign::MLDSA65_ED25519_*`). The bytes of a hybrid signature do not identify it:
two signatures over the same message differ, so they are not used as a name or to detect a repeat.

*(0.10.0)* **Ed25519 and ECDSA P-256, used alone, are on the way out.** Neither holds against a
quantum computer. They work as before in this version and are marked as deprecated: a program that
uses them gets a warning when it is built. They are not removed at once: the removal comes some
time in 2027. At least two versions before the version that removes them, krypto adds a countdown
that names that version: in the deprecation note, in the documents and in the CHANGELOG. Move to the
hybrid signature, ML-DSA-65 with Ed25519 (`sign::mldsa65_ed25519_*`): make a new key pair, hand out
the new public key, and sign with it. A program that does not move stays on the version of krypto
it has.

*(0.10.0)* **Moving to the hybrid.** Make a new key pair with `sign::mldsa65_ed25519_keypair`; an
existing Ed25519 key is not reused, since RFC 10073 forbids taking it into a hybrid key, and no
function of krypto does. Hand out the new public key, 1984 bytes, to those who verify. The old key,
Ed25519 or ECDSA P-256, may vouch for the new one while the old key is still trusted: sign the new
public key with the old key, as a message, and let those who verify check that signature before they
take the new key. That reuses no key material. Such a signature is no stronger than the old scheme,
so it is a way across and not what the new key rests on later. The old schemes have no context, so
what the old key signs for this must not be mistakable for anything else it signs; what that is, and
whether to take a new key on such a signature, is for the program to decide. A signature is 3373
bytes, where an Ed25519 one is 64 and an ECDSA P-256 one at most 72. Give each use its own context,
since a signature made under one context does not verify under another. A signature made with
Ed25519 or ECDSA P-256 stays valid only as far as those schemes do, so what must go on holding is
signed again with the hybrid key.

```rust
use krypto::sign;

// Ed25519 — on the way out (0.10.0); raw 32-byte keys, the form public keys are usually distributed in
let (seed, public) = sign::ed25519_keypair()?;
let sig = sign::ed25519_sign(&seed, message)?;
sign::ed25519_verify(&public, message, &sig)?;        // Auth if it does not hold

// ECDSA P-256 — on the way out (0.10.0); PKCS#8 private key, DER signature (same wire form as ring/the TLS world)
let (pkcs8, sec1_public) = sign::ecdsa_p256_keypair()?;
let der = sign::ecdsa_p256_sign(&pkcs8, message)?;
sign::ecdsa_p256_verify(&sec1_public, message, &der)?;
```

Private keys live in `SecretBuf` like everything else secret. A key of the wrong length or
encoding, a signature of the wrong length and an ECDSA signature that is not DER give `Format`; a
signature that does not hold gives `Auth`, and for the hybrid that includes one whose ML-DSA half
does not decode — the same split as everywhere else.
*(0.9.0)* A message is at most `MAX_DATA_BYTES` (64 MiB), and for P-256 the public key at most 65
bytes, the signature 72 and the PKCS#8 private key 512 (`sign::MAX_ECDSA_P256_*`); more gives
`Format`.

*(0.8.2)* **Which Ed25519 verifier to use:** `ed25519_verify`. It refuses the weak public keys —
the few keys of small order, for which anyone can make signatures that hold, without a private
key — with `Auth`, and a public key that is not in its one canonical encoding with `Format`. So a
yes means the signature was made with the private key behind that public key.
`ed25519_verify_relaxed` takes the same arguments and only checks that the signature equation
holds, so it accepts weak keys. It is there for a caller that must accept such keys; never use it
to check who signed with a public key you got from someone else. Keys and signatures made by krypto
verify with both.

### ML-DSA-65 alone, for the key of an X.509 certificate

*(0.10.0)* X.509 carries ML-DSA-65 alone, not the hybrid: RFC 9881 gives the key and the
signature of a certificate, and TLS 1.3 signs its handshake with that key. A program whose
certificate holds an ML-DSA-65 key, and that signs or verifies with the same key outside the
handshake, uses `sign::mldsa65_*`; anything else new is signed with the hybrid.

```rust
use krypto::sign;

// ML-DSA-65 alone, for the key of an X.509 certificate (0.10.0)
let (pkcs8, public) = sign::mldsa65_keypair()?;   // PKCS#8 seed form (54 bytes) in a SecretBuf, public key 1952 bytes
let sig = sign::mldsa65_sign(&pkcs8, message)?;   // 3309 bytes
sign::mldsa65_verify(&public, message, &sig)?;    // Auth if it does not hold
assert_eq!(sign::mldsa65_public(&pkcs8)?, public);
```

The private key is PKCS#8 DER holding the 32-byte seed, the seed form RFC 9881 recommends, 54
bytes, and krypto takes that form and no other: a key in the expanded form, or in the form with
both, gives `Format`. The public key is the 1952 bytes of the key in the certificate, without the
SubjectPublicKeyInfo around them; a signature is 3309 bytes (`sign::MLDSA65_*`). It is pure
ML-DSA with the empty context, as RFC 9881 prescribes, and signing is randomized, so two
signatures over the same message differ. A key or a signature of the wrong length, a private key
that is not the seed form, and a message over `MAX_DATA_BYTES` give `Format`; a signature that does
not hold, also one that does not decode, gives `Auth`.

*In Python: [Signing and verifying](Python.md#signing-and-verifying).*

## Agreeing on a key with a peer (X25519)

```rust
use krypto::exchange;

let (my_priv, my_pub) = exchange::x25519_keypair()?;
// ... exchange public keys ...
let material = exchange::x25519_shared(&my_priv, &peer_pub)?;
let master = krypto::MasterKey::from_bytes(material)?;
let salt = b"my-app-salt";                               // the same on both sides
let key = master.derive(b"my-app/envelope/v1", salt)?;   // HKDF before use — always
```

The result is keying *material*, not a key — always run it through `derive`. A malicious peer
point that would force a predictable secret is rejected with `Auth`. Key agreement authenticates
no one: check the peer's public key by your own means, and bind both public keys into the
derivation, in the context or the salt.

## Sealing a message to a public key (HPKE)

```rust
use krypto::exchange;
use krypto::hpke;
use krypto::SecretBuf;

let (recipient_priv, recipient_pub) = exchange::x25519_keypair()?;
let secret = SecretBuf::from_vec(b"secret".to_vec())?;
let envelope = hpke::hpke_seal(&recipient_pub, b"my-app/envelope/v1", b"aad", &secret)?;
// ... send the envelope ...
let pt = hpke::hpke_open(&recipient_priv, b"my-app/envelope/v1", b"aad", &envelope)?;
```

*(0.10.0)* HPKE base mode as a one-shot operation (RFC 9180): the envelope says what it is
(`FAFH | version | kem_id | kdf_id | aead_id | enc | ciphertext || tag`), its whole header is
authenticated, and no nonce is carried. The KEM follows the recipient's key: X-Wing, the
post-quantum hybrid, for a key from `hpke::hpke_kem_keypair`, and X25519 for a key from
`exchange::x25519_keypair`, as above. Checked against RFC 9180's test vectors for the X25519
suite, against a published X-Wing vector for the KEM and the key schedule, and against an X-Wing
envelope with AES-256-GCM sealed by code that shares no cryptographic library with krypto
(`tests/hpke.rs`). `info` binds the
envelope to its purpose and is never empty; `aad` is authenticated after the header and is not
stored in the envelope. Base mode authenticates no one — check the recipient's public key by
your own means. See [SPEC-hpke](../spec/SPEC-hpke.md) for the format and the rules, and the
post-quantum path (further `kem_id`s beside X-Wing and DHKEM(X25519), without a format change).

*(0.10.0)* As with a blob, a changed envelope gives `Error::Auth`: one cut short, one whose header
names a version or an algorithm krypto does not know, one longer than the KEM its header names
allows, and any other changed byte. Data that is not an envelope at all, shorter than the 4-byte
magic or not starting with `FAFH`, gives `Format`, and so does an envelope over
`hpke::MAX_HPKE_ENVELOPE_BYTES`, the size limit of every envelope.

*(0.10.0)* A new key pair is made for the newest KEM, X-Wing. An envelope sealed to an older key
keeps its algorithm until you upgrade it: `hpke_upgrade` opens it with the old private key and seals
the content again to the new X-Wing public key, in one call, with the same `info` and `aad`; the
content stays in locked memory in between. Continuing the first example:

```rust
let (new_priv, new_pub) = hpke::hpke_kem_keypair()?;   // X-Wing: 32-byte private, 1216-byte public key
let upgraded = hpke::hpke_upgrade(&recipient_priv, &new_pub, b"my-app/envelope/v1", b"aad", &envelope)?;
let pt = hpke::hpke_open(&new_priv, b"my-app/envelope/v1", b"aad", &upgraded)?;
```

The KEM belongs to the key, so an upgrade needs a new key pair; the old private key still opens
the old envelope. The upgrade protects the copy you keep from then on: a copy of the old envelope
that someone has already recorded is as exposed as it was. The new public key is checked before
anything is opened: one that is not an X-Wing key, one the ML-KEM check refuses, and one whose
X25519 part is non-contributory give `Format`, so `Auth` from an upgrade is always about the old
envelope, the old private key, `info` or `aad`.

*(0.10.0)* To hold your whole use to one algorithm, name it. `hpke_kem_keypair_with`,
`hpke_seal_with` and `hpke_open_with` take a `Kem` and an `Aead`, and `hpke_open_with` opens only an
envelope that names them; one that names another algorithm krypto knows gives `Format`, and one with
an id krypto does not know gives `Auth`, as at `hpke_open`. Again continuing the first example:

```rust
use krypto::hpke::{Aead, Kem};

let info = b"my-app/envelope/v1";
let (priv_key, pub_key) = hpke::hpke_kem_keypair_with(Kem::XWing)?;
let envelope = hpke::hpke_seal_with(Kem::XWing, Aead::Aes256Gcm, &pub_key, info, b"aad", &secret)?;
let pt = hpke::hpke_open_with(Kem::XWing, Aead::Aes256Gcm, &priv_key, info, b"aad", &envelope)?;
```

*(0.10.0)* Only the private key needs to be stored: `hpke_kem_public` gives its public key again,
the same bytes the key pair gave. Name the KEM the key was made for. The private key does not say
which KEM it is for, and another KEM gives a valid public key that is not the one you handed out.

```rust
use krypto::hpke::{self, Kem};

let (secret, public) = hpke::hpke_kem_keypair()?;        // store `secret`, hand out `public`
let again = hpke::hpke_kem_public(Kem::XWing, &secret)?;  // the same 1216 bytes as `public`
```

*In Python: [Sealing a message to a public key](Python.md#sealing-a-message-to-a-public-key-hpke).*

## The small utilities

```rust
let fp    = krypto::sha256(cert_der);                 // fingerprint (FIPS 180-4)
let equal = krypto::ct_eq(&fp, &expected);            // constant-time comparison
let hexs  = krypto::hex::encode(&fp)?;                // lowercase — one canonical form
let raw   = krypto::hex::decode(&hexs)?;              // fail-closed: rejects UPPERCASE
let salt  = krypto::random_bytes(16)?;                // for NON-secrets (salts, ids)
```

`sha256` is not authentication (use `hmac_sha256`) and not passwords (use `password`).
`random_bytes` is for values stored in the open — secrets go in `SecretBuf::random`.
Both give at most 1 MiB in one call (`MAX_RANDOM_BYTES`); asking for more is `Format`. If your
program really needs more in one call, say so with your own cap: `random_bytes_with_limit(len,
limit)` or `SecretBuf::random_with_limit(len, limit)`. The cap is per call, not a setting. `hex`
and `base64` are for public values: their time depends on the data, and they work in ordinary
memory.

*(0.9.0)* `hex::encode` and the `base64` encoders return a `Result`: they take at most
`MAX_DATA_BYTES` (64 MiB), and the decoders give at most that many bytes, so a decoder takes
whatever its encoder makes. More gives `Format`. `sha256` and `ct_eq` have no limit: they cannot
fail and reserve no memory.

*In Python: [The small utilities](Python.md#the-small-utilities).*

---

## `krypto-cli` — a tool for testing

The crate also builds `krypto-cli`, a tool for testing, not for production. From a shell it shows
what krypto or `krypto-py` made, and how (`inspect`), checks that a blob opens, and lets you try
things out. **[krypto-cli](Cli.md)** describes it.

---

## Errors you can get

Nine kinds, and they mean different things:

| Error | When | What it means for you |
|---|---|---|
| `Auth` | tampering, wrong key, wrong password; at the open of a v2 store, a file that is not what was written | **alert on it** |
| `WrongKey` | the key does not fit, and nothing is said against the data. The library gives it only at the open of a v2 store whose master key does not fit; a blob under another key generation is `Auth` from `open`, so read `blob_key_id` first, and your own routing code can use `WrongKey` for it | the wrong master key, or a changed file if you know your key is right; for a blob you route yourself, find the right key — routing, not tampering *(new in 0.5.0)* |
| `Format` | input that is not what krypto takes: not a krypto blob, *(0.10.0)* not a krypto HPKE envelope, a key of the wrong length or encoding, a signature of the wrong length, a malformed PHC string, a wrong parameter, a file that is not a store file, a store of another version than the open names | the data is wrong, not the key — a changed blob, or *(0.10.0)* a changed HPKE envelope, is `Auth` |
| `KeyNotFound` | the name does not exist in the store | normal, not an error condition |
| `Rollback` | *(0.9.0)* `open_with_min_counter`: the store file's counter is below the minimum you passed | an older copy of the file may have been put back — alarm |
| `Io` | file/disk trouble; a missing store file for `open_with_min_counter` above 0 | the environment, not the crypto |
| `Hardening` | a protection step failed: process hardening, ordinary memory that cannot be reserved; or a store whose counter is at its maximum | the environment, not a verdict on your data; a store at its maximum must be rotated |
| `LockedMemory` | *(0.10.0)* locked memory for a secret cannot be had, usually because the locked-memory limit is reached | the environment, not a verdict on your data; raise the limit or keep fewer secrets alive at once |
| `RandomSource` | *(0.10.0)* the random source does not answer, or `close_inherited_fds` found it closed | the environment, not a verdict on your data; when the source is one `close_inherited_fds` closed, call `close_inherited_fds` before anything asks for random bytes |

None of them carry key material or plaintext. You can log them as they are.

*In Python: [Errors you can get](Python.md#errors-you-can-get).*

---

## Changelog

| Version | What arrived |
|---|---|
| **0.10.1** | ⚠ A store file holds at most `MAX_STORE_ENTRIES` (65 536) entries: more is `Format` at `open`, and `put` refuses a new name in a store that holds that many · the default feature `crypto`: with `default-features = false` krypto is the part that holds secrets, without its cryptography · `serde` is 1.0.230 in the lock file |
| **0.10.0** | **HPKE (RFC 9180) base mode** (`spec/SPEC-hpke.md`): `hpke::hpke_seal` seals a message to a public key and `hpke_open` opens it; the envelope starts with krypto's magic `FAFH` and a format version, its whole header is authenticated, no nonce is carried, and AES-256-GCM is the only AEAD · X-Wing (MLKEM768-X25519), the post-quantum hybrid, is the KEM for a new key pair (`hpke_kem_keypair`), and DHKEM(X25519), offered by name, is the KEM for an X25519 key · `hpke_upgrade` opens an envelope and seals it again to an X-Wing key in one call · `hpke_kem_keypair_with` takes the KEM, and `hpke_seal_with` and `hpke_open_with` the KEM and the AEAD, by name (`Kem`, `Aead`) · `hpke_kem_public` gives the public key of a private key again, for the KEM the caller names · `hpke_seal` takes the plaintext as a `SecretBuf` · sealing refuses an X-Wing key whose X25519 part contributes nothing (`Auth`) · as with a blob, a changed envelope is `Auth`: one cut short past its magic, one whose header names a version or an algorithm krypto does not know, and one too long for its KEM, which is refused before anything is decrypted; data without the magic, or over `hpke::MAX_HPKE_ENVELOPE_BYTES`, is `Format` · the threat model names the quantum adversary · **a hybrid signature, ML-DSA-65 with Ed25519** (RFC 10073), for new use: `sign::mldsa65_ed25519_keypair`, `mldsa65_ed25519_public`, `mldsa65_ed25519_sign` and `mldsa65_ed25519_verify`; both halves must verify, and a context of up to 255 bytes separates uses · **ML-DSA-65 alone** (RFC 9881), for the key of an X.509 certificate: `sign::mldsa65_keypair`, `mldsa65_public`, `mldsa65_sign` and `mldsa65_verify`; the private key in the PKCS#8 seed form, pure ML-DSA with the empty context · the stack is overwritten after the HPKE operations and after the key pair, public key and signing of the hybrid and of ML-DSA-65 alone, and also after X25519 key agreement and after a key pair, a public key and a signature with Ed25519 or ECDSA P-256, and the agreed secret and a new ECDSA key are written straight into locked memory; the overwrite after `password::hash`, `verify` and `derive_key` now reaches the Argon2 work; `MasterKey::key_id` wipes the HMAC it takes the id from, and the overwrite after it reaches that HMAC · `SecretBuf::fill_with` and `fill_with_limit` make a secret in place: the caller's closure writes it straight into locked memory (from Python, into a `bytearray` that is copied in and zeroed) · from Python, the store's calls that read or write its file release the GIL, and calls on one store take turns · ⚠ Ed25519 and ECDSA P-256, used alone, are deprecated: a build that uses `sign::ed25519_*` or `sign::ecdsa_p256_*` gets a warning, from Python each call gives a `DeprecationWarning`; they are not removed at once: the removal comes some time in 2027, and at least two versions before the version that removes them, krypto adds a countdown that names that version: in the deprecation note, in the documents and in the CHANGELOG; move to `sign::mldsa65_ed25519_*` · ⚠ `password::verify` answers `Format` for a stored hash without its salt or its hash, before Argon2 runs (it answered `Auth`, a wrong password), and checks the length of the salt (8 to 48 bytes) and of the hash (10 to 64 bytes) itself · ⚠ locked memory that cannot be had is `LockedMemory` and a random source that does not answer is `RandomSource`, answers of their own (both were `Hardening`); from Python `LockedMemoryError` and `RandomSourceError` are subclasses of `HardeningError` · `SecretStore::open` refuses a path without a file name, such as `/` or `.`, with `Format` before anything is made, the lock file included, and likewise a path where something other than a regular file stands; ⚠ it answers `Format` for a socket at the path and for a path ending in a separator where no directory stands, also before anything is made (it answered `Io`); the tmp file's name carries at most 200 bytes of the store's file name, so a store with a long file name that can be opened can be written; and a store file with the setuid, setgid or sticky bit gets mode 0600 · `drop_filesystem` answers a listing of the directory that fails with the read error (`Io`, or `Hardening` from the check made inside the directory), not as a directory that is not empty · `base64::decode_nopad` says that a text is padded without naming the character · new dependencies: `x-wing` and `ml-dsa`; `ecdsa` is 0.17.1 in the lock file · `krypto-cli`: `inspect` recognises an HPKE envelope, and exits 3 for one cut short past its magic, whose header names a version or an algorithm krypto does not know, or too long for its KEM, as `hpke_open` answers `Auth` for them, and names a hybrid public key, a hybrid signature and an X-Wing public key by their length; `verify --alg mldsa65-ed25519` with an optional `--context`, and `verify --alg mldsa65`; `inspect` names an ML-DSA-65 public key and signature by their length, and its key in PKCS#8 or in a certificate by its OID; `open` takes the largest blob `seal` makes, and `inspect` up to the largest HPKE envelope (both took at most 64 MiB); `inspect` reports a krypto blob larger than the largest blob, or a store file larger than `MAX_STORE_BYTES`, as too large, with exit 1 for the library's `Format`; `inspect` names a P-256 private key only where it reads a PKCS#8 structure, so a P-256 certificate request with a short subject is not taken for one; `inspect` shows an iteration count that does not fit in 64 bits as too large to show, not as a wrong number; `inspect` tells an age file by its header, also when binary data follows it and in the armored form; `--help` or `-h` asks for help only where a flag can stand: as the value of a flag it is that value, and an unknown or repeated flag before it is exit 2; on unix, `seal` reads its plaintext from a duplicate of stdin's file descriptor, so no buffer of the standard library holds it · `krypto-py`: HPKE (`krypto_py.hpke`), the hybrid and ML-DSA-65 alone are there as in Rust; `krypto_py.__version__` is the version as Python spells it, the same as the package's version; `SecretBuf.from_vec` and `SecretString.from_string` check the 64 MiB limit before the input is copied; a call whose answer can be large raises `MemoryError` when Python has no memory for it (it raised `PanicException`); `expose` and `expose_str` make the Python copy straight from locked memory, with no copy on the Rust heap; a `RollbackError` whose attributes cannot be set is answered with the error from setting them |
| **0.9.1** | No change in krypto's own code: `curve25519-dalek` is 5.1.0 in the lock file (RUSTSEC-2026-0620), and the list of reviews has moved to `docs/Reviews.md` |
| **0.9.0** | **Store file format v2** (`spec/SPEC-secretstore.md`): the whole file is authenticated (`container_mac`), ⚠ the master key is checked at `open` (`key_check`; `WrongKey` when it does not fit), and a write counter enables rollback detection (`open_with_min_counter`, `Error::Rollback`) · new stores are v2, an opened file keeps its version · an open that names a version (`open_with_version`, and `open_with_min_counter` for v2) accepts only that version · `upgrade()` (v1 → v2, one-way), `version()`, `counter()`, `key_id()`, `key_id_from_file()` · `rotate` keeps the version and resets the counter on v2 · ⚠ a blob cut short of its 54-byte header past the `FAFN` magic now gives `Auth`, not `Format` · `SecretStore::put` checks the 16 MiB cap on the prospective file size before sealing · caller-supplied AAD on blobs: `seal_with_aad`/`open_with_aad`/`reseal_with_aad` — the blob format is unchanged, an empty AAD is the old behaviour; the AAD is capped at `MAX_AAD_BYTES` (1024) · ⚠ krypto before 0.9.0 cannot read a v2 store file; name version 1 where older readers must keep working · a write to a store whose counter is at its maximum fails with `Hardening`: rotate the store · `hex::decode`, `base64::decode` and `base64::decode_nopad` give `Hardening` when the output buffer cannot be reserved · ⚠ every input has an upper bound, and more is `Format`, also where it was accepted before (a blob over the limit sealed by an older krypto does not open, and a password over 1024 bytes is refused): `MAX_DATA_BYTES` (64 MiB) for the plaintext, a blob, HMAC data, a message to sign or verify, what `hex` and `base64` encode and decode, and a secret made with `from_vec`/`from_string`; `password::MAX_PASSWORD_BYTES` and `MAX_PHC_BYTES`; the P-256 key and signature sizes · ⚠ `hex::encode`, `base64::encode` and `base64::encode_nopad` return a `Result` · ⚠ `SecretStore::get` and `delete` give `Format` for a name that breaks the name rules (`get` gave `KeyNotFound`, `delete` gave `Ok`) · ⚠ `close_inherited_fds` fails with `Hardening` and closes nothing while a `SecretStore` in the process holds its lock: call it before opening a store · ⚠ `close_inherited_fds` fails with `Hardening` where the `/dev/urandom` descriptor of the random source was open before the call, and krypto then hands out no random bytes in that process (ordinary systems are not affected): call it before anything asks for random bytes · `krypto-cli`: ⚠ a blob cut short in its header gives exit 3 from `open` (it was 1) and from `inspect` (it was 0), and so does a version 2 store file cut short of its header from `inspect` (it was 0); ⚠ `verify` bounds `--public` and `--signature`; `inspect` shows the parameters of an Argon2i or Argon2d hash without `v=`, reads at most 4096 elements in one DER structure and 4096 OpenPGP packets (more is exit 1), and shows an OID of more than 4096 arcs as too long; an argument that is not UTF-8 is a wrong call (exit 2); a hardening error while deriving the key in `seal`, `open` and `mac` is exit 1 (it was 2) · `password::derive_key` overwrites Argon2's working memory with zeros before releasing it, and ⚠ answers `Hardening` when that memory cannot be had (it was `Format`) · `krypto-py`: `MasterKey.from_secret_file` releases the GIL, so other Python threads keep running while it waits for a key from a pipe · a specification of krypto in `spec/`, and `DEVELOPMENT.md` for whoever changes the code · a test that breaks valid input at random, and a test that holds the declarations in `docs/API.md` and in the source to the same list |
| **0.8.2** | ⚠ `sign::ed25519_verify` is strict: a weak public key, or a weak R in the signature, is refused; `ed25519_verify_relaxed` does what it did before · ⚠ `password::verify` accepts only the hashes krypto makes or can make (Argon2id, version 19, parameters from the floor to a little above `High`); anything else is `Format` · ⚠ `password::derive_key` caps the salt at 1024 bytes · `SecretStore`: a write that fails after the rename is reported as written, the lock file and the store path must be regular files, and `open` reads a store on a read-only file system whatever its mode · the stack is overwritten after `seal`, `open`, `reseal`, `hmac_sha256`, `derive` and `key_id`, and the dependencies that can wipe their state are built to do so · `hex` and `base64` decode errors no longer show the input · `krypto-cli inspect` shows only printable ASCII, and reads crafted DER, PEM, OpenPGP and zip input right or says it is invalid · `krypto-py` declares that it needs the GIL · AEGIS-256 is referred to as RFC 10032 · the documentation is checked against the code |
| **0.8.1** | No functional change: the documentation is corrected where it said more than the code does, a test file no longer names the machine it was made on, and the Python packages carry no paths from the machine that built them |
| **0.8.0** | **Python: `krypto-py`.** The same API from Python, built from the same code: what one seals, the other opens; one API reference, with the guarantees that differ set apart · `MasterKey::key_id` in the library, the value `krypto-cli` has always used · the repository is a workspace of `krypto` and `krypto-py` · `krypto-cli` is a small helper with nine commands |
| **0.7.3** | `drop_filesystem` changes the root only as its last step, on the directory it checked; when it fails, the root is as it was, and so is the working directory unless stepping back fails too · every change to a blob past its `FAFN` magic gives `Auth` (`krypto-cli` exit 3, though `krypto-cli open` gives 4 for a changed key id), and `SecretStore::get` gives `Auth` for a key id that does not match · an empty `info` for `derive` is `Format` · random bytes are capped at 1 MiB per call, with your own cap as an option |
| **0.7.2** | **Secret memory and the current RustCrypto line.** The dependencies moved to the current RustCrypto line (RUSTSEC-2026-0387), and Rust 1.89 is the minimum · each secret has memory pages of its own: kept out of core dumps, still locked when another secret is dropped, with a guard page on each side (note: each live secret uses at least one page of the locked-memory limit) · the password functions and `derive` wipe what argon2 and HKDF leave on the stack, and derived keys are written straight into locked memory · the per-key limit of AES-256-GCM is documented |
| **0.7.1** | No functional change: the install snippets point at crates.io, and the published crate no longer carries the CI configuration |
| **0.7.0** | **First release on crates.io.** `SecretBuf::from_vec` wipes its source even when locking fails · `info` and `salt` for `derive` are capped (`MAX_DERIVE_INPUT_BYTES`), and `MasterKey::from_bytes` caps the key like the file route · the store checks names when it reads a file too (see below) |
| **0.6.2** | **Hardening step 2:** `no_new_privs`, `close_inherited_fds` and `drop_filesystem` — separate, optional, fail-closed calls |
| **0.6.1** | Documentation and tooling: the doc guard covers the cli commands too |
| **0.6.0** | **Key rotation:** `reseal` (blob → blob under a new key generation; the algorithm is preserved) and `SecretStore::rotate` (the whole store, atomically — never half-rotated), + `krypto-cli reseal`. Both keys come from you — krypto is stateless and never owns keys · The `VERSION` constant + `krypto-cli version` (About pages at the consumers) · `krypto-cli rand` (CSPRNG for non-secrets — the Python side must not roll its own source) · `Balanced` adjusted to p=3 (note: `derive_key` with Balanced yields a different key than 0.5.x) · dependency auditing and memory verification in CI (cargo-deny, Miri, ASan) |
| **0.5.1** | Canonical base64 (the `base64` module + four `b64-*` cli commands) — for formats that ARE base64 by nature (ssh fingerprints, PEM); the canon is still hex |
| **0.5.0** | **First major revision.** The whole API in English (`utled_noekkel` → `derive_key`, `Moderate` → `High`; all error messages English) · new middle preset `Balanced` · the `WrongKey` error and exit code 4, so an old key generation no longer triggers a tampering alarm · official test vectors for all three algorithms — which **revealed and fixed** that AEGIS-256 had key and nonce swapped: AEGIS blobs from ≤ 0.4.4 must be re-encrypted · version guard test · **new modules:** `sign` (Ed25519 + ECDSA P-256, ring-compatible), `exchange` (X25519), `hex` (canonical), plus `sha256`/`ct_eq`/`random_bytes` — so no consumer rolls its own layer |
| **0.4.4** | The master key can be built from bytes in memory, not only from a file — for keys that never touch disk |
| **0.4.3** | Key derivation from a password (job #2 under "Passwords") · reading a blob's key generation without opening it · store names validated on character set, not only length · an empty context string is rejected instead of yielding a key |
| **0.4.2** | Caps on how much is read from files and input — a corrupt or hostile file cannot eat the memory |
| **0.4.1** | Robustness round without API changes: the store now distinguishes "does not exist" from "cannot read" (a permission error could previously cause silent data loss), writes roll back if they fail halfway, temporary files are private from the first moment, and the password check says `Format` instead of calling an invalid hash a "wrong password" |
| **0.4.0** | AES-256-GCM as the third algorithm · keyed seals · the command-line tool |
| **0.3.0** | The encrypted store on disk · password hashing |
| **0.2.0** | Encryption, the blob format, master key and key derivation |
| **0.1.0** | The two secret types · process hardening |

One older exception is worth knowing: **0.4.3 tightened which names the store accepts** (see the
rules above). If your code writes names with e.g. `æøå`, or names longer than 512 bytes, `put`
will start failing. Since 0.7.0 the same rules are checked when a store file is read, so a file
that still holds such a name no longer opens: `SecretStore::open` returns `Format`. Move those
entries to valid names (`get`, `put`, `delete`) with a release before 0.7.0 before you upgrade.

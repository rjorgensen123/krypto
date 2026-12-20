# krypto — secret handling library

*(Codename: Fafnir — directory `krypto/`.)*

> **This repository is a mirror.** Development happens elsewhere and is pushed here;
> every sync overwrites what is here, so a pull request cannot be merged and a commit
> made here is lost. Issues are read — see [CONTRIBUTING.md](CONTRIBUTING.md) for the
> form a change has to arrive in, and [SECURITY.md](SECURITY.md) for vulnerabilities.

Standalone crypto and secret-handling crate. It grew out of building a real application, but
is fully self-contained — nothing here depends on that app.

It owns all handling of secrets in memory
and at rest: locked secret types, AEAD with a self-describing blob format and caller-supplied
associated data, HKDF key derivation, keyed MACs, an encrypted key-value store (file format
version 2 authenticates the whole file), key rotation (`reseal`, `SecretStore::rotate`),
argon2id password hashing/derivation, signatures
(the ML-DSA-65 with Ed25519 hybrid, for new use; ML-DSA-65 alone, for the key of an X.509
certificate; Ed25519 alone and ECDSA P-256 — ring-compatible —
are [on the way out](#ed25519-and-ecdsa-p-256-are-on-the-way-out-from-0100)), X25519 key agreement, HPKE (RFC 9180) base-mode
envelopes to a public key (the recipient stores the private key alone), canonical hex/base64/SHA-256/`ct_eq`
utilities and process hardening. A thin, opinionated wrapper around established primitives — **no algorithm of our own**:
every algorithm comes from a library others use and examine, and where krypto puts them together (HPKE, the hybrid
signature) it follows a published standard.

- **Type:** Rust crate (library), and the same API as a Python package, `krypto-py`, imported as
  `krypto_py` (from 0.8.0)
- **Platform:** Linux on x86_64, the one we build, test and stand behind; see
  [Platforms](#platforms)
- **Lifetime:** long-lived — the version moves when the surface does, and the API document
  carries the version it applies from
- **License:** MIT/Apache-2.0 dual
- **In use:** already in service in more than one application — among them the `nettls`
  crate, which builds its TLS layer on top of it.
- **Docs (ship with the crate):** overview [`docs/Home.md`](docs/Home.md) · usage guide
  [`docs/Usage.md`](docs/Usage.md) (Rust) and [`docs/Python.md`](docs/Python.md) (Python) ·
  **API contract** [`docs/API.md`](docs/API.md), one for both — every public name; `tests/docs.rs`
  builds a list of the public declarations from the Rust code blocks of `docs/API.md` and one from
  the source, and the two must be equal · the test tool `krypto-cli`
  [`docs/Cli.md`](docs/Cli.md), where the same test checks that every command is named, and what
  its `inspect` recognizes [`docs/Inspect.md`](docs/Inspect.md) · the reviews krypto has had
  [`docs/Reviews.md`](docs/Reviews.md) · how the code is laid out and the rules a change follows
  [`DEVELOPMENT.md`](DEVELOPMENT.md)
- **Specification:** [`spec/`](spec/README.md) — what krypto is and why it is built as it is, the
  threat model, and its stored formats, written to be read without the code. Writing it is ongoing
  work, and its files are drafts: the aim is a described framework that makes the code easier to
  check against over time
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md) · **Version:** see [`VERSION`](VERSION)
  (kept in lockstep with `Cargo.toml` by `tests/version.rs`)

## Why this crate exists

The same handful of primitives kept being written from scratch in one application after
another — sealing a secret at rest, deriving a key from a password, holding a secret in memory
without scattering copies of it. Each rewrite was a new chance to get it subtly wrong.

So the idea was to write it once, carefully, and then never write it again. This crate is
that one time.

The curiosity behind it comes from work on data-plane confidentiality — see
[RFC 8061](https://www.rfc-editor.org/rfc/rfc8061.html).

## Platforms

We support what we build and test ourselves, and nothing more: Linux on x86_64. CI
runs there, and the `krypto-py` wheels on PyPI are built for it: glibc 2.34 or newer,
and Python 3.11 or newer (abi3); we test with Python 3.12. Until 2026-12-13 we tested
with Python 3.11; from that day we test with Python 3.12. We keep to a recent Python on
purpose, and do not hold on to an older one for backward compatibility. A newer Python installs the
same wheel, but we do not vouch for it until we have tested it. Anywhere else, `pip`
builds `krypto-py` from source, which needs a Rust toolchain. It may well work, but
we do not vouch for it. The code is open, so anyone who needs another platform, or a
variant of their own, is free to build it.

## Ed25519 and ECDSA P-256 are on the way out (from 0.10.0)

**Ed25519 and ECDSA P-256, used alone, are on the way out.** Neither holds against a quantum
computer. They work as before in this version and are marked as deprecated: a program that uses
them gets a warning when it is built. They are not removed at once: the removal comes some time in
2027. At least two versions before the version that removes them, krypto adds a countdown that
names that version: in the deprecation note, in the documents and in the CHANGELOG.
Move to the hybrid
signature, ML-DSA-65 with Ed25519 (`sign::mldsa65_ed25519_*`): make a new key pair, hand out the
new public key, and sign with it. A program that does not move stays on the version of krypto it
has.

From Python, each call of one of them gives a `DeprecationWarning`. The old key may vouch for the
new one during the move, by signing the new public key; that reuses no key material, and it is no
stronger than the old scheme. How to move:
[Signing and verifying](docs/Usage.md#signing-and-verifying) in the usage guide.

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
dependencies; [`docs/API.md`](docs/API.md) says what needs the feature.

From Python 3.11 or newer: `pip install krypto-py`, then `import krypto_py` — the same API; see
[`docs/Python.md`](docs/Python.md).

```rust
fn main() -> Result<(), krypto::Error> {
    krypto::harden_process()?;                            // first thing in main()

    let master = krypto::MasterKey::from_secret_file("/run/secrets/master_key")?;
    let key = master.derive(b"my-app/tokens/v1", b"per-store-salt")?;

    let secret = krypto::SecretBuf::from_vec(b"api-token".to_vec())?;
    let blob = krypto::seal(&key, &master.key_id()?, &secret, krypto::Alg::Aegis256)?;
    let back = krypto::open(&key, &blob)?;                // SecretBuf — plaintext stays fenced
    back.expose(|b| assert_eq!(b, b"api-token"));
    Ok(())
}
```

Secrets live in `SecretBuf`/`SecretString` (mlock'ed, zeroized, redacted `Debug`). They come in
as a `Vec<u8>` or `String` only through `from_vec` and `from_string`, which zeroize the source, and
otherwise never cross an API boundary as `String` or `Vec<u8>` — a rule enforced by
the type system. A secret the program puts together itself can be made in place in locked memory
with `SecretBuf::fill_with`, so it does not pass through an ordinary buffer on the way.

From Python, the same API is **`krypto-py`** (`pip install krypto-py`, `import krypto_py`): every
function, type, constant and module of the crate, with the same names, built from the same code — so
what one seals, the other opens. They differ only in what can be guaranteed for the copies Python
itself holds; the API contract says exactly where. The bundled **`krypto-cli`** is a small helper
for checking from a shell what they made; it is not a product.

## Test

Three tests hold a secret of 64 MiB in locked memory, one of them through `krypto-cli`, so
`cargo test` needs a locked-memory limit (`RLIMIT_MEMLOCK`, `ulimit -l`) of 65 MiB or more.

```sh
cargo test                     # incl. official AEAD/signature/DH vectors, that the memory protection and
                               # hardening take effect, a docs guard and a version guard
cargo clippy --all-targets -- -D warnings
cargo deny check               # advisories, licenses, banned crates and sources (deny.toml)

# krypto-py: built with maturin and tested from Python, also against independent
# implementations (cryptography / argon2-cffi); cargo test checks that it has the
# crate's API, and that Rust and Python open what the other made; also a CI job
python3 -m venv .venv && .venv/bin/pip install -r krypto-py/requirements-ci.txt
VIRTUAL_ENV=.venv .venv/bin/maturin develop --locked -m krypto-py/Cargo.toml
.venv/bin/pytest krypto-py/tests -q
PYO3_PYTHON=$PWD/.venv/bin/python cargo test -p krypto-py
```

## Reviews

Reviewed independently by DeepSeek, Qwen, Gemini, Fable, MiMo and Mistral. Each review is
listed with its date and version in [docs/Reviews.md](docs/Reviews.md).

A person with long experience in cryptography has also read parts of the code and the design and
given comments. That was not a full review, and it is not an endorsement. The store file format
version 2 comes directly from those comments: they pointed at the same weakness in version 1 that
several of the reviews above had pointed at over time.

## Author

**Roger Jorgensen** — rogerj@gmail.com

Design, architecture and structure; the security model and what it means to fail closed; the
contracts the crate presents outwards; and the decisions about what it does and deliberately
does not do. 

The code is written by Claude AI (Opus and Fable) and, since 0.9.0, also by Mistral AI (Mistral
Vibe).

## License

MIT **or** Apache-2.0, at the recipient's choice.
See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).

Both permit the same use. They differ on patents, and that is the reason for offering both:
MIT is silent on them, Apache-2.0 grants one explicitly and withdraws it from anyone who sues
over it (§3). Organisations differ on which of the two their own rules already accept — and in
cryptography the question comes up more often than elsewhere. Offering both means you take the
one you are already cleared for, without having to ask.

### Contributions

**Reports are what is wanted here — not patches.** If something behaves differently from what
the documentation says, or a guarantee does not hold, say so and show how to see it. That is
the most useful thing anyone outside can send. The crate is deliberately narrow, with one
canonical way of doing each thing, so a fix has to fit that canon — and it is quicker and safer
for the fix to be made here than for a patch to be reviewed and reshaped into it.

Code is not refused. It is simply not what is being asked for, and it is not prioritised.
**If you do send it, it is accepted only under the same terms as the crate.** By submitting
code for inclusion you license it as MIT **or** Apache-2.0, at the recipient's choice, with no
additional conditions. Code offered on other terms cannot be merged — not as a judgement on it,
but because the choice this crate gives its users only holds if it holds for every line in it.
A single file on other terms breaks that promise for everyone downstream.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to file a report. [SECURITY.md](SECURITY.md) covers
anything security-related, which does not belong in an issue.

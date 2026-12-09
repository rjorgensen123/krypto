# SPEC-hpke — HPKE (RFC 9180) as a one-shot operation, and the path to post-quantum

**Status:** draft · **Spec version:** 0.4 (2026-12-09) · **Describes:** krypto 0.10.0 · **Applies from:** krypto 0.10.0

This document specifies HPKE (RFC 9180, "Hybrid Public Key Encryption") in **base mode** as a
one-shot operation: seal to a recipient's public key, open with the recipient's private key.
It exists because the post-quantum migration needs one envelope format that carries the move
from classical to hybrid to post-quantum KEMs without changing shape — and because consumers
currently assemble that envelope themselves from krypto's primitives. HPKE is the published
recipe for exactly that assembly, so the construction is a published one instead of a private
composition. RFC 9180 defines the construction and leaves the encoding of a message to the
application (RFC 9180 §10); the framing in section 2 is krypto's.

It stands on krypto alone: it points only to the other documents of this specification and to
public sources, which are listed under References.

## 1. What this specification settles

One-shot base-mode HPKE, assembled from published primitives the crate wraps — no new
cryptography of the crate's own:

- **KEM:** the key encapsulation, identified by its IANA HPKE codepoint. Two are offered:
  X-Wing (0x647A) — the post-quantum hybrid of ML-KEM-768 and X25519, written when the
  recipient's public key is an X-Wing key — and DHKEM(X25519, HKDF-SHA256) (0x0020), written
  for a 32-byte X25519 key and still read. X-Wing is the name the registry gives 0x647A; its
  specification is an Internet-Draft, not yet an RFC, and the HPKE working group's
  post-quantum draft describes the same construction at the same codepoint under the name
  MLKEM768-X25519 (References). krypto follows revision 06 of the X-Wing draft, the one the
  registry cites, and then what the IETF settles: if the construction stays as it is, nothing
  changes; if it changes, the new one comes in beside this one, so what is already sealed
  still opens. The KEM is a registry entry, not a constant, so further KEMs
  (ML-KEM-512/768/1024, MLKEM768-P256) can be added later without changing the envelope. A
  hybrid KEM is preferred over a pure post-quantum one: X-Wing is built to hold as long as
  either of its two parts holds, given SHA-3, which joins them (section 4).
- **KDF:** HKDF-SHA256 (0x0001), used as RFC 9180 requires — Extract and Expand as separate
  steps with the RFC's labels, not as a single combined derivation.
- **AEAD:** AES-256-GCM (0x0002), written and read; any other id fails hard. The registry has
  two more AEADs for HPKE, AES-128-GCM and ChaCha20Poly1305. krypto does not use AES-128-GCM:
  a 128-bit key is not good enough. AEGIS-256 and XChaCha20-Poly1305 are not registered for
  HPKE and are not offered here, even though they are the crate's at-rest menu (SPEC-blob) — a
  standard-following HPKE cannot use them.

Whoever implements this chooses the internal shape; the suites above and the envelope below are
fixed.

## 2. The envelope format (exact)

One message sealed to one public key:

```text
magic (4) | version (1) | kem_id (2) | kdf_id (2) | aead_id (2) | enc | ciphertext || tag
```

- `magic` is the ASCII bytes `FAFH` and `version` is 1. They say that this is krypto's
  envelope and which layout it has, as a blob and a store file say it for themselves
  (SPEC-blob, SPEC-secretstore). krypto handles its own data: it reads the envelopes it
  makes, and reading what other HPKE implementations write is not a goal.
- `kem_id`, `kdf_id`, `aead_id` are the IANA HPKE codepoints, big-endian. `enc` and
  `ciphertext || tag` are exactly RFC 9180's single-shot output for the named suite (RFC 9180
  §6.1), the tag in the last 16 bytes. The length of `enc` follows the KEM named by `kem_id`
  (32 bytes for X25519, 1120 for X-Wing). The eleven bytes in front of `enc` are the header;
  it is krypto's framing, since RFC 9180 defines no encoding for a message.
- The whole header is authenticated. It goes first in the associated data given to the AEAD,
  before the caller's own, so a change anywhere in it makes the envelope fail to open. The
  three ids are also part of the HPKE `suite_id` and so bound into the key schedule.
- No nonce is carried. Both sides derive it in the key schedule, as RFC 9180 does (§5.1, §5.2);
  a one-shot envelope uses sequence number 0.
- `info` (RFC 9180 §5.1) is the caller's binding of the envelope to its purpose, bounded like
  every input (a `MAX_*` limit, stated in the API document). RFC 9180 makes it optional, empty
  by default; krypto requires one (SPEC-answers).
- Plaintext limit: the same maximum as blobs. An envelope longer than that limit plus the
  header, the longest `enc` and the tag is a format error, checked first (SPEC-answers). Once
  the header has named the KEM, an envelope longer than that KEM allows for the largest
  plaintext is an authentication error, before anything is decrypted: krypto seals no such
  envelope, so it has been changed, its KEM id or its length.

### 2.1 Which algorithm is used: the newest by default, an upgrade, or a named one

The ids in the header are what lets an algorithm be replaced without the envelope changing
shape. An algorithm is chosen in one of three ways:

- **By default, the newest.** A new key pair is made for the newest KEM krypto offers. Sealing
  writes the KEM the recipient's key is for, with the AEAD of section 1. Opening takes the
  algorithms from the header. A magic, a version or an id the reader does not know is a hard
  failure, never a guess and never a fallback to something weaker.
- **An upgrade, as an operation of its own.** What exists keeps the algorithm it was made with
  until the caller upgrades it: an envelope is opened with the key it was sealed to and sealed
  again to a key of the newest kind, in one operation, the content staying in protected memory
  in between. The caller does not say what it upgrades from or to. The KEM belongs to the key,
  so an upgrade needs a new key pair; the old key pair still opens what was sealed to it. The
  upgrade keeps the caller's `info` and associated data, and refuses a new key that is not of
  the newest kind. The new key is checked before anything is opened, and a new key that
  cannot be sealed to is a format error, so that an authentication error from an upgrade is
  always about what was to be opened.
- **A named one.** Beside making a key pair, sealing and opening there is a parallel operation
  that takes the algorithm's id: a key pair is made for a named KEM, an envelope is sealed
  with a named KEM and AEAD, and an envelope is opened only if it names the given KEM and
  AEAD; one that names others is a format error. A caller can in this way hold its whole use
  to one algorithm. An algorithm that is read only cannot be named for writing.

krypto keeps one list for the KEM and one for the AEAD, and the KDF, with its single entry, is
kept the same way. Each entry has the id, the sizes and a standing (SPEC-krypto):

| Kind | Algorithm | Id | Standing |
|---|---|---|---|
| KEM | X-Wing | 0x647A | the default |
| KEM | DHKEM(X25519, HKDF-SHA256) | 0x0020 | offered by name |
| KDF | HKDF-SHA256 | 0x0001 | the default |
| AEAD | AES-256-GCM | 0x0002 | the default |

For a KEM the standing says which key pairs are made and which keys can be sealed to; for an
AEAD, what a seal writes. An entry is never removed. When an algorithm is no longer good
enough its standing becomes read only: what was sealed with it still opens and can be
upgraded, and nothing new is written with it. A new algorithm is a new entry, and reading it
follows from the entry.

A public key does not say which KEM it is for; its length does (32 bytes for X25519, 1216 for
X-Wing). A private key is used as the KEM the envelope names, or the one the caller names.
That is enough for the KEMs offered today; a later KEM whose keys have the length of an
existing one gets keys with the id in front.

The public key follows from the private key alone, for both KEMs, so a caller that has kept
only the private key gets the public key from krypto again and does not have to store both.
The caller names the KEM the key was made for, since the private key does not say: both
private keys are 32 bytes, and any 32 bytes are a private key of either KEM. Naming another
KEM than the key was made for is therefore not an error krypto can see; it gives a valid
public key that is not the one that was handed out. A private key is made for one KEM and
used with that one.

An upgrade protects the copy that is kept from then on. A copy of the older envelope that
someone has already recorded is as exposed as it was (section 4).

## 3. Rules the implementation follows

- Private keys, the plaintext and the shared secret cross the API only in the crate's locked
  secret types. The shared secret and the final traffic key are held in protected memory, as
  key agreement's result is today (SPEC-memory): written straight there where krypto computes
  them, and, where the KEM library hands the shared secret over in a value of its own on the
  stack, copied from that value straight into protected memory, and the value is wiped after
  the copy, success or failure. Intermediate PRKs (DHKEM's `eae_prk` and the schedule's
  `secret`) are zeroized on drop, and the stack below the operation is overwritten
  afterwards, success or failure (SPEC-memory §6).
- The X25519 all-zero (non-contributory) result is refused with an authentication error
  (RFC 9180 §7.1.4), as key agreement already does. Sealing refuses an X-Wing key whose
  X25519 part is non-contributory with an authentication error too: a key of all zeros would
  otherwise give an envelope that anyone can open. In an upgrade such a new key is a format
  error, as every fault of the new key is (section 2.1). When opening, it is the X25519 part
  of `enc` that is checked, and a non-contributory one is an authentication error.
- What is not an envelope at all is a format error: data that does not start with krypto's
  magic or is too short to carry it, and data over the limit of every envelope (section 2).
  Everything after the magic is an authentication error, as for a blob (SPEC-answers): an
  envelope cut short of its header, its `enc` or its tag, an unknown version or algorithm id,
  an envelope longer than the KEM its header names allows, any changed byte, and a private key
  of the right length that does not open it. A private key of the wrong length is the caller's
  own input and a format error. Under an open that names its algorithms, an envelope that names
  others krypto knows is a format error too (section 2.1). Whoever changes an envelope past its
  magic can therefore not choose an answer other than the one that raises the alarm, except by
  making it larger than every envelope, or, under an open that names its algorithms, by
  changing an id to another algorithm krypto knows. The error does not say which of these it
  was; the command-line tool shows what a header names. No input makes the library panic; no
  error carries key material or plaintext (SPEC-answers).
- Base mode authenticates **no one** (RFC 9180 §9.1.2, §9.8): whoever holds the recipient's
  public key can seal. There is no replay protection and no forward secrecy against compromise
  of the recipient's private key (§9.7.3, §9.7.4). The caller authenticates the peer's public
  key by its own means, as with key agreement today. One-shot use has no sequence number to
  overflow.
- The public surface: every public name is in the API document, and the Python binding
  mirrors it function for function, as SPEC-interfaces gives the binding the library's surface.

## 4. Post-quantum and the threat model

- With DHKEM(X25519) (0x0020) as the KEM, an envelope is readable by a CRQC holder who
  recorded it — harvest now, decrypt later (THREAT-MODEL §4.8, T7). X-Wing (0x647A) is built
  against that: ML-KEM-768 is designed to stand against a CRQC, and the X25519 part still
  protects the envelope from an adversary without one if ML-KEM-768 should fail. The X-Wing
  draft states it as: secure if SHA-3 is secure and either X25519 or ML-KEM-768 is secure.
  The KEM id in the header says which KEM was used; readers take the KEM from the header and
  fail hard on one they do not know, never silently.
- Adding ML-KEM or another hybrid later is a new `kem_id` beside 0x0020 and 0x647A, not a
  format change: old envelopes stay readable, new ones use the newer KEM. This is the whole
  reason the envelope names its algorithms by the registry's ids and the KEM is a registry
  entry, not a constant.
- Post-quantum **signatures** are not part of the envelope. krypto's signature for new use is
  the hybrid of ML-DSA-65 and Ed25519 (SPEC-primitives); it matters for what is signed and must
  outlive a CRQC, not for envelopes.

## References

- RFC 9180, *Hybrid Public Key Encryption* (IRTF/CFRG, Informational, February 2022), and its
  successor `draft-ietf-hpke-hpke` (approved for publication as a Proposed Standard in
  November 2026 and not yet published as an RFC when this was written; it obsoletes RFC 9180,
  removes the Auth and AuthPSK modes and is written to be backwards-compatible with it)
- IANA HPKE registry (iana.org/assignments/hpke): the KEM, KDF and AEAD codepoints used here
- `draft-connolly-cfrg-xwing-kem`, *X-Wing: general-purpose hybrid post-quantum KEM*
  (Internet-Draft), the registry's reference for 0x647A; `draft-ietf-hpke-pq`, the HPKE
  working group's draft for post-quantum and hybrid KEMs, which names the KEM at 0x647A
  MLKEM768-X25519; and `draft-irtf-cfrg-concrete-hybrid-kems`, which states that
  MLKEM768-X25519 is identical to the X-Wing construction
- FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM)
- RFC 7748 (X25519), RFC 10032 (AEGIS — at-rest only, not an HPKE AEAD)
- The machine-readable test vectors RFC 9180 points to, which have the suite used here
  (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM); the vectors printed in Appendix A
  use AES-128-GCM for X25519, and RFC Errata ID 7121 (verified) corrects the X25519 private
  keys printed there

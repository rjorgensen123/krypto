# SPEC-hpke — HPKE (RFC 9180) as a one-shot operation, and the path to post-quantum

**Spec version:** 0.1 (2026-12-04) · **Applies from:** the first krypto version that carries HPKE —
not 0.9.x; it comes in its own version, this specification first

This document specifies HPKE (RFC 9180, "Hybrid Public Key Encryption") in **base mode** as a
one-shot operation: seal to a recipient's public key, open with the recipient's private key.
It exists because the post-quantum migration needs one envelope format that carries the move
from classical to hybrid to post-quantum KEMs without changing shape — and because consumers
currently assemble that envelope themselves from krypto's primitives. HPKE is the published
recipe for exactly that assembly, so the envelope becomes a standard instead of a private
composition.

It stands on krypto alone: it points only to the other documents of this specification and to
public sources, which are listed under References.

## 1. What this specification settles

One-shot base-mode HPKE, assembled from primitives the crate already wraps — no new cryptography
of the crate's own:

- **KEM:** the key encapsulation, identified by its IANA HPKE codepoint. Two are offered:
  X-Wing (MLKEM768-X25519, 0x647A) — the post-quantum hybrid, written when the recipient's
  public key is an X-Wing key — and DHKEM(X25519, HKDF-SHA256) (0x0020), written for a 32-byte
  X25519 key and still read. The KEM is a registry entry, not a constant, so further KEMs
  (ML-KEM-512/768/1024, MLKEM768-P256) can be added later without changing the envelope. A
  hybrid KEM is preferred over a pure post-quantum one: the classical part stands if the
  post-quantum part fails, and vice versa.
- **KDF:** HKDF-SHA256, used as RFC 9180 requires — Extract and Expand as separate steps with
  the RFC's labels, not as a single combined derivation.
- **AEAD:** only the AEADs registered for HPKE in the IANA registry: AES-128-GCM, AES-256-GCM and
  ChaCha20Poly1305. AEGIS-256 and XChaCha20-Poly1305 are not registered for HPKE and are not
  offered here, even though they are the crate's at-rest menu (SPEC-blob) — a
  standard-following HPKE cannot use them. Default: AES-256-GCM. This first version accepts
  AES-128-GCM (0x0001, so the RFC's own test vectors verify) and AES-256-GCM (0x0002) on open;
  any other id, including 0x0003, fails hard.

Whoever implements this chooses the internal shape; the suites above and the envelope below are
fixed.

## 2. The envelope format (exact)

One message sealed to one public key:

```text
kem_id (2) | kdf_id (2) | aead_id (2) | enc | base_nonce | ciphertext || tag
```

- `kem_id`, `kdf_id`, `aead_id` are the IANA HPKE codepoints, big-endian; `enc`, `base_nonce` and
  `ciphertext || tag` are exactly RFC 9180's one-shot output for the named suites. The length of
  `enc` follows the KEM named by `kem_id` (32 bytes for X25519, 1120 for X-Wing).
- The algorithm ids are part of the HPKE `suite_id` and are bound into the key schedule: an
  envelope never opens under different ids than it was sealed with.
- **Write with the newest algorithm, read whatever the data names.** The id travels with the
  envelope, so a reader can jump from any generation straight to the current one — the caller
  never has to migrate or notice. An id the reader does not know is a hard failure, never a
  guess.
- `info` (RFC 9180) is the caller's binding of the envelope to its purpose, bounded like every
  input (a `MAX_*` limit, stated in the API document).
- Plaintext limit: the same maximum as blobs. An envelope longer than the limit plus header and
  the longest tag is a format error, checked first.

## 3. Rules the implementation follows

- Private keys and the shared secret cross the API only in the crate's locked secret types; the
  shared secret and the final traffic key are written straight into protected memory, as key
  agreement does today (SPEC-memory). Intermediate PRKs (the KEM's `eae_prk` and the
  schedule's `secret`) are zeroized on drop, and the stack below the operation is overwritten
  afterwards, success or failure (SPEC-memory §6).
- The X25519 all-zero (non-contributory) result is refused with an authentication error
  (RFC 9180 §7.1.4), as key agreement already does.
- Open failure is an authentication error; a malformed envelope — cut short, unknown version or
  algorithm id, over the limit — is a format error. No input makes the library panic; no error
  carries key material or plaintext (SPEC-answers).
- Base mode authenticates **no one** (RFC 9180 §9.1): whoever holds the recipient's public key
  can seal. There is no replay protection and no forward secrecy against compromise of the
  recipient's private key (§9.7). The caller authenticates the peer's public key by its own
  means, as with key agreement today. One-shot use has no sequence number to overflow.
- The public surface follows SPEC-interfaces: every public name is in the API document and
  mirrored in the Python binding, function for function.

## 4. Post-quantum and the threat model

- With DHKEM(X25519) (0x0020) as the KEM, an envelope is readable by a CRQC holder who
  recorded it — harvest now, decrypt later (THREAT-MODEL §4.8, T7). X-Wing envelopes (0x647A)
  are not: the ML-KEM part stands against a CRQC, and the X25519 part stands if ML-KEM fails.
  The KEM id in the header says which KEM was used; readers take the KEM from the header and
  fail hard on one they do not know, never silently.
- Adding ML-KEM or another hybrid later is a new `kem_id` beside 0x0020 and 0x647A, not a
  format change: old envelopes stay readable, new ones use the newer KEM. This is the whole
  reason the format is standard and the KEM is a registry, not a constant.
- Post-quantum **signatures** (ML-DSA, FIPS 204) are a separate decision and out of scope here;
  they matter for artifacts whose signatures must outlive a CRQC, not for envelopes.

## References

- RFC 9180, *Hybrid Public Key Encryption* (IRTF/CFRG, February 2022), and its successor
  `draft-ietf-hpke-hpke` (Proposed Standard, obsoletes RFC 9180; removes Auth/AuthPSK modes —
  base mode is unaffected)
- IANA HPKE registry (iana.org/assignments/hpke), including the ML-KEM and hybrid KEM
  registrations from `draft-ietf-hpke-pq-05`
- RFC 7748 (X25519), RFC 10032 (AEGIS — at-rest only, not an HPKE AEAD)
- RFC 9180 Appendix A test vectors, and the CFRG JSON vectors (with erratum 7121 applied)

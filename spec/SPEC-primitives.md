# SPEC-primitives — signatures, key agreement, hash, keyed hash, encodings and random bytes

**Status:** draft · **Spec version:** 0.6 (2026-12-14) · **Describes:** krypto 0.10.0 · **Applies from:** krypto 0.9.0; the hybrid signature and ML-DSA-65 alone from krypto 0.10.0

This document specifies the parts of krypto that stand beside sealing and storing:
signatures, key agreement, the hash, the keyed hash and constant-time comparison, the text
encodings, and random bytes, and which check each algorithm has against its definition.

It stands on krypto alone: it points only to other documents of this specification and to
public sources, which are listed under References.

## 1. Why these are here

A program that seals its secrets usually also needs to sign, compare, write a key as text, or
draw a random identifier. Without these in krypto, each program would take them from elsewhere,
and "no program writes its own cryptography" would hold only for part of what it does.

None of them defines a format of krypto's own: keys, signatures and encodings are those of the
standards, so that anything that follows them can read what krypto makes. An alternative
exists only because a format or a peer needs it: ECDSA beside Ed25519, a relaxed Ed25519
check, base64 beside hex.

## 2. Signatures

krypto has one signature for new use, the hybrid; ML-DSA-65 alone for the key of an X.509
certificate (section 2.3); and two older schemes that are on the way out.

| Scheme | Standing | Private key | Public key | Signature |
|---|---|---|---|---|
| ML-DSA-65 with Ed25519, the hybrid | for new use | 64 bytes: a 32-byte ML-DSA seed, then a 32-byte Ed25519 seed | 1984 bytes: the ML-DSA-65 public key (1952), then the Ed25519 public key (32) | 3373 bytes: the ML-DSA-65 signature (3309), then the Ed25519 signature (64) |
| ML-DSA-65 alone | for the key of an X.509 certificate | PKCS#8 in DER holding the 32-byte seed, 54 bytes | 1952 bytes | 3309 bytes |
| Ed25519 | on the way out | a 32-byte seed | 32 bytes | 64 bytes |
| ECDSA over P-256 with SHA-256 | on the way out | PKCS#8 in DER, at most 512 bytes | a SEC 1 point: 65 bytes uncompressed; 33 bytes, compressed or compact, is also taken when verifying | ASN.1 DER, at most 72 bytes |

A private key is a byte secret in protected memory (SPEC-memory). A signature names no scheme:
the caller says which one by the operation it calls.

**Ed25519 and ECDSA over P-256, used alone, are on the way out.** Neither holds against a
quantum computer (THREAT-MODEL §4.8), and a signature has to hold for as long as someone relies
on it. They work as before for now, so that what is in use keeps working while its owner moves,
and the library marks them as deprecated, so a program that uses them is warned when it is built.
They are not removed at once: the removal comes some time in 2027. At least two versions before the
version that removes them, krypto adds a countdown that names that version: in the deprecation
note, in the documents and in the CHANGELOG. A program that has not moved to the hybrid by then
stays on the version of krypto it has. What is new is signed with the hybrid. Ed25519
itself stays in krypto, as one half of the hybrid.

### 2.1 The hybrid: ML-DSA-65 with Ed25519

**Why a hybrid.** ML-DSA (FIPS 204) is designed to stand against a quantum computer, and it
is young. Ed25519 is well understood, and does not stand against one. In the hybrid a message
carries a signature of each, and both must verify. RFC 10073 states what that gives: in
general, a signature cannot be forged for a message that was not signed (EUF-CMA) if that
holds for at least one of the two and SHA-512 is collision resistant. If ML-DSA should fail,
what is left is the protection of Ed25519, which is against an adversary without a quantum
computer. It is the reasoning behind the hybrid KEM (SPEC-hpke), and ML-DSA-65 is in the same
security category as the ML-KEM-768 used there.

**The recipe is RFC 10073**, in the combination it names `id-MLDSA65-Ed25519-SHA512`. The RFC
is written for X.509 and other PKIX protocols, and allows its keys and signatures to be used
raw. krypto uses them raw, in the RFC's byte forms, so this scheme too has the forms of a
standard and none of krypto's own. What is signed is not the message itself but

```text
M' = Prefix || Label || len(ctx) || ctx || SHA-512(message)
```

where `Prefix` is the 32 bytes of the ASCII text `CompositeAlgorithmSignatures2025`, `Label` is
the 30 bytes of the ASCII text `COMPSIG-MLDSA65-Ed25519-SHA512`, `ctx` is the caller's context
and `len(ctx)` is its length as one byte. The ML-DSA half signs `M'` with `Label` as ML-DSA's
own context string, and the Ed25519 half signs `M'`. The signature is the two after one
another, ML-DSA's first, with nothing between them; a public key and a private key are joined
the same way. A signature is valid only if both halves verify.

**What is krypto's own.** The two algorithms and the hash come from libraries. krypto's part is
the joining the RFC prescribes: building `M'`, calling the two, and putting keys and signatures
after one another. The answers it gives are krypto's own, as everywhere (SPEC-answers).

**A context separates uses.** The caller gives a context of at most 255 bytes when signing, and
the same context when verifying; it may be empty. It is part of what is signed, so a signature
made under one context does not verify under another. A key that signs more than one kind of
thing gives each its own context.

**A hybrid key pair is new.** Both halves are generated fresh when the key pair is made. An
existing Ed25519 key is not taken into a hybrid key, and a half of a hybrid key is not used
alone or in another key: RFC 10073 forbids it, because reusing a half undermines the security
of the hybrid. krypto makes hybrid keys only this way; it cannot see what a caller puts
together itself. Moving to the hybrid therefore starts with a new key pair, whose public key
is handed out.

**An old key may vouch for the new one.** The rule above is about the key material a hybrid
key is made of. It does not keep the old key out of the move. The holder of an Ed25519 or
ECDSA P-256 key can sign the new hybrid public key with the old key, as a message, so that
those who trust the old key have a reason to take the new one. The new key can sign the old
public key in the same way, so that the two point at each other. No key material is reused
by either, and krypto needs no operation of its own for them: they are signing and
verifying. A signature by the old key is no stronger than the old scheme. It carries trust
across while the old scheme still holds, and the new key cannot rest on it once the old
scheme no longer does; when the old schemes are taken out of krypto, krypto no longer
verifies such a signature. This is one more use of the old key, and the old schemes do not
separate one use of a key from another (section 2.2), so what the old key signs for this
purpose must not be mistakable for anything else it signs. What that is, and whether a
verifier takes the new key on such a signature, is for the caller to decide.

**Signing is randomized.** The ML-DSA half draws fresh randomness for every signature, the form
FIPS 204 gives as its default, so two signatures over the same message differ. The Ed25519 half
is deterministic.

**The bytes of a signature do not identify it.** Two signatures over the same message differ.
And RFC 10073 says the scheme is not strongly unforgeable against an adversary with a quantum
computer, who can break that property of the Ed25519 half, and that it is not for uses that
need strong unforgeability. As for ECDSA, a caller does not use the bytes of a signature as a
name or to detect a repeat.

**The answers.** A signature that does not hold, in either half, is `Auth`. A key or a
signature of the wrong length, a context over its limit and a message over its limit are
`Format`. The Ed25519 half is verified with the strict check of section 2.2, with the answers
given there.

**In memory.** The private key is the two seeds. To make a key pair, to give the public key
of a private key and to sign, the ML-DSA key is expanded from its seed; the expanded key is in
ordinary memory for the length of the operation and is then wiped, and the stack is
overwritten after each of the three (SPEC-memory).

### 2.2 Ed25519 and ECDSA over P-256

**Why these forms.** For Ed25519, raw keys are the form public keys are usually handed out in.
For P-256, these are the forms a widely used library puts on the wire, so a program can move
to krypto without changing what it sends.

Signing is deterministic in both schemes; ECDSA signing follows RFC 6979, and verification
accepts randomized signatures.

**ECDSA signatures have two valid forms.** Signing gives the signature as RFC 6979 computes
it, and verification accepts both (r, s) and (r, n − s), as other implementations of the
standard produce and accept them; krypto adds no rule of its own. So anyone can make a second
valid signature from a first, and the bytes of a signature cannot serve as its identity.

**A key is for one purpose.** Neither of these two schemes separates one use of a key from
another: both sign the message as given. A signature made in one protocol counts in another
that uses the same key wherever the signed bytes coincide. The hybrid has its context for this
(section 2.1).

**Ed25519 verification is strict.** It refuses, with `Auth`, a public key of small order, a
signature whose first half (R) is of small order or is not a point, and a second half (S) that
is not below the group order; and, with `Format`, a public key that is not a point or not the
one canonical encoding of its point. With that, a signature that verifies was made with the
private key belonging to the public key. Without it, there are keys for which anyone can make
a signature that verifies.

**The relaxed check** exists for places where such keys must be accepted because they are
already in use. It accepts keys and an R of small order, and keys that are not canonically
encoded. It still refuses an R that is not a point and an S that is not below the group order
(`Auth`), and a key that is not a point (`Format`). The refusal of such an S, in both checks,
holds as krypto itself is built; a program's own build can change how the signature
implementation behaves (THREAT-MODEL, assumptions). The relaxed check is never the way to decide
who signed something with a key from someone else. Otherwise, for Ed25519 and ECDSA alike, a signature
that does not hold is `Auth`; a key of the wrong form, a signature of the wrong length or
encoding, and anything over its limit are `Format`.

### 2.3 ML-DSA-65 alone, for the key of an X.509 certificate

X.509 carries ML-DSA-65 alone, not the hybrid: RFC 9881 gives the key and the signature of a
certificate, and TLS 1.3 signs its handshake with that key. A program whose certificate holds an
ML-DSA-65 key and that signs or verifies with the same key outside the handshake needs ML-DSA-65
on its own. krypto offers it for that use; where the caller is free to choose, what is new is
signed with the hybrid.

**The forms are those of RFC 9881.** The private key is PKCS#8 in DER holding the 32-byte seed,
the form RFC 9881 recommends: 54 bytes. krypto takes that form and no other, so the expanded form
and the form with both are a format error. The public key is the 1952 bytes FIPS 204 encodes, as
they stand in the certificate; a signature is the 3309 bytes FIPS 204 encodes. The certificate
itself is the caller's.

**Pure ML-DSA, with the empty context,** as RFC 9881 prescribes: no pre-hash, and no context of
the caller's. Signing is randomized, as for the hybrid; a verifier cannot tell a randomized
signature from a deterministic one. The bytes of a signature do not say which scheme made them;
the caller says so by the operation it calls.

**The answers.** A signature that does not hold, also one that cannot be decoded, is `Auth`. A
key or a signature of the wrong length, a private key that is not the seed form for ML-DSA-65,
and a message over its limit are `Format`. A weak public key is accepted, as for the hybrid:
whose key it is belongs to the caller.

**In memory.** The private key is in protected memory, and krypto writes a new one there itself.
To make a key pair, to give the public key of a private key and to sign, the key is expanded from
its seed in ordinary memory for the length of the operation and is then wiped, and the stack is
overwritten after each of the three (SPEC-memory).

## 3. Key agreement

X25519: each side has a 32-byte private key and a 32-byte public key, and the two sides arrive
at the same 32 bytes.

- **The result is key material, not a key.** It is taken as a master key, from which working
  keys are derived before anything is done with it (SPEC-keys).
- **An all-zero result is refused with `Auth`.** A peer forces it by sending a key of small
  order, to fix the outcome whatever the private key.

**Key agreement authenticates no one.** The caller authenticates the peer's public key by its
own means, and binds both public keys into the derivation, in the context or the salt. krypto
gives the agreement and nothing on top of it; the format of a message sealed to a public key
is the caller's, with one exception — HPKE (SPEC-hpke), which krypto provides as the
post-quantum migration path.

## 4. Hash, keyed hash and comparison

- **SHA-256** gives a fingerprint of data. It authenticates nothing, since anyone can compute
  it, and it is not for passwords. It has no limit (SPEC-answers); its time grows with the
  input, which the caller bounds.
- **HMAC-SHA256** gives a 32-byte value that only a holder of the key can compute. The key is a
  working key (SPEC-keys). It is for a value only the key holder can check, such as a chain
  over records that whoever can edit them must not recompute.
- **Comparison in constant time** says whether two byte strings are equal, in a time that does
  not depend on where they differ. Their length is public: different lengths are unequal at
  once. It is for comparing anything secret or derived from a secret, such as a MAC; a plain
  comparison shows through its time how many leading bytes matched. It has no limit either.

## 5. Text encodings

Hex and base64, each with one spelling. A value that could be written in two ways would make a
fingerprint comparison or a signed text depend on who wrote it, so a second spelling is
refused, not tolerated.

- **Hex** is written with 0–9 and a–f. Decoding takes only those characters and an even
  length.
- **Base64** uses the standard alphabet, in a padded form and an unpadded form. Each form
  decodes only itself. White space, wrong padding and leftover bits that are not zero are
  refused.

By krypto's convention keys and signatures are written in hex. Base64 is for formats that are
base64 by nature, such as PEM bodies and SSH fingerprints.

**They are for public values.** Encoding and decoding take time that depends on the data, and
work in ordinary memory, which is not wiped when decoding fails.

The limit is on the bytes: at most 64 MiB is encoded, and a text is decoded only if it decodes
to at most that, so decoding always takes what encoding makes. A refused text is `Format`, with
a message that never names the offending character or its place (SPEC-answers); memory that
cannot be had for the result is `Hardening`.

## 6. Random bytes

All randomness comes from the operating system; krypto has no generator of its own. Two kinds
are given: bytes for things that are not secret, such as salts and identifiers, in ordinary
memory; and a secret of random bytes, made directly in protected memory. They are separate
because a salt is meant to be stored in the open, and a locked type that prints as a
placeholder would only hide that.

One call gives at most 1 MiB, or a limit the program states for that call; there is no setting
for the whole process. A request for a very large amount once ended the process instead of
failing, so every call has a limit, and a larger one is a deliberate choice. More is `Format`;
ordinary memory that cannot be had is `Hardening`, protected memory that cannot be had is
`LockedMemory`, and random bytes the source does not give are `RandomSource`.

krypto takes the bytes through the kernel's call for random bytes. Where that call is
unavailable or blocked, the kernel's non-blocking random device is read instead, through a
descriptor that stays open. Closing inherited descriptors then closes it, and a later read
through that number would get whatever the process opens next under it. So that step asks
for one random byte after closing; where the source no longer answers, the step fails, and
krypto gives no random bytes for the rest of the process's life rather than read them from
another file. That holds for krypto's own requests for random bytes, not for other code in
the program, nor for a file another thread opens between the closing and the check. After
leaving the file system, a device not yet opened cannot be opened (SPEC-memory). A program
that runs where the kernel's call is unavailable, and takes either step, must know this.

## 7. Checked against the definitions

This table gives the check each algorithm has; SPEC-krypto says how correctness is established.

| What | Published test vectors | Independent implementation |
|---|---|---|
| AEGIS-256 | those of RFC 10032 | none |
| XChaCha20-Poly1305 | those of draft-irtf-cfrg-xchacha (earlier draft-arciszewski-xchacha) | none |
| AES-256-GCM | a NIST vector | blobs, both ways, with and without associated data |
| HKDF, HMAC-SHA256, the master key's id | none | compared |
| SHA-256 | FIPS 180-4 | compared |
| Argon2id | none | keys under the two lighter presets; krypto's hashes under all three presets verify there, and one parameter set is checked the other way |
| Ed25519, ECDSA P-256 | RFC 8032, RFC 6979 | both ways, with their key forms |
| ML-DSA-65 with Ed25519 | RFC 10073, Appendix E: the two published signatures are verified with the published public key; signing is randomized, so a signature krypto makes with the published private key is verified with that public key, not compared | none |
| ML-DSA-65 alone | RFC 9881, Appendix C: the published private key gives the published public key and is the PKCS#8 krypto writes for its seed, and the self-signed certificate's signature verifies; NIST's ACVP vectors for key generation, and its verification case with the empty context | none |
| X25519 | RFC 7748 | the agreed secret |
| base64 | RFC 4648 | both ways |
| hex | none | none; fixed values in krypto's own tests |

## 8. References

Inside krypto:

- `spec/SPEC-krypto.md` — how correctness is established
- `spec/SPEC-keys.md` — working keys, and key material taken as a master key
- `spec/SPEC-memory.md` — protected memory, and the hardening steps
- `spec/SPEC-answers.md` — the classes of answer, and the limits
- `spec/THREAT-MODEL.md` — what these are meant to withstand

Outside krypto:

- RFC 8032 — Ed25519; RFC 7748 — X25519
- FIPS 186-5 — ECDSA; RFC 6979 — deterministic signing; RFC 5208 — PKCS#8; SEC 1 — the
  encoding of a point
- RFC 10073 — Composite ML-DSA, the hybrid of ML-DSA-65 and Ed25519; FIPS 204 — ML-DSA;
  RFC 9881 — ML-DSA in X.509, its key forms
- FIPS 180-4 — SHA-256; RFC 2104 — HMAC; RFC 5869 — HKDF; RFC 4648 — base64 and hex
- RFC 10032 — AEGIS-256
- draft-irtf-cfrg-xchacha (earlier draft-arciszewski-xchacha), with RFC 8439 for the
  underlying construction — XChaCha20-Poly1305
- The Linux manual pages `getrandom(2)` and `random(4)`

## 9. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-11-18 | First version |
| 0.2 | 2026-12-05 | The hybrid signature ML-DSA-65 with Ed25519 for new use; Ed25519 and ECDSA P-256 on the way out; HPKE as the one exception for a message sealed to a public key |
| 0.3 | 2026-12-06 | An old key vouching for a new hybrid key during the move to the hybrid; the rule against reusing key material kept apart from the move |
| 0.4 | 2026-12-09 | Random bytes: protected memory that cannot be had is `LockedMemory`, and a source that does not give them is `RandomSource` |
| 0.5 | 2026-12-09 | ML-DSA-65 alone, for the key of an X.509 certificate (section 2.3) |
| 0.6 | 2026-12-14 | The removal of Ed25519 and ECDSA P-256, used alone: not at once but some time in 2027, with a countdown that names the version at least two versions before it |

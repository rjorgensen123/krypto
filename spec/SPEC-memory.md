# SPEC-memory — secrets in memory, and hardening of the process

**Status:** draft · **Spec version:** 0.9 (2026-12-13) · **Describes:** krypto 0.10.0 · **Applies from:** krypto 0.9.0

This document specifies how krypto holds a secret while a program runs, what that costs,
where a secret is at each moment, what the protection does not reach, and the steps krypto
offers for closing the process off from the rest of the machine.

It stands on krypto alone: it points only to other documents of this specification and to
public sources, which are listed under References.

## 1. Scope and definitions

- A **secret** is a value whose disclosure matters: a key, a password, a plaintext.
- **Protected memory** is memory with the four properties in section 3. **Ordinary memory**
  is all other memory of the process: it can be swapped, dumped and left behind.
- The **locked-memory limit** is the amount of memory the operating system lets one process
  lock. It is set outside krypto.
- **Hardening** is the four steps in section 8: turning off dumps, forbidding new privileges,
  closing inherited descriptors, and leaving the file system. They act on the whole process.

## 2. A secret as a value

A secret is held as one of two types: a buffer of bytes, or a text that is known to be valid
UTF-8. A master key and a working key are types of their own that hold a byte secret inside;
neither gives its bytes back (SPEC-keys). What must come in as a secret is a plaintext to
seal, a password, a private key, and the bytes of a master key that is not read from a file.
Blobs, associated data, salts, names, public keys and signatures are ordinary bytes.

The types are built so that the ordinary ways a value leaks are not available:

- **It cannot be copied.** There is one instance, and it is moved, not duplicated.
- **It cannot be compared or serialized.** Nothing turns it into another form by accident.
- **It prints as a placeholder:** a fixed word and the length, never the contents. The length
  is the one thing the printed form gives away.
- **Its contents are reached through a view that ends.** The work sees the bytes where they
  lie, and the reference cannot be kept afterwards.
- **What it was made from is wiped,** also when making it fails. A failure, such as a used-up
  locked-memory limit, is exactly the moment a secret would otherwise be left behind.

An ability that does not exist cannot be used by mistake. A secret can be handed between
threads and read from several at once; it never changes after it is made.

**A secret can be made in place.** A caller that puts a secret together itself, by joining two,
cutting a part out of one or building a text around one, gets a buffer of the size it asks for,
already in protected memory, and writes into it there, so the secret does not lie in an
ordinary buffer on the way. The size has the upper bound every amount of data has, or one the
caller states for that call. What was written is wiped if the caller's work fails. What is not
written stays zero, so a buffer filled in part is a secret with zeros in the rest. What the
caller's own code leaves on its stack, or copies elsewhere, krypto does not reach.

## 3. Protected memory

Each secret that is not empty has whole memory pages of its own, shared with nothing else.

- **Locked,** so the pages are never written to swap.
- **Kept out of dumps:** on Linux the pages are marked so that a core dump leaves them out.
- **Fenced:** an inaccessible guard page lies on each side.
- **Wiped:** the pages are overwritten before they are given back.

A secret sits at the end of its pages. Reading or writing past its end reaches the guard page
at once and stops the process; going before its start stops the process only when it leaves
the first page.

Locking and keeping out of dumps act on whole pages. When secrets shared pages with other
memory, the kernel refused to keep that memory out of dumps, and releasing one secret
unlocked its neighbours. So no page is shared.

If the pages cannot be obtained, fenced, locked or kept out of dumps, the secret is not made
and the answer is `LockedMemory`. A secret is never placed in ordinary memory instead.

## 4. What it costs

Each secret counts against the locked-memory limit with its length rounded up to whole pages,
at least one page (usually 4 KiB); the guard pages do not count, and an empty secret takes
none. Everything that holds a secret counts while it lives: the master key, each working key,
passwords, and every plaintext given out by opening a blob or reading from a store. A limit
of 64 KiB, a common default, holds about 16 secrets; 8 MiB holds about 2000.

Rotating a store (SPEC-secretstore) holds every value of the store in protected memory at
once, so the limit bounds how many entries a store can rotate; upgrading a store takes the
values one at a time. When the limit is used up, every call that makes a secret fails with
`LockedMemory`; nothing is weakened. Large values, many secrets alive at once and large stores
can use it up, so how much the caller accepts from outside is the caller's to bound.

## 5. Where a secret is

Working keys, keys derived from passwords, random secrets and a secret the caller makes in
place are written straight into protected memory. An opened plaintext, an agreed secret, a
newly generated ECDSA or X-Wing private key and a master key read from a file exist first in
ordinary memory for the length of the operation, are copied into protected memory, and the
ordinary buffer is wiped. For the hybrid signature, the ML-DSA key is expanded from its seed in
ordinary memory, to make a key pair, to give the public key of a private key and to sign; it is
there for the length of the operation and is then wiped (SPEC-primitives); the same holds for
ML-DSA-65 alone, whose new private key krypto writes straight into protected memory. When an HPKE
envelope is opened or upgraded with an X-Wing private key, or the public key of one is given,
the key is copied out of protected memory, and the implementation of X-Wing expands it into the
ML-KEM decapsulation key and an X25519 secret in ordinary memory; its objects are wiped when
they are dropped, and the stack is overwritten afterwards (section 6).

While a secret is used, the implementation of the primitive keeps working copies of it: on
the stack, in its own objects, and, for the password function, in a large block of ordinary
memory (section 6). When a plaintext is sealed with XChaCha20-Poly1305 or AES-256-GCM, it is
copied into an ordinary buffer and encrypted there, so that the buffer holds ciphertext when
sealing ends.

## 6. What a computation leaves behind

**Wiping in the implementations** is turned on where an implementation offers it: the two
ciphers other than AEGIS-256, the keyed hash and SHA-256 wipe the keys and state their objects
hold, and the implementations of X-Wing, ML-DSA, X25519, Ed25519 and ECDSA wipe the private key
their key objects hold when these are dropped; the X25519 one also wipes the agreed secret it
hands out. AEGIS-256 offers none, and the password function wipes only its first
and last hash.

**The stack is overwritten** after sealing, opening, deriving a key, computing a keyed hash,
and hashing or checking a password or deriving a key from one; after making an HPKE key pair,
giving the public key of an HPKE private key, and sealing, opening or upgrading an HPKE
envelope; and after the three operations of the hybrid signature that use the private key:
making a key pair, giving the public key of a private key, and signing; the same three of
ML-DSA-65 alone; and after the
operations of key agreement and of signing with Ed25519 or ECDSA that use a private key: making
a key pair, giving the public key of a private key, agreeing on a secret, and signing. Verifying
a signature uses no secret and is not followed by an overwrite. This is a measure, not a
guarantee: the amount overwritten was measured on Linux on x86_64, and another compiler, build
or processor may leave copies beyond it.

**The working memory of the password function** is 64 to 320 MiB of ordinary memory per call,
not locked and not kept out of dumps. When a key is derived from a password, krypto holds that
memory itself and wipes it before releasing it. When a password is hashed or checked, the
implementation holds it and releases it without wiping: the implementation lets a caller
provide the memory only for the bare derivation. To do the same for hashing and checking,
krypto would have to take over work that is the implementation's, and krypto uses the
implementations as they are and writes no cryptography of its own. While a call runs, an image
of the memory helps recover the password or the key derived from it; after hashing or checking,
so does an image of the released memory for as long as it is not reused. This is a known limit
(THREAT-MODEL).

## 7. What the protection does not reach

- **Copies the caller makes** once it takes the bytes out of the view, and, from Python, the
  interpreter's objects passed in and taken out, which are ordinary memory (SPEC-interfaces).
- **A forked child,** whose copies of locked pages are not locked.
- **Suspend to disk, processor registers and the hardware.** Locking keeps memory out of
  swap, not out of an image of the whole machine.
- **Other processes before turning off dumps:** until that step, another process of the same
  user can read the process's memory as far as the kernel's settings allow.
- **The ordinary memory** of sections 5 and 6; text encodings, which are for public values
  (SPEC-primitives); and names, blobs and associated data, which are not secret.
- **The command-line tool,** which stands outside these promises (SPEC-interfaces).

## 8. Hardening the process

Four steps, each its own call, because each has consequences only the program can weigh. They
limit what code that has got into the process can reach, and what a crash or another process
can take from it. Code inside the process is outside what krypto is meant to withstand
(THREAT-MODEL), so the steps are defence in depth.

| Step | What it does, and why | What it leaves open |
|---|---|---|
| Turning off dumps | sets both limits on the size of a core dump to zero and marks the process as not dumpable, so its memory goes to no dump and other unprivileged processes cannot read it | a later change of user or group id resets the mark to the machine's setting, so the step is taken again after that; crash handlers inside the process. A machine that pipes dumps to a handler ignores the size limit but honours the mark. Where a dump is made, the secrets' pages stay out of it and the rest does not |
| Forbidding new privileges | the process, and every program it starts, can never gain privileges by running a program; it costs nothing for a program that never means to gain any. Cannot be undone | the privileges the process already has |
| Closing inherited descriptors | closes every file descriptor above the three standard ones, because a descriptor left by the parent is a leak and a way in. Needs Linux 5.9 and glibc 2.34. While an open store holds its lock the step refuses and closes nothing, because closing the lock would leave two handles on one file | it also closes what the program was handed on purpose, such as a listening socket, descriptors libraries hold, and the random device where krypto has fallen back to it (SPEC-primitives). Where the step works at all, the kernel has the call for random bytes (from Linux 3.17), so that fallback is in use where a system-call filter blocks the call, and in a program linked statically against the C library, where the function is not found at run time. After closing, the step asks for one random byte; where the random device's descriptor was open before, it no longer answers, and the step fails, with the descriptors closed, and krypto gives no random bytes for the rest of the process's life. So the step must still come before anything has asked for random bytes. The check covers krypto's own requests for random bytes, not other code in the program that reads them, nor a file another thread opens between the closing and the check |
| Leaving the file system | a change of root: makes an empty directory the root, with the process inside, so that code in the process finds no key file to read. Needs the privilege to change the root. Cannot be undone | a process that keeps that privilege can leave again, so giving it up is the caller's; descriptors opened before stay usable |

**Leaving the file system** checks the directory and changes the root on the same directory,
so a directory swapped in between cannot pass the check; if the step fails, the root is
unchanged. Afterwards krypto's operations need no file, with two exceptions: an open store can
no longer write its file, since writes go by path, and random bytes cannot be had where krypto
has fallen back to the random device and has not opened it yet (SPEC-primitives).

**On Linux all four fail closed.** A step that cannot do what it promises is an error, never a
quiet success: a program that believed in a protection it did not get would be worse off than
one that knew.

**Order.** Turning off dumps first, forbidding new privileges right after. Closing inherited
descriptors early, before the program opens its own files or a store. Leaving the file system
last, after key material has been read.

**One protection lies outside the process:** the kernel can be set to wipe memory when it is
released to it (on Linux, `init_on_free=1` on the kernel command line). krypto cannot set it.
It recommends it, because the setting covers the ordinary memory of sections 5 and 6 once that
memory has gone back to the kernel, the working memory of hashing or checking a password above
all.

**Outside Linux** a secret is made locked, fenced and wiped but not kept out of dumps, and no
error says so. Turning off dumps only sets the limits on the size of a core dump to zero and
reports success, or `Hardening` where it cannot set them; the three other steps fail with
`Hardening`, because each promises one concrete effect, and success without it would be
untrue. krypto makes its promises on Linux on x86_64.

## 9. Answers

| Class | Meaning |
|---|---|
| `Hardening` | a protection could not be put in place: a hardening step that failed. Never a statement about data |
| `LockedMemory` | the protected memory of a secret cannot be obtained, fenced, locked or kept out of dumps (section 3); the secret is not made. Never a statement about data |
| `RandomSource` | random bytes cannot be had: the random source does not answer, or closing inherited descriptors found it closed (section 8). Never a statement about data |
| `Format` | a secret made from more than the largest amount krypto takes; a secret made in place that is larger than that, or than the limit the caller gave the call; a random secret over the limit of its call (SPEC-answers) |
| `Io` | the directory for leaving the file system cannot be found, read or opened |

## 10. References

Inside krypto:

- `spec/SPEC-keys.md` — master keys and working keys
- `spec/SPEC-secretstore.md` — rotating and upgrading a store
- `spec/SPEC-primitives.md` — random bytes, signing, key agreement, encodings
- `spec/SPEC-interfaces.md` — where Python and the command-line tool differ
- `spec/SPEC-answers.md` — the answers and the limits
- `spec/THREAT-MODEL.md` — what the protection is meant to withstand

Outside krypto, in the Linux manual pages: `mmap(2)`, `mprotect(2)`, `mlock(2)`,
`madvise(2)`, `setrlimit(2)`, `prctl(2)`, `close_range(2)`, `chroot(2)`, `core(5)`.

## 11. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-11-18 | First version |
| 0.2 | 2026-12-05 | Where the hybrid signature's expanded ML-DSA key is; the stack overwrite after HPKE and after the hybrid signature; wiping in the X-Wing and ML-DSA implementations |
| 0.3 | 2026-12-06 | Giving the public key of an HPKE private key: where the key is meanwhile, and the stack overwrite after it |
| 0.4 | 2026-12-06 | A secret made in place by the caller |
| 0.5 | 2026-12-06 | Closing inherited descriptors also needs glibc 2.34 |
| 0.6 | 2026-12-06 | The stack is overwritten after key agreement and after signing with Ed25519 or ECDSA |
| 0.7 | 2026-12-09 | Protected memory that cannot be had is `LockedMemory`, and random bytes that cannot be had are `RandomSource`, two answers of their own beside `Hardening` |
| 0.8 | 2026-12-09 | ML-DSA-65 alone: where its key is, and the stack overwrite after its three private-key operations |
| 0.9 | 2026-12-13 | Outside Linux, turning off dumps is `Hardening` where it cannot set the limits |

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Process hardening — every call is fail-closed, and each is a separate,
//! deliberate choice, because they carry different costs:
//!
//! 1. [`harden_process`] — always safe; call it first in `main`.
//! 2. [`no_new_privs`] — always safe; call it right after.
//! 3. [`close_inherited_fds`] — also closes descriptors inherited on
//!    purpose (socket activation), so the service must choose it.
//! 4. [`drop_filesystem`] — irreversible and needs privileges; call it
//!    AFTER reading key material, before serving traffic.

use std::path::Path;

use crate::error::Error;
use crate::ffi;

/// Harden the process: disable core dumps (`RLIMIT_CORE = 0`) and make the
/// process non-dumpable (`PR_SET_DUMPABLE = 0` on Linux).
///
/// Should be called first in a consumer's `main`. Idempotent (safe to call
/// multiple times). Fail-closed: returns `Err` if either operation fails.
pub fn harden_process() -> Result<(), Error> {
    ffi::disable_core_dumps()?;
    ffi::set_not_dumpable()?;
    Ok(())
}

/// Forbid the process — and every child it ever spawns — from gaining
/// privileges it does not already have (`prctl(PR_SET_NO_NEW_PRIVS, 1)`).
///
/// This blocks the whole class of setuid/setcap escalation tricks: after
/// the call, `execve` can never grant more than the process already holds.
/// Irreversible by design, inherited by children, and without downside for
/// a service that never intends to escalate — call it early, right after
/// [`harden_process`]. Idempotent. Fail-closed. Linux only.
pub fn no_new_privs() -> Result<(), Error> {
    ffi::no_new_privs()
}

/// Close every file descriptor above stderr, inherited or the process's
/// own, in one call (`close_range(3, MAX)` — no `/proc` needed).
///
/// A descriptor leaked from the parent — a log file, a socket, someone
/// else's pipe — is both an information leak and an attack surface.
///
/// What to know before calling it:
///
/// - It also closes descriptors the service inherited *on purpose* (e.g.
///   systemd socket activation). That is why this is a separate call and
///   not part of [`harden_process`] — the service decides.
/// - Call it early, before the service opens its own files and sockets, and
///   before it starts other threads: a descriptor another thread has open at
///   that moment is closed under it.
/// - (0.9.0) While a [`SecretStore`](crate::SecretStore) in the process
///   holds its lock, it refuses with [`Error::Hardening`] and closes
///   nothing, since closing the lock would let a second `open` of that file
///   succeed beside the handle: call it before opening a store, or after
///   every open store is dropped. A store opened without a lock, on a
///   read-only file system or where no lock file could be made, does not
///   count. A store that takes its lock at the same time in another thread
///   either counts before the check, and the call refuses, or takes the
///   lock after the closing.
/// - (0.9.0) After closing, it asks the random source for one byte. Where the
///   `getrandom` crate reads `/dev/urandom` through a descriptor it keeps (the
///   kernel's call blocked by a seccomp filter, or not found in a program
///   linked statically against glibc), and that descriptor was open before the
///   call, the source no longer answers: the call returns
///   [`Error::RandomSource`] (0.10.0), with the descriptors closed, and krypto
///   hands out no random bytes for the rest of the process's life, so
///   everything that needs them answers `RandomSource`. Call it before
///   anything asks for random bytes. A test that fails for another reason,
///   such as a `/dev/urandom` that cannot be opened, is answered the same way.
///   A call after that answer closes again and returns `RandomSource` again.
///   Where the fallback is in use and nothing had asked for random bytes
///   before, the test itself makes the `getrandom` crate open `/dev/urandom`,
///   so one descriptor is open above stderr when the call returns `Ok`. The
///   test covers krypto's own requests for random bytes: not other code in
///   the program that reads random bytes, through the `getrandom` crate or a
///   descriptor of its own, nor a file another thread opens between the
///   closing and the test.
///
/// Requires Linux 5.9+ and glibc 2.34+, the first glibc with `close_range`;
/// on an older kernel the call fails — fail-closed, like everything in this
/// module.
pub fn close_inherited_fds() -> Result<(), Error> {
    #[cfg(feature = "crypto")]
    {
        crate::store::with_no_lock_held(|| {
            ffi::close_inherited_fds()?;
            crate::util::probe_random_source_after_close()
        })
    }
    // Without the `crypto` feature there is no store, so no lock to look for.
    #[cfg(not(feature = "crypto"))]
    {
        ffi::close_inherited_fds()?;
        crate::util::probe_random_source_after_close()
    }
}

/// Make the filesystem disappear for this process: `chroot` into `dir` —
/// which MUST be an empty directory — with the process inside it.
///
/// After this call the process cannot open key files, configuration or
/// anything else on disk, because kernel-wise they no longer exist: an
/// attacker with a foothold in the running process finds no key file to
/// read. krypto itself needs nothing from the filesystem afterwards:
/// AEAD, KDF, signing and password hashing touch no files, and randomness
/// comes from the `getrandom` syscall. Where that syscall is unavailable or
/// blocked, the `getrandom` crate reads `/dev/urandom` instead, which cannot
/// be opened after this call unless it was opened before.
///
/// The rules, enforced or fail-closed:
///
/// - `dir` must exist, be a directory and be EMPTY — verified before the
///   chroot, and again on the directory itself right before it (0.7.3).
///   Anything else is a hard error.
/// - On `Err`, the root has not changed, and the process stands where it
///   stood; should stepping back fail, the error says so (0.7.3).
/// - Use a directory only root can write to, such as `/var/empty`.
/// - The call is irreversible. Do it AFTER reading key material.
/// - It requires privileges (root or `CAP_SYS_CHROOT`). Ideally services
///   run without them — but when they are available, use them to protect
///   the process. Without them the call fails, and the caller decides
///   whether that should have been possible.
pub fn drop_filesystem(dir: impl AsRef<Path>) -> Result<(), Error> {
    let dir = dir.as_ref();
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(Error::Hardening(format!(
            "chroot target {} is not a directory",
            dir.display()
        )));
    }
    // A listing that fails is an i/o error, as an unreadable directory is;
    // only an entry that was really read makes the directory not empty.
    if let Some(entry) = std::fs::read_dir(dir)?.next() {
        entry?;
        return Err(Error::Hardening(format!(
            "chroot target {} is not empty",
            dir.display()
        )));
    }
    ffi::chroot_into(dir)
}

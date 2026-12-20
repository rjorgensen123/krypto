// SPDX-License-Identifier: MIT OR Apache-2.0
//! The secret types [`SecretBuf`] and [`SecretString`].

use std::fmt;

use zeroize::Zeroize;

use crate::error::Error;
use crate::ffi;

/// Owned, `mlock`'ed byte buffer for secrets. Zeroized on drop.
///
/// - No `Clone`, no `Serialize`.
/// - `Debug`/`Display` only ever show `SecretBuf([REDACTED], len=N)`.
/// - Plaintext is only reachable through [`SecretBuf::expose`].
/// - Each buffer has whole memory pages of its own, locked in RAM and, on
///   Linux, kept out of core dumps (0.7.2). A non-empty buffer therefore
///   counts at least one page (usually 4 KiB) against `RLIMIT_MEMLOCK`; an
///   empty one counts none.
/// - After a `fork`, the child's copies of the locked pages are not locked.
pub struct SecretBuf {
    pages: ffi::LockedPages,
}

impl SecretBuf {
    /// Takes ownership of `v`, copies it into locked memory and zeroizes the source.
    ///
    /// `v` is at most [`crate::MAX_DATA_BYTES`]; more is `Error::Format`,
    /// refused before any memory is locked, and `v` is zeroized then too
    /// (0.9.0).
    pub fn from_vec(mut v: Vec<u8>) -> Result<Self, Error> {
        // The source is wiped on EVERY path, the error path included. An
        // `mlock` failure is precisely the moment a secret would otherwise be
        // left behind in the heap — and a container's `RLIMIT_MEMLOCK` makes
        // that reachable, not hypothetical. `?` here would have skipped the wipe.
        //
        // The buffer becomes a `SecretBuf` before it is filled, the same shape
        // as `random`: `Drop` (zeroize + unmap) owns it from the first instant.
        let out = crate::util::check_data_len("secret", v.len()).and_then(|()| {
            ffi::LockedPages::new(v.len()).map(|pages| {
                let mut s = SecretBuf { pages };
                s.pages.as_mut_slice().copy_from_slice(&v);
                s
            })
        });
        v.zeroize();
        out
    }

    /// A buffer of `len` bytes in locked memory, all zeros, that `fill`
    /// writes into in place (0.10.0). For a secret the caller puts together
    /// itself: two joined with a nested `expose`, a part cut out of one, a
    /// text built around one. `fill` writes straight into locked memory, so
    /// the secret does not lie in an ordinary buffer on the way.
    ///
    /// `len` is at most [`crate::MAX_DATA_BYTES`]; more is `Error::Format`,
    /// refused before any memory is locked and before `fill` runs. For a
    /// limit of your own, use [`SecretBuf::fill_with_limit`]. Memory that
    /// cannot be had or locked is `Error::LockedMemory` (0.10.0). `fill` is
    /// called once when the bound is passed and the memory is had, also for
    /// `len` 0; on either refusal it is not called. An error from `fill` is
    /// returned as it is, and if `fill` returns one or panics, `Drop` wipes
    /// what it wrote.
    ///
    /// What `fill` does not write stays zero, so a buffer filled in part is a
    /// secret with zeros in the rest. `fill` is the caller's code: what it
    /// leaves on its stack, or copies elsewhere, krypto does not reach.
    pub fn fill_with(
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::fill_with_limit(len, crate::util::MAX_DATA_BYTES, fill)
    }

    /// [`SecretBuf::fill_with`] with the caller's own limit for this call
    /// (0.10.0).
    ///
    /// `len` above `limit` is `Error::Format`, refused before any memory is
    /// locked and before `fill` runs. The rest is as for `fill_with`.
    pub fn fill_with_limit(
        len: usize,
        limit: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if len > limit {
            return Err(Error::Format(format!(
                "a secret of {len} bytes asked for; the cap for this call is {limit}"
            )));
        }
        // The `SecretBuf` exists before `fill` runs, so an error or a panic
        // in `fill` drops a type whose `Drop` wipes what was written.
        let mut s = SecretBuf {
            pages: ffi::LockedPages::new(len)?,
        };
        fill(s.pages.as_mut_slice())?;
        Ok(s)
    }

    /// New buffer of `len` bytes filled from the OS CSPRNG.
    ///
    /// At most [`crate::MAX_RANDOM_BYTES`] per call; more is `Error::Format`
    /// (0.7.3). For more in one call, state your own cap with
    /// [`SecretBuf::random_with_limit`].
    pub fn random(len: usize) -> Result<Self, Error> {
        Self::random_with_limit(len, crate::util::MAX_RANDOM_BYTES)
    }

    /// [`SecretBuf::random`] with the caller's own cap for this call (0.7.3).
    ///
    /// `len` above `limit` is `Error::Format`. Memory that cannot be had or
    /// locked is `Error::LockedMemory`, and a random source that does not
    /// answer is `Error::RandomSource` (0.10.0), never a crash.
    pub fn random_with_limit(len: usize, limit: usize) -> Result<Self, Error> {
        crate::util::check_random_len(len, limit)?;
        // Construct the `SecretBuf` BEFORE filling it, so a getrandom failure
        // drops a type with `Drop` (zeroize + unmap) — not bare pages that
        // would be unmapped unwiped.
        let mut s = SecretBuf {
            pages: ffi::LockedPages::new(len)?,
        };
        crate::util::fill_random(s.pages.as_mut_slice())?;
        Ok(s)
    }

    /// Number of bytes.
    pub fn len(&self) -> usize {
        self.pages.as_slice().len()
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.pages.as_slice().is_empty()
    }

    /// Run `f` with the plaintext bytes. The reference cannot escape the scope (lifetime).
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(self.pages.as_slice())
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        // Wipe first; dropping `pages` afterwards unmaps them, which also
        // releases the lock.
        self.pages.as_mut_slice().zeroize();
    }
}

impl fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBuf([REDACTED], len={})", self.len())
    }
}

impl fmt::Display for SecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBuf([REDACTED], len={})", self.len())
    }
}

/// Like [`SecretBuf`], but guaranteed valid UTF-8 (built from a `String`).
pub struct SecretString {
    inner: SecretBuf,
}

impl SecretString {
    /// Takes ownership of `s`, stores it in locked memory and zeroizes the source.
    ///
    /// `s` is at most [`crate::MAX_DATA_BYTES`] bytes; more is `Error::Format`,
    /// refused before any memory is locked, and `s` is zeroized then too
    /// (0.9.0).
    pub fn from_string(s: String) -> Result<Self, Error> {
        // into_bytes() reuses the String allocation; from_vec zeroizes it
        // after copying into locked memory.
        let inner = SecretBuf::from_vec(s.into_bytes())?;
        Ok(SecretString { inner })
    }

    /// Number of bytes (not number of characters).
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the string is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Run `f` with the plaintext string. The reference cannot escape the scope.
    pub fn expose_str<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        self.inner.expose(|b| {
            // Invariant: built from a valid String and never mutated.
            let s = std::str::from_utf8(b).expect("SecretString invariant: valid UTF-8");
            f(s)
        })
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretString([REDACTED], len={})", self.inner.len())
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretString([REDACTED], len={})", self.inner.len())
    }
}

/// Overwrite `N` bytes of the stack below the caller with zeros (0.7.2).
/// Some dependencies leave copies of the key material they work on in the
/// stack frames they used. The function that called them calls this once
/// they have returned, with an `N` that covers the stack the dependency uses.
/// It reaches only frames below the caller's, so the work must run in a
/// function the caller calls, not in the caller's own frame (0.8.2). It is a
/// measure, not a guarantee: how deep a dependency goes, and where the
/// compiler puts its state, depend on the compiler, the build and the platform.
#[cfg(feature = "crypto")]
#[inline(never)]
pub(crate) fn scrub_stack<const N: usize>() {
    let mut area = [0u8; N];
    area.zeroize();
}

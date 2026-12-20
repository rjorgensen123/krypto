// SPDX-License-Identifier: MIT OR Apache-2.0
//! `krypto_py` — the Python binding for krypto (0.8.0).
//!
//! It mirrors the Rust crate function for function: the same names,
//! parameters, modules and types. What differs is what can be guaranteed,
//! never what a function does. Keys and plaintext stay in krypto's locked,
//! guarded, wiped memory behind `SecretBuf`, `SecretString`, `MasterKey` and
//! `DerivedKey`; what Python itself holds — `bytes` passed in, and the copies
//! `expose` hands out — is ordinary Python memory, neither locked nor wiped.
//!
//! `Result<T, Error>` becomes a return value or an exception: `Error`, with
//! one subclass per variant (`Error::Auth` is `AuthError`, and so on).

// The binding denies `unsafe` code; the two places that need it carry an
// `allow`, one on a statement, one on a small function (0.8.2).
#![deny(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use pyo3::exceptions::{PyDeprecationWarning, PyException, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::MutexExt;
use pyo3::types::{PyByteArray, PyBytes, PyModule, PyString};
use zeroize::Zeroizing;

pyo3::create_exception!(
    krypto_py,
    Error,
    PyException,
    "Every krypto error (`krypto::Error`)."
);
pyo3::create_exception!(
    krypto_py,
    IoError,
    Error,
    "`Error::Io`: a file or directory could not be opened, read or written, or an open \
     anchored above counter 0 found no store file."
);
pyo3::create_exception!(
    krypto_py,
    HardeningError,
    Error,
    "`Error::Hardening`: a protection step or the environment failed; never a verdict on the data. \
     Also a `SecretStore` write refused because the store's counter is at its maximum. \
     `LockedMemoryError` and `RandomSourceError` are subclasses of it (0.10.0)."
);
pyo3::create_exception!(
    krypto_py,
    FormatError,
    Error,
    "`Error::Format`: the input had the wrong shape, such as a file that is not a store file, \
     a store file of another version than the open names, or an invalid store structure."
);
pyo3::create_exception!(
    krypto_py,
    AuthError,
    Error,
    "`Error::Auth`: tampering, or the wrong key or password; at the open of a v2 store \
     file, a file that is not what was written. The one to alarm on."
);
pyo3::create_exception!(
    krypto_py,
    KeyNotFoundError,
    Error,
    "`Error::KeyNotFound`: the name does not exist in the store."
);
pyo3::create_exception!(
    krypto_py,
    WrongKeyError,
    Error,
    "`Error::WrongKey`: the key does not fit. For a blob, another key generation: routing, \
     not tampering. At the open of a v2 store file, a master key that does not fit the file, \
     which a changed salt or key check cannot be told from."
);
pyo3::create_exception!(
    krypto_py,
    RollbackError,
    Error,
    "`Error::Rollback`: an anchored open found a v2 store file whose counter is below the \
     caller's minimum; `file_counter` and `min_counter` are its attributes."
);
pyo3::create_exception!(
    krypto_py,
    LockedMemoryError,
    HardeningError,
    "`Error::LockedMemory` (0.10.0): locked memory for a secret could not be had, usually \
     because of the locked-memory limit (`RLIMIT_MEMLOCK`). A subclass of `HardeningError`."
);
pyo3::create_exception!(
    krypto_py,
    RandomSourceError,
    HardeningError,
    "`Error::RandomSource` (0.10.0): the random source did not answer, or `close_inherited_fds` \
     found it closed. A subclass of `HardeningError`."
);

fn err(e: krypto::Error) -> PyErr {
    let msg = e.to_string();
    match e {
        krypto::Error::Io(_) => IoError::new_err(msg),
        krypto::Error::Hardening(_) => HardeningError::new_err(msg),
        krypto::Error::Format(_) => FormatError::new_err(msg),
        krypto::Error::Auth => AuthError::new_err(msg),
        krypto::Error::KeyNotFound => KeyNotFoundError::new_err(msg),
        krypto::Error::WrongKey => WrongKeyError::new_err(msg),
        krypto::Error::Rollback {
            file_counter,
            min_counter,
        } => {
            let e = RollbackError::new_err(msg);
            // The two counters ride along as attributes, so the caller can
            // anchor on them (0.9.0). If one cannot be set, the caller gets
            // that error, not a `RollbackError` without its attributes.
            let set = Python::attach(|py| -> PyResult<()> {
                let value = e.value(py);
                value.setattr("file_counter", file_counter)?;
                value.setattr("min_counter", min_counter)?;
                Ok(())
            });
            match set {
                Ok(()) => e,
                Err(set_error) => set_error,
            }
        }
        krypto::Error::LockedMemory(_) => LockedMemoryError::new_err(msg),
        krypto::Error::RandomSource(_) => RandomSourceError::new_err(msg),
        _ => Error::new_err(msg),
    }
}

/// Takes the `Mutex` of a binding object, and takes over one that a panic
/// poisoned. While it waits for another thread to let go of it, it releases
/// the GIL (0.10.0), so a thread that holds the `Mutex` with the GIL released,
/// as a `SecretStore` call does while it reads or writes the file, can always
/// take the GIL back. Every `Mutex` of the binding is taken here, and only
/// with the GIL held, which `py` makes sure of.
fn lock<'a, T>(py: Python<'_>, m: &'a Mutex<T>) -> MutexGuard<'a, T> {
    m.lock_py_attached(py).unwrap_or_else(|e| e.into_inner())
}

fn array<const N: usize>(b: &[u8], what: &str) -> PyResult<[u8; N]> {
    b.try_into()
        .map_err(|_| FormatError::new_err(format!("{what} is {N} bytes, got {}", b.len())))
}

/// A Python `bytes` with a copy of `data`, for an answer whose size is not
/// small and fixed. When Python cannot allocate it, Python's own exception
/// (`MemoryError`) is returned, not a panic (0.10.0).
fn bytes_for_python<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, data.len(), |out| {
        out.copy_from_slice(data);
        Ok(())
    })
}

/// A Python `str` with a copy of `text`, for an answer that can be large.
/// When Python cannot allocate it, Python's own exception (`MemoryError`) is
/// returned, not a panic (0.10.0).
fn str_for_python<'py>(py: Python<'py>, text: &str) -> PyResult<Bound<'py, PyString>> {
    PyString::from_bytes(py, text.as_bytes())
}

/// Refuses a secret of `len` bytes over `MAX_DATA_BYTES` with `FormatError`
/// and the message krypto gives for one, so `from_vec` and `from_string`
/// refuse before anything is copied (0.10.0).
fn check_secret_len(len: usize) -> PyResult<()> {
    if len > krypto::MAX_DATA_BYTES {
        return Err(err(krypto::Error::Format(format!(
            "secret is {len} bytes — max {}",
            krypto::MAX_DATA_BYTES
        ))));
    }
    Ok(())
}

// --------------------------------------------------------------------------- //
// SecretBuf, SecretString
// --------------------------------------------------------------------------- //

/// `krypto::SecretBuf`: bytes in locked, guarded memory, wiped when dropped.
/// A `MasterKey.from_bytes` consumes it, as in Rust; using it afterwards is a
/// `ValueError`.
#[pyclass(frozen, module = "krypto_py", name = "SecretBuf")]
struct SecretBuf {
    inner: Mutex<Option<krypto::SecretBuf>>,
}

impl SecretBuf {
    fn wrap(buf: krypto::SecretBuf) -> Self {
        Self {
            inner: Mutex::new(Some(buf)),
        }
    }
    fn with<R>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&krypto::SecretBuf) -> PyResult<R>,
    ) -> PyResult<R> {
        match lock(py, &self.inner).as_ref() {
            Some(b) => f(b),
            None => Err(PyValueError::new_err("this SecretBuf was consumed")),
        }
    }
    fn take(&self, py: Python<'_>) -> PyResult<krypto::SecretBuf> {
        lock(py, &self.inner)
            .take()
            .ok_or_else(|| PyValueError::new_err("this SecretBuf was consumed"))
    }
}

/// Overwrites what a `bytearray` holds with zeros: the one `from_vec` is
/// given, and the one `fill_with` hands to `fill`.
fn zero_bytearray(ba: &Bound<'_, PyByteArray>) {
    #[allow(unsafe_code)] // zeroing needs the buffer mutably (0.8.2)
    // SAFETY: the GIL is held and nothing else borrows the buffer
    // during this call.
    unsafe { ba.as_bytes_mut() }.fill(0);
}

/// Zeroes the `bytearray` it holds when it is dropped, so the overwrite also
/// runs when the call of `fill` unwinds through a Rust panic (0.10.0).
struct ZeroOnDrop<'a, 'py>(&'a Bound<'py, PyByteArray>);

impl Drop for ZeroOnDrop<'_, '_> {
    fn drop(&mut self) {
        zero_bytearray(self.0);
    }
}

/// The `fill` that `SecretBuf.fill_with` and `fill_with_limit` hand to
/// krypto (0.10.0): Python's `fill` is called once with a `bytearray` of
/// `out.len()` zeros, and what that holds when `fill` returns is copied into
/// `out`, in locked memory. The `bytearray` is zeroed on every path, also
/// when the call of `fill` unwinds. An exception is kept in `raised`; the
/// error returned for it only ends krypto's call, which wipes `out`.
fn fill_from_python(
    py: Python<'_>,
    fill: &Bound<'_, PyAny>,
    out: &mut [u8],
    raised: &mut Option<PyErr>,
) -> Result<(), krypto::Error> {
    let len = out.len();
    let ends_the_call = || krypto::Error::Format("fill raised an exception".into());
    let changed_to = |now: usize| {
        krypto::Error::Format(format!(
            "fill changed its bytearray to {now} bytes; it must stay {len}"
        ))
    };
    let buffer = match PyByteArray::new_with(py, len, |_| Ok(())) {
        Ok(buffer) => buffer,
        Err(e) => {
            *raised = Some(e);
            return Err(ends_the_call());
        }
    };
    let _zero_on_drop = ZeroOnDrop(&buffer);
    // Bound after the guard, so what `fill` returned is released before the
    // `bytearray` is zeroed.
    let called = fill.call1((&buffer,));
    match called {
        Err(e) => {
            *raised = Some(e);
            Err(ends_the_call())
        }
        // The length is compared before anything is copied, so the copy is
        // never larger than `out`.
        Ok(_) if buffer.len() != len => Err(changed_to(buffer.len())),
        Ok(_) => {
            let contents = Zeroizing::new(buffer.to_vec());
            if contents.len() == len {
                out.copy_from_slice(&contents);
                Ok(())
            } else {
                Err(changed_to(contents.len()))
            }
        }
    }
}

/// The answer of `SecretBuf.fill_with` and `fill_with_limit` (0.10.0): the
/// exception `fill` raised, if it raised one, or else krypto's answer.
fn made_from_python(
    made: Result<krypto::SecretBuf, krypto::Error>,
    raised: Option<PyErr>,
) -> PyResult<SecretBuf> {
    match raised {
        Some(e) => Err(e),
        None => made.map(SecretBuf::wrap).map_err(err),
    }
}

#[pymethods]
impl SecretBuf {
    /// Copies `v` into locked memory. A `bytearray` is zeroed afterwards, as
    /// Rust zeroizes the source; a `bytes` object cannot be, so it stays as
    /// Python keeps it. More than `MAX_DATA_BYTES` bytes is `FormatError`
    /// (0.9.0), refused before anything is copied (0.10.0); a `bytearray` is
    /// zeroed then too.
    #[staticmethod]
    fn from_vec(v: &Bound<'_, PyAny>) -> PyResult<Self> {
        let data = if let Ok(ba) = v.cast::<PyByteArray>() {
            // Zeroed on both paths, also when the length is refused.
            let data = check_secret_len(ba.len()).map(|()| ba.to_vec());
            zero_bytearray(ba);
            data?
        } else if let Ok(b) = v.cast::<PyBytes>() {
            let bytes = b.as_bytes();
            check_secret_len(bytes.len())?;
            bytes.to_vec()
        } else {
            return Err(PyTypeError::new_err("from_vec takes bytes or bytearray"));
        };
        krypto::SecretBuf::from_vec(data)
            .map(Self::wrap)
            .map_err(err)
    }

    /// `len` bytes from the OS CSPRNG, at most `MAX_RANDOM_BYTES`.
    #[staticmethod]
    fn random(len: usize) -> PyResult<Self> {
        krypto::SecretBuf::random(len).map(Self::wrap).map_err(err)
    }

    /// `random` with the caller's own cap for this call.
    #[staticmethod]
    fn random_with_limit(len: usize, limit: usize) -> PyResult<Self> {
        krypto::SecretBuf::random_with_limit(len, limit)
            .map(Self::wrap)
            .map_err(err)
    }

    /// When the bound is passed and the memory is had, calls `fill` once with
    /// a `bytearray` of `len` zero bytes, also for `len` 0, copies what it
    /// holds when `fill` returns into locked memory, and zeroes the
    /// `bytearray`, also when `fill` raises (0.10.0). The `bytearray` is
    /// ordinary Python memory, so this protects no more than `from_vec` with a
    /// `bytearray`. More than `MAX_DATA_BYTES` is `FormatError` and locked
    /// memory that cannot be had is `LockedMemoryError`; on either, `fill` is
    /// not called, nor when Python cannot make the `bytearray`, which raises
    /// Python's own exception. A `bytearray` whose length `fill` changed is
    /// `FormatError`; an exception from `fill` comes through as it is; what
    /// `fill` returns is ignored.
    #[staticmethod]
    fn fill_with(py: Python<'_>, len: usize, fill: &Bound<'_, PyAny>) -> PyResult<Self> {
        let mut raised = None;
        let made =
            krypto::SecretBuf::fill_with(len, |out| fill_from_python(py, fill, out, &mut raised));
        made_from_python(made, raised)
    }

    /// `fill_with` with the caller's own limit for this call (0.10.0).
    #[staticmethod]
    fn fill_with_limit(
        py: Python<'_>,
        len: usize,
        limit: usize,
        fill: &Bound<'_, PyAny>,
    ) -> PyResult<Self> {
        let mut raised = None;
        let made = krypto::SecretBuf::fill_with_limit(len, limit, |out| {
            fill_from_python(py, fill, out, &mut raised)
        });
        made_from_python(made, raised)
    }

    fn len(&self, py: Python<'_>) -> PyResult<usize> {
        self.with(py, |b| Ok(b.len()))
    }

    fn is_empty(&self, py: Python<'_>) -> PyResult<bool> {
        self.with(py, |b| Ok(b.is_empty()))
    }

    fn __len__(&self, py: Python<'_>) -> PyResult<usize> {
        self.len(py)
    }

    /// Calls `f` with the bytes and returns what `f` returns. `f` gets a
    /// Python `bytes` copy, which is neither locked nor wiped. When Python
    /// cannot allocate that copy, Python's own exception comes through and
    /// `f` is not called (0.10.0).
    fn expose(&self, py: Python<'_>, f: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        // The `bytes` is made straight from locked memory while the lock is
        // held, so there is no copy on the Rust heap; making it runs no Python
        // code. The lock is let go before `f` runs, so `f` can use this object.
        let bytes = self.with(py, |b| b.expose(|s| bytes_for_python(py, s)))?;
        Ok(f.call1((bytes,))?.unbind())
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        match lock(py, &self.inner).as_ref() {
            Some(b) => format!("SecretBuf([REDACTED], len={})", b.len()),
            None => "SecretBuf(<consumed>)".into(),
        }
    }
}

/// `krypto::SecretString`: a UTF-8 secret in locked memory, wiped when dropped.
#[pyclass(frozen, module = "krypto_py", name = "SecretString")]
struct SecretString {
    inner: krypto::SecretString,
}

#[pymethods]
impl SecretString {
    /// Copies `s` into locked memory. The Python `str` stays as Python keeps it.
    /// More than `MAX_DATA_BYTES` bytes is `FormatError` (0.9.0); the text is
    /// borrowed from the `str` and its length in UTF-8 bytes compared before
    /// it is copied (0.10.0).
    #[staticmethod]
    fn from_string(s: &str) -> PyResult<Self> {
        check_secret_len(s.len())?;
        krypto::SecretString::from_string(s.to_owned())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// Calls `f` with the text and returns what `f` returns. `f` gets a Python
    /// `str` copy, which is neither locked nor wiped. When Python has no
    /// memory for that copy, its own exception is raised and `f` is not called
    /// (0.10.0).
    fn expose_str(&self, f: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        // The `str` is made straight from locked memory, so there is no copy
        // on the Rust heap.
        let text = self.inner.expose_str(|s| str_for_python(f.py(), s))?;
        Ok(f.call1((text,))?.unbind())
    }

    fn __repr__(&self) -> String {
        format!("SecretString([REDACTED], len={})", self.inner.len())
    }
}

// --------------------------------------------------------------------------- //
// MasterKey, DerivedKey, hmac_sha256
// --------------------------------------------------------------------------- //

/// `krypto::MasterKey`.
#[pyclass(frozen, module = "krypto_py", name = "MasterKey")]
struct MasterKey {
    inner: krypto::MasterKey,
}

#[pymethods]
impl MasterKey {
    /// A path that names a pipe makes the call wait until a writer has
    /// delivered the key and closed. It releases the GIL while it waits, so
    /// other threads keep running (0.9.0).
    #[staticmethod]
    fn from_secret_file(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        py.detach(|| krypto::MasterKey::from_secret_file(path))
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// Consumes `key`, as in Rust.
    #[staticmethod]
    fn from_bytes(py: Python<'_>, key: &SecretBuf) -> PyResult<Self> {
        krypto::MasterKey::from_bytes(key.take(py)?)
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn derive(&self, info: &[u8], salt: &[u8]) -> PyResult<DerivedKey> {
        self.inner
            .derive(info, salt)
            .map(|inner| DerivedKey { inner })
            .map_err(err)
    }

    /// The key id (16 bytes), as `MasterKey::key_id` (0.8.0).
    fn key_id<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let id = self.inner.key_id().map_err(err)?;
        Ok(PyBytes::new(py, &id))
    }

    fn __repr__(&self) -> &'static str {
        "MasterKey([REDACTED])"
    }
}

/// `krypto::DerivedKey`. Made only by `MasterKey.derive`.
#[pyclass(frozen, module = "krypto_py", name = "DerivedKey")]
struct DerivedKey {
    inner: krypto::DerivedKey,
}

#[pymethods]
impl DerivedKey {
    fn __repr__(&self) -> &'static str {
        "DerivedKey([REDACTED])"
    }
}

#[pyfunction]
fn hmac_sha256<'py>(
    py: Python<'py>,
    key: &DerivedKey,
    data: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let mac = krypto::hmac_sha256(&key.inner, data).map_err(err)?;
    Ok(PyBytes::new(py, &mac))
}

// --------------------------------------------------------------------------- //
// AEAD
// --------------------------------------------------------------------------- //

/// `krypto::Alg`.
#[pyclass(eq, eq_int, frozen, module = "krypto_py", name = "Alg")]
#[derive(Clone, Copy, PartialEq)]
enum Alg {
    Aegis256,
    XChaCha20Poly1305,
    Aes256Gcm,
}

impl From<Alg> for krypto::Alg {
    fn from(a: Alg) -> Self {
        match a {
            Alg::Aegis256 => krypto::Alg::Aegis256,
            Alg::XChaCha20Poly1305 => krypto::Alg::XChaCha20Poly1305,
            Alg::Aes256Gcm => krypto::Alg::Aes256Gcm,
        }
    }
}

#[pyfunction]
fn seal<'py>(
    py: Python<'py>,
    key: &DerivedKey,
    key_id: &[u8],
    plaintext: &SecretBuf,
    alg: &Alg,
) -> PyResult<Bound<'py, PyBytes>> {
    let kid = array::<16>(key_id, "key_id")?;
    let blob = plaintext.with(py, |pt| {
        krypto::seal(&key.inner, &kid, pt, (*alg).into()).map_err(err)
    })?;
    bytes_for_python(py, &blob)
}

#[pyfunction]
fn open(key: &DerivedKey, blob: &[u8]) -> PyResult<SecretBuf> {
    krypto::open(&key.inner, blob)
        .map(SecretBuf::wrap)
        .map_err(err)
}

/// `krypto::seal_with_aad` — caller-supplied associated data (0.9.0). The AAD
/// is not stored in the blob; supply the same value to `open_with_aad`.
#[pyfunction]
fn seal_with_aad<'py>(
    py: Python<'py>,
    key: &DerivedKey,
    key_id: &[u8],
    plaintext: &SecretBuf,
    alg: &Alg,
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let kid = array::<16>(key_id, "key_id")?;
    let blob = plaintext.with(py, |pt| {
        krypto::seal_with_aad(&key.inner, &kid, pt, (*alg).into(), aad).map_err(err)
    })?;
    bytes_for_python(py, &blob)
}

/// `krypto::open_with_aad` (0.9.0) — a wrong or missing `aad` raises `AuthError`.
#[pyfunction]
fn open_with_aad(key: &DerivedKey, blob: &[u8], aad: &[u8]) -> PyResult<SecretBuf> {
    krypto::open_with_aad(&key.inner, blob, aad)
        .map(SecretBuf::wrap)
        .map_err(err)
}

#[pyfunction]
fn reseal<'py>(
    py: Python<'py>,
    old: &DerivedKey,
    new: &DerivedKey,
    new_key_id: &[u8],
    blob: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let kid = array::<16>(new_key_id, "new_key_id")?;
    let out = krypto::reseal(&old.inner, &new.inner, &kid, blob).map_err(err)?;
    bytes_for_python(py, &out)
}

/// `krypto::reseal_with_aad` (0.9.0) — `old_aad` must match the blob, `new_aad`
/// is bound into the rotated blob.
#[pyfunction]
fn reseal_with_aad<'py>(
    py: Python<'py>,
    old: &DerivedKey,
    new: &DerivedKey,
    new_key_id: &[u8],
    blob: &[u8],
    old_aad: &[u8],
    new_aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let kid = array::<16>(new_key_id, "new_key_id")?;
    let out = krypto::reseal_with_aad(&old.inner, &new.inner, &kid, blob, old_aad, new_aad)
        .map_err(err)?;
    bytes_for_python(py, &out)
}

#[pyfunction]
fn blob_key_id<'py>(py: Python<'py>, blob: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let id = krypto::blob_key_id(blob).map_err(err)?;
    Ok(PyBytes::new(py, &id))
}

// --------------------------------------------------------------------------- //
// SecretStore
// --------------------------------------------------------------------------- //

/// `krypto::SecretStore`. In Rust it borrows the `MasterKey`; here it keeps
/// the `MasterKey` object alive instead. `rotate` and `upgrade` consume it,
/// as in Rust.
#[pyclass(frozen, module = "krypto_py", name = "SecretStore")]
struct SecretStore {
    // Field order matters: the store is dropped before the master key it
    // refers to.
    store: Mutex<Option<krypto::SecretStore<'static>>>,
    _master: Py<MasterKey>,
}

/// A `&'static` to the `krypto::MasterKey` inside `master`.
///
/// SAFETY of the callers: the reference is only kept in a `SecretStore` that
/// also holds `master`, so the object outlives it; `MasterKey` is frozen, so
/// what it points to never moves or changes. Where the reference is used
/// while the GIL is released (0.10.0), the calling function holds `master`,
/// or the store that holds it, for the whole call.
#[allow(unsafe_code)] // the cast that lets a SecretStore keep its MasterKey (0.8.2)
fn master_ref(master: &Py<MasterKey>) -> &'static krypto::MasterKey {
    let r: &krypto::MasterKey = &master.get().inner;
    // SAFETY: see above.
    unsafe { &*(r as *const krypto::MasterKey) }
}

impl SecretStore {
    /// Runs `f` on the store with its `Mutex` held for the whole of `f`, also
    /// where `f` releases the GIL, so a call on the same store from another
    /// thread waits for its turn and then finds the store as `f` left it
    /// (0.10.0).
    fn with<R>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&mut krypto::SecretStore<'static>) -> PyResult<R>,
    ) -> PyResult<R> {
        match lock(py, &self.store).as_mut() {
            Some(s) => f(s),
            None => Err(PyValueError::new_err(
                "this SecretStore was consumed by rotate or upgrade",
            )),
        }
    }
}

#[pymethods]
impl SecretStore {
    /// Opens the store, and creates it as v2 when the file is new, as in
    /// Rust. Reads both versions; on a v2 file a master key that does not fit
    /// raises `WrongKeyError`, and a file that is not what was written raises
    /// `AuthError`. It releases the GIL while krypto opens the store, so other
    /// threads keep running (0.10.0).
    #[staticmethod]
    fn open(py: Python<'_>, path: PathBuf, master: Py<MasterKey>) -> PyResult<Self> {
        let key = master_ref(&master);
        let store = py
            .detach(|| krypto::SecretStore::open(path, key))
            .map_err(err)?;
        Ok(Self {
            store: Mutex::new(Some(store)),
            _master: master,
        })
    }

    /// Opens the store only if its file is format `version` (1 or 2), and
    /// creates it as that version when the file is new, as in Rust (0.9.0). A
    /// file of the other version raises `FormatError`. It releases the GIL as
    /// `open` does (0.10.0).
    #[staticmethod]
    fn open_with_version(
        py: Python<'_>,
        path: PathBuf,
        master: Py<MasterKey>,
        version: u8,
    ) -> PyResult<Self> {
        let key = master_ref(&master);
        let store = py
            .detach(|| krypto::SecretStore::open_with_version(path, key, version))
            .map_err(err)?;
        Ok(Self {
            store: Mutex::new(Some(store)),
            _master: master,
        })
    }

    /// Opens a v2 store, and fails with `RollbackError` when its counter is
    /// below `min_counter`, as in Rust (0.9.0). A v1 file raises
    /// `FormatError`; with `min_counter` above 0, a missing file raises
    /// `IoError` and nothing is created. It releases the GIL as `open` does
    /// (0.10.0).
    #[staticmethod]
    fn open_with_min_counter(
        py: Python<'_>,
        path: PathBuf,
        master: Py<MasterKey>,
        min_counter: u64,
    ) -> PyResult<Self> {
        let key = master_ref(&master);
        let store = py
            .detach(|| krypto::SecretStore::open_with_min_counter(path, key, min_counter))
            .map_err(err)?;
        Ok(Self {
            store: Mutex::new(Some(store)),
            _master: master,
        })
    }

    /// Stores `secret` under `name`, as in Rust. It releases the GIL while
    /// krypto stores it, so other threads keep running; until it returns, a
    /// call on this store or on `secret` from another thread waits for its
    /// turn (0.10.0).
    fn put(&self, py: Python<'_>, name: &str, secret: &SecretBuf) -> PyResult<()> {
        self.with(py, |s| {
            secret.with(py, |b| py.detach(|| s.put(name, b)).map_err(err))
        })
    }

    fn get(&self, py: Python<'_>, name: &str) -> PyResult<SecretBuf> {
        self.with(py, |s| s.get(name).map(SecretBuf::wrap).map_err(err))
    }

    /// Removes `name`, as in Rust. It releases the GIL while krypto removes
    /// it, so other threads keep running; until it returns, a call on this
    /// store from another thread waits for its turn (0.10.0).
    fn delete(&self, py: Python<'_>, name: &str) -> PyResult<()> {
        self.with(py, |s| py.detach(|| s.delete(name)).map_err(err))
    }

    fn contains(&self, py: Python<'_>, name: &str) -> PyResult<bool> {
        self.with(py, |s| Ok(s.contains(name)))
    }

    fn list(&self, py: Python<'_>, prefix: &str) -> PyResult<Vec<String>> {
        self.with(py, |s| Ok(s.list(prefix)))
    }

    /// Re-encrypts the store under `new_master` and returns the new handle;
    /// this one is consumed, as in Rust. It releases the GIL while krypto
    /// rotates the store, so other threads keep running, and holds this handle
    /// for the whole call: a call on it from another thread waits, and then
    /// finds it consumed (0.10.0).
    fn rotate(&self, py: Python<'_>, new_master: Py<MasterKey>) -> PyResult<SecretStore> {
        let mut held = lock(py, &self.store);
        let old = held.take().ok_or_else(|| {
            PyValueError::new_err("this SecretStore was consumed by rotate or upgrade")
        })?;
        let key = master_ref(&new_master);
        let store = py.detach(|| old.rotate(key)).map_err(err)?;
        Ok(SecretStore {
            store: Mutex::new(Some(store)),
            _master: new_master,
        })
    }

    /// The store file's format version: 1 or 2 (0.9.0).
    fn version(&self, py: Python<'_>) -> PyResult<u8> {
        self.with(py, |s| Ok(s.version()))
    }

    /// The store file's write counter; a v1 file has no counter and reports 0
    /// (0.9.0).
    fn counter(&self, py: Python<'_>) -> PyResult<u64> {
        self.with(py, |s| Ok(s.counter()))
    }

    /// The store's `key_id`, 16 bytes, as in Rust (0.9.0).
    fn key_id<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        self.with(py, |s| Ok(PyBytes::new(py, &s.key_id())))
    }

    /// The `key_id` a store file says it has, read without the master key, as
    /// in Rust (0.9.0). It is not authenticated. A file that cannot be opened
    /// raises `IoError`, one that is not a store file `FormatError`. It
    /// releases the GIL while krypto reads the file, so other threads keep
    /// running (0.10.0).
    #[staticmethod]
    fn key_id_from_file<'py>(py: Python<'py>, path: PathBuf) -> PyResult<Bound<'py, PyBytes>> {
        let id = py
            .detach(|| krypto::SecretStore::key_id_from_file(path))
            .map_err(err)?;
        Ok(PyBytes::new(py, &id))
    }

    /// Upgrades a v1 store to v2 in one atomic write and returns the new
    /// handle under the same master key; this one is consumed, as in Rust
    /// (0.9.0). It releases the GIL while krypto upgrades the store, so other
    /// threads keep running, and holds this handle for the whole call: a call
    /// on it from another thread waits, and then finds it consumed (0.10.0).
    fn upgrade(&self, py: Python<'_>) -> PyResult<SecretStore> {
        let mut held = lock(py, &self.store);
        let old = held.take().ok_or_else(|| {
            PyValueError::new_err("this SecretStore was consumed by rotate or upgrade")
        })?;
        let store = py.detach(|| old.upgrade()).map_err(err)?;
        Ok(SecretStore {
            store: Mutex::new(Some(store)),
            _master: self._master.clone_ref(py),
        })
    }

    fn __repr__(&self) -> &'static str {
        "SecretStore"
    }
}

// --------------------------------------------------------------------------- //
// Utilities and hardening
// --------------------------------------------------------------------------- //

#[pyfunction]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    krypto::ct_eq(a, b)
}

#[pyfunction]
fn sha256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &krypto::sha256(data))
}

#[pyfunction]
fn random_bytes<'py>(py: Python<'py>, len: usize) -> PyResult<Bound<'py, PyBytes>> {
    let b = krypto::random_bytes(len).map_err(err)?;
    bytes_for_python(py, &b)
}

#[pyfunction]
fn random_bytes_with_limit<'py>(
    py: Python<'py>,
    len: usize,
    limit: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let b = krypto::random_bytes_with_limit(len, limit).map_err(err)?;
    bytes_for_python(py, &b)
}

/// Hardens the calling process, as in Rust.
#[pyfunction]
fn harden_process() -> PyResult<()> {
    krypto::harden_process().map_err(err)
}

#[pyfunction]
fn no_new_privs() -> PyResult<()> {
    krypto::no_new_privs().map_err(err)
}

/// Closes every descriptor above stderr in the calling process — the Python
/// interpreter's own included. (0.9.0) While a `SecretStore` in the process
/// holds its lock, it raises `HardeningError` and closes nothing: call it
/// before opening a store, or after every open store is gone. (0.9.0) Where
/// krypto reads `/dev/urandom` and had opened it before the call, it raises
/// `RandomSourceError` (0.10.0), with the descriptors closed, and krypto hands
/// out no random bytes for the rest of the process's life: call it before
/// anything asks krypto for random bytes.
#[pyfunction]
fn close_inherited_fds() -> PyResult<()> {
    krypto::close_inherited_fds().map_err(err)
}

#[pyfunction]
fn drop_filesystem(dir: PathBuf) -> PyResult<()> {
    krypto::drop_filesystem(dir).map_err(err)
}

// --------------------------------------------------------------------------- //
// password
// --------------------------------------------------------------------------- //

/// `krypto::password::Preset`.
#[pyclass(eq, eq_int, frozen, module = "krypto_py.password", name = "Preset")]
#[derive(Clone, Copy, PartialEq)]
enum Preset {
    Interactive,
    Balanced,
    High,
}

impl From<Preset> for krypto::password::Preset {
    fn from(p: Preset) -> Self {
        match p {
            Preset::Interactive => krypto::password::Preset::Interactive,
            Preset::Balanced => krypto::password::Preset::Balanced,
            Preset::High => krypto::password::Preset::High,
        }
    }
}

#[pyfunction(name = "hash")]
fn password_hash(py: Python<'_>, password: &SecretString, preset: &Preset) -> PyResult<String> {
    let pw = &password.inner;
    let preset: krypto::password::Preset = (*preset).into();
    py.detach(|| krypto::password::hash(pw, preset))
        .map_err(err)
}

#[pyfunction(name = "verify")]
fn password_verify(py: Python<'_>, password: &SecretString, phc: &str) -> PyResult<()> {
    let pw = &password.inner;
    py.detach(|| krypto::password::verify(pw, phc)).map_err(err)
}

#[pyfunction(name = "derive_key")]
fn password_derive_key(
    py: Python<'_>,
    password: &SecretString,
    salt: &[u8],
    preset: &Preset,
) -> PyResult<SecretBuf> {
    let pw = &password.inner;
    let preset: krypto::password::Preset = (*preset).into();
    py.detach(|| krypto::password::derive_key(pw, salt, preset))
        .map(SecretBuf::wrap)
        .map_err(err)
}

// --------------------------------------------------------------------------- //
// sign, exchange
// --------------------------------------------------------------------------- //

fn keypair<'py>(
    py: Python<'py>,
    pair: (krypto::SecretBuf, Vec<u8>),
) -> (SecretBuf, Bound<'py, PyBytes>) {
    (SecretBuf::wrap(pair.0), PyBytes::new(py, &pair.1))
}

#[pyfunction]
#[pyo3(warn(
    message = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ed25519_keypair<'py>(py: Python<'py>) -> PyResult<(SecretBuf, Bound<'py, PyBytes>)> {
    let (s, p) = krypto::sign::ed25519_keypair().map_err(err)?;
    Ok(keypair(py, (s, p.to_vec())))
}

#[pyfunction]
#[pyo3(warn(
    message = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ed25519_public<'py>(py: Python<'py>, seed: &SecretBuf) -> PyResult<Bound<'py, PyBytes>> {
    let p = seed.with(py, |s| krypto::sign::ed25519_public(s).map_err(err))?;
    Ok(PyBytes::new(py, &p))
}

#[pyfunction]
#[pyo3(warn(
    message = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ed25519_sign<'py>(
    py: Python<'py>,
    seed: &SecretBuf,
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = seed.with(py, |s| krypto::sign::ed25519_sign(s, message).map_err(err))?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(warn(
    message = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> PyResult<()> {
    krypto::sign::ed25519_verify(public, message, signature).map_err(err)
}

#[pyfunction]
#[pyo3(warn(
    message = "Ed25519 used alone is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ed25519_verify_relaxed(public: &[u8], message: &[u8], signature: &[u8]) -> PyResult<()> {
    krypto::sign::ed25519_verify_relaxed(public, message, signature).map_err(err)
}

#[pyfunction]
#[pyo3(warn(
    message = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ecdsa_p256_keypair<'py>(py: Python<'py>) -> PyResult<(SecretBuf, Bound<'py, PyBytes>)> {
    Ok(keypair(
        py,
        krypto::sign::ecdsa_p256_keypair().map_err(err)?,
    ))
}

#[pyfunction]
#[pyo3(warn(
    message = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ecdsa_p256_public<'py>(py: Python<'py>, pkcs8: &SecretBuf) -> PyResult<Bound<'py, PyBytes>> {
    let p = pkcs8.with(py, |s| krypto::sign::ecdsa_p256_public(s).map_err(err))?;
    Ok(PyBytes::new(py, &p))
}

#[pyfunction]
#[pyo3(warn(
    message = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ecdsa_p256_sign<'py>(
    py: Python<'py>,
    pkcs8: &SecretBuf,
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = pkcs8.with(py, |s| {
        krypto::sign::ecdsa_p256_sign(s, message).map_err(err)
    })?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(warn(
    message = "ECDSA P-256 is on the way out: it does not hold against a quantum computer. Use the hybrid signature, `mldsa65_ed25519_*`. krypto removes this function some time in 2027, not at once; at least two versions before the version that removes it, this note will name that version.",
    category = PyDeprecationWarning
))]
#[allow(deprecated)] // the schemes on the way out, offered for now as krypto does (0.10.0)
fn ecdsa_p256_verify(public_sec1: &[u8], message: &[u8], sig_der: &[u8]) -> PyResult<()> {
    krypto::sign::ecdsa_p256_verify(public_sec1, message, sig_der).map_err(err)
}

#[pyfunction]
fn mldsa65_ed25519_keypair<'py>(py: Python<'py>) -> PyResult<(SecretBuf, Bound<'py, PyBytes>)> {
    Ok(keypair(
        py,
        krypto::sign::mldsa65_ed25519_keypair().map_err(err)?,
    ))
}

#[pyfunction]
fn mldsa65_ed25519_public<'py>(
    py: Python<'py>,
    private: &SecretBuf,
) -> PyResult<Bound<'py, PyBytes>> {
    let p = private.with(py, |s| krypto::sign::mldsa65_ed25519_public(s).map_err(err))?;
    Ok(PyBytes::new(py, &p))
}

#[pyfunction]
fn mldsa65_ed25519_sign<'py>(
    py: Python<'py>,
    private: &SecretBuf,
    context: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = private.with(py, |s| {
        krypto::sign::mldsa65_ed25519_sign(s, context, message).map_err(err)
    })?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
fn mldsa65_ed25519_verify(
    public: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> PyResult<()> {
    krypto::sign::mldsa65_ed25519_verify(public, context, message, signature).map_err(err)
}

#[pyfunction]
fn mldsa65_keypair<'py>(py: Python<'py>) -> PyResult<(SecretBuf, Bound<'py, PyBytes>)> {
    Ok(keypair(py, krypto::sign::mldsa65_keypair().map_err(err)?))
}

#[pyfunction]
fn mldsa65_public<'py>(py: Python<'py>, pkcs8: &SecretBuf) -> PyResult<Bound<'py, PyBytes>> {
    let p = pkcs8.with(py, |s| krypto::sign::mldsa65_public(s).map_err(err))?;
    Ok(PyBytes::new(py, &p))
}

#[pyfunction]
fn mldsa65_sign<'py>(
    py: Python<'py>,
    pkcs8: &SecretBuf,
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = pkcs8.with(py, |s| krypto::sign::mldsa65_sign(s, message).map_err(err))?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
fn mldsa65_verify(public: &[u8], message: &[u8], signature: &[u8]) -> PyResult<()> {
    krypto::sign::mldsa65_verify(public, message, signature).map_err(err)
}

#[pyfunction]
fn x25519_keypair<'py>(py: Python<'py>) -> PyResult<(SecretBuf, Bound<'py, PyBytes>)> {
    let (s, p) = krypto::exchange::x25519_keypair().map_err(err)?;
    Ok(keypair(py, (s, p.to_vec())))
}

#[pyfunction]
fn x25519_public<'py>(py: Python<'py>, secret: &SecretBuf) -> PyResult<Bound<'py, PyBytes>> {
    let p = secret.with(py, |s| krypto::exchange::x25519_public(s).map_err(err))?;
    Ok(PyBytes::new(py, &p))
}

#[pyfunction]
fn x25519_shared(py: Python<'_>, secret: &SecretBuf, peer_public: &[u8]) -> PyResult<SecretBuf> {
    secret.with(py, |s| {
        krypto::exchange::x25519_shared(s, peer_public)
            .map(SecretBuf::wrap)
            .map_err(err)
    })
}

/// `krypto::hpke::Kem`.
#[pyclass(eq, eq_int, frozen, module = "krypto_py.hpke", name = "Kem")]
#[derive(Clone, Copy, PartialEq)]
enum Kem {
    XWing,
    X25519,
}

impl From<Kem> for krypto::hpke::Kem {
    fn from(k: Kem) -> Self {
        match k {
            Kem::XWing => krypto::hpke::Kem::XWing,
            Kem::X25519 => krypto::hpke::Kem::X25519,
        }
    }
}

/// `krypto::hpke::Aead`.
#[pyclass(eq, eq_int, frozen, module = "krypto_py.hpke", name = "Aead")]
#[derive(Clone, Copy, PartialEq)]
enum Aead {
    Aes256Gcm,
}

impl From<Aead> for krypto::hpke::Aead {
    fn from(a: Aead) -> Self {
        match a {
            Aead::Aes256Gcm => krypto::hpke::Aead::Aes256Gcm,
        }
    }
}

#[pyfunction]
fn hpke_kem_keypair<'py>(py: Python<'py>) -> PyResult<(SecretBuf, Bound<'py, PyBytes>)> {
    let (s, p) = krypto::hpke::hpke_kem_keypair().map_err(err)?;
    Ok(keypair(py, (s, p)))
}

#[pyfunction]
fn hpke_kem_keypair_with<'py>(
    py: Python<'py>,
    kem: &Kem,
) -> PyResult<(SecretBuf, Bound<'py, PyBytes>)> {
    let (s, p) = krypto::hpke::hpke_kem_keypair_with((*kem).into()).map_err(err)?;
    Ok(keypair(py, (s, p)))
}

#[pyfunction]
fn hpke_kem_public<'py>(
    py: Python<'py>,
    kem: &Kem,
    recipient_secret: &SecretBuf,
) -> PyResult<Bound<'py, PyBytes>> {
    let p = recipient_secret.with(py, |s| {
        krypto::hpke::hpke_kem_public((*kem).into(), s).map_err(err)
    })?;
    Ok(PyBytes::new(py, &p))
}

#[pyfunction]
fn hpke_seal<'py>(
    py: Python<'py>,
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &SecretBuf,
) -> PyResult<Bound<'py, PyBytes>> {
    let envelope = plaintext.with(py, |pt| {
        krypto::hpke::hpke_seal(recipient_public, info, aad, pt).map_err(err)
    })?;
    bytes_for_python(py, &envelope)
}

#[pyfunction]
fn hpke_open(
    py: Python<'_>,
    recipient_secret: &SecretBuf,
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> PyResult<SecretBuf> {
    recipient_secret.with(py, |s| {
        krypto::hpke::hpke_open(s, info, aad, envelope)
            .map(SecretBuf::wrap)
            .map_err(err)
    })
}

#[pyfunction]
fn hpke_seal_with<'py>(
    py: Python<'py>,
    kem: &Kem,
    aead: &Aead,
    recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &SecretBuf,
) -> PyResult<Bound<'py, PyBytes>> {
    let envelope = plaintext.with(py, |pt| {
        krypto::hpke::hpke_seal_with(
            (*kem).into(),
            (*aead).into(),
            recipient_public,
            info,
            aad,
            pt,
        )
        .map_err(err)
    })?;
    bytes_for_python(py, &envelope)
}

#[pyfunction]
fn hpke_open_with(
    py: Python<'_>,
    kem: &Kem,
    aead: &Aead,
    recipient_secret: &SecretBuf,
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> PyResult<SecretBuf> {
    recipient_secret.with(py, |s| {
        krypto::hpke::hpke_open_with((*kem).into(), (*aead).into(), s, info, aad, envelope)
            .map(SecretBuf::wrap)
            .map_err(err)
    })
}

#[pyfunction]
fn hpke_upgrade<'py>(
    py: Python<'py>,
    old_recipient_secret: &SecretBuf,
    new_recipient_public: &[u8],
    info: &[u8],
    aad: &[u8],
    envelope: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let upgraded = old_recipient_secret.with(py, |s| {
        krypto::hpke::hpke_upgrade(s, new_recipient_public, info, aad, envelope).map_err(err)
    })?;
    bytes_for_python(py, &upgraded)
}

// --------------------------------------------------------------------------- //
// hex, base64
// --------------------------------------------------------------------------- //

/// `krypto::hex::encode`: raises `FormatError` over `MAX_DATA_BYTES`, and
/// `HardeningError` when the output cannot be reserved (0.9.0); Python's own
/// exception when Python cannot allocate the `str` (0.10.0).
#[pyfunction(name = "encode")]
fn hex_encode<'py>(py: Python<'py>, bytes: &[u8]) -> PyResult<Bound<'py, PyString>> {
    let text = krypto::hex::encode(bytes).map_err(err)?;
    str_for_python(py, &text)
}

#[pyfunction(name = "decode")]
fn hex_decode<'py>(py: Python<'py>, s: &str) -> PyResult<Bound<'py, PyBytes>> {
    let b = krypto::hex::decode(s).map_err(err)?;
    bytes_for_python(py, &b)
}

/// `krypto::base64::encode`: raises `FormatError` over `MAX_DATA_BYTES`, and
/// `HardeningError` when the output cannot be reserved (0.9.0); Python's own
/// exception when Python cannot allocate the `str` (0.10.0).
#[pyfunction(name = "encode")]
fn b64_encode<'py>(py: Python<'py>, bytes: &[u8]) -> PyResult<Bound<'py, PyString>> {
    let text = krypto::base64::encode(bytes).map_err(err)?;
    str_for_python(py, &text)
}

/// `krypto::base64::encode_nopad`: raises as `encode` does (0.9.0); Python's
/// own exception when Python cannot allocate the `str` (0.10.0).
#[pyfunction(name = "encode_nopad")]
fn b64_encode_nopad<'py>(py: Python<'py>, bytes: &[u8]) -> PyResult<Bound<'py, PyString>> {
    let text = krypto::base64::encode_nopad(bytes).map_err(err)?;
    str_for_python(py, &text)
}

#[pyfunction(name = "decode")]
fn b64_decode<'py>(py: Python<'py>, s: &str) -> PyResult<Bound<'py, PyBytes>> {
    let b = krypto::base64::decode(s).map_err(err)?;
    bytes_for_python(py, &b)
}

#[pyfunction(name = "decode_nopad")]
fn b64_decode_nopad<'py>(py: Python<'py>, s: &str) -> PyResult<Bound<'py, PyBytes>> {
    let b = krypto::base64::decode_nopad(s).map_err(err)?;
    bytes_for_python(py, &b)
}

// --------------------------------------------------------------------------- //
// The module
// --------------------------------------------------------------------------- //

/// The submodule `krypto_py.<name>`: an attribute of the parent, and importable.
fn submodule<'py>(
    parent: &Bound<'py, PyModule>,
    name: &str,
    fill: impl FnOnce(&Bound<'py, PyModule>) -> PyResult<()>,
) -> PyResult<()> {
    let py = parent.py();
    let full = format!("krypto_py.{name}");
    let m = PyModule::new(py, &full)?;
    fill(&m)?;
    parent.add(name, &m)?;
    py.import("sys")?.getattr("modules")?.set_item(&full, &m)?;
    Ok(())
}

fn add_errors(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("Error", py.get_type::<Error>())?;
    m.add("IoError", py.get_type::<IoError>())?;
    m.add("HardeningError", py.get_type::<HardeningError>())?;
    m.add("FormatError", py.get_type::<FormatError>())?;
    m.add("AuthError", py.get_type::<AuthError>())?;
    m.add("KeyNotFoundError", py.get_type::<KeyNotFoundError>())?;
    m.add("WrongKeyError", py.get_type::<WrongKeyError>())?;
    m.add("RollbackError", py.get_type::<RollbackError>())?;
    m.add("LockedMemoryError", py.get_type::<LockedMemoryError>())?;
    m.add("RandomSourceError", py.get_type::<RandomSourceError>())?;
    Ok(())
}

// The module declares that it needs the GIL: krypto-py is built and tested
// only with Python that has the GIL, not on a free-threaded Python (0.8.2).
#[pymodule(gil_used = true)]
fn krypto_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("VERSION", krypto::VERSION)?;
    // The package's version as Python spells it: a pre-release such as `0.10.0-rc1` is
    // `0.10.0rc1` there. For a release the two are the same.
    m.add("__version__", krypto::VERSION.replacen('-', "", 1))?;
    m.add("MAX_MASTER_KEY_BYTES", krypto::MAX_MASTER_KEY_BYTES)?;
    m.add("MAX_DERIVE_INPUT_BYTES", krypto::MAX_DERIVE_INPUT_BYTES)?;
    m.add("MAX_STORE_BYTES", krypto::MAX_STORE_BYTES)?;
    m.add("MAX_STORE_ENTRIES", krypto::MAX_STORE_ENTRIES)?;
    m.add("MAX_RANDOM_BYTES", krypto::MAX_RANDOM_BYTES)?;
    m.add("MAX_AAD_BYTES", krypto::MAX_AAD_BYTES)?;
    m.add("MAX_DATA_BYTES", krypto::MAX_DATA_BYTES)?;
    add_errors(m)?;
    m.add_class::<SecretBuf>()?;
    m.add_class::<SecretString>()?;
    m.add_class::<MasterKey>()?;
    m.add_class::<DerivedKey>()?;
    m.add_class::<SecretStore>()?;
    m.add_class::<Alg>()?;
    m.add_function(wrap_pyfunction!(hmac_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(seal, m)?)?;
    m.add_function(wrap_pyfunction!(open, m)?)?;
    m.add_function(wrap_pyfunction!(reseal, m)?)?;
    m.add_function(wrap_pyfunction!(seal_with_aad, m)?)?;
    m.add_function(wrap_pyfunction!(open_with_aad, m)?)?;
    m.add_function(wrap_pyfunction!(reseal_with_aad, m)?)?;
    m.add_function(wrap_pyfunction!(blob_key_id, m)?)?;
    m.add_function(wrap_pyfunction!(ct_eq, m)?)?;
    m.add_function(wrap_pyfunction!(sha256, m)?)?;
    m.add_function(wrap_pyfunction!(random_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(random_bytes_with_limit, m)?)?;
    m.add_function(wrap_pyfunction!(harden_process, m)?)?;
    m.add_function(wrap_pyfunction!(no_new_privs, m)?)?;
    m.add_function(wrap_pyfunction!(close_inherited_fds, m)?)?;
    m.add_function(wrap_pyfunction!(drop_filesystem, m)?)?;

    submodule(m, "error", add_errors)?;
    submodule(m, "harden", |s| {
        s.add_function(wrap_pyfunction!(harden_process, s)?)?;
        s.add_function(wrap_pyfunction!(no_new_privs, s)?)?;
        s.add_function(wrap_pyfunction!(close_inherited_fds, s)?)?;
        s.add_function(wrap_pyfunction!(drop_filesystem, s)?)
    })?;
    submodule(m, "password", |s| {
        s.add("MAX_PASSWORD_BYTES", krypto::password::MAX_PASSWORD_BYTES)?;
        s.add("MAX_PHC_BYTES", krypto::password::MAX_PHC_BYTES)?;
        s.add_class::<Preset>()?;
        s.add_function(wrap_pyfunction!(password_hash, s)?)?;
        s.add_function(wrap_pyfunction!(password_verify, s)?)?;
        s.add_function(wrap_pyfunction!(password_derive_key, s)?)
    })?;
    submodule(m, "sign", |s| {
        s.add("ED25519_SEED_LEN", krypto::sign::ED25519_SEED_LEN)?;
        s.add("ED25519_PUBLIC_LEN", krypto::sign::ED25519_PUBLIC_LEN)?;
        s.add("ED25519_SIG_LEN", krypto::sign::ED25519_SIG_LEN)?;
        s.add(
            "MAX_ECDSA_P256_PUBLIC_BYTES",
            krypto::sign::MAX_ECDSA_P256_PUBLIC_BYTES,
        )?;
        s.add(
            "MAX_ECDSA_P256_SIG_BYTES",
            krypto::sign::MAX_ECDSA_P256_SIG_BYTES,
        )?;
        s.add(
            "MAX_ECDSA_P256_PKCS8_BYTES",
            krypto::sign::MAX_ECDSA_P256_PKCS8_BYTES,
        )?;
        s.add(
            "MLDSA65_ED25519_PRIVATE_LEN",
            krypto::sign::MLDSA65_ED25519_PRIVATE_LEN,
        )?;
        s.add(
            "MLDSA65_ED25519_PUBLIC_LEN",
            krypto::sign::MLDSA65_ED25519_PUBLIC_LEN,
        )?;
        s.add(
            "MLDSA65_ED25519_SIG_LEN",
            krypto::sign::MLDSA65_ED25519_SIG_LEN,
        )?;
        s.add(
            "MLDSA65_ED25519_MAX_CONTEXT_BYTES",
            krypto::sign::MLDSA65_ED25519_MAX_CONTEXT_BYTES,
        )?;
        s.add("MLDSA65_PUBLIC_LEN", krypto::sign::MLDSA65_PUBLIC_LEN)?;
        s.add("MLDSA65_SIG_LEN", krypto::sign::MLDSA65_SIG_LEN)?;
        s.add("MLDSA65_PKCS8_LEN", krypto::sign::MLDSA65_PKCS8_LEN)?;
        s.add_function(wrap_pyfunction!(ed25519_keypair, s)?)?;
        s.add_function(wrap_pyfunction!(ed25519_public, s)?)?;
        s.add_function(wrap_pyfunction!(ed25519_sign, s)?)?;
        s.add_function(wrap_pyfunction!(ed25519_verify, s)?)?;
        s.add_function(wrap_pyfunction!(ed25519_verify_relaxed, s)?)?;
        s.add_function(wrap_pyfunction!(ecdsa_p256_keypair, s)?)?;
        s.add_function(wrap_pyfunction!(ecdsa_p256_public, s)?)?;
        s.add_function(wrap_pyfunction!(ecdsa_p256_sign, s)?)?;
        s.add_function(wrap_pyfunction!(ecdsa_p256_verify, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_ed25519_keypair, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_ed25519_public, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_ed25519_sign, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_ed25519_verify, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_keypair, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_public, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_sign, s)?)?;
        s.add_function(wrap_pyfunction!(mldsa65_verify, s)?)
    })?;
    submodule(m, "exchange", |s| {
        s.add("X25519_KEY_LEN", krypto::exchange::X25519_KEY_LEN)?;
        s.add_function(wrap_pyfunction!(x25519_keypair, s)?)?;
        s.add_function(wrap_pyfunction!(x25519_public, s)?)?;
        s.add_function(wrap_pyfunction!(x25519_shared, s)?)
    })?;
    submodule(m, "hpke", |s| {
        s.add("HPKE_KEM_X25519_ID", krypto::hpke::HPKE_KEM_X25519_ID)?;
        s.add("HPKE_KEM_XWING_ID", krypto::hpke::HPKE_KEM_XWING_ID)?;
        s.add("HPKE_KDF_ID", krypto::hpke::HPKE_KDF_ID)?;
        s.add(
            "HPKE_AEAD_AES256GCM_ID",
            krypto::hpke::HPKE_AEAD_AES256GCM_ID,
        )?;
        s.add("HPKE_X25519_ENC_LEN", krypto::hpke::HPKE_X25519_ENC_LEN)?;
        s.add("HPKE_XWING_ENC_LEN", krypto::hpke::HPKE_XWING_ENC_LEN)?;
        s.add("HPKE_XWING_PUBLIC_LEN", krypto::hpke::HPKE_XWING_PUBLIC_LEN)?;
        s.add("HPKE_XWING_SECRET_LEN", krypto::hpke::HPKE_XWING_SECRET_LEN)?;
        s.add("HPKE_TAG_LEN", krypto::hpke::HPKE_TAG_LEN)?;
        s.add("HPKE_HEADER_LEN", krypto::hpke::HPKE_HEADER_LEN)?;
        s.add(
            "MAX_HPKE_ENVELOPE_BYTES",
            krypto::hpke::MAX_HPKE_ENVELOPE_BYTES,
        )?;
        s.add_class::<Kem>()?;
        s.add_class::<Aead>()?;
        s.add_function(wrap_pyfunction!(hpke_kem_keypair, s)?)?;
        s.add_function(wrap_pyfunction!(hpke_seal, s)?)?;
        s.add_function(wrap_pyfunction!(hpke_open, s)?)?;
        s.add_function(wrap_pyfunction!(hpke_upgrade, s)?)?;
        s.add_function(wrap_pyfunction!(hpke_kem_keypair_with, s)?)?;
        s.add_function(wrap_pyfunction!(hpke_kem_public, s)?)?;
        s.add_function(wrap_pyfunction!(hpke_seal_with, s)?)?;
        s.add_function(wrap_pyfunction!(hpke_open_with, s)?)
    })?;
    submodule(m, "hex", |s| {
        s.add_function(wrap_pyfunction!(hex_encode, s)?)?;
        s.add_function(wrap_pyfunction!(hex_decode, s)?)
    })?;
    submodule(m, "base64", |s| {
        s.add_function(wrap_pyfunction!(b64_encode, s)?)?;
        s.add_function(wrap_pyfunction!(b64_encode_nopad, s)?)?;
        s.add_function(wrap_pyfunction!(b64_decode, s)?)?;
        s.add_function(wrap_pyfunction!(b64_decode_nopad, s)?)
    })?;
    Ok(())
}

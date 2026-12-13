# SPDX-License-Identifier: MIT OR Apache-2.0
"""krypto-py from Python: the crate's API, and what Python adds (0.8.0).

These tests check the binding itself: the exceptions, and the rules Python adds
on top of Rust's, such as consumed objects, zeroed bytearrays and the store's
lock. That the names are the crate's is checked in `surface.rs`, what crosses
between Rust and Python in `interop.rs`, both against the crate, and krypto
against code it did not write in `test_independent.py`.
"""

import os
import subprocess
import sys
import threading
import time
import warnings
from importlib.metadata import version

import pytest

import krypto_py as k
from krypto_py import base64, exchange, hex, hpke, password, sign

ALGS = {"aegis256": k.Alg.Aegis256, "xchacha20": k.Alg.XChaCha20Poly1305, "aes256gcm": k.Alg.Aes256Gcm}


def master(seed=0):
    return k.MasterKey.from_bytes(k.SecretBuf.from_vec(bytes(range(seed, seed + 32))))


def plain(buf):
    return buf.expose(bytes)


# --------------------------------------------------------------------------- #
# One version, one error tree (that the names are the crate's: `surface.rs`)
# --------------------------------------------------------------------------- #

def test_one_version_and_one_error_tree():
    assert k.__version__ == version("krypto-py"), "the module and the package have one version"
    assert k.VERSION.replace("-", "", 1) == k.__version__, "VERSION is the crate's spelling of the same version"
    for e in [k.IoError, k.HardeningError, k.FormatError, k.AuthError, k.KeyNotFoundError, k.WrongKeyError, k.RollbackError]:
        assert issubclass(e, k.Error)
    # (0.10.0) Under HardeningError, so a program that catches it still catches them.
    for e in [k.LockedMemoryError, k.RandomSourceError]:
        assert issubclass(e, k.HardeningError)
    assert k.error.AuthError is k.AuthError and k.error.RollbackError is k.RollbackError
    assert k.error.LockedMemoryError is k.LockedMemoryError and k.error.RandomSourceError is k.RandomSourceError
    # The message is the Rust one, so both languages say the same.
    m = master()
    blob = k.seal(m.derive(b"c", b"s"), m.key_id(), k.SecretBuf.from_vec(b"x"), k.Alg.Aegis256)
    with pytest.raises(k.AuthError) as e:
        k.open(master(32).derive(b"c", b"s"), blob)
    assert str(e.value) == "authentication failure (tampering or wrong key)"


# --------------------------------------------------------------------------- #
# SecretBuf, SecretString
# --------------------------------------------------------------------------- #

def test_secrets_zero_a_bytearray_and_redact():
    source = bytearray(b"secret")
    buf = k.SecretBuf.from_vec(source)
    assert source == bytearray(6), "from_vec zeroes a bytearray, as Rust zeroizes the source"
    assert plain(buf) == b"secret" and buf.len() == 6 and len(buf) == 6 and not buf.is_empty()
    assert "secret" not in repr(buf) and "REDACTED" in repr(buf)
    s = k.SecretString.from_string("hunter2")
    assert s.len() == 7 and s.expose_str(lambda t: t) == "hunter2" and "hunter2" not in repr(s)


def test_the_secret_can_be_used_inside_and_after_expose():
    """`expose` and `expose_str` hand the function the value, and the function
    can use the same secret again, as can the caller afterwards. In a child
    with a time limit: an `expose` that still held the secret's lock while the
    function ran would make the inner call wait for ever, and the test fails
    instead of hanging."""
    code = ("import krypto_py as k\n"
            "buf = k.SecretBuf.from_vec(bytearray(b'secret'))\n"
            "got = buf.expose(lambda b: (b, buf.expose(bytes), buf.len()))\n"
            "assert got == (b'secret', b'secret', 6), got\n"
            "assert buf.expose(bytes) == b'secret'\n"
            "s = k.SecretString.from_string('hunter2')\n"
            "got = s.expose_str(lambda t: (t, s.expose_str(str), s.len()))\n"
            "assert got == ('hunter2', 'hunter2', 7), got\n"
            "assert s.expose_str(str) == 'hunter2'\n")
    try:
        subprocess.run([sys.executable, "-I", "-c", code], check=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail("the child did not finish in 30 s: expose held the secret's lock while the function ran")


def test_the_guarantees_hold_from_python():
    """A secret made from Python is in krypto's memory, locked (`lo`) and kept
    out of core dumps (`dd`); and harden_process has the same effect as in Rust."""
    def protected():
        with open("/proc/self/smaps") as f:
            return sum(1 for line in f if line.startswith("VmFlags:") and {"lo", "dd"} <= set(line.split()[1:]))
    before = protected()
    buf = k.SecretBuf.random(32)
    assert protected() == before + 1
    del buf
    assert protected() == before
    # In a child, so pytest itself stays as it is.
    code = ("import ctypes, resource, krypto_py\n"
            "krypto_py.harden_process()\n"
            "assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)\n"
            "assert ctypes.CDLL(None).prctl(3, 0, 0, 0, 0) == 0  # PR_GET_DUMPABLE\n")
    subprocess.run([sys.executable, "-I", "-c", code], check=True)


def test_locked_memory_that_cannot_be_had_raises_locked_memory_error():
    """(0.10.0) In a child whose locked-memory limit is 0, `SecretBuf.random`
    raises `LockedMemoryError`, with the text of the step that failed. Where
    the limit does not bite (a process with `CAP_IPC_LOCK`), an `mlock` of the
    child's own succeeds, and the test is skipped."""
    code = ("import ctypes, mmap, resource, sys, krypto_py as k\n"
            "_, hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)\n"
            "resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, hard))\n"
            "page = mmap.mmap(-1, mmap.PAGESIZE)\n"
            "at = ctypes.addressof(ctypes.c_char.from_buffer(page))\n"
            "if ctypes.CDLL(None).mlock(ctypes.c_void_p(at), ctypes.c_size_t(mmap.PAGESIZE)) == 0:\n"
            "    sys.exit(3)\n"
            "try:\n"
            "    k.SecretBuf.random(32)\n"
            "except k.LockedMemoryError as e:\n"
            "    assert str(e).startswith('locked memory error: mlock('), str(e)\n"
            "else:\n"
            "    sys.exit('SecretBuf.random made a secret with no locked memory to be had')\n")
    child = subprocess.run([sys.executable, "-I", "-c", code])
    if child.returncode == 3:
        pytest.skip("the locked-memory limit does not bite in this process")
    assert child.returncode == 0


def test_random_is_capped_per_call():
    assert len(k.SecretBuf.random(32)) == 32
    assert len(k.random_bytes(k.MAX_RANDOM_BYTES)) == k.MAX_RANDOM_BYTES
    with pytest.raises(k.FormatError):
        k.random_bytes(k.MAX_RANDOM_BYTES + 1)
    with pytest.raises(k.FormatError):
        k.SecretBuf.random(k.MAX_RANDOM_BYTES + 1)
    assert len(k.random_bytes_with_limit(k.MAX_RANDOM_BYTES + 1, k.MAX_RANDOM_BYTES + 1)) == k.MAX_RANDOM_BYTES + 1
    with pytest.raises(k.HardeningError):
        k.random_bytes_with_limit(2**64 - 1, 2**64 - 1)


def test_fill_with_keeps_what_fill_writes_and_zeroes_the_bytearray():
    """`fill_with` (0.10.0): what `fill` writes is the secret, the rest is zero,
    what `fill` returns is ignored, and its bytearray is zeroed afterwards."""
    given = []

    def fill(buffer):
        given.append(buffer)
        buffer[:3] = b"abc"
        return "ignored"

    assert plain(k.SecretBuf.fill_with(5, fill)) == b"abc\0\0"
    assert given == [bytearray(5)]


def test_an_exception_from_fill_comes_through_and_the_bytearray_is_zeroed():
    given = []
    raised = KeyError("the caller's own")

    def fill(buffer):
        given.append(buffer)
        buffer[:] = b"secret"
        raise raised

    with pytest.raises(KeyError) as e:
        k.SecretBuf.fill_with(6, fill)
    assert e.value is raised
    assert given == [bytearray(6)]


def test_the_bytearray_is_zeroed_when_fill_unwinds_through_a_rust_panic():
    """A `PanicException` from `fill` makes pyo3 resume a Rust panic inside the
    call of `fill`; the bytearray is zeroed on that path too (0.10.0)."""
    # pyo3 makes its PanicException class when it first takes an error from Python.
    with pytest.raises(ZeroDivisionError):
        k.SecretBuf.fill_with(1, lambda buffer: 1 / 0)
    # One class per pyo3 module loaded, such as `cryptography`'s; krypto_py's is among them.
    panics = [c for c in BaseException.__subclasses__() if c.__name__ == "PanicException"]
    assert panics
    for panic in panics:
        given = []

        def fill(buffer):
            given.append(buffer)
            buffer[:] = b"secret"
            raise panic("from fill")

        with pytest.raises(panic):
            k.SecretBuf.fill_with(6, fill)
        assert given == [bytearray(6)]


def test_fill_with_refuses_a_bytearray_whose_length_changed():
    given = []

    def fill(buffer):
        given.append(buffer)
        buffer.extend(b"more")

    with pytest.raises(k.FormatError):
        k.SecretBuf.fill_with(4, fill)
    assert given == [bytearray(8)]


def test_fill_with_is_capped_before_fill_is_called():
    calls = []
    with pytest.raises(k.FormatError):
        k.SecretBuf.fill_with(k.MAX_DATA_BYTES + 1, calls.append)
    with pytest.raises(k.FormatError):
        k.SecretBuf.fill_with_limit(5, 4, calls.append)
    assert calls == []
    assert len(k.SecretBuf.fill_with_limit(4, 4, calls.append)) == 4 and len(calls) == 1


def peak_growth_of_a_refused_call(make, call, after=""):
    """By how many bytes the peak memory of a fresh Python process grows across
    `call(value)`, where `make` builds `value` and the call must refuse it with
    `FormatError`; `after` runs in that process once the call is done. A fresh
    process, so that no earlier peak of the test run hides the growth."""
    code = ("import resource, sys, krypto_py as k\n"
            f"value = {make}\n"
            "before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
            "try:\n"
            f"    {call}(value)\n"
            "    sys.exit('the call took more than MAX_DATA_BYTES')\n"
            "except k.FormatError:\n"
            "    pass\n"
            "grown = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before\n"
            f"{after}\n"
            "print(grown * 1024)  # ru_maxrss is in KiB on Linux\n")
    run = subprocess.run([sys.executable, "-I", "-c", code], check=True, stdout=subprocess.PIPE, text=True)
    return int(run.stdout)


def test_from_vec_refuses_bytes_over_the_limit_before_copying_them():
    """`SecretBuf.from_vec` compares the length of `bytes` with `MAX_DATA_BYTES`
    before it copies them (0.10.0): over the limit, the peak memory grows by far
    less than the input."""
    grown = peak_growth_of_a_refused_call("b'\\x01' * (k.MAX_DATA_BYTES + 1)", "k.SecretBuf.from_vec")
    assert grown < k.MAX_DATA_BYTES / 4, f"the peak grew by {grown} bytes"


def test_from_vec_refuses_a_bytearray_over_the_limit_before_copying_it_and_zeroes_it():
    """The same for a `bytearray` (0.10.0), which is zeroed then too."""
    grown = peak_growth_of_a_refused_call("bytearray(b'\\x01') * (k.MAX_DATA_BYTES + 1)", "k.SecretBuf.from_vec",
                                          after="assert value.count(0) == len(value), 'the bytearray was not zeroed'")
    assert grown < k.MAX_DATA_BYTES / 4, f"the peak grew by {grown} bytes"


def test_from_string_refuses_a_str_over_the_limit_before_copying_it():
    """`SecretString.from_string` compares the length in UTF-8 bytes with
    `MAX_DATA_BYTES` before it copies the text (0.10.0)."""
    grown = peak_growth_of_a_refused_call("'p' * (k.MAX_DATA_BYTES + 1)", "k.SecretString.from_string")
    assert grown < k.MAX_DATA_BYTES / 4, f"the peak grew by {grown} bytes"


# --------------------------------------------------------------------------- #
# Keys, AEAD
# --------------------------------------------------------------------------- #

def test_master_key(tmp_path):
    buf = k.SecretBuf.from_vec(bytes(range(32)))
    m = k.MasterKey.from_bytes(buf)
    with pytest.raises(ValueError):
        buf.len()  # from_bytes consumed it, as Rust moves it
    assert m.key_id().hex() == "e5b56819c0e7cf09e3fc10357542f41c", "the frozen key id"
    p = tmp_path / "master.key"
    p.write_bytes(bytes(range(32)))
    assert k.MasterKey.from_secret_file(str(p)).key_id() == m.key_id()
    with pytest.raises(k.FormatError):
        k.MasterKey.from_bytes(k.SecretBuf.from_vec(bytes(16)))
    with pytest.raises(k.FormatError):
        m.derive(b"", b"s")


def test_from_secret_file_releases_the_gil_while_it_waits_on_a_pipe(tmp_path):
    """While `MasterKey.from_secret_file` waits for the writer of a named pipe,
    other threads keep running, and the call returns the key once the writer
    has delivered it and closed (0.9.0). In a child with a time limit: a call
    that holds the GIL stops the child's main thread, and the test fails
    instead of hanging."""
    code = ("import errno, os, sys, threading, time, krypto_py as k\n"
            "fifo, key = sys.argv[1], bytes(range(32))\n"
            "os.mkfifo(fifo, 0o600)\n"
            "got = []\n"
            "reader = threading.Thread(target=lambda: got.append(k.MasterKey.from_secret_file(fifo).key_id()))\n"
            "reader.start()\n"
            "# A non-blocking open for writing succeeds only once the reader has the pipe open.\n"
            "deadline = time.monotonic() + 10\n"
            "while True:\n"
            "    try:\n"
            "        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)\n"
            "        break\n"
            "    except OSError as e:\n"
            "        if e.errno != errno.ENXIO or time.monotonic() > deadline:\n"
            "            raise\n"
            "        time.sleep(0.01)\n"
            "# The reader now waits for the key; this thread keeps running meanwhile.\n"
            "end = time.monotonic() + 0.3\n"
            "while time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
            "assert reader.is_alive(), 'the call returned before the key was delivered'\n"
            "os.write(fd, key)\n"
            "os.close(fd)\n"
            "reader.join(10)\n"
            "assert not reader.is_alive(), 'the call did not return after the key was delivered'\n"
            "assert got == [k.MasterKey.from_bytes(k.SecretBuf.from_vec(key)).key_id()], got\n")
    try:
        subprocess.run([sys.executable, "-I", "-c", code, str(tmp_path / "key.fifo")], check=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail("the child did not finish in 30 s: from_secret_file held the GIL while it waited")


@pytest.mark.parametrize("alg", list(ALGS.values()))
def test_seal_open_tamper(alg):
    m = master()
    dk = m.derive(b"ctx/v1", b"s")
    blob = k.seal(dk, m.key_id(), k.SecretBuf.from_vec(b"data"), alg)
    opened = k.open(dk, blob)
    assert isinstance(opened, k.SecretBuf) and plain(opened) == b"data"
    assert k.blob_key_id(blob) == m.key_id()
    for i in [4, 5, 10, 30, len(blob) - 1]:
        bad = bytearray(blob)
        bad[i] ^= 1
        with pytest.raises(k.AuthError):
            k.open(dk, bytes(bad))
    with pytest.raises(k.AuthError):
        k.open(master(32).derive(b"ctx/v1", b"s"), blob)
    with pytest.raises(k.FormatError):
        k.open(dk, b"not a blob")


def test_reseal_and_hmac():
    a, b = master(), master(32)
    blob = k.seal(a.derive(b"c", b"s"), a.key_id(), k.SecretBuf.from_vec(b"x"), k.Alg.Aes256Gcm)
    moved = k.reseal(a.derive(b"c", b"s"), b.derive(b"c", b"s"), b.key_id(), blob)
    assert plain(k.open(b.derive(b"c", b"s"), moved)) == b"x" and k.blob_key_id(moved) == b.key_id()
    mac = k.hmac_sha256(a.derive(b"c", b"s"), b"data")
    assert len(mac) == 32 and mac == k.hmac_sha256(a.derive(b"c", b"s"), b"data")


def test_seal_open_reseal_with_aad():
    a, b = master(), master(32)
    dk, dk_b = a.derive(b"ctx/v1", b"s"), b.derive(b"ctx/v1", b"s")
    pt = k.SecretBuf.from_vec(b"data")
    blob = k.seal_with_aad(dk, a.key_id(), pt, k.Alg.Aegis256, b"record/42")
    assert plain(k.open_with_aad(dk, blob, b"record/42")) == b"data"
    with pytest.raises(k.AuthError):
        k.open_with_aad(dk, blob, b"record/43")  # wrong AAD
    with pytest.raises(k.AuthError):
        k.open(dk, blob)  # no AAD given
    # Empty AAD is exactly the plain seal/open contract.
    blob0 = k.seal_with_aad(dk, a.key_id(), pt, k.Alg.Aegis256, b"")
    assert plain(k.open(dk, blob0)) == b"data"
    assert plain(k.open_with_aad(dk, k.seal(dk, a.key_id(), pt, k.Alg.Aegis256), b"")) == b"data"
    # Rotation carries the binding: the new blob takes the NEW AAD only.
    moved = k.reseal_with_aad(dk, dk_b, b.key_id(), blob, b"record/42", b"record/43")
    assert plain(k.open_with_aad(dk_b, moved, b"record/43")) == b"data"
    with pytest.raises(k.AuthError):
        k.open_with_aad(dk_b, moved, b"record/42")
    with pytest.raises(k.AuthError):
        k.reseal_with_aad(dk, dk_b, b.key_id(), blob, b"wrong", b"record/43")


def test_aad_is_capped():
    assert k.MAX_AAD_BYTES == 1024
    m = master()
    dk = m.derive(b"ctx/v1", b"s")
    with pytest.raises(k.FormatError):
        k.seal_with_aad(dk, m.key_id(), k.SecretBuf.from_vec(b"data"), k.Alg.Aegis256, bytes(k.MAX_AAD_BYTES + 1))


def test_secretstore(tmp_path):
    path = str(tmp_path / "s.store")
    s = k.SecretStore.open(path, master())
    s.put("a/b", k.SecretBuf.from_vec(b"v"))
    assert s.contains("a/b") and s.list("a/") == ["a/b"] and plain(s.get("a/b")) == b"v"
    with pytest.raises(k.KeyNotFoundError):
        s.get("nope")
    s.delete("a/b")
    assert not s.contains("a/b")
    with pytest.raises(k.IoError):
        k.SecretStore.open(path, master())  # one handle per file, as in Rust
    s.put("x", k.SecretBuf.from_vec(b"y"))
    new = s.rotate(master(32))
    with pytest.raises(ValueError):
        s.get("x")  # rotate consumed the old handle
    del new  # the lock goes with the handle
    s = k.SecretStore.open(path, master(32))
    assert plain(s.get("x")) == b"y"
    # Several Python threads on the same store: nothing is lost.
    def writer(i):
        for j in range(10):
            s.put(f"t{i}/{j}", k.SecretBuf.from_vec(bytes([i, j])))

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(s.list("t")) == 40 and plain(s.get("t3/9")) == bytes([3, 9])


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write in a read-only directory")
def test_failed_rotate_consumes_the_handle_and_keeps_the_file(tmp_path):
    """A `rotate` that fails before anything is written consumes the old
    handle all the same; the file is unchanged and opens with the old master
    key."""
    d = tmp_path / "store"
    d.mkdir()
    path = d / "s.store"
    s = k.SecretStore.open(str(path), master())
    s.put("x", k.SecretBuf.from_vec(b"y"))
    before = path.read_bytes()
    d.chmod(0o555)  # the atomic write cannot create its tmp file
    try:
        with pytest.raises(k.IoError):
            s.rotate(master(32))
    finally:
        d.chmod(0o755)
    with pytest.raises(ValueError):
        s.get("x")
    assert path.read_bytes() == before
    assert plain(k.SecretStore.open(str(path), master()).get("x")) == b"y"


def test_secretstore_version_counter_upgrade_and_rollback(tmp_path):
    """The store's format version and counter, the one-way upgrade and the
    rollback anchor (0.9.0): a new store is v2, an anchored open names v2 and
    refuses a v1 file with FormatError, and it fails with RollbackError below
    the anchor."""
    path = str(tmp_path / "s.store")
    s = k.SecretStore.open(path, master())  # a new store is v2
    assert s.version() == 2 and s.counter() == 0
    s.put("a", k.SecretBuf.from_vec(b"1"))
    assert s.version() == 2 and s.counter() == 1
    del s  # the lock goes with the handle
    # The counter anchors the file: below the caller's minimum, no handle.
    with pytest.raises(k.RollbackError) as e:
        k.SecretStore.open_with_min_counter(path, master(), 2)
    assert e.value.file_counter == 1 and e.value.min_counter == 2
    assert str(e.value).startswith("rollback detected")
    ok = k.SecretStore.open_with_min_counter(path, master(), 1)
    assert ok.version() == 2 and ok.counter() == 1
    del ok
    # An explicit v1 store is created as v1 and stays v1 (sticky).
    v1 = str(tmp_path / "v1.store")
    s1 = k.SecretStore.open_with_version(v1, master(), 1)
    assert s1.version() == 1 and s1.counter() == 0
    s1.put("x", k.SecretBuf.from_vec(b"y"))
    with pytest.raises(k.FormatError):
        k.SecretStore.open_with_version(str(tmp_path / "other.store"), master(), 3)
    # An anchored open names v2, so it refuses a v1 file, whatever the anchor.
    v1b = str(tmp_path / "v1b.store")
    sb = k.SecretStore.open_with_version(v1b, master(), 1)
    sb.put("x", k.SecretBuf.from_vec(b"y"))
    del sb
    for anchor in (1, 0):
        with pytest.raises(k.FormatError):
            k.SecretStore.open_with_min_counter(v1b, master(), anchor)
    # Upgrade is one-way: v1 -> v2, the entries readable, the old handle gone.
    s2 = s1.upgrade()
    assert s2.version() == 2 and s2.counter() == 0
    assert plain(s2.get("x")) == b"y"
    with pytest.raises(ValueError):
        s1.get("x")  # upgrade consumed the old handle
    del s2
    reopened = k.SecretStore.open(v1, master())
    assert reopened.version() == 2 and plain(reopened.get("x")) == b"y"


def test_rollback_attribute_that_cannot_be_set_gives_that_error(tmp_path):
    """When `file_counter` cannot be set on the `RollbackError`, here because
    the class has a property without a setter by that name, the caller gets
    the error from setting it, not a `RollbackError` without its attributes."""
    path = str(tmp_path / "s.store")
    s = k.SecretStore.open(path, master())
    s.put("a", k.SecretBuf.from_vec(b"1"))
    del s  # the lock goes with the handle
    assert "file_counter" not in vars(k.RollbackError)
    k.RollbackError.file_counter = property(lambda self: 0)
    try:
        with pytest.raises(AttributeError, match="no setter"):
            k.SecretStore.open_with_min_counter(path, master(), 2)
    finally:
        del k.RollbackError.file_counter


def test_secretstore_key_id_and_wrong_key(tmp_path):
    """The store's key_id, from the open store and from the file without the
    master key, and WrongKeyError from open when the master key does not fit
    a v2 file."""
    path = tmp_path / "s.store"
    s = k.SecretStore.open(str(path), master())
    key_id = s.key_id()
    assert len(key_id) == 16 and k.SecretStore.key_id_from_file(str(path)) == key_id
    del s  # the lock goes with the handle
    with pytest.raises(k.WrongKeyError):
        k.SecretStore.open(str(path), master(32))
    with pytest.raises(k.IoError):
        k.SecretStore.key_id_from_file(str(tmp_path / "missing.store"))
    (tmp_path / "not-a-store").write_bytes(b"important = true\n")
    with pytest.raises(k.FormatError):
        k.SecretStore.key_id_from_file(str(tmp_path / "not-a-store"))


def test_close_inherited_fds_refuses_while_a_store_is_open(tmp_path):
    """With a store open, close_inherited_fds raises HardeningError and closes
    nothing, so the store still works (0.9.0). In a child, so pytest's own
    descriptors stay open should the call ever succeed."""
    code = ("import sys, krypto_py as k\n"
            "s = k.SecretStore.open(sys.argv[1], k.MasterKey.from_bytes(k.SecretBuf.from_vec(bytes(32))))\n"
            "try:\n"
            "    k.close_inherited_fds()\n"
            "    sys.exit('close_inherited_fds did not refuse')\n"
            "except k.HardeningError as e:\n"
            "    assert 'a SecretStore is open in this process' in str(e), e\n"
            "s.put('a', k.SecretBuf.from_vec(b'value'))\n"
            "assert s.get('a').expose(bytes) == b'value'\n")
    subprocess.run([sys.executable, "-I", "-c", code, str(tmp_path / "s.store")], check=True)


def test_threads_share_one_store_while_its_writes_let_others_run(tmp_path):
    """Several threads use one store at once while its file operations let
    other threads run (0.10.0): writers put secrets that another thread
    exposes meanwhile, a reader calls get and list, one thread deletes, and a
    rotate at the end runs while the reader still calls the store. Every call
    finishes, nothing is lost that was not deleted, and the only exception is
    the ValueError from the store the rotate consumed, which the reader meets
    only once the rotate has written the file. In a child with a time limit:
    threads that wait for each other fail the test instead of hanging it."""
    code = ("import sys, threading, krypto_py as k\n"
            "def key(seed):\n"
            "    return k.MasterKey.from_bytes(k.SecretBuf.from_vec(bytes(range(seed, seed + 32))))\n"
            "store = k.SecretStore.open(sys.argv[1], key(0))\n"
            "WRITERS, PUTS, DOOMED = 3, 20, 10\n"
            "secrets = [k.SecretBuf.from_vec(bytes([w]) * 32) for w in range(WRITERS)]\n"
            "for i in range(DOOMED):\n"
            "    store.put(f'doomed/{i}', k.SecretBuf.from_vec(b'gone'))\n"
            "errors, seen, rotating, stop = [], [], threading.Event(), threading.Event()\n"
            "start = threading.Barrier(WRITERS + 3)\n"
            "def writer(w):\n"
            "    start.wait(10)\n"
            "    for j in range(PUTS):\n"
            "        store.put(f'w{w}/{j}', secrets[w])\n"
            "def deleter():\n"
            "    start.wait(10)\n"
            "    for i in range(DOOMED):\n"
            "        store.delete(f'doomed/{i}')\n"
            "def exposer():\n"
            "    start.wait(10)\n"
            "    while not stop.is_set():\n"
            "        for w, secret in enumerate(secrets):\n"
            "            assert secret.expose(bytes) == bytes([w]) * 32\n"
            "def reader():\n"
            "    start.wait(10)\n"
            "    while True:\n"
            "        try:\n"
            "            names = store.list('w')\n"
            "            if names:\n"
            "                store.get(names[-1]).expose(bytes)\n"
            "        except ValueError as e:\n"
            "            assert rotating.is_set(), 'the store was consumed before the rotate'\n"
            "            assert 'consumed by rotate or upgrade' in str(e), e\n"
            "            seen.append(k.SecretStore.key_id_from_file(sys.argv[1]))\n"
            "            return\n"
            "def run(f, *args):\n"
            "    try:\n"
            "        f(*args)\n"
            "    except BaseException as e:\n"
            "        errors.append(f'{f.__name__}: {e!r}')\n"
            "changers = [threading.Thread(target=run, args=(writer, w)) for w in range(WRITERS)]\n"
            "changers.append(threading.Thread(target=run, args=(deleter,)))\n"
            "callers = [threading.Thread(target=run, args=(f,)) for f in (exposer, reader)]\n"
            "for t in changers + callers:\n"
            "    t.start()\n"
            "for t in changers:\n"
            "    t.join()\n"
            "# The reader still calls the store while the rotate runs.\n"
            "rotating.set()\n"
            "try:\n"
            "    new = store.rotate(key(32))\n"
            "finally:\n"
            "    stop.set()  # also when the rotate fails, so its own error is what the child reports\n"
            "for t in callers:\n"
            "    t.join()\n"
            "assert not errors, errors\n"
            "# The reader found the store consumed only once the rotate had written the file.\n"
            "assert seen == [new.key_id()], 'the reader found the store consumed while the rotate ran'\n"
            "written = sorted(f'w{w}/{j}' for w in range(WRITERS) for j in range(PUTS))\n"
            "assert sorted(new.list('')) == written, new.list('')\n"
            "for w in range(WRITERS):\n"
            "    for j in range(PUTS):\n"
            "        assert new.get(f'w{w}/{j}').expose(bytes) == bytes([w]) * 32\n"
            "try:\n"
            "    store.get('w0/0')\n"
            "    sys.exit('the rotate did not consume the old handle')\n"
            "except ValueError as e:\n"
            "    assert 'consumed by rotate or upgrade' in str(e), e\n")
    try:
        subprocess.run([sys.executable, "-I", "-c", code, str(tmp_path / "s.store")], check=True, timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("the child did not finish in 60 s: threads on one store waited for each other")


# --------------------------------------------------------------------------- #
# password, sign, exchange, hex, base64, utilities
# --------------------------------------------------------------------------- #

def test_password():
    pw = k.SecretString.from_string("correct horse")
    phc = password.hash(pw, password.Preset.Interactive)
    password.verify(pw, phc)
    with pytest.raises(k.AuthError):
        password.verify(k.SecretString.from_string("wrong"), phc)
    with pytest.raises(k.FormatError):
        password.verify(pw, "not-a-phc")
    one = password.derive_key(pw, bytes(16), password.Preset.Interactive)
    two = password.derive_key(pw, bytes(16), password.Preset.Interactive)
    assert plain(one) == plain(two) and len(one) == 32
    # Other Python threads run while Argon2 works: this one never stands still
    # for anything near as long as Argon2 takes.
    took = []

    def work():
        start = time.monotonic()
        password.derive_key(pw, bytes(16), password.Preset.Interactive)
        took.append(time.monotonic() - start)

    worker = threading.Thread(target=work)
    last, gap = time.monotonic(), 0.0
    worker.start()
    while worker.is_alive():
        now = time.monotonic()
        gap, last = max(gap, now - last), now
    worker.join()
    assert gap < took[0] / 4, f"Python stood still {gap:.3f} s of Argon2's {took[0]:.3f} s"


def test_derive_key_takes_no_mutable_salt():
    """`derive_key` refuses a `bytearray` or `memoryview` salt."""
    # The salt is borrowed while other threads run, so it must be immutable `bytes`.
    pw = k.SecretString.from_string("correct horse")
    for salt in (bytearray(16), memoryview(bytearray(16))):
        with pytest.raises(TypeError):
            password.derive_key(pw, salt, password.Preset.Interactive)


def test_sign_and_exchange():
    seed = k.SecretBuf.from_vec(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970"
                              "1cf9b46bd25bf5f0595bbe24655141438e7a100b")
    with pytest.warns(DeprecationWarning, match="Ed25519 used alone is on the way out"):
        assert sign.ed25519_public(seed) == public
        assert sign.ed25519_sign(seed, b"") == signature
        sign.ed25519_verify(public, b"", signature)
        with pytest.raises(k.AuthError):
            sign.ed25519_verify(public, b"x", signature)
    with pytest.warns(DeprecationWarning, match="ECDSA P-256 is on the way out"):
        key, public = sign.ecdsa_p256_keypair()
        assert sign.ecdsa_p256_public(key) == public
        sig = sign.ecdsa_p256_sign(key, b"m")
        sign.ecdsa_p256_verify(public, b"m", sig)
        with pytest.raises(k.AuthError):
            sign.ecdsa_p256_verify(public, b"n", sig)
    a, pa = exchange.x25519_keypair()
    b, pb = exchange.x25519_keypair()
    assert exchange.x25519_public(a) == pa
    assert plain(exchange.x25519_shared(a, pb)) == plain(exchange.x25519_shared(b, pa))


def test_hpke_seal_open():
    secret, public = exchange.x25519_keypair()
    envelope = hpke.hpke_seal(public, b"test/hpke", b"aad", k.SecretBuf.from_vec(b"secret message"))
    assert envelope[:5] == b"FAFH\x01"
    assert envelope[5:7] == hpke.HPKE_KEM_X25519_ID.to_bytes(2, "big")
    assert plain(hpke.hpke_open(secret, b"test/hpke", b"aad", envelope)) == b"secret message"
    with pytest.raises(k.AuthError):
        hpke.hpke_open(secret, b"test/hpke", b"other", envelope)
    with pytest.raises(k.AuthError):
        hpke.hpke_open(secret, b"test/hpke", b"aad", envelope[:10])


def test_hpke_xwing_roundtrip():
    secret, public = hpke.hpke_kem_keypair()
    assert len(public) == hpke.HPKE_XWING_PUBLIC_LEN
    envelope = hpke.hpke_seal(public, b"test/hpke", b"aad", k.SecretBuf.from_vec(b"pq message"))
    assert envelope[5:7] == hpke.HPKE_KEM_XWING_ID.to_bytes(2, "big")
    assert plain(hpke.hpke_open(secret, b"test/hpke", b"aad", envelope)) == b"pq message"


def test_hpke_kem_keypair_with():
    secret, public = hpke.hpke_kem_keypair_with(hpke.Kem.X25519)
    assert (len(secret), len(public)) == (32, 32)
    envelope = hpke.hpke_seal(public, b"test/hpke", b"", k.SecretBuf.from_vec(b"m"))
    assert plain(hpke.hpke_open(secret, b"test/hpke", b"", envelope)) == b"m"


def test_hpke_kem_public():
    for kem in (hpke.Kem.XWing, hpke.Kem.X25519):
        secret, public = hpke.hpke_kem_keypair_with(kem)
        assert hpke.hpke_kem_public(kem, secret) == public
        with pytest.raises(k.FormatError):
            hpke.hpke_kem_public(kem, k.SecretBuf.from_vec(b"\x07" * 31))


def test_hpke_seal_with():
    _, public = hpke.hpke_kem_keypair()
    m = k.SecretBuf.from_vec(b"m")
    envelope = hpke.hpke_seal_with(hpke.Kem.XWing, hpke.Aead.Aes256Gcm, public, b"test/hpke", b"", m)
    assert envelope[5:7] == hpke.HPKE_KEM_XWING_ID.to_bytes(2, "big")
    with pytest.raises(k.FormatError):
        hpke.hpke_seal_with(hpke.Kem.X25519, hpke.Aead.Aes256Gcm, public, b"test/hpke", b"", m)


def test_hpke_open_with():
    secret, public = exchange.x25519_keypair()
    envelope = hpke.hpke_seal(public, b"test/hpke", b"", k.SecretBuf.from_vec(b"m"))
    assert plain(hpke.hpke_open_with(hpke.Kem.X25519, hpke.Aead.Aes256Gcm, secret, b"test/hpke", b"", envelope)) == b"m"
    with pytest.raises(k.FormatError):
        hpke.hpke_open_with(hpke.Kem.XWing, hpke.Aead.Aes256Gcm, secret, b"test/hpke", b"", envelope)


def test_hpke_upgrade():
    old_secret, old_public = exchange.x25519_keypair()
    new_secret, new_public = hpke.hpke_kem_keypair()
    old = hpke.hpke_seal(old_public, b"test/hpke", b"aad", k.SecretBuf.from_vec(b"m"))
    new = hpke.hpke_upgrade(old_secret, new_public, b"test/hpke", b"aad", old)
    assert new[5:7] == hpke.HPKE_KEM_XWING_ID.to_bytes(2, "big")
    assert plain(hpke.hpke_open(new_secret, b"test/hpke", b"aad", new)) == b"m"


def test_ed25519_verify_and_verify_relaxed():
    """Both Ed25519 verifiers take a normal signature (0.8.2)."""
    assert callable(sign.ed25519_verify_relaxed)
    with pytest.warns(DeprecationWarning, match="Ed25519 used alone is on the way out"):
        seed, public = sign.ed25519_keypair()
        sig = sign.ed25519_sign(seed, b"message")
        sign.ed25519_verify(public, b"message", sig)
        sign.ed25519_verify_relaxed(public, b"message", sig)
        with pytest.raises(k.AuthError):
            sign.ed25519_verify_relaxed(public, b"other message", sig)
        # The identity point as key, R = identity, S = 0: a forgery for every message.
        weak = bytes([1]) + bytes(31)
        forged = bytes([1]) + bytes(63)
        for message in (b"msg1", b"msg2"):
            with pytest.raises(k.AuthError):
                sign.ed25519_verify(weak, message, forged)
            sign.ed25519_verify_relaxed(weak, message, forged)


def test_mldsa65_ed25519_sign_and_verify():
    """The hybrid signature (0.10.0): a key pair signs and verifies under a
    context; another context is `AuthError`, a context over 255 bytes
    `FormatError`."""
    private, public = sign.mldsa65_ed25519_keypair()
    assert sign.mldsa65_ed25519_public(private) == public
    sig = sign.mldsa65_ed25519_sign(private, b"example/v1", b"message")
    sign.mldsa65_ed25519_verify(public, b"example/v1", b"message", sig)
    with pytest.raises(k.AuthError):
        sign.mldsa65_ed25519_verify(public, b"example/v2", b"message", sig)
    with pytest.raises(k.FormatError):
        sign.mldsa65_ed25519_sign(private, bytes(256), b"message")


def test_mldsa65_sign_and_verify():
    """ML-DSA-65 alone (0.10.0): the sizes are Rust's, a key pair signs and
    verifies without a warning, another message is `AuthError`, and a private
    key of the wrong length is `FormatError`."""
    assert (sign.MLDSA65_PKCS8_LEN, sign.MLDSA65_PUBLIC_LEN, sign.MLDSA65_SIG_LEN) == (54, 1952, 3309)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        pkcs8, public = sign.mldsa65_keypair()
        assert sign.mldsa65_public(pkcs8) == public
        sig = sign.mldsa65_sign(pkcs8, b"message")
        sign.mldsa65_verify(public, b"message", sig)
    with pytest.raises(k.AuthError):
        sign.mldsa65_verify(public, b"other message", sig)
    with pytest.raises(k.FormatError):
        sign.mldsa65_sign(k.SecretBuf.from_vec(bytes(53)), b"message")


def test_ed25519_and_ecdsa_warn_and_the_hybrid_does_not():
    """Ed25519 and ECDSA P-256 used alone are deprecated (0.10.0): a call gives
    a `DeprecationWarning` with the note; no function of the hybrid gives one."""
    with pytest.warns(DeprecationWarning, match="Ed25519 used alone is on the way out"):
        sign.ed25519_keypair()
    with pytest.warns(DeprecationWarning, match="ECDSA P-256 is on the way out"):
        sign.ecdsa_p256_keypair()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        private, public = sign.mldsa65_ed25519_keypair()
        assert sign.mldsa65_ed25519_public(private) == public
        sig = sign.mldsa65_ed25519_sign(private, b"example/v1", b"message")
        sign.mldsa65_ed25519_verify(public, b"example/v1", b"message", sig)


def test_each_deprecated_function_warns_on_its_own():
    """Each of the nine deprecated functions gives its `DeprecationWarning`
    itself (0.10.0): one call in each `pytest.warns` block."""
    ed25519 = "Ed25519 used alone is on the way out"
    p256 = "ECDSA P-256 is on the way out"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        seed, public = sign.ed25519_keypair()
        sig = sign.ed25519_sign(seed, b"m")
        pkcs8, p256_public = sign.ecdsa_p256_keypair()
        p256_sig = sign.ecdsa_p256_sign(pkcs8, b"m")
    for match, call, args in [
        (ed25519, sign.ed25519_keypair, ()),
        (ed25519, sign.ed25519_public, (seed,)),
        (ed25519, sign.ed25519_sign, (seed, b"m")),
        (ed25519, sign.ed25519_verify, (public, b"m", sig)),
        (ed25519, sign.ed25519_verify_relaxed, (public, b"m", sig)),
        (p256, sign.ecdsa_p256_keypair, ()),
        (p256, sign.ecdsa_p256_public, (pkcs8,)),
        (p256, sign.ecdsa_p256_sign, (pkcs8, b"m")),
        (p256, sign.ecdsa_p256_verify, (p256_public, b"m", p256_sig)),
    ]:
        with pytest.warns(DeprecationWarning, match=match):
            call(*args)


def test_encodings_and_utilities():
    assert k.sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hex.encode(b"\x01\xab") == "01ab" and hex.decode("01ab") == b"\x01\xab"
    with pytest.raises(k.FormatError):
        hex.decode("01AB")
    assert base64.encode(b"foob") == "Zm9vYg==" and base64.encode_nopad(b"foob") == "Zm9vYg"
    assert base64.decode("Zm9vYg==") == b"foob" and base64.decode_nopad("Zm9vYg") == b"foob"
    with pytest.raises(k.FormatError):
        base64.decode("Zm9vYg")
    assert k.ct_eq(b"a", b"a") and not k.ct_eq(b"a", b"b") and not k.ct_eq(b"a", b"ab")


def test_the_limits_are_rusts(tmp_path):
    """The limits (0.9.0): the constants are Rust's, the encoders raise where
    Rust gives `Err`, and an input over its limit, or a store name that breaks
    the rules at lookup, raises `FormatError`."""
    assert k.MAX_DATA_BYTES == 64 * 1024 * 1024
    assert (password.MAX_PASSWORD_BYTES, password.MAX_PHC_BYTES) == (1024, 512)
    assert (sign.MAX_ECDSA_P256_PUBLIC_BYTES, sign.MAX_ECDSA_P256_SIG_BYTES,
            sign.MAX_ECDSA_P256_PKCS8_BYTES) == (65, 72, 512)
    assert (sign.MLDSA65_ED25519_PRIVATE_LEN, sign.MLDSA65_ED25519_PUBLIC_LEN, sign.MLDSA65_ED25519_SIG_LEN,
            sign.MLDSA65_ED25519_MAX_CONTEXT_BYTES) == (64, 1984, 3373, 255)
    over = bytes(k.MAX_DATA_BYTES + 1)
    for encode in (hex.encode, base64.encode, base64.encode_nopad):
        with pytest.raises(k.FormatError):
            encode(over)
    del over
    with pytest.raises(k.FormatError):
        password.hash(k.SecretString.from_string("p" * (password.MAX_PASSWORD_BYTES + 1)), password.Preset.Interactive)
    with pytest.raises(k.FormatError):
        password.verify(k.SecretString.from_string("p"), "x" * (password.MAX_PHC_BYTES + 1))
    with pytest.warns(DeprecationWarning, match="ECDSA P-256 is on the way out"):
        key, public = sign.ecdsa_p256_keypair()
        with pytest.raises(k.FormatError):
            sign.ecdsa_p256_verify(public + b"\0", b"m", sign.ecdsa_p256_sign(key, b"m"))
    s = k.SecretStore.open(str(tmp_path / "s.store"), master())
    for call in (s.get, s.delete):
        with pytest.raises(k.FormatError):
            call("line\nbreak")
    assert not s.contains("line\nbreak") and s.list("\n") == []

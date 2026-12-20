// SPDX-License-Identifier: MIT OR Apache-2.0
//! Integration tests against the public API surface of `krypto`.

use krypto::{SecretBuf, SecretString};

#[test]
fn expose_gives_the_right_bytes() {
    let s = SecretBuf::from_vec(b"hunter2".to_vec()).unwrap();
    assert_eq!(s.len(), 7);
    assert!(!s.is_empty());
    s.expose(|b| assert_eq!(b, b"hunter2"));
}

#[test]
fn debug_and_display_are_redacted() {
    let s = SecretBuf::from_vec(b"topsecret".to_vec()).unwrap();
    let dbg = format!("{s:?}");
    let disp = format!("{s}");
    assert_eq!(dbg, "SecretBuf([REDACTED], len=9)");
    assert_eq!(disp, "SecretBuf([REDACTED], len=9)");
    assert!(!dbg.contains("topsecret"));
    assert!(!disp.contains("topsecret"));
}

#[test]
fn random_has_the_right_length_and_varies() {
    let a = SecretBuf::random(32).unwrap();
    let b = SecretBuf::random(32).unwrap();
    assert_eq!(a.len(), 32);
    assert_eq!(b.len(), 32);
    let equal = a.expose(|ab| b.expose(|bb| ab == bb));
    assert!(!equal, "two random buffers should (almost surely) differ");
}

#[test]
fn empty_buffer() {
    let s = SecretBuf::from_vec(Vec::new()).unwrap();
    assert_eq!(s.len(), 0);
    assert!(s.is_empty());
    assert_eq!(format!("{s:?}"), "SecretBuf([REDACTED], len=0)");
}

/// The content is bounded (0.9.0): one byte over `MAX_DATA_BYTES` is `Format`,
/// refused before any memory is locked, so the test needs no locked memory.
/// Not run under Miri: two 64 MiB buffers, wiped byte by byte in an
/// interpreter, cost gigabytes and show it nothing a small buffer does not.
#[cfg(not(miri))]
#[test]
fn content_over_max_data_bytes_gives_format() {
    assert!(matches!(
        SecretBuf::from_vec(vec![0u8; krypto::MAX_DATA_BYTES + 1]),
        Err(krypto::Error::Format(_))
    ));
    assert!(matches!(
        SecretString::from_string("s".repeat(krypto::MAX_DATA_BYTES + 1)),
        Err(krypto::Error::Format(_))
    ));
}

/// (0.10.0) What `fill` writes is the secret, and what it does not write is zero.
#[test]
fn fill_with_keeps_what_fill_writes_and_zeros_the_rest() {
    let s = SecretBuf::fill_with(6, |out| {
        out[..4].copy_from_slice(b"abcd");
        Ok(())
    })
    .unwrap();
    s.expose(|b| assert_eq!(b, b"abcd\0\0"));
}

/// (0.10.0) Two secrets joined in place, the use `fill_with` is made for.
#[test]
fn two_secrets_joined_in_place_give_their_concatenation() {
    let user = SecretBuf::from_vec(b"user:".to_vec()).unwrap();
    let password = SecretBuf::from_vec(b"hunter2".to_vec()).unwrap();
    let joined = SecretBuf::fill_with(user.len() + password.len(), |out| {
        user.expose(|u| {
            password.expose(|p| {
                out[..u.len()].copy_from_slice(u);
                out[u.len()..].copy_from_slice(p);
            })
        });
        Ok(())
    })
    .unwrap();
    joined.expose(|j| assert_eq!(j, b"user:hunter2"));
}

/// (0.10.0) An error from `fill` is the answer, as it is, and no secret is made.
#[test]
fn an_error_from_fill_comes_back_as_it_is() {
    let made = SecretBuf::fill_with(8, |out| {
        out.copy_from_slice(b"partial!");
        Err(krypto::Error::Format("the caller's own error".into()))
    });
    assert!(matches!(made, Err(krypto::Error::Format(m)) if m == "the caller's own error"));
}

/// (0.10.0) A size over the limit is `Format`, refused before `fill` runs; a
/// size at the limit is made. `fill_with`'s limit is `MAX_DATA_BYTES`.
#[test]
fn fill_with_over_its_limit_gives_format_and_does_not_call_fill() {
    let must_not_run = |_: &mut [u8]| -> Result<(), krypto::Error> { panic!("fill ran") };
    assert!(matches!(
        SecretBuf::fill_with(krypto::MAX_DATA_BYTES + 1, must_not_run),
        Err(krypto::Error::Format(_))
    ));
    assert!(matches!(
        SecretBuf::fill_with_limit(5, 4, must_not_run),
        Err(krypto::Error::Format(_))
    ));
    let at_limit = SecretBuf::fill_with_limit(4, 4, |_| Ok(())).unwrap();
    assert_eq!(at_limit.len(), 4);
}

/// (0.10.0) Zero bytes give an empty secret, and `fill` is still called once.
#[test]
fn fill_with_zero_bytes_calls_fill_once() {
    let mut calls = 0;
    let s = SecretBuf::fill_with(0, |out| {
        calls += 1;
        assert!(out.is_empty());
        Ok(())
    })
    .unwrap();
    assert_eq!(calls, 1);
    assert!(s.is_empty());
}

#[test]
fn secretstring_roundtrip_and_redacted() {
    // Non-ASCII on purpose: len() counts bytes, not characters.
    let secret = "password-æøå";
    let s = SecretString::from_string(secret.to_string()).unwrap();
    assert_eq!(s.len(), secret.len()); // bytes, not characters
    s.expose_str(|t| assert_eq!(t, secret));
    let dbg = format!("{s:?}");
    assert!(dbg.starts_with("SecretString([REDACTED], len="));
    assert!(!dbg.contains("password"));
}

// (0.8.0) The secret types stay Send and Sync: checked when the tests compile.
const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<SecretBuf>();
    send_sync::<SecretString>();
    #[cfg(feature = "crypto")]
    send_sync::<krypto::MasterKey>();
    #[cfg(feature = "crypto")]
    send_sync::<krypto::DerivedKey>();
    #[cfg(feature = "crypto")]
    send_sync::<krypto::SecretStore<'static>>();
};

/// One mapping in `/proc/self/smaps`.
#[cfg(all(target_os = "linux", not(miri)))]
#[derive(Debug)]
struct Mapping {
    start: usize,
    end: usize,
    perms: String,
    flags: Vec<String>,
}

#[cfg(all(target_os = "linux", not(miri)))]
fn mappings() -> Vec<Mapping> {
    let text = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut all: Vec<Mapping> = Vec::new();
    for line in text.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if let Some(m) = all.last_mut() {
                m.flags = flags.split_whitespace().map(String::from).collect();
            }
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Some((s, e)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
        else {
            continue;
        };
        all.push(Mapping {
            start,
            end,
            perms: perms.to_string(),
            flags: Vec::new(),
        });
    }
    all
}

#[cfg(all(target_os = "linux", not(miri)))]
fn containing(maps: &[Mapping], addr: usize) -> Option<&Mapping> {
    maps.iter().find(|m| m.start <= addr && addr < m.end)
}

/// Does `mlock` take effect in this process at all? Under AddressSanitizer it
/// is a no-op that reports success, so no memory is locked there, a secret's
/// included. Lock one page of our own and ask the kernel.
#[cfg(all(target_os = "linux", not(miri)))]
fn mlock_takes_effect() -> bool {
    const PAGE: usize = 4096;
    // SAFETY: an anonymous private mapping of one page, locked, read back and
    // unmapped here; nothing else touches it.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        let locked = libc::mlock(p, PAGE) == 0
            && containing(&mappings(), p as usize)
                .is_some_and(|m| m.flags.iter().any(|f| f == "lo"));
        libc::munmap(p, PAGE);
        locked
    }
}

/// (0.8.0) The pages of a secret, as the kernel sees them: locked (`lo`) and
/// kept out of core dumps (`dd`), an inaccessible guard page on each side,
/// apart from any other secret, and gone once the secret is dropped. The size
/// is unusual on purpose, so no other test's mapping is taken for this one.
/// Locked is required only where `mlock` takes effect at all; under
/// AddressSanitizer it does not, and the rest is still checked.
#[cfg(all(target_os = "linux", not(miri)))]
#[test]
fn a_secret_has_locked_guarded_pages_of_its_own() {
    const LEN: usize = 5 * 4096 + 123;
    let a = SecretBuf::from_vec(vec![7u8; LEN]).unwrap();
    let b = SecretBuf::from_vec(vec![9u8; LEN]).unwrap();
    let addr = |s: &SecretBuf| s.expose(|bytes| bytes.as_ptr() as usize);
    let (at_a, at_b) = (addr(&a), addr(&b));
    let can_lock = mlock_takes_effect();
    let protected = |m: &Mapping| {
        (!can_lock || m.flags.iter().any(|f| f == "lo")) && m.flags.iter().any(|f| f == "dd")
    };

    let maps = mappings();
    let pages_a = containing(&maps, at_a).expect("the secret is mapped");
    assert!(
        protected(pages_a),
        "not locked and out of core dumps: {pages_a:?}"
    );
    let guard = |at| containing(&maps, at).map(|m| m.perms.as_str());
    assert_eq!(
        guard(pages_a.start - 1),
        Some("---p"),
        "no guard page before"
    );
    assert_eq!(guard(pages_a.end), Some("---p"), "no guard page after");
    let pages_b = containing(&maps, at_b).unwrap();
    assert!(
        pages_b.end <= pages_a.start || pages_a.end <= pages_b.start,
        "two secrets share pages"
    );
    let (start_b, end_b) = (pages_b.start, pages_b.end);

    drop(b);
    let maps = mappings();
    assert!(
        protected(containing(&maps, at_a).unwrap()),
        "dropping one secret unprotected another"
    );
    assert!(
        maps.iter().all(|m| (m.start, m.end) != (start_b, end_b)),
        "a dropped secret's pages are still mapped"
    );
    drop(a);
}

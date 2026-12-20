// SPDX-License-Identifier: MIT OR Apache-2.0
//! `krypto-cli`, the tool for testing (0.8.0): seal and open as the crate does,
//! with exit codes that tell the kinds of failure apart; inspect recognizes what
//! it is given; and a wrong call is exit 2.

#![cfg(feature = "crypto")]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use krypto::{hex, MasterKey, SecretBuf};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_krypto-cli"))
}

/// A master key file holding 32 bytes of `byte`.
fn key_file(tag: &str, byte: u8) -> PathBuf {
    let p = std::env::temp_dir().join(format!("krypto-cli-{}-{tag}.key", std::process::id()));
    std::fs::write(&p, [byte; 32]).unwrap();
    p
}

/// The same key as `key_file(_, byte)`, in the crate.
fn master(byte: u8) -> MasterKey {
    MasterKey::from_bytes(SecretBuf::from_vec(vec![byte; 32]).unwrap()).unwrap()
}

struct Out {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

/// Run with `args`, write `stdin` and close it. A command that fails before
/// reading stdin may be gone already; that is a broken pipe here, not a failure.
fn run(args: &[&str], stdin: &[u8]) -> Out {
    let mut child = cli()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    match pipe.write_all(stdin) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("writing to krypto-cli's stdin: {e}"),
    }
    drop(pipe);
    let out = child.wait_with_output().unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn text(out: &Out) -> String {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .trim_end()
        .to_string()
}

/// The flags `seal`, `open` and `mac` need, for the key file `k`.
fn flags(k: &str) -> [&str; 6] {
    ["--key-file", k, "--context", "c", "--salt", "s"]
}

/// What `seal` makes, the crate and `open` open; a changed blob is exit 3, and
/// a blob from another key generation is exit 4. The plaintext is bigger than
/// the chunks `seal` reads in, so its buffer grows.
#[test]
fn seal_and_open_with_their_exit_codes() {
    let (key, other) = (key_file("key", 3), key_file("other", 4));
    let (k, o) = (key.to_str().unwrap(), other.to_str().unwrap());
    let open = |k, blob: &[u8]| run(&[&["open"][..], &flags(k)].concat(), blob);
    let derived = master(3).derive(b"c", b"s").unwrap();
    let plaintext: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    for alg in ["aegis256", "xchacha20", "aes256gcm"] {
        let sealed = run(
            &[&["seal", "--alg", alg][..], &flags(k)].concat(),
            &plaintext,
        );
        assert_eq!(sealed.code, 0, "seal {alg}: {}", sealed.stderr);
        krypto::open(&derived, &sealed.stdout)
            .unwrap()
            .expose(|b| assert!(b == plaintext, "the crate opens {alg}"));
        let opened = open(k, &sealed.stdout);
        assert_eq!(opened.code, 0, "open {alg}: {}", opened.stderr);
        assert!(opened.stdout == plaintext, "open {alg}");

        let mut changed = sealed.stdout.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(open(k, &changed).code, 3, "changed: {alg}");
        assert_eq!(open(o, &sealed.stdout).code, 4, "other key: {alg}");
    }
}

/// A blob that starts with `FAFN` but is cut short of its 54-byte header is a
/// changed blob: `open` gives exit 3 (0.9.0).
#[test]
fn open_of_a_blob_cut_short_in_its_header_is_exit_3() {
    let key = key_file("cut-open", 3);
    let k = key.to_str().unwrap();
    let m = master(3);
    let secret = SecretBuf::from_vec(b"x".to_vec()).unwrap();
    let blob = krypto::seal(
        &m.derive(b"c", b"s").unwrap(),
        &m.key_id().unwrap(),
        &secret,
        krypto::Alg::Aegis256,
    )
    .unwrap();
    for keep in [10, 53] {
        let out = run(&[&["open"][..], &flags(k)].concat(), &blob[..keep]);
        assert_eq!(out.code, 3, "{keep} bytes: {}", out.stderr);
    }
}

/// `open` and `inspect` take the largest blob `seal` makes (0.10.0): the blob
/// of a plaintext of `MAX_DATA_BYTES`, 86 bytes more than `seal` takes on
/// stdin, is opened by the tool and reported by `inspect`. Its header followed
/// by zeros to one byte more is too large: `inspect` reports it as such, not as
/// changed, and ends with the library's `Format` error, exit 1.
#[test]
fn open_and_inspect_take_the_largest_blob_seal_makes() {
    let key = key_file("largest", 3);
    let k = key.to_str().unwrap();
    let blob_len = krypto::MAX_DATA_BYTES + 86;
    let plaintext: Vec<u8> = (0..krypto::MAX_DATA_BYTES)
        .map(|i| (i % 251) as u8)
        .collect();
    let sealed = run(&[&["seal"][..], &flags(k)].concat(), &plaintext);
    assert_eq!(sealed.code, 0, "seal: {}", sealed.stderr);
    assert_eq!(sealed.stdout.len(), blob_len);
    let opened = run(&[&["open"][..], &flags(k)].concat(), &sealed.stdout);
    assert_eq!(opened.code, 0, "open: {}", opened.stderr);
    assert!(opened.stdout == plaintext, "open gives another plaintext");
    drop((plaintext, opened));
    let inspected = run(&["inspect"], &sealed.stdout);
    let report = text(&inspected);
    assert_eq!(inspected.code, 0, "inspect: {}", inspected.stderr);
    assert!(
        report.starts_with("krypto blob") && report.contains(&format!("bytes       {blob_len}")),
        "{report}"
    );

    let mut too_large = sealed.stdout;
    too_large[54..].fill(0);
    too_large.push(0);
    let inspected = run(&["inspect"], &too_large);
    let report = text(&inspected);
    assert_eq!(inspected.code, 1, "inspect: {report}");
    assert!(
        report.starts_with("krypto blob")
            && report.contains(&format!("bytes       {}, too large", blob_len + 1))
            && !report.contains("changed"),
        "{report}"
    );
    assert!(
        inspected.stderr.contains("format error"),
        "{}",
        inspected.stderr
    );
}

/// `inspect` tells what krypto made without a key, and never shows a hash
/// value; random bytes are only a length.
#[test]
fn inspect_tells_what_krypto_made() {
    let report = |input: &[u8]| {
        let out = run(&["inspect"], input);
        (out.code, text(&out))
    };
    let m = master(3);
    let key = m.derive(b"c", b"s").unwrap();
    let id = hex::encode(&m.key_id().unwrap()).unwrap();
    let secret = SecretBuf::from_vec(b"x".to_vec()).unwrap();
    let blob = krypto::seal(&key, &m.key_id().unwrap(), &secret, krypto::Alg::Aes256Gcm).unwrap();

    // A blob, as it is, in hex and in base64; a changed header is exit 3.
    for input in [
        blob.clone(),
        hex::encode(&blob).unwrap().into_bytes(),
        krypto::base64::encode(&blob).unwrap().into_bytes(),
    ] {
        let (code, r) = report(&input);
        assert_eq!(code, 0, "{r}");
        assert!(
            r.starts_with("krypto blob") && r.contains("AES-256-GCM") && r.contains(&id),
            "{r}"
        );
    }
    let mut changed = blob.clone();
    changed[5] = 9;
    assert_eq!(
        report(&changed).0,
        3,
        "a changed header is exit 3, as for open"
    );

    // A store file.
    let dir = std::env::temp_dir().join(format!("krypto-cli-inspect-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.store");
    {
        let mut store = krypto::SecretStore::open(&path, &m).unwrap();
        store.put("db/password", &secret).unwrap();
    }
    let file = std::fs::read(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let (_, r) = report(&file);
    assert!(
        r.starts_with("krypto store file") && r.contains("db/password"),
        "{r}"
    );

    // A password hash and its preset; the hash value is not shown.
    let phc = krypto::password::hash(
        &krypto::SecretString::from_string("hunter2".into()).unwrap(),
        krypto::password::Preset::Interactive,
    )
    .unwrap();
    let (_, r) = report(phc.as_bytes());
    assert!(r.contains("Argon2id") && r.contains("interactive"), "{r}");
    assert!(
        !r.contains(phc.rsplit('$').next().unwrap()),
        "the hash value is shown: {r}"
    );

    // Bytes that only look like the start of an OpenPGP packet are not one.
    for start in [&b"\x87"[..], b"\x8f", b"\xa3", b"\xa7", b"\xd2\xe0"] {
        let mut input = start.to_vec();
        input.resize(32, 1);
        let (_, r) = report(&input);
        assert!(r.starts_with("32 bytes"), "{r}");
    }
    let (code, r) = report(b"hello world");
    assert_eq!((code, r.starts_with("not recognized")), (0, true), "{r}");
}

/// `inspect` reports a blob that starts with `FAFN` but is cut short of its
/// 54-byte header as cut short, with exit 3, as for `open` (0.9.0).
#[test]
fn inspect_of_a_blob_cut_short_in_its_header_is_exit_3() {
    let m = master(3);
    let secret = SecretBuf::from_vec(b"x".to_vec()).unwrap();
    let blob = krypto::seal(
        &m.derive(b"c", b"s").unwrap(),
        &m.key_id().unwrap(),
        &secret,
        krypto::Alg::Aegis256,
    )
    .unwrap();
    for keep in [10, 53] {
        let out = run(&["inspect"], &blob[..keep]);
        let r = text(&out);
        assert_eq!(out.code, 3, "{keep} bytes: {r}");
        assert!(
            r.starts_with("krypto blob") && r.contains("header      cut short"),
            "{keep} bytes: {r}"
        );
    }
}

/// An HPKE envelope of a five-byte plaintext, sealed by the library to a new
/// key pair of `kem`.
fn hpke_envelope(kem: krypto::hpke::Kem) -> Vec<u8> {
    let (_, public) = krypto::hpke::hpke_kem_keypair_with(kem).unwrap();
    let plaintext = SecretBuf::from_vec(b"hello".to_vec()).unwrap();
    krypto::hpke::hpke_seal(&public, b"krypto-cli/test", b"", &plaintext).unwrap()
}

/// `inspect` tells a krypto HPKE envelope by its header (0.10.0): the version,
/// the KEM, KDF and AEAD by name and id, and the lengths of `enc`, the
/// ciphertext and the tag, for an envelope of each KEM; nothing else is shown.
#[test]
fn inspect_tells_an_hpke_envelope_of_each_kem() {
    let tail = "  kdf         HKDF-SHA256, id 0x0001\n  \
                aead        AES-256-GCM, id 0x0002";
    let lengths = "  ciphertext  5 bytes\n  tag         16 bytes";
    for (kem, kem_line, enc) in [
        (
            krypto::hpke::Kem::XWing,
            "X-Wing (MLKEM768-X25519), id 0x647a",
            1120,
        ),
        (
            krypto::hpke::Kem::X25519,
            "DHKEM(X25519, HKDF-SHA256), id 0x0020",
            32,
        ),
    ] {
        let out = run(&["inspect"], &hpke_envelope(kem));
        let want = format!(
            "krypto HPKE envelope (krypto::hpke::hpke_seal)\n  format      1\n  \
             kem         {kem_line}\n{tail}\n  enc         {enc} bytes\n{lengths}"
        );
        assert_eq!((out.code, text(&out)), (0, want), "{}", out.stderr);
    }
}

/// `inspect` reports an HPKE envelope cut short in its header, in `enc` or in
/// its tag, or whose header names a version or an id this krypto does not
/// know, as such (0.10.0); an unknown id is shown as its number. The exit code
/// follows `hpke_open`, which answers `Auth` for each of them: 3, with the
/// message `inspect` gives for a blob.
#[test]
fn inspect_of_a_cut_or_unknown_hpke_envelope_follows_hpke_open() {
    // 11 bytes of header, 32 of `enc`, 5 of ciphertext and 16 of tag.
    let envelope = hpke_envelope(krypto::hpke::Kem::X25519);
    let with = |at: usize, value: u8| {
        let mut changed = envelope.clone();
        changed[at] = value;
        changed
    };
    // A blob cut short of its header: exit 3, and the message for a blob.
    let blob = run(&["inspect"], b"FAFN");
    assert_eq!(blob.code, 3, "{}", blob.stderr);
    for (input, holds) in [
        (
            envelope[..7].to_vec(),
            "header      cut short: 7 of 11 bytes",
        ),
        (
            envelope[..20].to_vec(),
            "enc         cut short: 9 of 32 bytes",
        ),
        (
            envelope[..53].to_vec(),
            "tag         cut short: 10 of 16 bytes",
        ),
        (with(4, 2), "header      unknown envelope version 2"),
        (
            with(6, 0x21),
            "kem         id 0x0021, unknown to this krypto",
        ),
    ] {
        let out = run(&["inspect"], &input);
        let r = text(&out);
        assert_eq!(out.code, 3, "{holds}: {r}");
        assert!(
            r.starts_with("krypto HPKE envelope") && r.lines().any(|l| l.trim_start() == holds),
            "no {holds}: {r}"
        );
        assert_eq!(out.stderr, blob.stderr, "{holds}");
    }
}

/// `inspect` reports an HPKE envelope longer than the KEM its header names
/// allows as too large, and flags it changed (0.10.0): `hpke_open` answers
/// `Auth` for it, so the exit code is 3. The input is the header of an X25519
/// envelope followed by zeros, one byte over the X25519 limit.
#[test]
fn inspect_of_an_hpke_envelope_over_the_limit_for_its_kem_follows_hpke_open() {
    let limit = krypto::MAX_DATA_BYTES + 11 + 32 + 16;
    let mut input = hpke_envelope(krypto::hpke::Kem::X25519);
    input.truncate(11);
    input.resize(limit + 1, 0);
    let out = run(&["inspect"], &input);
    let r = text(&out);
    assert_eq!(out.code, 3, "{r}");
    let holds = format!(
        "bytes       {}, too large: an envelope for this KEM is at most {limit}",
        limit + 1
    );
    assert!(
        r.starts_with("krypto HPKE envelope") && r.lines().any(|l| l.trim_start() == holds),
        "no {holds}: {r}"
    );
    assert!(
        out.stderr.contains("authentication failure"),
        "{}",
        out.stderr
    );
}

/// `inspect` names the hybrid signature's public key (1984 bytes) and
/// signature (3373 bytes), and an X-Wing public key (1216 bytes), by their
/// length only (0.10.0).
#[test]
fn inspect_names_the_hybrid_signature_by_its_length() {
    for (len, what) in [
        (
            1984,
            "an ML-DSA-65 with Ed25519 public key (krypto's hybrid signature)",
        ),
        (
            3373,
            "an ML-DSA-65 with Ed25519 signature (krypto's hybrid signature)",
        ),
        (1216, "an X-Wing public key (krypto's HPKE)"),
    ] {
        let out = run(&["inspect"], &vec![0xff; len]);
        let want = format!("{len} bytes\n  could be    {what}\n  note        by its length only");
        assert_eq!((out.code, text(&out)), (0, want), "{}", out.stderr);
    }
}

/// `inspect` names an ML-DSA-65 public key (1952 bytes) and signature (3309
/// bytes) by their length, and the PKCS#8 private key and a
/// SubjectPublicKeyInfo by the OID of ML-DSA-65, without showing the key.
#[test]
fn inspect_names_the_four_forms_of_ml_dsa_65() {
    let (private, public) = krypto::sign::mldsa65_keypair().unwrap();
    let pkcs8 = private.expose(|b| b.to_vec());
    // SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING { 0, public } }.
    let mut spki = hex::decode("308207b2300b0609608648016503040312038207a100").unwrap();
    spki.extend_from_slice(&public);
    let by_length =
        |len, what| format!("{len} bytes\n  could be    {what}\n  note        by its length only");
    for (input, want) in [
        // Fixed bytes for the lengths, so random bytes cannot pass for another format.
        (vec![0xff; 1952], by_length(1952, "an ML-DSA-65 public key")),
        (vec![0xff; 3309], by_length(3309, "an ML-DSA-65 signature")),
        (
            pkcs8.clone(),
            "private key (PKCS#8)\n  algorithm   ML-DSA-65\n  key         not shown".to_string(),
        ),
        (
            spki,
            "public key (SubjectPublicKeyInfo)\n  algorithm   ML-DSA-65".to_string(),
        ),
    ] {
        let out = run(&["inspect"], &input);
        assert_eq!((out.code, text(&out)), (0, want), "{}", out.stderr);
    }
    let seed = hex::encode(&pkcs8[22..]).unwrap();
    assert!(!text(&run(&["inspect"], &pkcs8)).contains(&seed));
}

/// One entry of a store file, in the encoding v1 and v2 share: the name and a
/// FAFN blob sealed as the store seals it (the entry context is frozen at v1).
fn store_entry(
    m: &MasterKey,
    salt: &[u8; 16],
    key_id: &[u8; 16],
    name: &str,
    value: &[u8],
) -> Vec<u8> {
    let mut info = b"krypto/store/v1|".to_vec();
    info.extend_from_slice(name.as_bytes());
    let dek = m.derive(&info, salt).unwrap();
    let secret = SecretBuf::from_vec(value.to_vec()).unwrap();
    let blob = krypto::seal(&dek, key_id, &secret, krypto::Alg::Aegis256).unwrap();
    let mut entry = (name.len() as u16).to_le_bytes().to_vec();
    entry.extend_from_slice(name.as_bytes());
    entry.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    entry.extend_from_slice(&blob);
    entry
}

/// A store file built byte for byte as spec/SPEC-secretstore.md writes it:
/// version 1 (37-byte header) or 2 (109-byte header with key check, `counter`
/// and container MAC), holding one entry per name.
fn store_file(m: &MasterKey, ver: u8, counter: u64, names: &[&str]) -> Vec<u8> {
    let salt = [7u8; 16];
    let key_id = m.key_id().unwrap();
    let mut entries = Vec::new();
    for (i, name) in names.iter().enumerate() {
        entries.extend_from_slice(&store_entry(m, &salt, &key_id, name, &[i as u8]));
    }
    let mut head = b"FST1".to_vec();
    head.push(ver);
    head.extend_from_slice(&salt);
    head.extend_from_slice(&key_id);
    if ver == 2 {
        let k_check = m.derive(b"krypto/store/v2|key-check", &salt).unwrap();
        let k_mac = m.derive(b"krypto/store/v2|container-mac", &salt).unwrap();
        let mut key_check_in = b"FST1".to_vec();
        key_check_in.push(ver);
        key_check_in.extend_from_slice(&salt);
        head.extend_from_slice(&krypto::hmac_sha256(&k_check, &key_check_in).unwrap());
        head.extend_from_slice(&counter.to_le_bytes());
        let mut mac_in = head.clone();
        mac_in.extend_from_slice(&entries);
        head.extend_from_slice(&krypto::hmac_sha256(&k_mac, &mac_in).unwrap());
    }
    head.extend_from_slice(&entries);
    head
}

/// `inspect` reads a store file of either format version: v1 as before, and
/// v2's 109-byte header with its counter and the entries after it, the MACs
/// labeled present but not verified, since `inspect` runs without a key
/// (spec/SPEC-secretstore.md).
#[test]
fn inspect_reads_store_files_of_both_versions() {
    let report = |input: &[u8]| {
        let out = run(&["inspect"], input);
        (out.code, text(&out))
    };
    let m = master(3);
    let id = hex::encode(&m.key_id().unwrap()).unwrap();
    // The line of a report that starts with `name`, or the empty string.
    let line = |r: &str, name: &str| {
        r.lines()
            .find(|l| l.trim_start().starts_with(name))
            .unwrap_or("")
            .to_string()
    };

    // v1: the 37-byte header, unchanged.
    let v1 = store_file(&m, 1, 0, &["db/password"]);
    let (code, r) = report(&v1);
    assert_eq!(code, 0, "{r}");
    assert!(r.starts_with("krypto store file"), "{r}");
    assert!(line(&r, "format").ends_with("1"), "{r}");
    assert!(
        r.contains(&id) && r.contains("db/password") && line(&r, "entries").ends_with("1"),
        "{r}"
    );
    assert!(!r.contains("counter") && !r.contains("mac"), "{r}");

    // v2: format 2, key id, counter, the MAC labeled, and the entries.
    let v2 = store_file(&m, 2, 7, &["api-key", "db/password"]);
    let (code, r) = report(&v2);
    assert_eq!(code, 0, "{r}");
    assert!(r.starts_with("krypto store file"), "{r}");
    assert!(line(&r, "format").ends_with("2"), "{r}");
    assert!(r.contains(&id), "{r}");
    assert!(line(&r, "counter").ends_with("7"), "{r}");
    assert!(line(&r, "mac").contains("present, not verified"), "{r}");
    assert!(line(&r, "entries").ends_with("2"), "{r}");
    assert!(r.contains("api-key, db/password"), "{r}");
    assert!(line(&r, "algorithm").contains("AEGIS-256"), "{r}");

    // More names than shown: the first 20, then how many more there are.
    let many: Vec<String> = (0..25).map(|i| format!("k{i:02}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let (_, r) = report(&store_file(&m, 2, 0, &refs));
    assert!(
        line(&r, "entries").ends_with("25") && r.contains("and 5 more"),
        "{r}"
    );

    // Cut short: a header that is not whole is "cut short", in both versions.
    // A v2 header cut short is a changed file, exit 3, as `SecretStore::open`
    // gives `Auth` for it; a v1 header cut short is `Format` there, exit 0.
    for (cut, want) in [(&v2[..100], 3), (&v1[..30], 0)] {
        let (code, r) = report(cut);
        assert_eq!(code, want, "{r}");
        assert!(r.contains("cut short"), "{r}");
    }

    // A version this krypto does not know is said so, and nothing past the
    // version byte is read.
    let mut unknown = v1.clone();
    unknown[4] = 3;
    let (code, r) = report(&unknown);
    assert_eq!(code, 0, "{r}");
    assert!(
        line(&r, "format").ends_with("3") && r.contains("unsupported store version 3"),
        "{r}"
    );
}

/// `inspect` reads a store file of `MAX_STORE_BYTES` as any other, and reports
/// one byte more as too large, ending with a `Format` error, exit 1, as
/// `SecretStore::open` refuses it and as for a blob too large.
#[test]
fn inspect_of_a_store_file_larger_than_max_store_bytes_is_exit_1() {
    let mut file = store_file(&master(3), 1, 0, &["db/password"]);
    file.resize(krypto::MAX_STORE_BYTES, 0);
    let out = run(&["inspect"], &file);
    let report = text(&out);
    assert_eq!(out.code, 0, "{report}");
    assert!(
        report.starts_with("krypto store file") && report.contains("db/password"),
        "{report}"
    );

    file.push(0);
    let out = run(&["inspect"], &file);
    let report = text(&out);
    assert_eq!(out.code, 1, "{report}");
    assert_eq!(
        report,
        format!(
            "krypto store file (krypto::SecretStore)\n  bytes       {}, too large: a store \
             file is at most {}",
            krypto::MAX_STORE_BYTES + 1,
            krypto::MAX_STORE_BYTES
        )
    );
    assert!(out.stderr.contains("format error"), "{}", out.stderr);
}

/// `inspect` recognizes the files the common tools made (`openssl`, `gpg`,
/// `ssh-keygen`, Python's standard library and `cryptography`), in
/// `tests/fixtures/inspect`, and repeats no line of a PEM body.
#[test]
fn inspect_tells_what_others_made() {
    const EXPECTED: &[(&str, &str)] = &[
        ("bundle.p12", "PKCS#12 bundle (PFX)"),
        ("cert-p256.der", "X.509 certificate"),
        ("cert-p256.pem", "X.509 certificate"),
        ("cert-rsa.pem", "X.509 certificate"),
        ("cms-enveloped.der", "CMS enveloped data (S/MIME, PKCS#7)"),
        ("cms-signed.der", "CMS signed data (S/MIME, PKCS#7)"),
        ("csr-p256.pem", "certificate signing request (PKCS#10)"),
        ("data.bz2", "bzip2 compressed data"),
        ("data.gz", "gzip compressed data"),
        ("data.tar", "tar archive"),
        ("data.xz", "xz compressed data"),
        ("data.zip", "zip archive"),
        ("data.zst", "zstd compressed data"),
        ("ec-p256.pkcs8.pem", "ECDSA P-256 private key (PKCS#8, DER)"),
        ("ec-p384.sec1.pem", "EC private key (SEC1)"),
        ("ed25519.pkcs8.pem", "private key (PKCS#8)"),
        ("fernet.txt", "Fernet token"),
        ("openssl-enc.bin", "OpenSSL enc file (salted)"),
        ("pgp-message.asc", "OpenPGP encrypted message"),
        ("pgp-message.bin", "OpenPGP encrypted message"),
        ("pgp-public.asc", "OpenPGP public key"),
        ("pgp-public.bin", "OpenPGP public key"),
        ("pgp-signature.asc", "OpenPGP signature"),
        ("pgp-signature.sig", "OpenPGP signature"),
        ("pgp-symmetric.bin", "OpenPGP encrypted message"),
        ("rsa-2048.enc-pkcs8.pem", "encrypted private key (PKCS#8)"),
        ("rsa-2048.pkcs1-encrypted.pem", "RSA private key (PKCS#1)"),
        ("rsa-2048.pkcs1-public.pem", "RSA public key (PKCS#1)"),
        ("rsa-2048.pkcs1.pem", "RSA private key (PKCS#1)"),
        ("rsa-2048.pkcs8.pem", "private key (PKCS#8)"),
        ("rsa-2048.spki.pem", "public key (SubjectPublicKeyInfo)"),
        ("ssh-ed25519", "OpenSSH private key"),
        ("ssh-ed25519-encrypted", "OpenSSH private key"),
        ("ssh-ed25519.pub", "OpenSSH public key"),
        ("ssh-rsa.pub", "OpenSSH public key"),
        ("ssh-signature.sig", "SSH signature (ssh-keygen -Y sign)"),
        ("ssh2-rsa.pub", "SSH2 public key (RFC 4716)"),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/inspect");
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "README.md")
        .collect();
    files.sort();
    let named: Vec<&str> = EXPECTED.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        files, named,
        "every fixture needs its expectation, and only those"
    );
    for (name, what) in EXPECTED {
        let input = std::fs::read(dir.join(name)).unwrap();
        let out = run(&["inspect"], &input);
        let report = text(&out);
        assert_eq!(out.code, 0, "{name}: {}", out.stderr);
        assert_eq!(report.lines().next(), Some(*what), "{name}");
        if let Ok(pem) = std::str::from_utf8(&input) {
            for line in pem.lines().filter(|l| l.len() >= 20 && !l.contains(' ')) {
                assert!(
                    !report.contains(line),
                    "{name}: a line of the input is repeated"
                );
            }
        }
    }
}

/// `inspect` names a P-256 private key only where the DER structure is a
/// PKCS#8 PrivateKeyInfo: a P-256 certificate signing request with the short
/// subject `CN=abcd`, made by `openssl req` with a throwaway key, is a request,
/// not a private key.
#[test]
fn inspect_tells_a_p256_request_with_a_short_subject_from_a_private_key() {
    let csr = hex::decode(concat!(
        "3081c93071020100300f310d300b06035504030c04616263643059301306072a8648ce3d02010608",
        "2a8648ce3d030107034200044913e920f44c61594200cd72cd6780a0302b3116b4cb8bdbcc59a683",
        "aa33cb8a5909dc091b8b316e27073b1b9bdd7ab2593beb0feb84e63717fa60c1959dd01ea000300a",
        "06082a8648ce3d040302034800304502206f81cc425dfb2e0fba7fbdcf473afb7f21e555848a175f",
        "7e6eac21a977cca6b2022100c726342b883765489198fefa86d1b562b1c7d1012811a7058b8289a2",
        "8a23d38c",
    ))
    .unwrap();
    let out = run(&["inspect"], &csr);
    assert_eq!(
        (out.code, text(&out)),
        (
            0,
            "certificate signing request (PKCS#10)\n  signature   ECDSA with SHA-256\n  \
             public key  EC P-256"
                .to_string()
        ),
        "{}",
        out.stderr
    );
}

/// `inspect` tells an age file from its header alone (0.10.0): the binary
/// file, whose payload is not text, with one recipient and with two, gives the
/// recipient types of its header; the armored file gives the same, wrapped in
/// PEM; and a line that starts with `-> ` after the header's `--- ` line is
/// not taken for a recipient.
#[test]
fn inspect_tells_an_age_file_from_its_header() {
    const CIPHER: &str = "  cipher      ChaCha20-Poly1305 (STREAM), file key from the recipients";
    const PEM: &str = "  wrapped in  PEM (AGE ENCRYPTED FILE)\n";
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/inspect-built");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let report = |wrapped: &str, types: &str| {
        format!("age encrypted file\n{wrapped}  recipients  {types}\n{CIPHER}")
    };
    let (one, two) = (read("age-x25519.age"), read("age-two.age"));
    assert!(std::str::from_utf8(&one).is_err() && std::str::from_utf8(&two).is_err());
    // The header of the file with one recipient, up to and including its
    // `--- ` line, followed by text with a line that starts with `-> `.
    let mac_at = one.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
    let end = mac_at + one[mac_at..].iter().position(|&b| b == b'\n').unwrap() + 1;
    let text_after = [
        &one[..end],
        b"some text\n-> not-a-recipient abc\nmore text\n",
    ]
    .concat();
    let inputs = [
        (one, report("", "X25519")),
        (two, report("", "X25519, ssh-ed25519")),
        (read("age-x25519.armor"), report(PEM, "X25519")),
        (text_after, report("", "X25519")),
    ];
    for (input, expected) in inputs {
        let out = run(&["inspect"], &input);
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert_eq!(text(&out), expected);
    }
}

/// `inspect` shows the parameters of an Argon2i or Argon2d password hash both
/// with a `v=` field and without one, as older strings have, and not its salt.
#[test]
fn inspect_shows_argon2i_and_argon2d_parameters_with_or_without_a_version() {
    // base64 of "saltsaltsaltsalt" and of "an example hash, not a real one.",
    // without padding.
    const SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA";
    const HASH: &str = "YW4gZXhhbXBsZSBoYXNoLCBub3QgYSByZWFsIG9uZS4";
    for (prefix, variant) in [("$argon2i$", "Argon2i"), ("$argon2d$", "Argon2d")] {
        for version in ["", "v=19$"] {
            let input = format!("{prefix}{version}m=65536,t=3,p=2${SALT}${HASH}");
            let out = run(&["inspect"], input.as_bytes());
            let report = text(&out);
            assert_eq!(out.code, 0, "{input}: {}", out.stderr);
            let what = format!("password hash (PHC string, {variant})");
            assert_eq!(report.lines().next(), Some(what.as_str()), "{report}");
            assert!(report.contains("parameters  m=65536,t=3,p=2"), "{report}");
            assert!(!report.contains(SALT), "the salt is shown: {report}");
        }
    }
}

/// `inspect` shows only printable ASCII (0.8.2): control characters a file
/// puts in a PGP armor label, a PHC version, an OpenSSH key's cipher and KDF,
/// the key type in an SSH key blob or an SSH signature's hash are left out and
/// counted, and cannot add a line to the report.
#[test]
fn inspect_shows_no_control_characters() {
    let string = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
    let pem = |label: &str, body: Vec<u8>| {
        let body = krypto::base64::encode(&body).unwrap();
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n").into_bytes()
    };
    let key = [string(b"ssh-ed25519"), string(&[7; 32])].concat();
    let hostile_key = [string(b"ssh-ed25519\x1b]0;owned\x07"), string(&[7; 32])].concat();
    // Each input, the marker its report must carry, and the start of a line
    // the input tries to add.
    let inputs: [(Vec<u8>, &str, Option<&str>); 6] = [
        (
            b"-----BEGIN PGP X\x1b[2J\r  cipher      none (not encrypted)-----\n\n\
              dGVzdA==\n-----END PGP X-----\n"
                .to_vec(),
            "[2 characters not shown]",
            Some("cipher"),
        ),
        (
            b"$argon2id$v=19\x1b[31m\n  injected    true$m=65536,t=3,p=2$c2FsdA$aGFzaA".to_vec(),
            "[2 characters not shown]",
            Some("injected"),
        ),
        (
            format!(
                "ssh-ed25519 {} comment",
                krypto::base64::encode(&hostile_key).unwrap()
            )
            .into_bytes(),
            "[2 characters not shown]",
            None,
        ),
        (
            pem(
                "OPENSSH PRIVATE KEY",
                [
                    &b"openssh-key-v1\0"[..],
                    &string(b"aes\x1b[2J"),
                    &string(b"bcrypt\r\n  keys        99"),
                    &string(b""),
                    &1u32.to_be_bytes(),
                    &string(&key),
                ]
                .concat(),
            ),
            "[3 characters not shown]",
            Some("keys        99"),
        ),
        (
            pem(
                "SSH SIGNATURE",
                [
                    &b"SSHSIG"[..],
                    &1u32.to_be_bytes(),
                    &string(&key),
                    &string(b"file"),
                    &string(b""),
                    &string(b"sha512\x1b]52;c;ZXhhbXBsZQ==\x07"),
                ]
                .concat(),
            ),
            "[2 characters not shown]",
            None,
        ),
        (
            b"$argon2id$v=19\x07$m=65536,t=3,p=2$c2FsdA$aGFzaA".to_vec(),
            "[1 character not shown]",
            None,
        ),
    ];
    for (input, marker, forged) in inputs {
        let out = run(&["inspect"], &input);
        let shown = String::from_utf8_lossy(&out.stdout)
            .escape_debug()
            .to_string();
        assert_eq!(out.code, 0, "{shown}: {}", out.stderr);
        assert!(
            out.stdout
                .iter()
                .all(|&b| (b >= 0x20 || b == b'\n') && b != 0x7f),
            "a control character reaches stdout: {shown}"
        );
        let report = text(&out);
        assert!(report.contains(marker), "no {marker}: {shown}");
        if let Some(forged) = forged {
            assert!(
                !report.lines().any(|l| l.trim_start().starts_with(forged)),
                "the input added a line: {shown}"
            );
        }
    }
}

/// `inspect` reads a crafted file right or says what in it is invalid, never
/// with a panic or a made-up value (0.8.2): an OID part with a leading 0x80,
/// an OID whose last part is not closed and an empty OID are `invalid OID`, a
/// part too long for 64 bits is `OID too long to show`, PEM inside PEM is
/// unwrapped at most two levels deep as hex is, and the report notes where
/// that limit stops it, an S2K count is read from its own byte when a session
/// key follows, and a WinZip AES strength from the AES extra field.
#[test]
fn inspect_reads_crafted_files_right_or_says_invalid() {
    let der = |h: &str| hex::decode(h).unwrap();
    let pem = |body: &[u8]| {
        let body = krypto::base64::encode(body).unwrap();
        format!("-----BEGIN X-----\n{body}\n-----END X-----\n").into_bytes()
    };
    let ed25519 = der("300a300506032b6570030100");
    let hex3 = hex::encode(
        hex::encode(hex::encode(&ed25519).unwrap().as_bytes())
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    const TOO_DEEP: &str = "note        stopped at the limit of two levels of unwrapping";
    // A local zip header, encrypted with method 99, whose first extra field
    // holds the bytes 01 99 before the AES extra field with strength 3.
    let zip = [
        &b"PK\x03\x04\x14\x00\x01\x00\x63\x00"[..],
        &[0; 16],
        &[1, 0, 20, 0],
        b"a",
        &der("555405000301990000"),
        &der("0199070002004145030800"),
    ]
    .concat();
    // Each input, the first line of its report, and what the report must hold.
    let inputs: [(Vec<u8>, &str, &str); 12] = [
        (
            der("300a30040602800004020000"),
            "encrypted private key (PKCS#8)",
            "scheme      invalid OID",
        ),
        (
            der("3009300406028010030100"),
            "public key (SubjectPublicKeyInfo)",
            "algorithm   invalid OID",
        ),
        (
            der("300b300606042b806570030100"),
            "public key (SubjectPublicKeyInfo)",
            "algorithm   invalid OID",
        ),
        (
            der("300b300606042b657081030100"),
            "public key (SubjectPublicKeyInfo)",
            "algorithm   invalid OID",
        ),
        (
            der("300730020600030100"),
            "public key (SubjectPublicKeyInfo)",
            "algorithm   invalid OID",
        ),
        (
            der("3011300c060a82808080808080808000030100"),
            "public key (SubjectPublicKeyInfo)",
            "algorithm   OID too long to show",
        ),
        (
            der("3012300d060b2b82808080808080808000030100"),
            "public key (SubjectPublicKeyInfo)",
            "algorithm   OID too long to show",
        ),
        (
            pem(&pem(&ed25519)),
            "public key (SubjectPublicKeyInfo)",
            "algorithm   Ed25519",
        ),
        (pem(&pem(&pem(&ed25519))), "PEM block: X", TOO_DEEP),
        (hex3.into_bytes(), "not recognized", TOO_DEEP),
        (
            der("c31e04090308010203040506070860a1a2a3a4a5a6a7a8a9aaabacadaeafb0ff"),
            "OpenPGP encrypted message",
            "iterated and salted SHA-256, 65536 bytes",
        ),
        (zip, "zip archive", "encrypted   AES-256 (WinZip AE)"),
    ];
    for (input, what, holds) in inputs {
        let out = run(&["inspect"], &input);
        let report = text(&out);
        assert_eq!(out.code, 0, "{what}: {}", out.stderr);
        assert_eq!(report.lines().next(), Some(what), "{report}");
        assert!(report.contains(holds), "no {holds}: {report}");
        assert_eq!(report.contains(TOO_DEEP), holds == TOO_DEEP, "{report}");
    }
}

/// `inspect` shows an iteration count as a number only where it fits in 64
/// bits (0.10.0): in a PKCS#12 bundle whose private key's count is a nine-byte
/// INTEGER, that count is too large to show, and the rest of the report is as
/// for any bundle.
#[test]
fn inspect_shows_no_number_for_an_iteration_count_that_does_not_fit() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/inspect-built/bundle-key-iterations-9-bytes.p12");
    let out = run(&["inspect"], &std::fs::read(path).unwrap());
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        text(&out),
        "PKCS#12 bundle (PFX)\n  \
         integrity   HMAC with SHA-256, 2048 iterations\n  \
         encryption  certificates: AES-256-CBC, key from PBKDF2 with HMAC-SHA256, 2048 \
         iterations; private key: AES-256-CBC, key from PBKDF2 with HMAC-SHA256, iteration \
         count too large to show"
    );
}

/// `inspect` reads at most 4096 elements in one structure (0.9.0): at the
/// limit the report is as before; one DER element or OpenPGP packet more is
/// exit 1, one message on stderr and no report, also for a structure inside
/// another and under hex; an OID of one arc more is `OID too long to show`,
/// and the report goes on with exit 0.
#[test]
fn inspect_reads_at_most_4096_elements_in_one_structure() {
    // A DER element with a four-byte length, which `inspect` reads.
    let tlv = |tag: u8, body: &[u8]| {
        [&[tag, 0x84][..], &(body.len() as u32).to_be_bytes(), body].concat()
    };
    // An Ed25519 PKCS#8 key of `n` elements: version, algorithm, key, NULLs.
    let pkcs8 = |n: usize| {
        let head =
            hex::decode(&format!("020100300506032b657004220420{}", "00".repeat(32))).unwrap();
        tlv(0x30, &[head, b"\x05\x00".repeat(n - 3)].concat())
    };
    // `n` OpenPGP packets: an Ed25519 signature over SHA-256, then empty ones.
    let pgp = |n: usize| {
        [
            hex::decode("c20404001b08").unwrap(),
            b"\xc2\x00".repeat(n - 1),
        ]
        .concat()
    };
    // A public key whose algorithm is an OID of `n` arcs: 0.1, then 1s.
    let spki = |n: usize| {
        let alg = tlv(0x30, &tlv(0x06, &vec![1; n - 1]));
        tlv(0x30, &[alg, vec![3, 1, 0]].concat())
    };
    // A public key whose algorithm holds the Ed25519 OID and 4096 NULLs.
    let alg = tlv(
        0x30,
        &[tlv(0x06, &[0x2b, 0x65, 0x70]), b"\x05\x00".repeat(4096)].concat(),
    );
    let nested = hex::encode(&tlv(0x30, &[alg, vec![3, 1, 0]].concat())).unwrap();

    let shown = |what: &str| format!("algorithm   {what}");
    let inputs = [
        (pkcs8(4096), "private key (PKCS#8)", shown("Ed25519")),
        (pgp(4096), "OpenPGP signature", shown("Ed25519")),
        (
            spki(4096),
            "public key (SubjectPublicKeyInfo)",
            shown(&format!("0{}", ".1".repeat(4095))),
        ),
        (
            spki(4097),
            "public key (SubjectPublicKeyInfo)",
            shown("OID too long to show"),
        ),
    ];
    for (input, what, holds) in inputs {
        let out = run(&["inspect"], &input);
        let report = text(&out);
        assert_eq!(out.code, 0, "{what}: {}", out.stderr);
        assert_eq!(report.lines().next(), Some(what), "{report}");
        assert!(
            report.lines().any(|l| l.trim_start() == holds),
            "no {holds}: {report}"
        );
    }

    let der = "inspect reads at most 4096 elements in one DER structure; the input has more";
    let packets = "inspect reads at most 4096 OpenPGP packets; the input has more";
    for (input, message) in [
        (pkcs8(4097), der),
        (nested.into_bytes(), der),
        (pgp(4097), packets),
    ] {
        let out = run(&["inspect"], &input);
        assert_eq!(out.code, 1, "{}", out.stderr);
        assert!(out.stdout.is_empty(), "a report: {}", text(&out));
        assert_eq!(out.stderr.matches(message).count(), 1, "{}", out.stderr);
    }
}

/// A wrong call is exit 2, reported before stdin is read: stdin is left open
/// here, so a command that waited for it would hang until the deadline. A
/// token in the wrong place is never repeated back. `--help` and `version` work.
#[test]
fn a_wrong_call_is_exit_2_and_help_works() {
    let key = key_file("wrong-call", 3);
    let k = key.to_str().unwrap();
    let calls: [&[&str]; 3] = [
        &["sael"],
        &["sha256", "hunter2-secret"],
        &["seal", "--key-file", k, "--context", "", "--salt", "s"],
    ];
    for args in calls {
        let mut child = cli()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                child.kill().unwrap();
                panic!("{args:?} waited for stdin instead of failing");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            !stderr.contains("hunter2"),
            "{args:?} repeated a token: {stderr}"
        );
    }

    let help = run(&["--help"], b"");
    assert_eq!(help.code, 0);
    assert!(text(&help).contains("exit codes"), "{}", text(&help));
    let version = run(&["version"], b"");
    assert_eq!(
        (version.code, text(&version)),
        (0, krypto::VERSION.to_string())
    );
}

/// `-h` or `--help` as the value of `--context` is that context, not a
/// request for help (0.10.0): a signature that does not hold under it is
/// exit 3, as under any other context.
#[test]
fn verify_takes_help_as_the_value_of_context() {
    let (private, public) = krypto::sign::mldsa65_ed25519_keypair().unwrap();
    let message = b"a message";
    let sig = krypto::sign::mldsa65_ed25519_sign(&private, b"my-app/v1", message).unwrap();
    let (public, sig) = (hex::encode(&public).unwrap(), hex::encode(&sig).unwrap());
    for context in ["my-app/v2", "-h", "--help"] {
        let args = [
            "verify",
            "--alg",
            "mldsa65-ed25519",
            "--public",
            &public,
            "--signature",
            &sig,
            "--context",
            context,
        ];
        let out = run(&args, message);
        assert_eq!(out.code, 3, "{context}: {}", out.stderr);
        assert!(out.stdout.is_empty(), "{context}: {}", text(&out));
    }
}

/// `keyid --key-file -h` reads the file named `-h` (0.10.0): in a directory
/// without it, that is an i/o error, exit 1, not the help.
#[test]
fn keyid_reads_a_key_file_named_help() {
    let dir = std::env::temp_dir().join(format!("krypto-cli-{}-no-key", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = cli()
        .current_dir(&dir)
        .args(["keyid", "--key-file", "-h"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("i/o error"), "{stderr}");
    assert!(out.stdout.is_empty(), "the help or a key id was printed");
}

/// A flag the command does not take before `--help` is a wrong call (0.10.0):
/// exit 2, told by its position, and no help.
#[test]
fn an_unknown_flag_before_help_is_a_wrong_call() {
    let out = run(&["verify", "--bogus", "--help"], b"");
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("argument 2 is not a flag `verify` takes"),
        "{}",
        out.stderr
    );
    assert!(out.stdout.is_empty(), "{}", text(&out));
}

/// `--help` or `-h` where a flag can stand prints the command's help, exit 0:
/// right after the command, and after a flag and its value.
#[test]
fn help_where_a_flag_can_stand_is_help() {
    let calls: [&[&str]; 3] = [
        &["verify", "--help"],
        &["verify", "-h"],
        &["verify", "--alg", "ed25519", "--help"],
    ];
    for args in calls {
        let out = run(args, b"");
        assert_eq!(out.code, 0, "{args:?}: {}", out.stderr);
        assert!(
            text(&out).starts_with("usage: krypto-cli verify"),
            "{args:?}: {}",
            text(&out)
        );
    }
}

/// An argument that is not UTF-8 is a wrong call (0.9.0): exit 2, nothing on
/// stdout, and its readable part is not repeated back, as a word or as the
/// value of a flag.
#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_a_wrong_call() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let key = key_file("not-utf8", 3);
    let word = OsString::from_vec(b"hunter2-secret\xff".to_vec());
    let calls: [Vec<OsString>; 2] = [
        vec!["sha256".into(), word.clone()],
        vec![
            "mac".into(),
            "--key-file".into(),
            key.into_os_string(),
            "--context".into(),
            word,
            "--salt".into(),
            "s".into(),
        ],
    ];
    for args in calls {
        let out = cli().args(&args).stdin(Stdio::null()).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{args:?} wrote to stdout");
        assert!(
            !stderr.contains("hunter2"),
            "{args:?} repeated the argument: {stderr}"
        );
    }
}

/// `verify` takes `--public` of at most 130 characters and `--signature` of
/// at most 144, the hex of a 65-byte P-256 point and a 72-byte P-256
/// signature (0.9.0): at the limits a signature verifies, and one character
/// more is a wrong call whose message names the flag and the limit. The help
/// of `verify` gives both limits.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn verify_bounds_public_and_signature() {
    let (private, public) = krypto::sign::ecdsa_p256_keypair().unwrap();
    // About one signature in four has the longest DER form.
    let (message, sig) = (0u32..256)
        .map(|i| format!("message {i}").into_bytes())
        .map(|m| {
            let sig = krypto::sign::ecdsa_p256_sign(&private, &m).unwrap();
            (m, sig)
        })
        .find(|(_, sig)| sig.len() == 72)
        .expect("no signature of the longest form in 256 messages");
    let public = hex::encode(&public).unwrap();
    let sig = hex::encode(&sig).unwrap();
    assert_eq!((public.len(), sig.len()), (130, 144));
    let verify = |public: &str, sig: &str| {
        let args = [
            "verify",
            "--alg",
            "p256",
            "--public",
            public,
            "--signature",
            sig,
        ];
        run(&args, &message)
    };

    let out = verify(&public, &sig);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let out = verify(&format!("{public}0"), &sig);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr.contains("--public takes at most 130 characters"),
        "{}",
        out.stderr
    );
    let out = verify(&public, &format!("{sig}0"));
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("--signature takes at most 144 characters"),
        "{}",
        out.stderr
    );

    let help = text(&run(&["verify", "--help"], b""));
    assert!(
        help.contains("at most 130") && help.contains("at most 144"),
        "{help}"
    );
}

/// `verify --alg mldsa65-ed25519` checks a hybrid signature under the context
/// given by `--context` (0.10.0): exit 0 under the context it was made under,
/// 3 under another; `--context` with `--alg ed25519` is a wrong call.
#[test]
fn verify_checks_a_hybrid_signature_under_its_context() {
    let (private, public) = krypto::sign::mldsa65_ed25519_keypair().unwrap();
    let message = b"a message";
    let sig = krypto::sign::mldsa65_ed25519_sign(&private, b"my-app/v1", message).unwrap();
    let (public, sig) = (hex::encode(&public).unwrap(), hex::encode(&sig).unwrap());
    let verify = |alg: &str, context: &str| {
        let args = [
            "verify",
            "--alg",
            alg,
            "--public",
            &public,
            "--signature",
            &sig,
            "--context",
            context,
        ];
        run(&args, message)
    };

    let out = verify("mldsa65-ed25519", "my-app/v1");
    assert_eq!(out.code, 0, "{}", out.stderr);
    let out = verify("mldsa65-ed25519", "my-app/v2");
    assert_eq!(out.code, 3, "{}", out.stderr);
    let out = verify("ed25519", "my-app/v1");
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("--context is for --alg mldsa65-ed25519 only"),
        "{}",
        out.stderr
    );
}

/// `verify --alg mldsa65-ed25519` (0.10.0): a `--public` or a `--signature`
/// one hex character pair over its limit, 3968 and 6746 characters, is a
/// wrong call whose message names the flag and the limit; a `--context` of
/// 256 bytes is a wrong call, and so is `--context` with `--alg p256`.
#[test]
fn verify_refuses_hybrid_arguments_over_their_limits() {
    let (private, public) = krypto::sign::mldsa65_ed25519_keypair().unwrap();
    let message = b"a message";
    let sig = krypto::sign::mldsa65_ed25519_sign(&private, b"", message).unwrap();
    let (public, sig) = (hex::encode(&public).unwrap(), hex::encode(&sig).unwrap());
    assert_eq!((public.len(), sig.len()), (3968, 6746));
    let verify = |alg: &str, public: &str, sig: &str, context: Option<&str>| {
        let mut args = vec![
            "verify",
            "--alg",
            alg,
            "--public",
            public,
            "--signature",
            sig,
        ];
        if let Some(context) = context {
            args.extend(["--context", context]);
        }
        run(&args, message)
    };

    let out = verify("mldsa65-ed25519", &format!("{public}00"), &sig, None);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("--public takes at most 3968 characters"),
        "{}",
        out.stderr
    );
    let out = verify("mldsa65-ed25519", &public, &format!("{sig}00"), None);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("--signature takes at most 6746 characters"),
        "{}",
        out.stderr
    );
    let long_context = "c".repeat(256);
    let out = verify("mldsa65-ed25519", &public, &sig, Some(&long_context));
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(out.stderr.contains("max 255"), "{}", out.stderr);
    let out = verify("p256", &public, &sig, Some(""));
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("--context is for --alg mldsa65-ed25519 only"),
        "{}",
        out.stderr
    );
}

/// `verify --alg mldsa65` checks a plain ML-DSA-65 signature: exit 0 for the
/// signature made, 3 for a changed one; `--context` with it is a wrong call.
#[test]
fn verify_checks_an_ml_dsa_65_signature() {
    let (private, public) = krypto::sign::mldsa65_keypair().unwrap();
    let message = b"a message";
    let mut sig = krypto::sign::mldsa65_sign(&private, message).unwrap();
    let public = hex::encode(&public).unwrap();
    let verify = |sig: &[u8], context: Option<&str>| {
        let sig = hex::encode(sig).unwrap();
        let mut args = vec![
            "verify",
            "--alg",
            "mldsa65",
            "--public",
            &public,
            "--signature",
            &sig,
        ];
        if let Some(context) = context {
            args.extend(["--context", context]);
        }
        run(&args, message)
    };

    let out = verify(&sig, None);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let out = verify(&sig, Some(""));
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr
            .contains("--context is for --alg mldsa65-ed25519 only"),
        "{}",
        out.stderr
    );
    sig[100] ^= 1;
    let out = verify(&sig, None);
    assert_eq!(out.code, 3, "{}", out.stderr);
}

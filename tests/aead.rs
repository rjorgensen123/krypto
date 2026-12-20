// SPDX-License-Identifier: MIT OR Apache-2.0
//! Integration tests for the AEAD/blob layer (seal/open + master key + HKDF).

#![cfg(feature = "crypto")]

use krypto::{
    blob_key_id, open, open_with_aad, reseal_with_aad, seal, seal_with_aad, Alg, Error, MasterKey,
    SecretBuf, MAX_AAD_BYTES,
};

// Write a 32-byte master key to a temporary file and load it.
fn test_master(tag: &str) -> MasterKey {
    let path = std::env::temp_dir().join(format!(
        "krypto-test-master-{}-{tag}.key",
        std::process::id()
    ));
    std::fs::write(&path, [7u8; 32]).unwrap();
    let mk = MasterKey::from_secret_file(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    mk
}

fn roundtrip(alg: Alg) {
    let mk = test_master(&format!("rt-{alg:?}"));
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let key_id = [1u8; 16];
    let secret = SecretBuf::from_vec(b"secret-data-123".to_vec()).unwrap();

    let blob = seal(&dk, &key_id, &secret, alg).unwrap();
    // The blob must not contain plaintext.
    assert!(
        !blob.windows(6).any(|w| w == b"secret"),
        "plaintext leaked into the blob"
    );

    let out = open(&dk, &blob).unwrap();
    out.expose(|b| assert_eq!(b, b"secret-data-123"));
}

#[test]
fn roundtrip_aegis() {
    roundtrip(Alg::Aegis256);
}

#[test]
fn roundtrip_xchacha() {
    roundtrip(Alg::XChaCha20Poly1305);
}

#[test]
fn roundtrip_aes256gcm() {
    roundtrip(Alg::Aes256Gcm);
}

#[test]
fn aes256gcm_tampering_gives_auth_error() {
    // The same tampering guarantee for alg_id 3: header (key-id swap) AND ciphertext.
    let mk = test_master("aes");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"aes-secret".to_vec()).unwrap();

    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::Aes256Gcm).unwrap();
    blob[6] ^= 0xff; // key_id
    assert!(matches!(open(&dk, &blob), Err(Error::Auth)));

    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::Aes256Gcm).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0x01; // tag
    assert!(matches!(open(&dk, &blob), Err(Error::Auth)));
}

#[test]
fn alg_id_swap_between_algorithms_gives_auth_error() {
    // An AEGIS blob restamped to alg_id 3 must give Auth (the header is AAD),
    // never an AES decryption attempt that "succeeds".
    let mk = test_master("swap");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"swap-data".to_vec()).unwrap();
    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    blob[5] = 3; // alg_id: AEGIS-256 → AES-256-GCM
    assert!(matches!(open(&dk, &blob), Err(Error::Auth)));
}

#[test]
fn header_tampering_gives_auth_error() {
    // The key-id swap test: flip a byte in key_id (header) → Auth, not a mis-decrypt.
    let mk = test_master("ht");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"abc".to_vec()).unwrap();
    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    blob[6] ^= 0xff; // first byte of key_id (offset 4+1+1)
    match open(&dk, &blob) {
        Err(Error::Auth) => {}
        other => panic!("expected Auth on header tampering, got {other:?}"),
    }
}

/// 0.7.2: `seal` draws a fresh nonce for every blob. Two seals of the same
/// plaintext under the same key must differ in the nonce field, for every
/// algorithm; a nonce that stopped changing would pass every other test.
#[test]
fn every_seal_gets_its_own_nonce() {
    let mk = test_master("nonce-unique");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let key_id = [1u8; 16];
    let secret = SecretBuf::from_vec(b"same plaintext".to_vec()).unwrap();
    for alg in [Alg::Aegis256, Alg::XChaCha20Poly1305, Alg::Aes256Gcm] {
        let a = seal(&dk, &key_id, &secret, alg).unwrap();
        let b = seal(&dk, &key_id, &secret, alg).unwrap();
        // The nonce field is bytes 22..54 (magic 4 + version 1 + alg 1 + key id 16).
        assert_ne!(
            a[22..54],
            b[22..54],
            "{alg:?}: two seals got the same nonce"
        );
    }
}

#[test]
fn nonce_tampering_gives_auth_error() {
    // The nonce field is part of the header, which is AAD → tampering must give Auth.
    let mk = test_master("nonce");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"abcdef".to_vec()).unwrap();
    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    blob[22] ^= 0x01; // first nonce byte (offset 4+1+1+16)
    assert!(matches!(open(&dk, &blob), Err(Error::Auth)));
}

#[test]
fn empty_plaintext_roundtrip() {
    let mk = test_master("empty");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(Vec::new()).unwrap();
    let blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    let out = open(&dk, &blob).unwrap();
    out.expose(|b| assert!(b.is_empty()));
}

#[test]
fn ciphertext_tampering_gives_auth_error() {
    let mk = test_master("ct");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"abcdef".to_vec()).unwrap();
    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::XChaCha20Poly1305).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    assert!(matches!(open(&dk, &blob), Err(Error::Auth)));
}

#[test]
fn wrong_key_gives_auth_error() {
    let mk = test_master("wk");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"xyz".to_vec()).unwrap();
    let blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    // Different info → different derived key.
    let dk2 = mk.derive(b"krypto/other/v1", b"saltsalt").unwrap();
    assert!(matches!(open(&dk2, &blob), Err(Error::Auth)));
}

#[test]
fn truncated_blob_fails() {
    let mk = test_master("tr");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();
    let blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    assert!(open(&dk, &blob[..10]).is_err());
}

/// A version or an algorithm krypto does not know is `Auth` (0.7.3) in `open`,
/// `reseal` and `blob_key_id` alike, so that change raises the alarm wherever
/// the header is read.
#[test]
fn unknown_version_or_alg_id_gives_auth() {
    let mk = test_master("alg");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();
    let blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    for (byte, value) in [(4, 2), (4, 0), (5, 9), (5, 0)] {
        let mut changed = blob.clone();
        changed[byte] = value; // format_ver or alg_id → unknown
        assert!(
            matches!(open(&dk, &changed), Err(Error::Auth)),
            "open, byte {byte}"
        );
        assert!(
            matches!(
                krypto::reseal(&dk, &dk, &[2u8; 16], &changed),
                Err(Error::Auth)
            ),
            "reseal, byte {byte}"
        );
        assert!(
            matches!(krypto::blob_key_id(&changed), Err(Error::Auth)),
            "blob_key_id, byte {byte}"
        );
    }
}

/// Not starting with `FAFN` (or shorter than the 4-byte magic) is not a krypto
/// blob at all: `Format`, not an alarm.
#[test]
fn not_a_blob_gives_format() {
    let mk = test_master("not-a-blob");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();
    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    assert!(matches!(open(&dk, &[]), Err(Error::Format(_))), "empty");
    assert!(matches!(open(&dk, &blob[..3]), Err(Error::Format(_))));
    blob[0] = b'X';
    assert!(matches!(open(&dk, &blob), Err(Error::Format(_))));
    // Shorter than the 54-byte header and not starting with `FAFN`: `Format`.
    for keep in [4, 10, 53] {
        assert!(
            matches!(open(&dk, &blob[..keep]), Err(Error::Format(_))),
            "{keep} bytes"
        );
    }
}

/// A blob cut short is a changed blob: `Auth` for every algorithm — including
/// a cut inside the 54-byte header, as long as the `FAFN` magic is intact
/// (0.9.0; before that, 4–53 bytes gave `Format`, letting the tamperer choose
/// the alarm class). Only data that cannot carry the magic is `Format`.
#[test]
fn cut_short_body_gives_auth_for_every_alg() {
    let mk = test_master("cut-short");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();
    for alg in [Alg::Aegis256, Alg::XChaCha20Poly1305, Alg::Aes256Gcm] {
        let blob = seal(&dk, &[1u8; 16], &secret, alg).unwrap();
        for keep in [4, 10, 53, 54, 55, 60] {
            assert!(
                matches!(open(&dk, &blob[..keep]), Err(Error::Auth)),
                "{alg:?}, {keep} bytes"
            );
        }
        // A header cut short (magic intact, < 54 bytes) is `Auth` already at
        // `blob_key_id`; a whole header is enough for `blob_key_id` to read.
        for keep in [4, 10, 53] {
            assert!(
                matches!(blob_key_id(&blob[..keep]), Err(Error::Auth)),
                "{alg:?}, {keep} bytes"
            );
        }
    }
}

/// `blob_key_id` makes key rotation manageable without guessing.
///
/// The field has always been in the header, but without a way to read it a
/// consumer holding several key generations had to try them all — and read
/// `Error::Auth` as the outcome. `krypto-cli` defines exactly that error as
/// "tampering/wrong key, should be alarmed", so the operator got a security
/// alarm for a perfectly normal old-generation blob.
#[test]
fn key_id_is_readable_without_decrypting() {
    let mk = test_master("key-id");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let key_id = [0xABu8; 16];
    let secret = SecretBuf::from_vec(b"secret".to_vec()).unwrap();
    let blob = seal(&dk, &key_id, &secret, Alg::Aegis256).unwrap();

    assert_eq!(krypto::blob_key_id(&blob).unwrap(), key_id);
}

/// It must fail cleanly on garbage — no panics, and no invented values.
#[test]
fn key_id_rejects_invalid_blobs() {
    assert!(krypto::blob_key_id(b"").is_err(), "empty blob");
    assert!(krypto::blob_key_id(b"tiny").is_err(), "too short");
    let mut wrong_magic = vec![0u8; 64];
    wrong_magic[0..4].copy_from_slice(b"XXXX");
    assert!(krypto::blob_key_id(&wrong_magic).is_err(), "wrong magic");
}

/// Important limitation: the value is NOT authenticated until `open` succeeds.
/// It is for *choosing a key*, never for a trust decision — and a tampered
/// key_id must still yield `Auth` from `open`, not a mis-decrypt.
#[test]
fn tampered_key_id_reads_back_but_open_still_fails() {
    let mk = test_master("key-id-tampered");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"secret".to_vec()).unwrap();
    let mut blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();

    blob[6] ^= 0xff; // tamper with the first byte of key_id
                     // The read "succeeds" — it is plain header parsing, not a guarantee.
    assert_eq!(krypto::blob_key_id(&blob).unwrap()[0], 1u8 ^ 0xff);
    // But the header is AAD, so the open fails closed.
    assert!(matches!(open(&dk, &blob), Err(krypto::Error::Auth)));
}

// --- reseal (0.6.0 — the rotation action) ---

fn master_with(tag: &str, byte: u8) -> MasterKey {
    let path = std::env::temp_dir().join(format!(
        "krypto-test-master-{}-{tag}.key",
        std::process::id()
    ));
    std::fs::write(&path, [byte; 32]).unwrap();
    let mk = MasterKey::from_secret_file(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    mk
}

#[test]
fn reseal_moves_a_blob_to_a_new_key_generation() {
    let old_mk = master_with("rs-old", 7);
    let new_mk = master_with("rs-new", 8);
    let old_dk = old_mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let new_dk = new_mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let pt = SecretBuf::from_vec(b"rotate me".to_vec()).unwrap();
    let blob = seal(&old_dk, &[1u8; 16], &pt, Alg::Aegis256).unwrap();

    let rotated = krypto::reseal(&old_dk, &new_dk, &[2u8; 16], &blob).unwrap();

    // The new blob carries the new generation id and opens under the new key.
    assert_eq!(krypto::blob_key_id(&rotated).unwrap(), [2u8; 16]);
    let out = open(&new_dk, &rotated).unwrap();
    out.expose(|b| assert_eq!(b, b"rotate me"));
    // The old key no longer opens it — that is the point.
    assert!(matches!(open(&old_dk, &rotated), Err(Error::Auth)));
}

#[test]
fn reseal_preserves_the_algorithm() {
    let mk = test_master("rs-alg");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let pt = SecretBuf::from_vec(b"x".to_vec()).unwrap();
    let blob = seal(&dk, &[1u8; 16], &pt, Alg::XChaCha20Poly1305).unwrap();
    let rotated = krypto::reseal(&dk, &dk, &[2u8; 16], &blob).unwrap();
    // alg_id is byte 5 of the header; 2 = XChaCha20Poly1305.
    assert_eq!(
        rotated[5], 2,
        "a rotation changes the key, never the cipher"
    );
}

#[test]
fn reseal_with_the_wrong_old_key_is_auth_and_yields_nothing() {
    let old_mk = master_with("rs-w1", 7);
    let wrong_mk = master_with("rs-w2", 9);
    let old_dk = old_mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let wrong_dk = wrong_mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let pt = SecretBuf::from_vec(b"x".to_vec()).unwrap();
    let blob = seal(&old_dk, &[1u8; 16], &pt, Alg::Aegis256).unwrap();
    assert!(matches!(
        krypto::reseal(&wrong_dk, &old_dk, &[2u8; 16], &blob),
        Err(Error::Auth)
    ));
}

#[test]
fn reseal_rejects_garbage_input() {
    let mk = test_master("rs-garbage");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    assert!(matches!(
        krypto::reseal(&dk, &dk, &[2u8; 16], b"not a blob"),
        Err(Error::Format(_))
    ));
}

// --- caller-supplied AAD (0.9.0) ---

/// AAD roundtrip for every algorithm: seal with AAD, open with the same AAD.
#[test]
fn aad_roundtrip_every_alg() {
    let mk = test_master("aad-rt");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let key_id = [1u8; 16];
    let secret = SecretBuf::from_vec(b"aad-secret".to_vec()).unwrap();
    let aad = b"record/42 channel/#ops at 2026-11-16";
    for alg in [Alg::Aegis256, Alg::XChaCha20Poly1305, Alg::Aes256Gcm] {
        let blob = seal_with_aad(&dk, &key_id, &secret, alg, aad).unwrap();
        let out = open_with_aad(&dk, &blob, aad).unwrap();
        out.expose(|b| assert_eq!(b, b"aad-secret", "{alg:?}"));
    }
}

/// A wrong, missing or empty AAD is tampering: `Auth`, never wrong plaintext,
/// for every algorithm.
#[test]
fn wrong_or_missing_aad_gives_auth() {
    let mk = test_master("aad-wrong");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"aad-secret".to_vec()).unwrap();
    for alg in [Alg::Aegis256, Alg::XChaCha20Poly1305, Alg::Aes256Gcm] {
        let blob = seal_with_aad(&dk, &[1u8; 16], &secret, alg, b"context-A").unwrap();
        assert!(
            matches!(open_with_aad(&dk, &blob, b"context-B"), Err(Error::Auth)),
            "{alg:?}"
        );
        assert!(
            matches!(open_with_aad(&dk, &blob, b""), Err(Error::Auth)),
            "{alg:?}"
        );
        // The plain `open` (empty AAD) must not open an AAD-bound blob either.
        assert!(matches!(open(&dk, &blob), Err(Error::Auth)), "{alg:?}");
    }
}

/// A blob sealed without an AAD does not open with one: the blob does not
/// record whether an AAD was used, so a non-empty AAD at open is `Auth`.
#[test]
fn aad_at_open_of_a_blob_sealed_without_one_gives_auth() {
    let mk = test_master("aad-none");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();
    let blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    assert!(matches!(
        open_with_aad(&dk, &blob, b"context-A"),
        Err(Error::Auth)
    ));
}

/// The AAD is bounded (0.9.0): `MAX_AAD_BYTES` is accepted, one byte more is
/// `Format`, in `seal_with_aad`, `open_with_aad` and for each of the two AADs
/// of `reseal_with_aad`.
#[test]
fn aad_over_max_aad_bytes_gives_format() {
    let mk = test_master("aad-cap");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();
    let at_cap = vec![b'a'; MAX_AAD_BYTES];
    let over = vec![b'a'; MAX_AAD_BYTES + 1];

    let blob = seal_with_aad(&dk, &[1u8; 16], &secret, Alg::Aegis256, &at_cap).unwrap();
    open_with_aad(&dk, &blob, &at_cap).unwrap();
    reseal_with_aad(&dk, &dk, &[2u8; 16], &blob, &at_cap, &at_cap).unwrap();

    assert!(matches!(
        seal_with_aad(&dk, &[1u8; 16], &secret, Alg::Aegis256, &over),
        Err(Error::Format(_))
    ));
    assert!(matches!(
        open_with_aad(&dk, &blob, &over),
        Err(Error::Format(_))
    ));
    assert!(
        matches!(
            reseal_with_aad(&dk, &dk, &[2u8; 16], &blob, &over, &at_cap),
            Err(Error::Format(_))
        ),
        "old_aad"
    );
    // Refused before the blob is opened: the wrong old AAD would be `Auth`.
    assert!(
        matches!(
            reseal_with_aad(&dk, &dk, &[2u8; 16], &blob, b"wrong", &over),
            Err(Error::Format(_))
        ),
        "new_aad"
    );
}

/// Empty caller AAD is exactly the old behaviour: `seal_with_aad(.., &[])`
/// opens with plain `open`, and a plain `seal` blob opens with
/// `open_with_aad(.., &[])` — the blob format did not change.
#[test]
fn empty_aad_is_identical_to_seal_open() {
    let mk = test_master("aad-empty");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();

    let blob = seal_with_aad(&dk, &[1u8; 16], &secret, Alg::Aegis256, &[]).unwrap();
    let out = open(&dk, &blob).unwrap();
    out.expose(|b| assert_eq!(b, b"data"));

    let blob = seal(&dk, &[1u8; 16], &secret, Alg::Aegis256).unwrap();
    let out = open_with_aad(&dk, &blob, b"").unwrap();
    out.expose(|b| assert_eq!(b, b"data"));
}

/// The AAD is bound into the authentication but is not stored in the blob:
/// the blob must not contain the AAD bytes, and header tampering still fails.
#[test]
fn aad_is_not_stored_in_the_blob() {
    let mk = test_master("aad-stored");
    let dk = mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let secret = SecretBuf::from_vec(b"data".to_vec()).unwrap();
    let aad = b"context-Zq9-not-in-blob";
    let blob = seal_with_aad(&dk, &[1u8; 16], &secret, Alg::XChaCha20Poly1305, aad).unwrap();
    assert!(
        !blob.windows(aad.len()).any(|w| w == aad),
        "AAD leaked into the blob"
    );

    // Header tampering on an AAD blob is still `Auth`.
    let mut tampered = blob.clone();
    tampered[6] ^= 0xff; // key_id
    assert!(matches!(
        open_with_aad(&dk, &tampered, aad),
        Err(Error::Auth)
    ));
}

/// `reseal_with_aad` rotates an AAD-bound blob: the new blob opens under the
/// new key with the NEW AAD only — not with the old AAD, not with none.
#[test]
fn reseal_with_aad_rotates_the_binding() {
    let old_mk = master_with("aad-rs-old", 7);
    let new_mk = master_with("aad-rs-new", 8);
    let old_dk = old_mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let new_dk = new_mk.derive(b"krypto/test/v1", b"saltsalt").unwrap();
    let pt = SecretBuf::from_vec(b"rotate me".to_vec()).unwrap();
    let blob = seal_with_aad(&old_dk, &[1u8; 16], &pt, Alg::Aegis256, b"old-context").unwrap();

    let rotated = reseal_with_aad(
        &old_dk,
        &new_dk,
        &[2u8; 16],
        &blob,
        b"old-context",
        b"new-context",
    )
    .unwrap();

    assert_eq!(blob_key_id(&rotated).unwrap(), [2u8; 16]);
    let out = open_with_aad(&new_dk, &rotated, b"new-context").unwrap();
    out.expose(|b| assert_eq!(b, b"rotate me"));
    assert!(matches!(
        open_with_aad(&new_dk, &rotated, b"old-context"),
        Err(Error::Auth)
    ));
    assert!(matches!(open(&new_dk, &rotated), Err(Error::Auth)));
    // A wrong old AAD fails closed and produces nothing.
    assert!(matches!(
        reseal_with_aad(
            &old_dk,
            &new_dk,
            &[2u8; 16],
            &blob,
            b"wrong",
            b"new-context"
        ),
        Err(Error::Auth)
    ));
}

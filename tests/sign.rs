// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signature layer: official vectors + roundtrips + failure modes.

#![cfg(feature = "crypto")]

#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
use krypto::sign::{
    ecdsa_p256_keypair, ecdsa_p256_public, ecdsa_p256_sign, ecdsa_p256_verify, ed25519_keypair,
    ed25519_public, ed25519_sign, ed25519_verify, ed25519_verify_relaxed, mldsa65_ed25519_keypair,
    mldsa65_ed25519_public, mldsa65_ed25519_sign, mldsa65_ed25519_verify, mldsa65_keypair,
    mldsa65_public, mldsa65_sign, mldsa65_verify, MAX_ECDSA_P256_PKCS8_BYTES,
    MAX_ECDSA_P256_PUBLIC_BYTES, MAX_ECDSA_P256_SIG_BYTES, MLDSA65_ED25519_MAX_CONTEXT_BYTES,
    MLDSA65_ED25519_PRIVATE_LEN, MLDSA65_ED25519_PUBLIC_LEN, MLDSA65_ED25519_SIG_LEN,
    MLDSA65_PKCS8_LEN, MLDSA65_PUBLIC_LEN, MLDSA65_SIG_LEN,
};
use krypto::{hex, Error, SecretBuf};

fn seed_from_hex(s: &str) -> SecretBuf {
    SecretBuf::from_vec(hex::decode(s).unwrap()).unwrap()
}

// --------------------------------------------------------------------------- //
// Ed25519 — RFC 8032 §7.1
// --------------------------------------------------------------------------- //

/// RFC 8032 TEST 1: empty message.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_rfc8032_test_1() {
    let seed = seed_from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let public = ed25519_public(&seed).unwrap();
    assert_eq!(
        hex::encode(&public).unwrap(),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let sig = ed25519_sign(&seed, b"").unwrap();
    assert_eq!(
        hex::encode(&sig).unwrap(),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    ed25519_verify(&public, b"", &sig).unwrap();
    ed25519_verify_relaxed(&public, b"", &sig).unwrap();
}

/// RFC 8032 TEST 2: one-byte message.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_rfc8032_test_2() {
    let seed = seed_from_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let public = ed25519_public(&seed).unwrap();
    assert_eq!(
        hex::encode(&public).unwrap(),
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    );
    let msg = hex::decode("72").unwrap();
    let sig = ed25519_sign(&seed, &msg).unwrap();
    assert_eq!(
        hex::encode(&sig).unwrap(),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    );
    ed25519_verify(&public, &msg, &sig).unwrap();
    ed25519_verify_relaxed(&public, &msg, &sig).unwrap();
}

#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_roundtrip_and_failures() {
    let (seed, public) = ed25519_keypair().unwrap();
    let sig = ed25519_sign(&seed, b"a message").unwrap();
    ed25519_verify(&public, b"a message", &sig).unwrap();

    // Tampered message → Auth.
    assert!(matches!(
        ed25519_verify(&public, b"a messagE", &sig),
        Err(Error::Auth)
    ));
    // Tampered signature → Auth.
    let mut bad = sig;
    bad[63] ^= 0x01;
    assert!(matches!(
        ed25519_verify(&public, b"a message", &bad),
        Err(Error::Auth)
    ));
    // Wrong key → Auth.
    let (_seed2, public2) = ed25519_keypair().unwrap();
    assert!(matches!(
        ed25519_verify(&public2, b"a message", &sig),
        Err(Error::Auth)
    ));
    // Malformed inputs → Format, never a panic.
    assert!(matches!(
        ed25519_verify(&public[..31], b"m", &sig),
        Err(Error::Format(_))
    ));
    assert!(matches!(
        ed25519_verify(&public, b"m", &sig[..63]),
        Err(Error::Format(_))
    ));
    let short_seed = SecretBuf::from_vec(vec![7u8; 16]).unwrap();
    assert!(matches!(
        ed25519_sign(&short_seed, b"m"),
        Err(Error::Format(_))
    ));
}

/// Normal signatures verify with the relaxed function too, and it fails the
/// same way on a tampered message or a malformed input.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_relaxed_roundtrip_and_failures() {
    for _ in 0..8 {
        let (seed, public) = ed25519_keypair().unwrap();
        let sig = ed25519_sign(&seed, b"a message").unwrap();
        ed25519_verify(&public, b"a message", &sig).unwrap();
        ed25519_verify_relaxed(&public, b"a message", &sig).unwrap();
        assert!(matches!(
            ed25519_verify_relaxed(&public, b"a messagE", &sig),
            Err(Error::Auth)
        ));
        assert!(matches!(
            ed25519_verify_relaxed(&public[..31], b"a message", &sig),
            Err(Error::Format(_))
        ));
        assert!(matches!(
            ed25519_verify_relaxed(&public, b"a message", &sig[..63]),
            Err(Error::Format(_))
        ));
    }
}

/// An S that is not below the group order L is refused with `Auth` by both
/// functions. RFC 8032 TEST 1 with L added to S still satisfies the signature
/// equation, so only the check on S refuses it; the unchanged signature
/// verifies.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_s_not_below_the_group_order_is_refused() {
    let seed = seed_from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let public = ed25519_public(&seed).unwrap();
    let sig = ed25519_sign(&seed, b"").unwrap();
    ed25519_verify(&public, b"", &sig).unwrap();
    ed25519_verify_relaxed(&public, b"", &sig).unwrap();
    // L = 2^252 + 27742317777372353535851937790883648493 (RFC 8032 §5.1),
    // little-endian like S.
    let order =
        hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010").unwrap();
    let mut s_plus_l = sig;
    let mut carry = 0u16;
    for (byte, l) in s_plus_l[32..].iter_mut().zip(&order) {
        let sum = u16::from(*byte) + u16::from(*l) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes");
    assert!(matches!(
        ed25519_verify(&public, b"", &s_plus_l),
        Err(Error::Auth)
    ));
    assert!(matches!(
        ed25519_verify_relaxed(&public, b"", &s_plus_l),
        Err(Error::Auth)
    ));
}

// --------------------------------------------------------------------------- //
// Ed25519 — weak keys and non-canonical keys (0.8.2)
// --------------------------------------------------------------------------- //

/// The canonical encodings of the 8 points of small order: the identity, the
/// point of order 2, the two of order 4 and the four of order 8.
const SMALL_ORDER_POINTS: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

/// The identity point as public key, R = the identity and S = 0: the
/// signature equation holds for every message, without any private key.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_identity_key_forgery_is_refused_strictly_and_accepted_relaxed() {
    let public = hex::decode(SMALL_ORDER_POINTS[0]).unwrap();
    let mut sig = [0u8; 64];
    sig[0] = 0x01; // R = identity, S = 0
    for message in [&b"msg1"[..], b"msg2", b"", b"any other message"] {
        assert!(matches!(
            ed25519_verify(&public, message, &sig),
            Err(Error::Auth)
        ));
        ed25519_verify_relaxed(&public, message, &sig).unwrap();
    }
}

/// Each small-order public key is refused by `ed25519_verify`. For each key a
/// forged signature is found that the relaxed function accepts: R = the base
/// point and S = 1, which holds for every message whose hash is a multiple of
/// the key's order. R is of prime order there, so the refusal is the key's.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_every_small_order_key_is_refused() {
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(
        &hex::decode("5866666666666666666666666666666666666666666666666666666666666666").unwrap(),
    );
    sig[32] = 0x01; // S = 1
    for point in SMALL_ORDER_POINTS {
        let public = hex::decode(point).unwrap();
        let forged = (0u32..256)
            .map(|i| format!("message {i}").into_bytes())
            .find(|m| ed25519_verify_relaxed(&public, m, &sig).is_ok())
            .unwrap_or_else(|| panic!("no forged message found for the key {point}"));
        assert!(
            matches!(ed25519_verify(&public, &forged, &sig), Err(Error::Auth)),
            "the small-order key {point} was not refused"
        );
    }
}

/// A public key that is not the canonical encoding of its point is `Format`
/// for `ed25519_verify`. `f0ff…7f` is y = p + 3 for the point with y = 3,
/// which is not of small order; the other two encode the identity.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ed25519_non_canonical_key_is_format() {
    let mut identity_forgery = [0u8; 64];
    identity_forgery[0] = 0x01; // R = identity, S = 0
    let y3_canonical =
        hex::decode("0300000000000000000000000000000000000000000000000000000000000000").unwrap();
    let y3_non_canonical =
        hex::decode("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").unwrap();
    assert!(matches!(
        ed25519_verify(&y3_non_canonical, b"m", &identity_forgery),
        Err(Error::Format(_))
    ));
    // The point itself decodes: canonically encoded, and through the relaxed
    // function, the same signature only fails the equation.
    assert!(matches!(
        ed25519_verify(&y3_canonical, b"m", &identity_forgery),
        Err(Error::Auth)
    ));
    assert!(matches!(
        ed25519_verify_relaxed(&y3_non_canonical, b"m", &identity_forgery),
        Err(Error::Auth)
    ));

    for identity in [
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
        "0100000000000000000000000000000000000000000000000000000000000080", // x = 0, sign bit set
    ] {
        let public = hex::decode(identity).unwrap();
        assert!(matches!(
            ed25519_verify(&public, b"m", &identity_forgery),
            Err(Error::Format(_))
        ));
        ed25519_verify_relaxed(&public, b"m", &identity_forgery).unwrap();
    }
}

// --------------------------------------------------------------------------- //
// ECDSA P-256 — RFC 6979 A.2.5 (deterministic, SHA-256)
// --------------------------------------------------------------------------- //

/// RFC 6979 appendix A.2.5, message "sample": our PKCS#8 → DER signing path
/// must produce exactly the RFC's (r, s).
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ecdsa_p256_rfc6979_sample() {
    use p256::pkcs8::EncodePrivateKey;
    // Private scalar from the RFC.
    let x =
        hex::decode("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721").unwrap();
    let sk = p256::ecdsa::SigningKey::from_slice(&x).unwrap();
    let pkcs8 = SecretBuf::from_vec(sk.to_pkcs8_der().unwrap().as_bytes().to_vec()).unwrap();

    let sig_der = ecdsa_p256_sign(&pkcs8, b"sample").unwrap();
    let fixed = p256::ecdsa::Signature::from_der(&sig_der)
        .unwrap()
        .to_bytes();
    assert_eq!(
        hex::encode(&fixed).unwrap(),
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    );

    let public = ecdsa_p256_public(&pkcs8).unwrap();
    assert_eq!(public.len(), 65);
    assert_eq!(public[0], 0x04, "uncompressed SEC1 point");
    ecdsa_p256_verify(&public, b"sample", &sig_der).unwrap();
}

#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ecdsa_p256_roundtrip_and_failures() {
    let (private, public) = ecdsa_p256_keypair().unwrap();
    assert_eq!(public.len(), 65);
    assert_eq!(public[0], 0x04);

    let sig = ecdsa_p256_sign(&private, b"order-42").unwrap();
    ecdsa_p256_verify(&public, b"order-42", &sig).unwrap();

    // Tampered message → Auth.
    assert!(matches!(
        ecdsa_p256_verify(&public, b"order-43", &sig),
        Err(Error::Auth)
    ));
    // Wrong key → Auth.
    let (_p2, public2) = ecdsa_p256_keypair().unwrap();
    assert!(matches!(
        ecdsa_p256_verify(&public2, b"order-42", &sig),
        Err(Error::Auth)
    ));
    // Malformed inputs → Format.
    assert!(matches!(
        ecdsa_p256_verify(b"not-a-point", b"m", &sig),
        Err(Error::Format(_))
    ));
    assert!(matches!(
        ecdsa_p256_verify(&public, b"m", b"not-der"),
        Err(Error::Format(_))
    ));
    let not_pkcs8 = SecretBuf::from_vec(vec![1u8; 32]).unwrap();
    assert!(matches!(
        ecdsa_p256_sign(&not_pkcs8, b"m"),
        Err(Error::Format(_))
    ));
}

/// The DER form must be what ring-based verifiers accept —
/// structurally: a DER SEQUENCE of two INTEGERs.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ecdsa_p256_signature_is_der() {
    let (private, _public) = ecdsa_p256_keypair().unwrap();
    let sig = ecdsa_p256_sign(&private, b"wire-check").unwrap();
    assert_eq!(sig[0], 0x30, "DER SEQUENCE tag");
    assert_eq!(sig[1] as usize, sig.len() - 2, "DER length byte");
}

/// Whether `r` is the `Format` a length check gives, whose message ends with
/// the limit.
fn refused_for_length<T>(r: Result<T, Error>, max: usize) -> bool {
    matches!(r, Err(Error::Format(m)) if m.ends_with(&format!("max {max}")))
}

/// The P-256 keys and signature are bounded before they are parsed (0.9.0): a
/// 65-byte public key and a 72-byte signature verify, a 512-byte PKCS#8 key
/// reaches the parser, and one byte more than each is refused for its length.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn ecdsa_p256_inputs_over_their_limits_give_format() {
    let (private, public) = ecdsa_p256_keypair().unwrap();
    assert_eq!(public.len(), MAX_ECDSA_P256_PUBLIC_BYTES);
    // About one signature in four has the longest DER form.
    let (message, sig) = (0u32..256)
        .map(|i| format!("message {i}").into_bytes())
        .map(|m| {
            let sig = ecdsa_p256_sign(&private, &m).unwrap();
            (m, sig)
        })
        .find(|(_, sig)| sig.len() == MAX_ECDSA_P256_SIG_BYTES)
        .expect("no signature of the longest form in 256 messages");
    ecdsa_p256_verify(&public, &message, &sig).unwrap();

    let long_public = [&public[..], &[0]].concat();
    let long_sig = [&sig[..], &[0]].concat();
    assert!(refused_for_length(
        ecdsa_p256_verify(&long_public, &message, &sig),
        MAX_ECDSA_P256_PUBLIC_BYTES
    ));
    assert!(refused_for_length(
        ecdsa_p256_verify(&public, &message, &long_sig),
        MAX_ECDSA_P256_SIG_BYTES
    ));

    let at_cap = SecretBuf::from_vec(vec![0u8; MAX_ECDSA_P256_PKCS8_BYTES]).unwrap();
    let over = SecretBuf::from_vec(vec![0u8; MAX_ECDSA_P256_PKCS8_BYTES + 1]).unwrap();
    for r in [ecdsa_p256_public(&at_cap), ecdsa_p256_sign(&at_cap, b"m")] {
        assert!(matches!(r, Err(Error::Format(_))));
        assert!(!refused_for_length(r, MAX_ECDSA_P256_PKCS8_BYTES));
    }
    assert!(refused_for_length(
        ecdsa_p256_public(&over),
        MAX_ECDSA_P256_PKCS8_BYTES
    ));
    assert!(refused_for_length(
        ecdsa_p256_sign(&over, b"m"),
        MAX_ECDSA_P256_PKCS8_BYTES
    ));
}

// --------------------------------------------------------------------------- //
// ML-DSA-65 with Ed25519 — RFC 10073, Appendix E (0.10.0)
// --------------------------------------------------------------------------- //

// RFC 10073, Appendix E, the vector for id-MLDSA65-Ed25519-SHA512, in hex: the
// message and the context all its vectors share, the public key, the private
// key (the two seeds), and the signatures with the empty context and with the
// context.
const HYBRID_M: &str = "\
    54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e";
const HYBRID_CTX: &str = "\
    546865206c65746861726769632c20636f6c6f726c65737320646f67207361742062656e656174682074686520656e65\
    7267657469632c2073746174696f6e61727920666f782e";
const HYBRID_PK: &str = "\
    9491ea15c863e26fa3c4ba30e00446cff560af06b486922b3cc813381c7a0e8b8f99d3b43fcf2e9c258c0ed1b8645911\
    02482191d5f3b0d4cda97ccdc2cfcfca90f8c3cea5f8a38607f0eb00931964afd8de7762e8ff8640f6ec3aeff2a1a1db\
    89214f6f5839e0f07d1763f1b4d8f622f0f05e6c7ff7ac1e230a5ffc580acdb7b94ba000f3019f4be079e58574ffff8f\
    976c4f3a21a3b3a7fe5e222bc22d5a2ec9b5b118d3d9952a9d71971b02b709b3850e74f2ade47865196b095bd3018b64\
    92110c65b0fb34c2fa1e10fa2e9c9101f766f0329cbda4927a439d7f42883dd04943475fe414b95cea16dd25334831e6\
    11af0ae01de3d31f157597480e31fda971ab789a47e3caeecc2fcff944703628624bd8d9459264837919adb9c1317110\
    4c27cce420b1f7fb14e119bb5951d23e41ac6924481db71948ddf1073816f99bdd68fedef9219ca9d57af8a4d449994e\
    3249dcdbefd5a59fafb8bf000147182909e7b20d33452916a60351c6d2a9b82899c29a127c5d8615daebe384ef67ace9\
    4329bc12e873644cb42428ccccfb917763823d09b826922f4709ec78967a203753d20da38bfa45228d93757cecd529a2\
    7a60b200f4864d03d40f70c33975af6d3ba770e03e6c26d7a6fe8d6c2b5911221904b6f45c7dd687ac6b8eadba292131\
    fdc58841a76263b97976b9a6ff7a0516459b9200bd3a18bac07fd59d7adc5df1e830b259751877eac0fc4bb6064c18d9\
    e70410aa312a537799b7e1d9fcc532538600175d1eba758eca110ac7bddab5695e0c48a56ea6e02e602f9a1d090b712e\
    0af3d840811ef698cd3fafb648a4d24cf4b7166549be5c704725731624a247d69edea6026e2a294c75bbe0b3593cfabb\
    8087ba3d00585c45f83fff6feb6018b1de2e39a41ff3fc54459b846d0c720509ca032870fe1fb996a304828467749045\
    c82b29790505295d4f4e929f0f3c7ff2fb49c0aa249c462b089d8b3ea942d1d805508705cb94fd8cc183b957c9a17d8b\
    d97c081f0fa68526abde22940df16c3ab72e96364f4e870b7e085a3bb50bfbbe8f7664ee4fd6730001d2de8757fb0fb1\
    9fbde26a04b45f2df6ebfa3249976c636e3b51fd515c1004456295a257259c0f4ea51ad8f47d4783259ad39870d465c3\
    9c58af0164ac2ceea9a8e85cd8c16e67e9298c96398d0956d4859e731616b55873c5d2509510598ac04b2b9e7fd0051c\
    e446d67a908d97a382a62e65e3d4fc4d4d4325b672e15c588392a24eea01def6731ece04a9bdb957842707baf1037dd9\
    37c7cd15fc5e5250ef4243933c9f47f877c0e50004df11472bd6a2d50711e098f3a7afbe78a1bd958020c50bc2e78c8b\
    2cca141ada70f662f488017f437960a7dd649f4ff9075149b0a83a9f48b8f38a3c7c7c4595c3156f977f37da9062fbaa\
    655d6a8e332bb358748c1212037c4c98a2ae667532bc95633943a4789df2b3e4531a39a67ebe025bfe7b14155bbf6155\
    1bcdd88eb148f597d6fc5972e306dab4a4d74f2132bb2db83093be9791f20f56410093d591830d8e67d78f18380f0a96\
    0b2905692ee66df1f27e95313c3c4ebeff33c9078d97bde63a7510caf31b1705d81fdb573690516b9d63ffaa1d8f559d\
    6305c75a5bc85f4cb2786da97fb9fed79a9e6b9b7f4b6ef42955d5d13a40f983f7bee107bccaae9cb10c5e8458b5cfbc\
    42418a1c6035320ee092d73b430662643c5b733a8c9376bb507af33f5562c7b0676450f1aea83531ca53c142f4d77d88\
    e3a01c34c9bca257edb7f99c562df2f52fb50ed7e9f53f53887bc373a26260c893aa9a6a1d40764ddda8cc1f102649e3\
    f520c8dcf439794c23cd047e0c216fa250243552fb73e937555b8e00ef0fc2dde6710c7f25b55b6c4d9960bdb4dbc458\
    8b93e2c3c2540c0376abe9c6fb45ddca1b64327a03531f31573acf6d0bcd9a1a59e4a962b5af4ef29f4de5891567eacd\
    80f575f9fba578620d2ae54af0656c3213a2e0312b2a0ed02255ce196ce45bfe88329318389e770951690db2a5c2aecd\
    38d2a6ab3794c2069559efdbd7ae3892749d9f20dca60d12e3d45edfedbde106b5d9f1ec8353db5601b22eea34a9d052\
    9abf980641c51e24e996bea818a7c1a9faa3656302c275b208bc89b3296a8e76c746b81f9a9ba34d6220eddefba81681\
    1df54b8bc35bdc2b31330988d7556696be0fc786985ddb4a9f1690f5e6ab09346fdb8e095f0d0a5ef8b88e5fa8c16a7c\
    0dd2d0dc91407d998df36a83733d4968e4eb695dae309166b1f23503a420d76e8bea55b4a5376323fffb316b43cd36ad\
    c5b009bd3099ae1184550612ced253d9a2eb51c80e62b98e88e1fa5690cab676289a76e2246847339e3a1aa3b08e837d\
    53dd60305e9bd8095f923c7eb0fb72332525017263927510df9509cccb06c651660dd97957a505745240654511422508\
    2b00e0d65db826d2ba3abe2596149c909dfb086b6353c4b0b047b4f42fd29d35c73fad6e50c81e09f2a16555088d933a\
    d27c32c6ae005f734c5d37a4033fe3e14beb2b26dfcae7962a2889f1dc269876a67c52ca90d8dba008ead042739727c5\
    07ad85edab0213d46252999c0066a0f43cee7fe4e7df930c8abfca4f594c24caa6c8ee35f2e2fc0e7accceb30e35e4c4\
    52a8af92ff6672f236964f7b0c03430572c2beafd3345fcf6718e51aef30c60f4fac9f9580ced1429e3ff3f08eb4499b\
    aa86c6cd1413bf183aa8ff83af3dfe7e221422fb16c255b2c479373fcea0299242c814ea188183f83627b13c96303ae1\
    21c8dc1e1f1badfcc83ffbd5d8504fda";
const HYBRID_SK: &str = "\
    23a578205289555e65ddf567601cb4715fb593a7796a8f71d668c3bca876d93760e9741f5fb8a68b3c490b93e4aa0e5d\
    82206ef3b8e2242e1bcf4729f2e146aa";
const HYBRID_S: &str = "\
    17187f0325bebc35043816918d982f85c801256c591bb177b2b93e3101409fce9ada23721386a8e15a2b74376779e91b\
    21645639994bee8453746f8bcce8da11a8c3218c81a5b9e839645f26e7a2cea71f6bd27486cf44f98cbcdc93d10e5c8b\
    866e75d8f805f8df6783c6f5dd3846a9ddb8c5168c560e09eccdac65e3c77cbb14468efa310c32ccc2374ae0736a7d70\
    4327f11e3c5c74f1a8f3b8174019a4598a5bc7895b4ae7e07f68d27e5f76608b5b94a03237a0e4e5a53f54ec1bddca7b\
    e5e33e4d2ec9a4a5fc1c88346e4523d8eab0ca66ebd5af0931b93b5bbc4c53e39c00545c023f9eec9bb5f9380f1a6ec8\
    7c32ab8cb0fa0d5b3d3306787e7af9467a3221558143ebdb3462fa1164631897356bb58705501b1c3acdbf5a3a45be9c\
    c2718cbfec015018761a7e1ad3f8e0201671edb795585fb51303917acc30b984478babe6b489179268bb3daf53713703\
    ca34c0d45809c61a647b408c598e241dcb38fb6a0531cb27869c761f4724ffc5d34e0d2668cefb4101e19a4779455740\
    3069db8da4d240f34ea35a2d1d234bfa4a7c4c82e23a809ea112b3ca94d17c9f3033dae78aa033cda616f587dd8ca381\
    b7969c3240af4b1d1b52e179dd5f672202e000e645c76055d8c04940e882f794a726927c48c485b90264e8e48bcb472b\
    9fc996e360f8d4a486ce8c534a140cbb74b4bfe2d8de2b788b182015052141dd6ead5a4a0f422ee2eec06698361bf1bd\
    27d7230e9da67adf05e818c428a65b55983562e8673e22c845cf578531c0b6911a8e3c263a24a1963adc0eee73624f93\
    07fde76c20b3ea6fe0cb4044c382c2ba2a2d2aa06b491e049eb8234d27c14435c4b92172fa4ac9ead1f19c72a4c1bc6a\
    2c079790f38feca5fc3a7ce8b6ec9eb61b6d5f8254834e947d2f535464bd8f2edd4cb241cb456f6594839f27cad65c9f\
    838a4570f1861e5c87e227bcbe5af22295db3a3b0cd8275a2436211b420f39226049025451622c2fac05bfbbdc2e901d\
    3e538aa3c3ec06aa7a74eaf62441f7c479000c2537690b626ee4f6e4a64d9982da6a76fcfefc028e015c2dada585e09a\
    29e1f03d1c2a28b53d6c96d7f663c967fdff315934a1cc996ff225d691102f4a0a9297295ffff11a08096acd42b6f405\
    4493ed24d0defecb2784643bc9f1f303517d4dcf6309f847337c45c17c32a68795d516e93f15ddc1051f2f360d55f565\
    1db95fb504d88df0409ad42f9e7015131c0f51c3e13fa242ac87330d4e2558fe79c497fd6e935de37ffeffab9ba7db6f\
    d984d07afdf5c4cf77ee7559a810ce3e8cc915265a1a7baaf69f9620589832d8df84ad89d1a4d6416a4322922af2bd6e\
    1b39e44a323f361526ba954dcc6e5e941c52ad37c9221cde9765cd299b75c839255fc19a0c396b2bdc91aeee9d4a66c7\
    36798f3b5aa07cd8decbadef7fe79da169ab0b35150edef8ac1033921544bccc2f79dfdcd67d0154a2ba4cb960cc5235\
    5340f0236f7062206aba53087804ce447002ea8151344e02424fdf816c49728fab00a3c59bfd7a4b9793fa2352521130\
    43b0d172b16e118f80a3c9de815271ab93cc5e188a235314d36805a183049908be0eb88730b0107ab2a5509d8fede711\
    c8e0b2f93113940b326891f0943ae541b00456720789dcc82c73234475baaa310f676c806229ecd25da7fec86c430670\
    0fcb13f87f326b826278eb68d0aa48d671e7b6f33dbb846025a4019c87ae3d66d031809763fe9a874fcbe3e82722b9ba\
    c8ce06ea5defa2fba9a949eb58ef6ddcc2170130e8698bbe89215dd6260d132ecf3cb5655e8b6de73b3d4cc4dd94c259\
    8679f012bda38aec2f5e83d5e86af8fc22d45f3c343764a8e271f005b0de4967aaf430952772a7adffe6321ba738d2bc\
    d4d663d379c148ab84b703d92a1b5156e81328d4a1f3c14c5e7ca673e6f134dc9d8465bae9f070f9d00550e3c387d1d8\
    008052a4bb8f1c13b1b0777ee5e00b95e7778239d21e1f7dd2d4e57dce1e046d2771c90e4232a7f4c59e8d4e112f275c\
    d275a1b0acc9ff3162722c79987fdc8d4a1ab3a7a38543cffdee7ab32ec54e7a8ae95fe767f97d6df09da668e49fa8a2\
    d625e92d5cc394f8d48c11b066a1b834ee3e844cea3bd0a63e4ea612b8cbbff0f0c4b00e20ada00ebf70ec4780b78da4\
    33ca68a0b2bf1701a24f9b3ce9de503704b7817b081a3ce49181b7b8f35a3b20ff9941f65e72e8d1623e656e98c08530\
    67dd17204fdcbe8253f88f9bfaf4650b3e6eb9b1120140efd8df4b4abc599112be90f2491972682ccfef27a7997cd507\
    d34136fedf3fc13857961e13f9678c3b9413a3849bd350975b3a54a57466c31c4b9bbd9db992d5a367b00e552e95ad48\
    04c53850e3c8ce0849435638d653d7d276dd9b8c42fe965501832de56beb1d62fdb00fc0e8427b444a50f1ef16351673\
    f34e140ebf6875e705d8eeb92d22994d3d37eb652a89b570b039006b6a5ac67eb696e480b82da389c2c27570606b92b3\
    d871a371c6685308b4b00334c2d61eff9704ba5cce400bb562bbcda09a48ec0948218ba411eb3246fca46c61bd88be51\
    ab495cb56934d09f08feeef03a7c496d0c233e7472360f7cf02d9f1042d1f2e017776294d3e277ccaeedab1350b3500d\
    f62a8626e39b1168fd1f4151739a50dec96863e1c1bca11ccb7b33ff60a0330a6ab7f9b93689cbbd022e89b6cabaddb1\
    47e9a86b862824ee78a8a9c15633d71d9cb682581548b3096dc31f0dfc8dfa924a5a5eb86fdc79175f43ff05022f416e\
    c10d35b8b0abb37760ee371f3173b3c7af06573037bc1071a1ab69b026671d53479daf873e19a89cd6990f5eae9ec259\
    a90e4a17974a7aa272b38782fb0b0430fd3ec34bfb1f64dad176cb2ba827e7a14d7815cd0810281d59909344399cb98f\
    e59bfbc6623220c4bb2eabe9db26fa1872b69f642fdbeb4a61b2047eafa5e0520ca7cff6c7bb5c682a010d9e8d00c69e\
    96b934d13a640d551721ab8d550135a26cb3b7fe30135ea7f3a6278ee0a1bc2fac2e4127b6c68012728700da88ccf0ff\
    59e33ff4b01227371e765b9fa9b180da280adfcb701c9d6f0701ed68a098c7a0b3a10bce87a4b2757c510f884c1e9ad2\
    94152dbfbea6c6d07111e06483c8812cd561984553aa3ef406bb32be8281a7b0cc8af8169fff2f1b916267494b009c11\
    ff8f4ca4c14a183c9f826b3bc566c19ae9a16079702032931fec10d0353e455732276e044cc6eb3cbf010e313affb663\
    ff16b7991b9604e624929779ebd7ee13f9545a8862650fb7500835e0994cb05bcd2d301dd4364f851fc6ea5a8dcbf7de\
    e8d6277d41ccfaa6c97386990abbec6738bdffbe75cadce6c4a084a9aba37885420e398a83a0597ecf11016434015621\
    6f8d8c0009d3b768aa82bb52531963bae6856479e3b4cb9ba243b9109bd0cc64e0d920f68581161ba5d156730558a333\
    0c70d540b6c3be7f75ce7bcc34005764ca74596c3851ac7005ad2edc07881e7960eacc6814d8b3f5671a180bb6b6b1c3\
    82374ed70b029b1ba5ba7c7398e90120edd56ab73b72dbd3b48d74c9609f80c2474d71f86824dbbad508801c3d8c5dbe\
    49932eaf3bebca03968e109a7b0f0fa29549df6d175333ab29882217d431fc5859474f7bd9ab4eab9d8774e0e5fd65f2\
    dad936af33f52cd1d6872d0ae7d17089436e6d66b7abb653674b1a180f5cd1ed906d818073d32030a5c1f66b61b8b75a\
    ed5df912133f3001c467ef1093be4660fbb711ff3f9c9cc461d2462a588db5a158fa2519bad58b36e30441c21cb91981\
    4611479c8ffbe5a9024aa236bfa2717b59f887f4f336aa6c0bcb2167b7b0b0954d0d0f31b9ccac50f8ea56143aa4d321\
    c9d7544a8f9a8c99bd64e5c75d39a018e4b876d15a8c8ef94001f1cb310c3c283b00c4d0d49395d923ad82a04ed4c844\
    289202d86e3a6425b431392545d43e5607037b965de33bf2dea607bff27970acbc3a22d9ffdd01351f3f7a1d73c9c446\
    f412c40f99cd273a5765998a81b4eb7c83dd1ed8e8e149efde75ef9f9effc7e14a7a071b94c3e55197a6426c52174398\
    eaff7df875d0ec8fac618d2d2bd8fc2f5bf35245289f050109ad3e850c7a7a583b38c27684b4c114ff2449d23ecbba8d\
    d139d8d122fa7909b56b230190afe0789a4cc8a007a5430cf161d1d302605b3da4b8114d6d3e860ed1777fdbea53bf9a\
    f4d9aecdc522c620c8cc49c503229e37448520391e8c891aa6301cac5b9644df250acd928f3c21e8b4394ddbf702174e\
    e5b80d87d69150b5988d7aa4d399152d9c6fe8e36e5a13585918551b6c310667bd905daee8f2b16c5f328e67e44dd9ff\
    a55cb240a811ce50a654f5f442ed1b1408d79a181cd65cd0601902316aef225379e3e6b617137bd6c3042ea7facfd709\
    54f29242de49ce04c8387ca06250ad42a675c329ec0bf06cc276244f5e65259b0f6b3e8c431889c26391e17b97843ac8\
    d690fa056924d4501fcc19c84b4b0f560134caaaa1c682f65a5550a9fd3569ae3790da191f01c4d1f4899f29e4e2045c\
    06c8a75879b0fc0822d36972b4d75d3fa3d42ac35138679165aabef805c92ebc1a3b6d8dadd904072d3132353d4f9eb9\
    142c4a76161b58e00102131f72b9becbcfd1d9fd0e3965798eb4d1d9ee0000000000000000000006101418242d4be430\
    a76bb7184a93be676ec1f2a2a7aaac46dc75087c90f4cad5ed5dce888de46fb37df48a861072de770367ce90a16eefc4\
    8cb5b580d7a19b46d21af94a05";
const HYBRID_S_WITH_CONTEXT: &str = "\
    af799ae0f54450dde3c95843d1929ce5d499d1f06f3ef798ed38f931e3598bfaad52940a7724c7d7c72e052768f60851\
    c195643fc12c94eee1cb98f3d88231648a50f522d2d0b21c6f247e883a083f7091a21f2e311d717ca2028adf9fc4386a\
    7970cb2fc57301015370f0f31da403547e528578b0f99ca4be0ea26b1630aeda7d9a509caae86edf85f2f0cecf2f9668\
    d27b080e6645cfb8220fbb8b1f59434cbf5628cb37f141f4932b93cb50407e2963f4be5f75cd572763c8586d3ae3b64a\
    86dcaeb188c989b491d273a58723db26a67fd005e68b9ba946c2463fb00922d2816c6584b00c4bea1d17321282c21f70\
    692ef4cd77ec34176007d59acb885334d90eba0572944852b45b56ff8ce5d7807de3b4b02e06721d0cfc185233832a31\
    85b468df7805f3406d738dc3a1d0fe4ef8f55a6e21d029983cd95349a471707c69cd236fe2ae054f1b5201ef987bdb36\
    24533f15ca9f01beb3f06ff717234fa67dc1bcc9a8100372f4c10a8ade55ed655f2146e150acc12436804c8593b0288e\
    a6f27f7b0180869c0faf4d364ff02ded6e4371c099fa32acd1e946edaeb3b69ba7cd5eecc0f9a9e09ad600f1237ab772\
    15d1b113c30691214c1ad5a8c751c200ef0e627adad915e8ad4c4afecc8e04c0ea4556ffbd4712814c0865f5a10ada25\
    d56cba675b8c03642781d1c0802c9afb116731b38d12bf1b0dae4de6c9434bfd1a479d22da1cade6ddc488ad217b135e\
    26d2d851db3a7dfbdcd3407bf5d252bdd5d76779a48cd0e7b4b132d522f4597948a054aea9cd301f6cf147a70ecce761\
    2e8f2f5f6f6d5b46c231a6bed05e4868cd321e76498aad55137e4da3119439f16e8e759301ed014ed23a561ccf7cdc85\
    8143bffc79ef4d187d9dae1975582a2d57d8bc105e608070cf6516aa2b63ebeaa247cf05770edf1e637f4d4727c5c3be\
    f21050749d4354b7229b67c50863346260e8182f1bfcd82245e450664ac156fa9e997cdeb37c5619a36c65d15f6a3187\
    fd222f2ae070c11b4e4f51c68f36ffb469b6effc86182fb4097e2a17da22eb3b88fa9b5da34dd35d5668199a62c06f5d\
    8852b216965a62acdfa193ad181ede34b4863e4a31259a92ae401477f9546a64f99d04a222a73cf9ec0b2268043951ee\
    b3a012ba82b2268fe7bd057d70edd2bd7ca4d363e975697902ec2590d0c701af766a7f5a6375871b176ce310f1ef59d5\
    8b2d0fec0a37aa0c8f06cb637c0fe7193f846e6eb535aafca99472f0df36e393ca49965d465673c951dd820bcb3e2c4d\
    44afbed7925fbcf0ee02f41d27470d3d1063707dfed5c69929df0ca7630c66ccbfd4321e047b43ff2486b0961906327a\
    1744ce7df4472e2d1f7d7788ee07ee14f96f28d964ebdede70228a5274145dca7c54b33a2e9a6503f3f3dcb051306536\
    6d20dadaacbca079a8f21fe040e0d9b1c0a8b0e5ce594279e3a3c871002b4e14d97e6d7bd9146131d65a05c63f35dc75\
    095c6fa333c63f4f96158af48dfa3508f3dbc4c150a9d585b745dc84a8b27ee34935c1f6e0131440498b0b7105e8bb4a\
    06aac75a9d86a40ef0eb51603258954c261eb01377e6915332e696b82f9beaf8f8a8a3d3efa186010bc59c46f287cb87\
    30caab36ace8c7f57ffc57c197eea2556a7aa5890b34351d9105445ab4e9a759c9235845281442fefa7c8d24124728d9\
    576a21f21a3d9142ca51ee0911db02a6543dee3f86ecee8ed9fc0707e521a356d858d4711fe7886a3a8367c1cdb61c85\
    05a1e40b1a55433e07e3937ed1ef9f8aea4fd491e5ef5ba84f72dd102bcfe5a2b052118e6c4979baeab0bfbafb602866\
    c5f88dcb4a347639df500a559cace97e6ab153e010b36c7fe3be15d58c86aebf171c303a0db39cc71e457879995a507e\
    8c60b535ae2332ed818d992757ec8b9095d8143e2bc5d59bc8d1d1a6f5ac502918e89f014ea16d12261bd8ad7510268e\
    aae20d7ad263ac85b7d3b3cdb7ddbc7299208260654f306492fc870e7432888367be999d7f84c5a0144c622ddb105c8c\
    843ecf0b410aec36e15561411406b6e5d6f61241fa2a8170ab89cf6bd912ef3ca34dd68809d30f8560ad35607c19c3b0\
    02fe6bb8972af4c6e941e9fe4e2d172de6c635ea69e13d40b6fc79fa91f67646c8703e5ad63cd2d1702fdb332627d081\
    0b9fe34775b212353056c61286c0b19e3d9de44a01dc46a27aace694e6e3454a526e3b8e0824f685795085e593103249\
    32be9a75ada704df118270f1f1f387e22cef4eeee10d2eeae32ac8b21b1db16ecd0013b067e629d6b6b95d6a69d3945a\
    1a989f82d70c67c86a81af82bdac290342efdb4d8205cd3414d4f565164bdeb47a5ff7582a0a443e11b53e766eb994fe\
    e547554d3edfc0aaa3b89e3727244e14385098a57a29d976949602b82b258120ed05ac2354a68d18fa634945715da4f2\
    8fcd08cb3a1b21433d61e34ed30fba0baf0ae1d4e2bfdfbaff4fd10ad63040297e412d86596e8421523f58198ad31dd5\
    6cbdf3192792777e6d05e76fc85aa581515ab769aac16577245d5f92933c73d09141230edd14aba2ec52f01c33666376\
    71bc5c851198b7cdfa1691653ba8381ee69bce6409af9f3f5f0dafd3440797b851c56a04760584607383c64090b2586d\
    8e63f7b5ada521cf0db3162917f7bab435b61120ca91191991005beca3b7f7f991294836479dad9550d069d989733ea4\
    147573bdf76e7e0ec88b61afdfae6bc3e4cfbf95bc23531c011115102f715c81900d1ba681139124617d74d340081a1d\
    c98b6faf7d6a18724bb4354f6f08e5ea92e7226aec7eeb794586b290becb82251cabac2a678f651d6bc8e45a74ebe992\
    5728fa8ee37576a2ed6d09695dac4e1f55ffc79633f9948a18a8c37e2bf57c968352be354b995ac8df7a9b61793d2d26\
    66f66a948cf0163f84094d868997292ee76396010c7895f6d8d2f159a7fa85ae533bc4dd2c8e678a2eaa380152904f84\
    c21bad457e33bcdc5d544e698ee7ab378f9948bd490a3ce87ac09762a829cc9d68068317b84651350583995806b5a328\
    296dcbcc7135a10e2c32dd2acd36db18052d604115445a3812873239b171696258ffdd481ebd16133d7c4e96412dcc5a\
    5e8269f5de6a35d2e0f3e8dbad61968fdaff23cfdd50f1a7d22c7c2ab309ea044a123330e68b7f844d5f0deab6138c12\
    773095dfa2076b100c08497ba388e87c4ba1bac654032c268821c794254c42f5df2beb7504d7576fd625929d22828cbe\
    a4d40ad26456870aa3372f072cb9ee6bc0003b224cd0a21ce9464551e4556e1ef2ececffad004069902f9fd391a73208\
    e37fb68b24f55fcb489122fe5ae17d278af46f01645e1055dff7a7be0c4fbf10627f98bb489b29688549d932b899b261\
    8354ea6bbc1a1a567748313f5fb4087a3e1beacaf43aaf354147ed362fb30327d322517c57fdd3c38f81135b9292b9e7\
    5c4967f27d7da759e78f0a492a0fbfdb8878af106d3482bfd8d08ff48e47dffa6d9f0c7e9e90763d85fc8b2185ab3adf\
    626fae69f13da5f043bc7f4ac0a0ded8e9baf68317b1197eebb580b8e0f63dfeb6a0fb227afb32dfa21939d28b0b4c96\
    9cc3a25814ea3ec25120ad19e0fa606075fb0279225d73714380f65199221216b067d019c73f7508f1bfb812c94519de\
    efafa532a727cec51582e98492a97213e7a35c997059cd977ccaa6809a982490530862eb8bafd4c4f52329c3bb32c469\
    451114b102d5fe19b30b8e7c9afadc38c62d08d9e6fd33d81186bab78ec0e005f9e6db8e5942c5bcd9105ee33c2b63a0\
    322dee7da729dec9869442d2e56273638f579d4276e406ecd82979364d8f8e08365f5d43803f5adb51e9337f3ca10d52\
    9a8c55b553af30f0b5ca07a0b5ab7c350bb637fe11896ce43eba58a3b84d96be35429dc71a0fed91cec10daf68420554\
    18aed19c0cb5cba87ba8838476925688eaae90bb819fd8d8a578bd7743ef70699cfcafb4f4eda264314b097f483119de\
    add9dd4c7800f5f515055f2f2188acd76cdd51a15d8af23a2ef96f1987024a7e1dc9f2dce291599826b2a14bcc60038e\
    b7b1a4bea062cb45b3aeaab11280ac2ff7ead27438ba1951aad0cf3995ceac5c4c2707970e90fd7b31ff8903e9035b17\
    fe9b4ba2797e0803fba6f0a7c1306b2ed6f5c79d852f086fbc48b7637753a11d32bcc8f0e3f6cbd886e1d82267218d33\
    111434d45bbd3227d3a919c324936e4fb967ebcd473f2d5d2de88b03b3407fe4111bc99fe729b7d2d6b0f3b293ca5090\
    d994976a53fc689457777ebbb4e55474245add7f6b879e5a78bc64ee6418e792c8b0a32648db7c3ad4d4a7237ed2ca94\
    2a5b8baf12666a5477cd6c81b18ac44f7d92a98ec7e1b1bcf91694d72213c17510bb32dd239cdd063fe10a85e4506dc8\
    5dc52613ea34e910f127b9a95fe03541f0fcea9480d5f6931e00734509f6b05286b49b1700b732763bde7ddbf07a44f9\
    02dc2f6f4f47a17f1d700a6d7708eef2a5b312ad5f5882b1340653d58ad05ee07a546fcdac950101436ec0de2f3f94f2\
    b744415d7d01a209ffc0d44b54b42ed63c625a083a9a26955067d8782cdb9dff40577d8ad41f31346e798aa0a8cadddf\
    1a1f23285a828dc7d4e6fe495458aefe0f1a2f3f668092a4bf104a768eb0bb000000000000000005101b20292ff6ba2c\
    fb9cc70ede2321f86c071170f4d78440f445daa176d53bb8f5b82706c2d2420d4729470df46505640a5a4032f4f6a943\
    bf7df19c7f3741816ab31d6203";

/// The two published signatures verify with the published public key, the
/// public key of the published private key is the published public key, and
/// a signature krypto makes with the published private key verifies with the
/// published public key. Signing is randomized, so it is verified, not
/// compared.
#[test]
fn mldsa65_ed25519_rfc10073_vector() {
    let public = hex::decode(HYBRID_PK).unwrap();
    let message = hex::decode(HYBRID_M).unwrap();
    let context = hex::decode(HYBRID_CTX).unwrap();
    let s = hex::decode(HYBRID_S).unwrap();
    let s_with_context = hex::decode(HYBRID_S_WITH_CONTEXT).unwrap();
    mldsa65_ed25519_verify(&public, b"", &message, &s).unwrap();
    mldsa65_ed25519_verify(&public, &context, &message, &s_with_context).unwrap();

    let private = seed_from_hex(HYBRID_SK);
    assert_eq!(mldsa65_ed25519_public(&private).unwrap(), public);
    let ours = mldsa65_ed25519_sign(&private, &context, &message).unwrap();
    mldsa65_ed25519_verify(&public, &context, &message, &ours).unwrap();
}

/// A new key pair has the sizes RFC 10073 gives, signs and verifies with an
/// empty context and with the longest, and its public key is the one
/// `mldsa65_ed25519_public` gives for its private key.
#[test]
fn mldsa65_ed25519_roundtrip() {
    assert_eq!(
        (
            MLDSA65_ED25519_PRIVATE_LEN,
            MLDSA65_ED25519_PUBLIC_LEN,
            MLDSA65_ED25519_SIG_LEN,
            MLDSA65_ED25519_MAX_CONTEXT_BYTES
        ),
        (64, 1984, 3373, 255)
    );
    let (private, public) = mldsa65_ed25519_keypair().unwrap();
    assert_eq!((private.len(), public.len()), (64, 1984));
    let longest = [0x63u8; 255];
    for context in [&b""[..], &longest] {
        let sig = mldsa65_ed25519_sign(&private, context, b"a message").unwrap();
        assert_eq!(sig.len(), 3373);
        mldsa65_ed25519_verify(&public, context, b"a message", &sig).unwrap();
    }
    assert_eq!(mldsa65_ed25519_public(&private).unwrap(), public);
}

/// Signing is randomized in the ML-DSA half and deterministic in the Ed25519
/// half: two signatures over the same message and context differ in their
/// first 3309 bytes and are equal in their last 64.
#[test]
fn mldsa65_ed25519_signing_is_randomized_in_the_mldsa_half() {
    let (private, _public) = mldsa65_ed25519_keypair().unwrap();
    let a = mldsa65_ed25519_sign(&private, b"context", b"a message").unwrap();
    let b = mldsa65_ed25519_sign(&private, b"context", b"a message").unwrap();
    assert_ne!(a[..3309], b[..3309]);
    assert_eq!(a[3309..], b[3309..]);
}

/// A signature that does not hold is `Auth`: a byte changed in either half,
/// another message, another context (also the empty one against one that is
/// not), and another key pair's public key.
#[test]
fn mldsa65_ed25519_a_signature_that_does_not_hold_is_auth() {
    let is_auth = |r: Result<(), Error>| matches!(r, Err(Error::Auth));
    let (private, public) = mldsa65_ed25519_keypair().unwrap();
    let sig = mldsa65_ed25519_sign(&private, b"context", b"a message").unwrap();
    mldsa65_ed25519_verify(&public, b"context", b"a message", &sig).unwrap();

    for at in [100, 3309 + 40] {
        let mut changed = sig.clone();
        changed[at] ^= 0x01;
        assert!(
            is_auth(mldsa65_ed25519_verify(
                &public,
                b"context",
                b"a message",
                &changed
            )),
            "byte {at}"
        );
    }
    assert!(is_auth(mldsa65_ed25519_verify(
        &public,
        b"context",
        b"a messagE",
        &sig
    )));
    assert!(is_auth(mldsa65_ed25519_verify(
        &public,
        b"contexT",
        b"a message",
        &sig
    )));
    assert!(is_auth(mldsa65_ed25519_verify(
        &public,
        b"",
        b"a message",
        &sig
    )));
    let unbound = mldsa65_ed25519_sign(&private, b"", b"a message").unwrap();
    assert!(is_auth(mldsa65_ed25519_verify(
        &public,
        b"context",
        b"a message",
        &unbound
    )));
    let (_private2, public2) = mldsa65_ed25519_keypair().unwrap();
    assert!(is_auth(mldsa65_ed25519_verify(
        &public2,
        b"context",
        b"a message",
        &sig
    )));
}

/// A signature whose ML-DSA half does not decode is `Auth`, not `Format`.
/// Byte 3308 is the last byte of the ML-DSA half's hints, the count of hints
/// up to its last polynomial; 0xff is above the 55 hints ML-DSA-65 allows, so
/// the half does not decode.
#[test]
fn mldsa65_ed25519_an_mldsa_half_that_does_not_decode_is_auth() {
    let (private, public) = mldsa65_ed25519_keypair().unwrap();
    let mut sig = mldsa65_ed25519_sign(&private, b"context", b"a message").unwrap();
    sig[3308] = 0xff;
    assert!(matches!(
        mldsa65_ed25519_verify(&public, b"context", b"a message", &sig),
        Err(Error::Auth)
    ));
}

/// Both halves of a new key pair are drawn fresh: two key pairs differ in
/// the ML-DSA-65 public key (the first 1952 bytes) and in the Ed25519 public
/// key (the last 32).
#[test]
fn mldsa65_ed25519_two_key_pairs_differ_in_both_halves() {
    let (_private_a, a) = mldsa65_ed25519_keypair().unwrap();
    let (_private_b, b) = mldsa65_ed25519_keypair().unwrap();
    assert_ne!(a[..1952], b[..1952]);
    assert_ne!(a[1952..], b[1952..]);
}

/// A context over 255 bytes, at signing and at verifying, and a key or a
/// signature of the wrong length are `Format`; so are an Ed25519 public key
/// and signature handed to the hybrid's verify.
#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn mldsa65_ed25519_wrong_sizes_give_format() {
    let is_format = |r: Result<(), Error>| matches!(r, Err(Error::Format(_)));
    let (private, public) = mldsa65_ed25519_keypair().unwrap();
    let sig = mldsa65_ed25519_sign(&private, b"", b"m").unwrap();
    let context = [0x63u8; 256];
    assert!(refused_for_length(
        mldsa65_ed25519_sign(&private, &context, b"m"),
        255
    ));
    assert!(refused_for_length(
        mldsa65_ed25519_verify(&public, &context, b"m", &sig),
        255
    ));
    for len in [63, 65] {
        let key = SecretBuf::from_vec(vec![7u8; len]).unwrap();
        assert!(
            is_format(mldsa65_ed25519_sign(&key, b"", b"m").map(|_| ())),
            "sign, {len}"
        );
        assert!(
            is_format(mldsa65_ed25519_public(&key).map(|_| ())),
            "public, {len}"
        );
    }
    for key in [
        &public[..1983],
        &[&public[..], &[0]].concat(),
        &public[..32],
    ] {
        assert!(
            is_format(mldsa65_ed25519_verify(key, b"", b"m", &sig)),
            "public key of {} bytes",
            key.len()
        );
    }
    for s in [&sig[..3372], &[&sig[..], &[0]].concat(), &sig[3309..]] {
        assert!(
            is_format(mldsa65_ed25519_verify(&public, b"", b"m", s)),
            "signature of {} bytes",
            s.len()
        );
    }
    let ed25519_seed =
        seed_from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let ed25519_public = ed25519_public(&ed25519_seed).unwrap();
    let ed25519_sig = ed25519_sign(&ed25519_seed, b"m").unwrap();
    assert!(is_format(mldsa65_ed25519_verify(
        &ed25519_public,
        b"",
        b"m",
        &ed25519_sig
    )));
}

/// The Ed25519 half of the public key is checked under the strict rule of
/// `ed25519_verify`. With the identity point as that half and the identity
/// forgery (R = the identity, S = 0) as the Ed25519 half of the signature,
/// the ML-DSA half verifies and the relaxed equation would hold, so only the
/// strict check gives `Auth`: it refuses a key of small order and an R of
/// small order, and here both are the identity. A half that is not the
/// canonical encoding of its point (y = p + 3), or not a point at all
/// (y = 2), is `Format`.
#[test]
fn mldsa65_ed25519_the_ed25519_half_is_checked_strictly() {
    let (private, public) = mldsa65_ed25519_keypair().unwrap();
    let mut forged = mldsa65_ed25519_sign(&private, b"", b"m").unwrap();
    forged[3309..].fill(0);
    forged[3309] = 0x01; // R = identity, S = 0
    let small_order = [
        &public[..1952],
        &hex::decode(SMALL_ORDER_POINTS[0]).unwrap(),
    ]
    .concat();
    assert!(matches!(
        mldsa65_ed25519_verify(&small_order, b"", b"m", &forged),
        Err(Error::Auth)
    ));
    let y3_non_canonical =
        hex::decode("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").unwrap();
    let non_canonical = [&public[..1952], &y3_non_canonical].concat();
    assert!(matches!(
        mldsa65_ed25519_verify(&non_canonical, b"", b"m", &forged),
        Err(Error::Format(_))
    ));
    let y2_not_a_point =
        hex::decode("0200000000000000000000000000000000000000000000000000000000000000").unwrap();
    let not_a_point = [&public[..1952], &y2_not_a_point].concat();
    assert!(matches!(
        mldsa65_ed25519_verify(&not_a_point, b"", b"m", &forged),
        Err(Error::Format(_))
    ));
}

/// The checks come in their order. A context over the limit is answered
/// before a private or a public key of the wrong length, and an Ed25519 half
/// of the public key that is not canonically encoded is `Format` even when
/// the ML-DSA half of the signature is broken, which would be `Auth`.
#[test]
fn mldsa65_ed25519_the_checks_come_in_their_order() {
    let (private, public) = mldsa65_ed25519_keypair().unwrap();
    let sig = mldsa65_ed25519_sign(&private, b"", b"m").unwrap();
    let context = [0x63u8; 256];
    let short_key = SecretBuf::from_vec(vec![7u8; 63]).unwrap();
    assert!(refused_for_length(
        mldsa65_ed25519_sign(&short_key, &context, b"m"),
        255
    ));
    assert!(refused_for_length(
        mldsa65_ed25519_verify(&public[..1983], &context, b"m", &sig),
        255
    ));

    let y3_non_canonical =
        hex::decode("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").unwrap();
    let non_canonical = [&public[..1952], &y3_non_canonical].concat();
    let mut broken = sig.clone();
    broken[100] ^= 0x01;
    assert!(matches!(
        mldsa65_ed25519_verify(&non_canonical, b"", b"m", &broken),
        Err(Error::Format(_))
    ));
}

// --------------------------------------------------------------------------- //
// ML-DSA-65 alone — RFC 9881 and NIST's ACVP vectors (0.10.0)
// --------------------------------------------------------------------------- //

// RFC 9881, Appendix C.1.2.1 and C.2, in hex: the ML-DSA-65 private key in the
// seed form, whose seed is the bytes 00 01 … 1f, and its public key.
const MLDSA65_RFC9881_PKCS8: &str = "\
    3034020100300b060960864801650304031204228020000102030405060708090a0b0c0d0e0f10111213141516171819\
    1a1b1c1d1e1f";
const MLDSA65_RFC9881_PUBLIC: &str = "\
    48683d91978e31eb3dddb8b0473482d2b88a5f625949fd8f58a561e696bd4c27d05b38dbb2edf01e664efd81be1ea893\
    688ce68aa2d51c5958f8bbc6eb4e89ee67d2c0320954d57212cac7229ff1d6eaf03928bd51511f8d88d847736c7de273\
    0d5978e5410713160978867711bf5539a0bfc4c350c2be572baf0ee2e2fb16ccfea08028d99ac49aebb75937ddce111c\
    dab62fff3cea8ba2233d1e56fbc5c5a1e726de63fadd2af016b119177fa3d971a2d9277173fce55b67745af0b7c21d59\
    7dbeb93e6a32f341c49a5a8be9e825088d1f2aa45155d6c8ae15367e4eb003b8fdf7851071949739f9fff09023eaf451\
    04d2a84a45906eed4671a44dc28d27987bb55df69e9e8561f61a80a72699503865fed9b7ee72a8e17a19c408144f4b29\
    afef7031c3a6d8571610b42c9f421245a88f197e16812b031159b65b9687e5b3e934c5225ae98a79ba73d2b399d73510\
    effad19e53b8450f0ba8fce1012fd98d260a74aaaa13fae249a006b1c34f5ba0b882f26378222fb36f2283c243f0ffeb\
    5f1bb414a0a70d55e3d40a56b6cbc88ae1f03b7b2882d98deea28e145c9dedfd8eaf1cef2ed94a8b050f8964f46d1ea0\
    d0c2a43e0dda6182adbf4f6ed175b6742257859bf22f3a417ecf1f9d89317b5e539d587af16b9e1313e04514ffa64ba8\
    b3ff2b8321f8811cb3fb022c8f644e70a4b80a2fbfee604abb7379091ea8e6c5c74dfc0283666b40c0793870028204a1\
    36bf5da9568eb798d349038bdb0c11e03445e7847cb5069c75cf28ac601c7799d958210ddbcb226e51afef9f1de47b07\
    3873d6d3f97456bede085082e74a298b2cd48f4b3093155f366c8fa601c6af858dfa32c08491b2a29887f90335949a5d\
    6edaa679882a3a95d6bf6d970a221f4b9d3d8cbf384af81aac95e2b3294e04789ac83727a5dc04559f96af41d8a05351\
    6feeeebc52746eb6ab2819e09108710d835f011fa63065872ad334d5cdffb2b2310507e92fc993ae317da97f4f309cda\
    f0f67ed99d90215576083849f953b246d7fedb3fdb67679850a5ad404e64147fb7cf4f6aeddd05afb4b834968d1fe880\
    14960dce5d942236526e12a478d69e5fbe6970310b308c06845018cfc7b2ab430a13a6b1ac7bb02cccbb3d911ac2f110\
    68613fbe029bfdce02cf5cd38950ed72c83944edfbc75615af87f864c051f3c55456c5412863a40c06d1dab562bdff05\
    71b8d3c3917bbd300880bba5e998239b95fa91b7d6416d4f398b3adbcd30983ed3592b4d9ef7d4236fd00f50d98aa53a\
    235ac4172720f77d96172672980cfe8ff7a5a702783edc2ba31b2259015a112fc7f468a9c2f9464039002d30ef678b4c\
    b798bc116216bf7a9a7c18ba03b7b58fd07515d3115049d3614be7a07e744300750df1d2c58753389059eafc3d785ccd\
    d31c07648bedc03a5c3b8ad46d064d59c13d57374729fc4e295362e2a5191204530428bc1522afa28ff5fe1655e304ca\
    5bc8c27ad0e0c6a39dd4df28956c14b38cc93682cefe402bbd5e82d29c464e44eb5d37b48fc568dfe0cc6e8e16baea05\
    e5135590f19294e73e8367b0216dbb815030b9de55913f08039c42351c59e5515dd5af8e089a15e625e8f6dee639386c\
    46497d7a263288774de581a7de9629b41b4424141f978fb8331208efdec3c6e0de39bc57063f3dcd6c470373c08891ea\
    29cbc7cc6d6483b8889083ace86aa7b51b1c2cfe6e2ad18d97ce36fbc56ea42fae97e6a7ac114864478c366df1ebb1e7\
    b11a9098504fd5975bdf1f49dc70002b63c1739a9d263fbad4073f6a9f6c2b8af4b4c332a103a0cffa5deeb2d062ca3c\
    215fd360026be7c5164f4a4424ef74948804d66f46487732c8202c795478647b4ea71d627c086024cca354a41f0877b3\
    8f19b3774ad2095c8da53b069e21c76ae2d2007e16719ed40080d334f7da52e9f5a5990439caf083a95b833f02ad10a0\
    8c1a6d0f260c007285bd4a2f47703a5aef465287d253b18ac22514316210ff566814b10f87a293d6f199d3c3959990d0\
    c1268b4f50d5f9fcefbbf237bd0c28b80182d6659741f14f10bfbb21bba12ab620aa2396f56c0686b4ea901799022421\
    6b2fe8ad76c4a9148eef9a86a3635a6aa77bc1dcfb6fba59a77dfda9b7530dc0ca8648c8d973738e01bab8f08b4905e8\
    4aa4641bd602410cd97520265f2f231f2b35e15eb2fa04d2bd94d5a77abaf1e0e161010a990087f5b46ea988b2bc0512\
    fda0fa923dadd6c45c5301d09483673265b5ab2e10f4ba520f6bbad564a5c3d5e27bdb080f7d20e13296a3181954c39c\
    649c943ebe17df5c1f7aae0a8fe126c477585a5d4d648a0d008b6af5e8cd31be69a9296d4f3fd25ed86f221e4b93f65f\
    5929967533624b9235750c30707550b58536d109a7131c5a5bbe4a5715567c12534aec7660761eebb9fae2891c774589\
    b80e566ad557ddef7367196b7227ea9870ef09ddfec79d6b9319a6879b5205d76bf7aba5acf33afb59d17fc54e68383d\
    6be5a08e9b66da53dcde008bb294b8582bd132cdcc49959fdbc21e52721880c8ad0352c79f03a43bbd84c4cdfdc6c529\
    005e1e7cd9a349a7168a35569ba5dea818968d5a91466bd6e64e20bf62417198afc4e81c28dd77ed4028232398b52fbd\
    e86bc84f475b9016710ce2aabc11a06b4dbac901ec16cf365ca3f2d53813948a693a0f93e79c46ca5d5a6dca3d28ca50\
    ad18bd13fca55059dd9b185f79f9c47196a4e81b2104bc460a051e02f2e8444f";
// RFC 9881, Appendix C.3, in hex: the TBSCertificate of the self-signed
// ML-DSA-65 certificate, and the signature over it. Its public key is
// `MLDSA65_RFC9881_PUBLIC`.
const MLDSA65_RFC9881_CERT_TBS: &str = "\
    3082088aa0030201020214159ffe6f22fd5cc42c524df6fd5e28d0de38f34e300b06096086480165030403123022310d\
    300b060355040a1304494554463111300f060355040313084c414d5053205747301e170d323030323033303433323130\
    5a170d3430303132393034333231305a3022310d300b060355040a1304494554463111300f060355040313084c414d50\
    53205747308207b2300b0609608648016503040312038207a10048683d91978e31eb3dddb8b0473482d2b88a5f625949\
    fd8f58a561e696bd4c27d05b38dbb2edf01e664efd81be1ea893688ce68aa2d51c5958f8bbc6eb4e89ee67d2c0320954\
    d57212cac7229ff1d6eaf03928bd51511f8d88d847736c7de2730d5978e5410713160978867711bf5539a0bfc4c350c2\
    be572baf0ee2e2fb16ccfea08028d99ac49aebb75937ddce111cdab62fff3cea8ba2233d1e56fbc5c5a1e726de63fadd\
    2af016b119177fa3d971a2d9277173fce55b67745af0b7c21d597dbeb93e6a32f341c49a5a8be9e825088d1f2aa45155\
    d6c8ae15367e4eb003b8fdf7851071949739f9fff09023eaf45104d2a84a45906eed4671a44dc28d27987bb55df69e9e\
    8561f61a80a72699503865fed9b7ee72a8e17a19c408144f4b29afef7031c3a6d8571610b42c9f421245a88f197e1681\
    2b031159b65b9687e5b3e934c5225ae98a79ba73d2b399d73510effad19e53b8450f0ba8fce1012fd98d260a74aaaa13\
    fae249a006b1c34f5ba0b882f26378222fb36f2283c243f0ffeb5f1bb414a0a70d55e3d40a56b6cbc88ae1f03b7b2882\
    d98deea28e145c9dedfd8eaf1cef2ed94a8b050f8964f46d1ea0d0c2a43e0dda6182adbf4f6ed175b6742257859bf22f\
    3a417ecf1f9d89317b5e539d587af16b9e1313e04514ffa64ba8b3ff2b8321f8811cb3fb022c8f644e70a4b80a2fbfee\
    604abb7379091ea8e6c5c74dfc0283666b40c0793870028204a136bf5da9568eb798d349038bdb0c11e03445e7847cb5\
    069c75cf28ac601c7799d958210ddbcb226e51afef9f1de47b073873d6d3f97456bede085082e74a298b2cd48f4b3093\
    155f366c8fa601c6af858dfa32c08491b2a29887f90335949a5d6edaa679882a3a95d6bf6d970a221f4b9d3d8cbf384a\
    f81aac95e2b3294e04789ac83727a5dc04559f96af41d8a053516feeeebc52746eb6ab2819e09108710d835f011fa630\
    65872ad334d5cdffb2b2310507e92fc993ae317da97f4f309cdaf0f67ed99d90215576083849f953b246d7fedb3fdb67\
    679850a5ad404e64147fb7cf4f6aeddd05afb4b834968d1fe88014960dce5d942236526e12a478d69e5fbe6970310b30\
    8c06845018cfc7b2ab430a13a6b1ac7bb02cccbb3d911ac2f11068613fbe029bfdce02cf5cd38950ed72c83944edfbc7\
    5615af87f864c051f3c55456c5412863a40c06d1dab562bdff0571b8d3c3917bbd300880bba5e998239b95fa91b7d641\
    6d4f398b3adbcd30983ed3592b4d9ef7d4236fd00f50d98aa53a235ac4172720f77d96172672980cfe8ff7a5a702783e\
    dc2ba31b2259015a112fc7f468a9c2f9464039002d30ef678b4cb798bc116216bf7a9a7c18ba03b7b58fd07515d31150\
    49d3614be7a07e744300750df1d2c58753389059eafc3d785ccdd31c07648bedc03a5c3b8ad46d064d59c13d57374729\
    fc4e295362e2a5191204530428bc1522afa28ff5fe1655e304ca5bc8c27ad0e0c6a39dd4df28956c14b38cc93682cefe\
    402bbd5e82d29c464e44eb5d37b48fc568dfe0cc6e8e16baea05e5135590f19294e73e8367b0216dbb815030b9de5591\
    3f08039c42351c59e5515dd5af8e089a15e625e8f6dee639386c46497d7a263288774de581a7de9629b41b4424141f97\
    8fb8331208efdec3c6e0de39bc57063f3dcd6c470373c08891ea29cbc7cc6d6483b8889083ace86aa7b51b1c2cfe6e2a\
    d18d97ce36fbc56ea42fae97e6a7ac114864478c366df1ebb1e7b11a9098504fd5975bdf1f49dc70002b63c1739a9d26\
    3fbad4073f6a9f6c2b8af4b4c332a103a0cffa5deeb2d062ca3c215fd360026be7c5164f4a4424ef74948804d66f4648\
    7732c8202c795478647b4ea71d627c086024cca354a41f0877b38f19b3774ad2095c8da53b069e21c76ae2d2007e1671\
    9ed40080d334f7da52e9f5a5990439caf083a95b833f02ad10a08c1a6d0f260c007285bd4a2f47703a5aef465287d253\
    b18ac22514316210ff566814b10f87a293d6f199d3c3959990d0c1268b4f50d5f9fcefbbf237bd0c28b80182d6659741\
    f14f10bfbb21bba12ab620aa2396f56c0686b4ea9017990224216b2fe8ad76c4a9148eef9a86a3635a6aa77bc1dcfb6f\
    ba59a77dfda9b7530dc0ca8648c8d973738e01bab8f08b4905e84aa4641bd602410cd97520265f2f231f2b35e15eb2fa\
    04d2bd94d5a77abaf1e0e161010a990087f5b46ea988b2bc0512fda0fa923dadd6c45c5301d09483673265b5ab2e10f4\
    ba520f6bbad564a5c3d5e27bdb080f7d20e13296a3181954c39c649c943ebe17df5c1f7aae0a8fe126c477585a5d4d64\
    8a0d008b6af5e8cd31be69a9296d4f3fd25ed86f221e4b93f65f5929967533624b9235750c30707550b58536d109a713\
    1c5a5bbe4a5715567c12534aec7660761eebb9fae2891c774589b80e566ad557ddef7367196b7227ea9870ef09ddfec7\
    9d6b9319a6879b5205d76bf7aba5acf33afb59d17fc54e68383d6be5a08e9b66da53dcde008bb294b8582bd132cdcc49\
    959fdbc21e52721880c8ad0352c79f03a43bbd84c4cdfdc6c529005e1e7cd9a349a7168a35569ba5dea818968d5a9146\
    6bd6e64e20bf62417198afc4e81c28dd77ed4028232398b52fbde86bc84f475b9016710ce2aabc11a06b4dbac901ec16\
    cf365ca3f2d53813948a693a0f93e79c46ca5d5a6dca3d28ca50ad18bd13fca55059dd9b185f79f9c47196a4e81b2104\
    bc460a051e02f2e8444fa3423040300e0603551d0f0101ff040403020186300f0603551d130101ff040530030101ff30\
    1d0603551d0e041604141b0563e3cd3346149c8c9ebcf23b0a4e5a900eea";
const MLDSA65_RFC9881_CERT_SIG: &str = "\
    11816868a90c66934bdbb1d19c53a6a5dc30535ff6dcc8669b24284ae9310e9a57c7918702b5fa49c633be475d5492d9\
    d7eea391426819a9269ab594f434942b4dfcbba5a83dccd353be7af6efdd6609721e8ee7391400b447e5783d34aa6cdd\
    f18dadffb0cae0a3c899fe0ff63be605a9336e52ee35ebb2ee2fbb64cdaa5ce4cb361e849c7aceedc1ef4409d2f7c108\
    bb618dd05ea63437dda0396c0809a08303777514270b4375e60ff9639feaa46adc269812282afe17c16f9b189ba312ea\
    563c2020e31ef7b4e5bda282e1021247991977f1485d30fed220ca13e8471e8fbc8bb2b95235e1ae37b6d48fcc04ea00\
    baa803a9d489f720afe46958c78d40131326573a127317c41f87d30abf65f566c7b8b181380e9bc908cdc1efaceeb242\
    46f2ac3e21397b1837b79a6c9bee648a454cfcb17c6f24c01525ffc56ba79865f33f45d5f254dc9f1b39485a5e64eb1d\
    4fa033ca0d56b9d41d8b9f70ba499218ae7d55afb97b47b26caf666f4dea790e0830a4270528a7dd5dd0f75ed9d04738\
    a71bd8bd6559f2b2e0de379edf67b6576be2cd0b89e21bd570c533e78998ca6febf99bd67a3b5bd9285dffa3cc8adb79\
    8f67306bd05bea295765c0f07118c89da2685ac09fd6dcc8efc2142b323d172127bb0ee857d2148484c3a6a40f785308\
    ca9268f624e131dea4a062ef7fcf74a7325571192d71534f5c0fbfe3da711138ae03e57e959efba94eb6c656f001be16\
    accb135020f3b1e3e56d719933c2d11ff8ee59ec43e1d55847cc1adb75902b96a9f03d3a440dc8ae6880b90a7f528160\
    5e887b9032dafc3a70a64e9474a60329f0b2482acee3ce180a8451d6e89a749bba52c7fd7badf187d1d20347e6adafcc\
    0ea5afb1f0e8da423221f7489dfef524f5c034b5292f4737a80f87cab6569b3aec4ce0f019c4b09db0d90b7559f1525e\
    536dc066522cb6557196e4e8846cbe0e44d7d7a033b528ce673adb5add644394e7a9f6e17c960cfde8549ac2cbdfe6ee\
    630f7ac228e7e49ad286721bd4187fc9a3a9c9146d2f3ecf5c455f8b3e6890776e4f8009b2414b61272548cc3e2dafbd\
    0eb49d4f9eb8e2f1441062ccc912862594a00b0cff51a4ece336594d2674d3ecad654d8a1e05d0b2ecc610650c16bfef\
    e2a4f57f57aaf31a4cff91254d99eabd17873ff440e0d21f569e7e6d80602826bff7d4223f1242c305c67adba1c6ab09\
    573405b24b30fad09bbd523ec573642a87c0c13e68b0cc95313a32a8f8b91f1f7a295380af2672571480b40b0ac8c033\
    fc53d81dd1195512c785b6d6ad0560fcb82fd342c8a31f14e83cfb70a1982839bba5d82a77121e5b72a0413c5d50e010\
    a83138dcb986e0983e90e8d3ceca7b500683a06be964e60c6c275ce233c9034c10995a39968208a52a8ad7ee77e0ef00\
    3dfe6f393a593c2c8fb38c5047aaa39341531311fde593251066553f7b7fee929c695df940658958ba57f4b139e4d640\
    c3bd96329df6531aafcb93fd6cb2bc1c9409ebc7cc401ee5888b31eccf4bc870ee5bb85d185efb7b83e49b17f39e3354\
    a3abada3a1d6dd2c64797174d3beeb9ea1b4aa3874ee4e6c66eaa75b569af5b0e5511c5f6df7caa4a7374be3fbfd25f6\
    551f4bb60e62b0901ed6ddb3e80b94bf1986906175c65dfc72f07ee4a105dbe3c11466360946e65285f46d71a80c4baf\
    d648ba8a0f2831bd2160f74510d2b9770108970f875150e095590e0c5cdaf9eb682f62912ee205d9eb7056cc0128d3be\
    81cdba8e63e366aa71af1d4adc575b8597f6035dd4b77e22d2c0d866818b510afa67fe7fedfbc42e3ac59fc183f916c5\
    3f476071794b0c59ef3b336592d22b2909774ce250875e60c819e18a3abf4f12539d7fd994b3031416e1367a8fcf1824\
    1b2e5fc6ab8aa88228e4c5fa51dabd22bb463b1a37e31cbc9d0a47a459c3d88178ef676a37af9584f51f164f29fbd541\
    559fca199ebcea32a3766140fd3bcce46ea17a973a2772a505a9636452fa0ed653e1da172785cd901b60510b3391226e\
    1d7a6a912d3ce5e09432964e22cd754eb0b344f9ca61cd82b0192edab7d3c4614244c2151effc989e56dc321f4c0297b\
    467cfda345114de36e64c5051646617eed7ea24c1e06006955ba236bb6ec8c7f6dcb0b0cdf8ad61c0ad50987233a7168\
    001e4a1e9f3aaec30dc9b56a112ec4c657fe657b480f1af0b42f60c9342937ae7b11f0e81fa14a2a4b51178a6cc2184b\
    0612daa3092e423e4c53fb9d8e0abcf19a2a22086c50c731344a1fd8d2d81fab52255a0ea08c656eeb67c0de1068c661\
    36f4767ad3d08b66551ca94328b7e8fc94c9b02bdfd472ed70dd40e2707573a1abfaab2fc20c40e857806015583dd519\
    570901a4071e010cf27544371b6e0e5eb64bbd739f4dc42a8f36c7717b3069d87c368715285bd54091c480b648fac002\
    7f221f7d6c993977083fb91dd101bf7c73798f9dfd328bdb3d77f7948e31034d1305a7276b7263092e79175ce0ed44a2\
    6229f6f9b682366257a9c09ea69a73ceef7733a31b1daed212d67d1fbbeed7cbd8ff6af4101ddbcc824c089e8be39c82\
    3046d28a22b08f6ac405d114c920349b44b287b4164dfb6b3dcc04f3a8f635a23e529f18a9ff9fcfd87001e47f9cf7d0\
    88b02bf05e9d82c93c57d609d5d6dcec573840a63f32a6b7efa23878e901e36218953c381be38479fca0607138d6fe5e\
    6be036ecce912e97b5c3e3b796f36d00451579f18aa6d6e45f6a3df820dbc237f7b7100c8e32b06c38eb4f9e85fee54a\
    a7c215484a10d924a4f7141767920729e2dd52cb99dc395ac714937132e249a2a2ebcb939a2955d7c9aeec9195bb9931\
    3a9385745932a77189cc04a27659686cd60459b83051519b7a1727d35aa7ed5080833abaa1d5481c11dbbacfee987988\
    ff7713d2f896befcc545cf95b12af2c076bbfe65baf4be8c8bb4d518e4d54fa12012cc2fab8e98d4c75fc454023c906a\
    cf9b390deb86f8a4d9b3dac9b2f3584858b83a416a23b29fb696b591dde6146666ba1ba3759c5419e75affa96e39f76c\
    a96e32112d9d72383ad38fe5354019428fd24d9e69be4f4611d1bddce0ed99f80d972d037ef0fa9c70aff4c285701ad9\
    ec949f186bc6ff07bbd16b17ca26091cb25bcb381e673e595835e955d09756c4d1628ad42b5150a41a88d0811dae9461\
    1733444188158c2463544c028430c12baa7891b7c9a3d3edecd8483a84641015afa8f747380db1fd0c324fea5433ce03\
    a83f0fdf43201e83f6085415281a8bfd51be8e5e695b3b07d5fb734faa2bc1f4ceeb1818315de5fafd6feed6f63d19a3\
    9e1b1aee2e016fbbbe1ee9abc8ea386f8bddb324b61f1bffb66c2df924602b65a8fd957ce2fcab0586cce14b5fa93d6a\
    734581de48a79d9ee4abd178d08748ab87a7bcebce4fd6c95cd4f3564b2581c2bf83f7447c52b501cc75aaa7ab1b4f11\
    7817f4e4561766b0f267fd5db5daac7ae41ce9328708beb45edd2f15433cc44424a9b5cbf8ea7d26893f568fd1eb3841\
    2745e4210185aee88b1cb4d1e8ea1b1e73dc7a06ea668800e1944dbfda4d0a4f47c3a60b371c3faaea111c12e9297e4f\
    39ca8ba9db6eb8d17320ceffd4e733c1b5023dd3d1f894f61da15c94270f7bee4702391fc4e44432b8f34e02326cca1f\
    fa6701697d5263a5ff4eba3f3e20d17117fe383cc0f287be733277a41b4ae779635b303aa727a5eae186454dfa626a4e\
    44ae8e316bec431d914b06d522b405e4d54bd9526fa8aeedb2dadab3a16bd97fccf235169ed6887a80367396c60725dd\
    0247564bf1aa28c322b4a16254b66dc9fcc582fa7b53cdc5f242ab111f0c91e6910c180e2a9166992e309d99e7eb983c\
    2b57ebee9ba48ae62c141917147f62014b945e6de6bb4769d2f70c28ce5b2bd3d2d3a1bd07daa1e3a88e049aad8ae6e4\
    6cef0a5134485d4f3ec9ffaac158d2cf1fa63a553b0b94f84dea8b9f55e8b559078344627f31f2a4ec772799f99f9dec\
    b6e7b0f8abbd2154fabfd95024cff11cddd9e8c7f1a906a147a979782a5171ddaa2f3a8ef8284ddb3cbc7520ec4dce1a\
    3047e26cbde1568dc7a3bc1c8121b58eb3ab65f5f08911bf05213bd74b21466a60d0200b99fff0d42bc51aa2898d11c4\
    9f5439bb5e7f962536c34da1798be2d5ef27d7ac30d4cc151e5b1cb9455b97697c77764c2cc064ac513de1abb8a435e0\
    a1665dfbdc9b0d7cb55ed85cd4e2b4fb416fee68b222485fc1811bdd5e8a9c4dcadc4afeaa15aafbdf8f2b527f8062d1\
    70bf235138c50e3a5304ef19028b4ed447c9e837bc6fa05f9ada44ad8dcba2170c98f4b1c604efdabcdd301cb965c7ea\
    62740f4e0475bfeeb7eda7e712f954375efeb5e5ce7b5b0984f0c5ae016c99988f040288a5730de9275dd323c6c57412\
    ec373a49b7088429edb88fa3bd74f32e64789965e87129c7bb164f7ee634ea23e0015d9bbf70cc4250865ea928ea3806\
    97e3d5eb5315001c53a137c1ec950fd44e8bb5ad4811f810584539f81f81ad421c3f031dbc0376c6be761223f663910a\
    9edd1143e3b79422e668a696a4306057c21c8f9aa7a558b2b869cd6af780f8bc104351b1b4d411659ecccfe7f811f852\
    798599063b486672787b83bc537374d20000000000000000000000000000000000000000000000060d0f131c20";
// NIST ACVP, ML-DSA-keyGen-FIPS204, the first three ML-DSA-65 cases (tgId 2,
// tcId 26, 27 and 28), in hex: the seed and the expected public key.
const MLDSA65_ACVP_KEYGEN: [(&str, &str); 3] = [
    (
        "\
        89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7",
        "\
        27e3aeb52f14ab40d7c3650e4958d93ab6258114c62e0f434f48d5ec942ae99d74e1fa22095f02cea057d9ca55c11b41\
        dac0652cdbf1517a26c1b8e3239fa1e26c0c8bab539edd35eb6b1ea9a7160668aef5b415bacc7e898fb8366077475337\
        ff0af04502e5e02dad95dc0a14193477e7c8ba3203661e16f27f141d2020fdbecef4405bc9105df2395b3787a4760226\
        4eb8a8d4c3584de42dc61671e02c1811e1cc4a93ad152a2132f481f72825ac9d9f038a34b9dfeb4322215fa9f752ac43\
        c61d2336c935468d41eda38505d6b1434d1865dd5893c64bc84092a3eaef18da7358faa4a4f6439c83c68cbadd950ea3\
        0db26b8ea6791e8a445c843f13cc96c3f2ea98ee549d039269be42bd12253439db8c7ee7cd6f5de9c59f104d8f51d7d6\
        605a93af170de5f2da0adc1697899cd0f7afd0edf7e19affe85b8a1b9a3057892de2fe365bfb0215477d61f801f7a703\
        03766c4602366380689ac734a0258fb8649c3155d26c345c3c81fbd8262f27bd2eb9e8899f7046cf3a35c497504d50e6\
        f65c2451690b1c912391a96a56767a553e8f3c8042ab6cb458c53e3c3de666f7a1b5382f7c730a6d2c6b00934edd9fb1\
        0c9de56d2dada0fa4029792874a8fd466b246e410b61f329380b15bdf2991e906292f9a4701f5418cbafefc1609e9b5c\
        2bd4b53b6db4e7a5b1c196ba55e2e4d001ab3887790dc1ee0e5f6e3e38f2c0118d405004cbfd31d9fddc7eaa5f083089\
        6e65339d5662c7c949c0bf3637dcab1d040a4ec244fd9149e1c0c3ac549dfa6eb9679e92c566b6237190fa3d841168b1\
        2ad6a9241efdce847c7093b5ffc5988f6630bf0690e62ccee5a27dcef1592f87400551286a6065970cdea163d9d56e7c\
        19f6e2054c7ce707a97ebc7dc771da48d2f619fc26def0326d76beecc7b1b26e313b3363080d5fc864bd2a4e22160efb\
        c874bd95eeef5ff3abba291e05fa6abdf8cb4bf471dce9928761788cc72dc9da9a984df9893b696d341910def2e9b487\
        aaa1b1f2c9a0f0afd2d309ebb2dc9060b5c694c2743475a76f9222e90a886abf8aa6c24ced6846cdb44425a15b987f53\
        355b06015de775c36fd73f9c52c3230943b923547f15800eaf09b42ff7f0c85167b0b0ba98c113a4ace7ed97e69dc5f3\
        3f302126bc0807f060a0c75697d0b159f2208c45ad43cf093fffc8053efed792bf4acb87ea8a50fe4c1255d1c5c41225\
        f29f1f078971111975feae1def435f15f82b47308582f6a502f10f314b75d5bf60cbccae6066b254ee8f776f3212b060\
        fff63003fad21ca351b12b73a086d00451a6fd945769adfdc4b9af0607265f76df719f274f778939bb0766294f92bbc5\
        25c15e034425ff02d70d335ab3c5e8beae7ef9b31f718b09d4104737851d9f2e3a51f0037e258d3bdcb918da88e01543\
        8a446a84ce509d4ec6cd68c6f114556f73f8dd873a141dd40fab39210db01785ca229e7af5152e6e4b22700570ec8166\
        c21dbad71feb4090ee723ab97ba953580ab61a8857722cfac9da7b7f4fa8358d20f1c0b1da10c560ddc026f901b1762d\
        dd5acbb37cf05fe5a599e581a1d704b5dd411abfeb00722c3cbea721aafb20ba1fdf21a9a9567e712a984383e684aa38\
        2173944c55e8b1551f96b9e65d988ccd4a1933fc3048b1b7f86e77ffd975e9a203ee75314e19811220a05d820a213228\
        7151a565cc7294b7f9567bd6d38ed0338ae72804a3a59da2be03a2bb52b81379e68b79670dfa5564a296910eb4ea9bfb\
        6fe9e87c0b2ff597d37e338d51f803832f78bc34f2a54487eef809de4f3848be768f72972e8b9ccd9daa327650e2ba65\
        1d1a5c6d8f610df2ad2e000cac68ef0e42ddcdd9fc4463b33a645f8fae92e9bebf95a6d06dbb0986b34f98088ef6b8b0\
        63eefc6aa5cc10504130d93426b29f3e3beff3e2b7c9ff8cec94a671b3804180bc2bf64e3316316b712b804591295c4d\
        c859d481e8407c40e757ea5c264910bc9c2cbece4170f7366df8f5219db4ec7b822bd2e535051f8287e3edd362744dae\
        47d3b7c1fe74ae17adb8595edb1210630e3a5653ba4358aefe270b09e7b76a96c2707a9b29fdb7771cacae7f7c78f2e2\
        f18367a023609ff46590ed96f4dd6477ef20c3678d50412d17db22d0fd0374f0ae3b7caae317c84e6d1e61cd92e8374b\
        50bcd60fb2b048b4e1a90e85a849170314cc45698e1abf1a98b9ac8617c4807977a6b9900197f6cda5ee8fd46680700c\
        60440f8670649899060aaa019c9f840221ea35ed2ba6e127763e81a4ef8dd55f78d4d416161c1db0fac8524d6bbc0893\
        44b81b13919610e2dc0416a941db8324fc0baca501059a3fce2f77e99cb284c2a1807e73684ce0089919724c3e95afeb\
        8ea787e248b18a586ed71a258748890c3e69a77e8269a88085f7d76205713d82dfa597d9417a0b26f90fa460273c7c92\
        920e4c1f90af15b70d436f039c3f9d5f36446bf01d6bbea79351321c32a68b17e50144bd9261be0b1e4808f58730c482\
        f134661c74079862b4f8c5d3a5d223cc5c71220bf14f00c2e3d9b1e5ad1ed6a0d24cd3477cb599432d89d5321bb89538\
        a43b4e4345ad117387037aa348256c06abdea826100f7c8c3aa140a1dfd25afe928f86f317b455911a37b483c099ae7a\
        6181861a986ff650864a34ce08442c61e2f8464c8406ea76d141cd69cb864bc03041ed1ce89c383ee97c7d92dde8ff12\
        6c80324128971e235f7427e396fcd2f49d28b54bd54261fd26f1b775890fc89f",
    ),
    (
        "\
        27ccee12fe2bd8bb77367ecd5c81f479c095a190508fb17df51d0b1cb5454772",
        "\
        fa65fbc005c49f5af1b406c4bc38c0e44be0e47d233cc54489aa833355ca00f55c6ead211815ce6409878b1e6046dd6f\
        af05d6628203ffa8904870d50c510982d450d95bb3cec4fe3621b0728b107433900b56dfd77a28b155cbd8b0d184f793\
        c8455fdc0252e2c8cad8c9501f1855db147a9919847fd528d0b2917ed2de97faebd891d8ad180cbbd5549ec31a8762d5\
        cad9fda200625057ec7d1535eb88a4260ea8f778df6d373e9e195303830fb3ebc3e9da9e56f1643ff498517b764acb3e\
        5d5f7c8ea2da494ca529258d1820ffad4c32da86fbd50500958667f177d5f2243c719f76bd7c65a72aecc4f2822e537c\
        555ccc4b50752e54c4d2b94dd47e61dd7005e7c126649c56ea3154136f8f144fb7d1cffc32693d5ba82340cc7277ebcd\
        1ab194ea4fbf6f3de2fc39d084aae86c3b072d9b33d2f18c5805965073fdd8041cf88e93153e5b79ae873ca8bb14f769\
        7fc71207eb0bd5bb7cd3e8c63b4660d62daca4ba0726683e2d263d2253b325f9aa096cddd3bf74b951c7a1ade1a0bd04\
        6db9468da478c96034dbc6c9962bc5e9d037f77271f071668e841fc33b66ecd31c92d2d4161093d41fd9a0bcbe3119f6\
        d3eed92451b84797f527ed3779a733a52da5cc3252f59088b2962d7cf498028a2e2a21ca4083f3bfc462ac1a2db400aa\
        9ece1b41f6a573d76d43b8c20e6d1227090ac85b460b4689e564834f84492385591c5581468424ceb4e010f7b7161ee5\
        68a6013886b45cbd70422b6ddb56e2ede1d1ce657069972da0851c7f54d95e690bce1e6e72bca7d9ffdac402dd812610\
        673fa8d93069fe2c822a291d3c9f9fcb1b91e09dd377553fb26f5bc9068d8afe330d567f6432cd8f3c9c5e0ac3a583b8\
        b60e45393d31b82f43a8b8f3075dc14d44cfdf367b9fe712062d93588b5181c8461336b549d95f1ebe400fdbb3833eda\
        5f5fcec66cd11c45a7c4504aef65e2c328c2ce4301cc2c20e74db5a3a845fab05066aa7bbdead0c9c12251f48a4c9312\
        0e0f657a43b9b60afc9c2d57697da5290542876e1d8a240ab6dd40488dc4677a04dc8bf36b8df0032e3c67af07f3c5cd\
        4d74272335815b17ca10c886ccf896f83584f19e775a564907bdb68583a9c267bc4d5452f35c71c6fc1f39de0fd05a08\
        65b93846107af4e0459b360bf1399c3c004026f97794e80ce54d8f1eca461a349a18a3324a9ade6d3375e791b4273720\
        7ff31cc1f52023f34c1186e9ea1754f4de7976a59d64a16967c489aa670dd3950f1b8d7cb74893f0244092ebb5651658\
        b8de8163f34b9d2ce7c790f0c31905684ae8606f8300d814b889be39c63f8562b8281dbc4d4ffb0403dde12d6acef082\
        e9b346debf2e077ec9cc8cb9bbd25798a1326af3aaa9a8b3813a7b7ced79048ce46fdf367667dfd776ed537b56802306\
        bc4246c64c92ba0b2bcc338ecba2f9a9e56c9b67221758da34cb1b8a7433977634db4bbe32f0538c647e80b2fd2ef553\
        eda5d23b4f188c37d4a44ae0a9812c00a59a149e994188c3ce4452d5bc3ac729e885aa29dbef3887caafb010a6cb06a7\
        a00eb586ebf5e3757f7549d28e1731eed66ca9a36a485b670443c60acf14344ccf13daff5fa927a0f75d310fe5069a92\
        3bcc28b25a9062a45a2386bf8834bf4dee9dd15e50525687200312c326cedd254a5e60aac9b2f331850e3edcaa325df3\
        37d55352faabf3c7390989cbd44742e9230da1c0ba4500add9cdb5e14180af530918d00c28dff34515ae1d17817c2dec\
        0cf038ec1fef3cd385a01d95f05a65566baf29e3eaaa6644d57c57138cb73bac7b22897af5b07697f37e70743f4fed54\
        2daadf895ca2bb95061325cd71fe7ead301f09176b228483a99be1a31a92caf477b7dacfb16dc280400a1a1b49e6f286\
        c072754f37f3e6ccac31bd6c9bf4d76cd8269f2ec1ca48caf7f0c1af5a4df7a49f525ad0dd3467af7c39dcec805b880c\
        0bd7107ea863ac64a201552fe94ed921988ebab1505efc4db941235383878402e0bb1067698e573a02e7be55a6a0fb0b\
        caaaf36e149403f17e09b80d3f0b5a901ad3980274dc67122e3b35cd82e93b77b399c56637b8c811b57635567398a2dc\
        402283df38557d449eae0c858b8d5c707140336ccddedc2e5543243efddfd37af5282f01b82dfe56608007372ebc09c7\
        0245065a6957f7c9de2639a4282ea239eea2df44aabe201c86379fc7fb81dd683b2e427b9a97a932cfd99411185af516\
        1b17d9faa8ca82325fe0b0bc07864d100bbcaa164d63072e19a37f0e37f8946fbd74026710374ff325ef79c3eed044a1\
        3dbab4d3d5941c9899583512fffca18ad8628e58ea688cdddf4383750d48925f555de95e193f373160122c5a9cff381e\
        cb72067025dd1a390446b95e217b64c851ed437297df81d026f63bb773cafb4789e70813f10c19c9b72458974536c71e\
        b110a9b08f9c471db1f779ad550d03e4a91f8a5b8c37e49a70248ad5b8eb44d78d753345ac8682647549217b88f3448b\
        f41d33fddea4c1f34f14c3925af153e8db56388cf0a3e98d1ed0e27d75334b3a73a6870544dbc510ca407093eaf62461\
        143a7c074e99507c8656b88808c98f87bf36a81654ddd6f9e930bdce4050cb6e58de44596004231fba0a31a2985e45b8\
        4e5e1e45e63edde392172e96420d386215c1c6f89c72dc354eaf10471c2f6fd846e5e76e19b19705fe7bbbeeb1595f7d\
        e1bc0cbe786df4d0ec38f4c32b10f3aed6e8525da785562462ad966eb82c22e7",
    ),
    (
        "\
        c2d49092e5f46f6ff2850e02456a8722a261111089d3123af6781787e9ef1b5f",
        "\
        e7b50cce8915d761e73e2f002201e107d14cfc376c9615dd92f0c9e52f400dec6582d77a8623aac19e4236b2c884600d\
        de2751ad0285a9c97359952512b7e89f0cbb840284bd78335f2c60b2d5f48a9358b3769ac3b13a5d6a98350b2cf728e6\
        d5093b13ec0cfcb7f617bd84934acc9ec5582b17c16bd0b31b163413ba7065734367f17abd45996eb7d240e3901ebf9d\
        23dcfb0319c983bb1ebe5549148a392c31aa14fbb2e3929e5cb8550aceb6f621295dd7714838607facff5935dbf39cf5\
        49c8cbcaee183cbf0217f2a974d63c4152de6b89dc7148f7abc7da77f7c565befcef571b06364de7d88425100def1b30\
        c48256655f43a3600baed6ca604a264b77649bdb162636229cf6b13be124947f8be99c0ae6434987308712d5d8120e96\
        9767c021f212e1f44a03d586a12fdda8b1e46c8c9a7c43ad8aa5077674eb558170bd8c169268e62ac31fe63f3fe03b39\
        7f72298b2b5128f36419d6ae1dc9aa0038b6fabe40a1f0ae48d7c24b34808e55b30e7fbb9858f4cb94e458c586492590\
        fff7194ee871eb4fcd984e3d7cf46ed73c902f0c75b9b917afa6605802935054fbc234c97615ae9b07de2eac311d31b9\
        a82d9560831c1addcf1435f9b7d36bed97710026c5ebd0b1ac1ac266abd600185d72b0370b58e973e3ea9f82a9a6b1f9\
        d3079bd8d86e7f5899962307eceabe8f1be6c07e49b89d1398f4bc6c36a4ea85b9194ef27463144e29e98039d0492660\
        40b99f0b4a352d2c895131c8da94d31756cf7d93a25bd28f6239b3bcd0055788c7de391cc3dff45fc3937d563a05daee\
        661595fb3813b25c23c1cbbf0074e445d318e5198e8b9e1c54b97f8abd91adf8329a2a739a4bf3fe812891326b9f1f26\
        be5742725426bee8207d4c52b740ca4633b0038a9ba504381c24fd3a3f41d989b2e5c13e07b3949257109deaed4b0ac9\
        42a9d6565fb5b19ae8a7eb8320fd712f51b40f10ed5ecb3d95d7ff82bff8429e07c62f81359853a2331fa15350cd601c\
        b51812e8c926edf46a9e5c502803a53999fbef034e139be5d3a558e2ece1c541bceade31f04cacec895b4dbb64781e67\
        64dbeeabbc1fc46491a9e2b342e2d85bfc48deaa9ab5c911bdb717ef20ba44c5fdaafea2fa1f4914da4c02a097ab52e6\
        19a90401a0b82f3cb16c05427100ae1de9fff3731b6f19fa9f2005d1c30bf60ec1a8b1884cb7f2e9696edbb0aeb584c9\
        51fd36826869a1ad5d7347064f406c0cd2c61e61ce7afb66e172bc5846eb88903647f7855e28a99008bc7c4992a84da6\
        3bf53dfa4d0ddadc8784748a701333b99a4e67d404a0607718c30db89ba1ada94bc6a99d0d95d1b6a5bb09d4516d63e9\
        1066fc6397c29692bb43cef909527dcf13c943b23d7f3688afc1796f454fc251bc3550b99a4fdf81afaccdbc1e948f4c\
        328ff3cac831e38e21393f12d09c51878f5f2f882c3a3fa35566841de6bb8fda69b5ce86d14f1eecbd21d18cb08ed35f\
        bced5d703af8834cfa471ba83f0ab63a5c099246c6e3b86961a4f93c019edb49988e488809b1b6df33aa43683b217281\
        7ac101b6157fc5ddaf4edfc8e2af13e4ea432c7744aeaa6e361f04ddf599fe6c88b3178184df147558d2a17e83c4013b\
        0b7f6a85e90cf828d330d620330caa6f1c8e595561567a30a03d0121da38d754c831fa3c5e8759de616821637b5673c4\
        81f5ce8b6922f989cdccf166f87236e90bb1dee3b01ef309bd3515dc6ffe88fa273149698f70f0a0394d5d9f5b2292b9\
        b5e70643f0b6a84f3c00fca5e7788df8182b7ef309ff850f5bee1186361f36ac5aa12c29552663457445867dc30815fc\
        96e9db2b6de2fcda555d5d846fbe52ec19ca263c3c47359685c423643c6143ad8e4905957a313c2943d0d132fb997a91\
        4de60c690e47e63d15c1e753c53461d37ff6d546518e2e1fa167a3d68978db63b1264c90c7c855b03b8939647fe419f7\
        0fb02f548545c523623d1103c1e222a89aa3058aabf5240c64b8c8ca245a214151d84e78bf9aad8b739f6ff42e20b649\
        ad52c122cc6409259e6edfb1a2900348a7b6972199b1b9e810d18d1b93d313481ee133c4d826a608f95d3822688ce11c\
        0396416c75504dd196bd35f00657f89a2e5c12f91b1dd984ac220086570968d936fe6d5f629dc918a0071580014c0c7d\
        c7335a6a188a81ca2d358425f7ff004a89ba9deb91145913290c9bf6deeab5f28273d49912581426b4aa4df1fd42fbb9\
        c4efdb625787ab1cdd83076b8d938847d35c6f60e4a8b3876a644b3c1453f1eed2a0740e601ac85c186a65c5299a6a22\
        62a13ec3e78e565ee394d626612f9588b18d1773eae562d9fc03477b38979125ca2fffcd14bcf101f67a8cbaec6783d5\
        516983ebc1077262875251613108dd02d21bb574348db1a6da01c0b4887bf9ea227979f1cc58d78acc0564edc029c11a\
        3a19b93adf7f910653e66a0a76beb79724821c596c4818fc785271bb0173735f8be9a409cc96872aef4ca082e3d38b92\
        5754795ea28f9d82bc53c07a21b38f551a40ecec992a386e88a8a8ba8924854385a28e439529f6c5e85819e59d380122\
        1fa7fc61441a2e41bad4631a20c81b3d43d45d6a6958935cd21efd2b23e772dc7fba32790ff79e0f9edc3ae09b5a5123\
        0c89bbcb317a54b395fbca29b0e2103fe35e9628f36a309b3be4cd06e7ab14b5fff8a9d7798c88677e4d7048f2c74160\
        7c3bf4d7a4b045337eb851b6912354fe3325951d61b1ab2ba2a012afa15a5fe2",
    ),
];
// NIST ACVP, ML-DSA-sigVer-FIPS204, ML-DSA-65, external interface, pure
// (tgId 3, tcId 40), the one case with the empty context, in hex: the public
// key, the message and the signature. The expected result is that it does not
// verify.
const MLDSA65_ACVP_SIGVER_PK: &str = "\
    14f5b3d72c97bfc34252aaff44b103ba8b1e7f0bb8fcabe3a34387c67d9c50826296fa631bef913be3a7f1bfa5a32ddf\
    a5e9cfb7832cd6e5ee581dbaad79dd8b0c340a2c3503161a54d0496031a1a231983b65753f64aa4f3485ac7c0dfc47ac\
    ca51a0bdad64a7ba5d2cc73c2b24551e0266e56ee36122c30a38e8a536e8af6374c02d57f632087aa1d5661baf425186\
    468237d14e4d91bce873543233533d95ee14d9c0f675628efa2d073dea97a179e8e95fcb59b18d803b04fae21d01c5c9\
    61be393edae596786df2d04cd76276ef3de6502afc109c2c4dd265aead6e3a2ff7e6aaa23a5f0e445198dbdae5e9a25b\
    ee729a793d5d1ca0df96a102bf4c0dfeee57ba4fba409d8a3712d174c1549007bb34d55296c8394c9f95425bd09833ae\
    41d4a0dfb35457ba32dbadda6520558875cfbc744f4eebcae74e044922fc9bf75a4fed2376f551d9c7928402aed6f033\
    aa2a314271182a0c0e1c5389567a3986179fd801193133ce5d83cf195a0372fad45926be1471d7f3f6f298ea372e2880\
    f234d15acc5a05331d5d6d2f8f1f02473377d4acfe17af472c0bb426c483fd838eeb284ad0d4e18f2b37bacf5dffcbde\
    bdca00074e6424719ecc55a5caae5bf9bc1c8a71c3db1e3983332f0cce43abf5da82cbbfb0e1732c90d575d145816425\
    9eeac154b7dd5071bba804ef5091c29f42a29ebb6a53f09340d42063cea6944ee362b8a98ee3f090d4db9a21a9e27fb0\
    8ec96605c29d4bd84db578905f09c9535281e52a4c73d58dde11ade335e9c4c8e88d03051543b2ef7f70822035da24b8\
    2b701c4dae8e2fc05cac1b669e7608471790abe266c9381bec41626b0cf11a1e4bce8ab65823954a1db91a8f878922a7\
    26ae11bdd27083c894c4adaa9deca1f505c72f3595373d92f36c2cd2ce9b925d37edaa9d6851bb4fbe1cf224bef4ff14\
    813051667d9c9d31ee7e471e270d1f353c259adc9c80ba967b149d031f7ede7981c61580d5b6c968495d4eed698d4a48\
    d056e03b3644bb3aa85395478069316e3a4a046053c68fccb016745e78edb1ce2a9a205b1c6120efb47b1cd1b77e08f6\
    396c79867e1cb4d92e6ff73b9421ce5f547382c87d5646127e71ad865307e326771ec786aa752b6ec4846780a68b8e6d\
    87eb211de600e544d573640e502e0ab6c8d14f9c37b47bbc1213d422e9e7177c943a75c884330bd4cacacd481c470160\
    2ba824727e9ee5431d13498362b385476ee7458b2a0d4cf7e16d8284fd8566bbf694f5d6b2178e7861346024074f8227\
    9cc74e5bd664882480b895cd3e9f4cc7cb8a8abd550b9bf3cac301c089f4d79ee562cc96e15cefb00ae8794e6a987efb\
    415115e9c49da9b4919ff0eeeea22523b8ecafe523b774250386a7f7a4017273e470f01acb09415e57a5352f6b2152b0\
    f6874bb9b5eec4368a44ee1a58abe205535bc26d5cd2e3ede8488b4b9d57affcd00a04452db0dd827076ad9987fc8ac1\
    7938388f86fb4011802cc2f58f16f83063b5eb865dfdaf5c7831813b90064d5bc6d56776c71acab48e79fbbf2747dad4\
    9fcbf9d7f0b64b8e368d099a51d143a2ee7ce8afe31999e9ced865c00b0a4ef343c0296ecb80a5bb122ffd4d4590e2e3\
    999603a858892ebfe6c9e174918cd8d5aa3ccf8ce0bbb8567108361e22fed972f46676153098f7408320b294f0389712\
    70fe962bbce884d2adb076009720dff737c15e05246b31926ff273debd085825904f3e00363e57e1c14b7abf56d5610f\
    bfd5638f374c8802d3780c12467c8b829b24b6a643903dfc6f1f8338a323a0f7cb79d403fe0b2e63c53ddbf27abb8561\
    591c6b6019a3e107f66d26c4b53c2370cea18ca3df52a68da21bf35fb923e297df1cad1c4fbfded4d405a65b380d30d2\
    858fce7ebc6db6ea25d522b6f3f5185b287f047d0343bc214655a2acebde606a31e54cdb4d7a5d38cbe946d51c448196\
    110ce6ebe012d89b455b7023782f5cc9de2ada00d717617032469fd9ed79c034961190d033d21a270025dc185d41e1a6\
    2f0f736c90f47810496b794876a3aa0934d2094dec8f2549d1f11771a187b5ebece6f5a9bcf0958afab96c5756078678\
    59b7f7f8195d6d3184dd09cdb947ce437c00c92fa0da975ae760a3efce5ac3857939198d67dae4dc087aeada197cdc3c\
    775813b7ce600634fc48311f0506f1309a054fabd43348e75e6365d82ad30a70281e027e7408ad56129530f68d405979\
    b60872e84dd0c32935cc24407d8a1eaf300fd731a28c052e25909e5403db423358045bdd06016641757b95de2f1ad040\
    7aebd4fd92ca3afce8752f058abf4ba1e4fdcbf6ed6c2e4fb226b8438de9e7c4a113057cadc22b4302d37f1d1270a51e\
    a764de30a9ea1c2ee4c472eeaacde3d9a130e95752f8fc9929e11f128f4323b2f0a388e45589e1ee870ff492d31340b4\
    4302de437cac2f4320c4df70e371dc830d44a7f220c57d7478a2fa73994df8dc8092cb5b991330df0b248db541fdae41\
    6554c17fba7cd424460c49b809358192d5b3dc0783a62096ff444ca0c9a8cfedd21c394bf10b01f7dcf6427f4e0881e2\
    026317d85bec08d97fc5d8c800f32c9463e3d2919226cebebf571524503e4c18f0bfb2cc8b967535382e01e8828134d0\
    27691df776869912bebc8b6d2c09940ec5a0ceda6f03bb82a6067647c89881f550e55431a2d30da8fff0a92566e0fd73\
    334579f3a8ef2205213fcdee68983cb734895858ba4c2eb288f0845cc0595f11";
const MLDSA65_ACVP_SIGVER_MESSAGE: &str = "\
    f960cf9ba2d1fdc0731d1176331f9f80c73dc9b7f8e78f2695ead0150c198ebb3ab1b2a07a1e8799e1e001ce5538040c\
    3a6031ee58ad3cab014ab92a6bdea074eb67ae382cd9e0f82c2165359390714e153bf3ad8e7923e9eade795b16b3bb47\
    15945ec68619482e0dbf677b96268a7aa5d0de2626b6094a2e35527407eeb8939cfc5b1d0b171ff3611a6397c3511e3c\
    538149cf47574371b26adda60daa4871572bccb562defcef9f257d6927bcb40cdb5f1f505f0fbe69b2befc0706bf19df\
    838b54785dfa9b72d1a9de06c0f52fae72e465268accfcaba32aaffe51ce997e2c3e5f566b27f04085a91c5cba629362\
    bd4dd6a03d451ee3e2bf9f4e3b211cee0699685457ecfb4885a26ca8afde6a4278eb1f6dbca0179593b743677075e3f1\
    52cb3a24a40b4ddcba924055dbb19a25260fc41e126eb941bd0d60a4c9b6dac5f8475a490490523c0a32db75e1d5a2f3\
    5c0d1d4a3bdb38ac153fb5f748570f9507212a7da4f633435afffa4b1ace807205a8fbd94be2e722c5ff4037d3ac3b04\
    7ef6446148a89b58e7682d22fefeab557788a4845c8e8b4c8372263f4e1aac8722f949c624f7fba92c5867d72e6b95eb\
    3f8e5280345efec8bd68594351c7b04e405b8e93e9ebe4c909d8e25a5749b4ddb67707fe69ece3b08d33b208c104810e\
    b2be20e3484b62468dbb6d170f8cfb6f711b48d3d6620d613fd6df4b31718576f0f1e652b825f8ff4add61774e22876d\
    7fe379467a72009911d909414aad24ee32bb3a96f97b53ea62c345d6fc1f3a49182af9565fb8312a88e0cd0b105bc28f\
    b45d96896ba097783ad8feac9c8979dfe41a9c0d3dd94bc944a63791f38dc36170e26075ff1f63b538362faa8176d1c0\
    71c199d3bc327115d396a8cf55cfae6a8380236d49eba17eed5840afee1e60ed758d61a2f746e2934faa61a09d500e78\
    e51ec9e264464dd363911a9ec6c1bf3437461f644894884d6387b496be040f07f70771ad53973495f1a9368093451b04\
    401fa5ac58057f56cc1c7998db3e7c9911aee3e2c60054dcf3786ac8ea5569dc2090d53b9e20b6dae937aea773270d5b\
    7221d5fd213c95165b43cd0ee0698e7ac4edc0e99aeebbe7ac051e5b16af20c0874a3178cf2ec9e079702a590862df07\
    93c55794e894a5a39aa52ceb1d0f86859dd571c071213f1b81a87e4092558cd8f03b6a9d34be96f80aa2990f494a89f8\
    b0bcaf943ad043fd638b527e8cb04633b57636a60737414c6aac90b41ea2a7d3270bf0d889414e26e271d5760b";
const MLDSA65_ACVP_SIGVER_SIG: &str = "\
    a8859d4d3f73683e5d281ed70d55b92188c7948e885e77228724674d61bfcff6da8ecf3b9a563843f8049b1fa6060f10\
    7118f7ea90fdfbe603ddaf9f928c3c39fa91738be4aa0c892e2d125e0ead0b1defeed3a8bd8660bbc48b5f7e5b46c8bd\
    d855b0f739cfebfc5d9adf5f8bcdddd2af2005f86e5145cf6311f2fe97df70f676914c06f88547e760e9017a2511f5f2\
    d5b72b008c42cbf689ccccae8e989bbe026f960aa03029890212d750d727426acc4443b1340edcf3ed0c58be7221a6c3\
    93462b8cc117c047de3e576c30da9523f9a46b0eb71823e3290ce3c169d54e87bcf93d1c7ca652826a45397d7496acfe\
    0268dd23331ab5b18c5da9bc22733ace80aaad23d61aaa675454475d8d9fc980763ccf5ba7535cc41c1f31d8b17ecb57\
    133cb70e75835974df13ef73d7d0d5802e8a9a2a200cbc09730557dd66a873b90779d68f840981c6a1b81ab987b262c5\
    e450dfd3e823ef8bdc0c59bbf4016045ba61a4054c4c01e1d5b4dd573d16d4c613959f53203424297ab7a00158514c83\
    c36c0bab5428e177adf0b15fafb14bbe22fd849c797bc37878448ff0d4d162661a83c65eb440fe1336f3ae5197f21040\
    c7c0671777000fbd3d5eeb89f17ebf0a7011d83c495f5ca538e6f14782c2c8c04e8cc1200f429cc735d78b98cabc6414\
    a7dd2fe57bef91f279b0bf6514c2717a27773668094a24e70b4a5f871e28cc84d9badf97becf3278fc5044a20abb1613\
    15593c278981fbf710bb3e50829156e83509c00013a3a76ef68bcd57559402313d175bc68c5f1b5153e26051e33e5508\
    125815bc7985360f60263ef63f0c83240a22511d93cc34995dd1c9ee5bf05d1cad3ce2c20e04d6e2e78deed857666e77\
    9d67e8400d2724335c5a3ccb0ec036678720d648fa7ddfc5ed5498ca73e028e6fbb49841d7521154365503249329f250\
    6fd1672ff949408e383f5b2d8c75e65415a1bc3ec266561001bb03014d3d09dc8b9b72bb62cac1196faa48ca0f9676cb\
    7215042c694c5502ec6a96cdd45e28c8e0d0e698af84741e08d8ec36b1bacace42675fed5f4c2e781da8364a8ac8ae35\
    1489316a9d429cd6e52ad5b225ba92674156ab4d15ee2c9105e2eec18767ec912f3362cb6c9876def5547c2daf002d9d\
    515b58955a4f1283d634fab3b57173de4f83554b03c2706953dc1de60b8fff8fd90be037c64f5dc140925484bbd771f0\
    487be950b4d523425c86fb69df11fb1fa9bcc08afd6e1bbdcf94aa22fa18f2fc2003010bd5a15d4d8d8803f76cc8ebcc\
    d52a45e5d8fcdbfe929721101bace2cdf6e117edabf8baec0c82c95f5c8652c97a2213d4196ff0fc11de9afea6790d73\
    f4657ba0dce6b6743d35865dec90093ab56af0a43622de0f20b6d40ff32c99aba6b69afa6bcb1a94b8685a5ce2ef9d60\
    6f6a70d8a16cda390d62776387b3b5ae6d82954c5d9aa9213f7af28608ca9a851ede08d9bfab586f9dd325afd7485571\
    e3b305897f5cd970003146908647715848a82f2e0b66e47c05527306b0cd879509e412d427ba146d3778253f2029cfbf\
    9fc4fd3d73a5452326e14987fe2d348896f02e676bdf8ed7060c51e6cd562c7abd8b037193024ffc75e0cf59e2c1dc12\
    af0bd0cb79a605094f9c4b6dc51201015970f2f11e6ba0ac4e30604bb2baf3d33c2d23d2f111fa50e0706ff8a3ac9529\
    769e561278468db61da42f471a4c006e244d393e4ebf1331058e3bb54239e36a6fce3f6fff4645ef42c990c0edbbe09d\
    3347a355d6e56a8127d7dfd3acbe9b11c730383e9adebe9b8bdc6b99f301f9e6f646d4f1937bd79f198e35e3c110ecbf\
    ce15fa28e108eda0e2d038a57cfd5a12bc1c22fcbd7f72c2e0c0c1745be856170fe2fea1b4f93a5464200f576715af72\
    fcb9338a58a56e598dd972f3b9eed920c7b2d2e5c1cbd07837ba032454e452f5b9f4637b8173a1e0e06a31d9c082cf92\
    1194a73aedc108a39c7df3613adeb0eeaf5e9fed0d3d6e5c567e0e154502990e3debc83bc63595421eb43d38828a32f3\
    045ebfc72e9f01b3244ad2572c23900851678423b113baef503e51b06bdc78bf55ef9ccd3b68180962952a0a24f173e3\
    81a59438a2e17333115420a85e2d9cf40610b3f3385e0a7cbe0afc6d4d6e67f8e99bfd7f14cc42ed5bb46a931f9f98b7\
    4f85fd9e29b4223d6a20094e31d68da03917668cd60bc92ab813d9b3484037eb45a6ec80c0c06c3869eaf8b2f86c0f4d\
    eed501c49e9bcbd0f7bb52c589ada834f4ffd0b73a263321c02f48d17f29d72db672b9aa504ac0c9d6ea4f0d86a7f51d\
    1d5c0a6d946bebea06e174b5f0ad5670f03396ac239ee734ea9664011bcaf4debd61e16919114fc49d96b440dcc27fec\
    aa818dcee22a704356a371e69ccd9181461d9a3cc4ca8d1b1f0127492dad2b431e83fa766c55c856ec3b1325a39f4fdd\
    ff94c752713d430031ade8842697a035a469e8ae64b8a3fde5d52005b24b8c1438e3a1c288b70afc10f5ad7e26ac7264\
    a36ec3b7ecfb3b3778ffd2b059fb6d43fbca7d540bbe5c56e45a8dacc5a6de99c089f142b2645463d21f78768bd9fed3\
    35cff0155317c9b9f119271febc3b40e01c2eeaab2466266bb41406571d5ba6769739743014506e549788ebc95e4ec60\
    a23c0364fb37955257b55a8dcab066228f2bd5e769c2ceac224c91225a9211d4147f1897e5646dcf6406ef0e462e69a9\
    e181b971961d09a84b7e6cb1337ea4a5a195c67f6af0a03fb70eb9418bb2c0ab0578b58638f2120d0abfdc6076d9cba7\
    0311242cbf6491e5a56d92a0b19ab7b45f31671ab1581eeace86963eb72be0bed2e4f35ad8bc20e55b818b7e2f0e5f47\
    c830b7cd6084efd3b2f1064c37d0d57de4821c58e32aa62769888e7c51a22b38f187e697deebf44ada82b7d3b4181565\
    3183eb443f74b6c1e067378b57c1c6d6da5201416a3fd18893c096c594f9998cc93666308b3c47826c62410053b56921\
    e672da056ce1d86429e988dfc5be826a269bcd9faedb36fdcbae4a437d79d7845709a05ca0c012165433d4a72c82d90e\
    a42c5b45f9a6a9c09740524af0bdc6b51822ea978d5cd8489b4e4c67a5c8352d867e8564e653da9916d0905275fcb6ca\
    1cdb5d430b4d648744a8a3cbaf35b6d6b96ec2e6a9f6dd9a2bcd60430e0a95b39e3db55078f02b7136a965afb55f39a9\
    d03209e522bdabee96735b8978a1d10157f1f642e34c959c6fe95f85385d8189f9332c5b98c916ebe6262a635761719b\
    106be818f48787c4dc3fd8f85de4c8502697c3342441820768df24decedf5cac2444c9cb4efc8250f31d5090998c5977\
    19f3a07ccb0e15b1aebfbfbc69fafce329f501e0daa7f3529d36416eca365659cf2a0ddcee8846bfc499104bd029a708\
    bede6c5d255a488d57f16a2d6aee28946b671ad62a9612c63d1064aba139d2922d705b56ef997761196be46eb3993abb\
    2d415a74799bd5eccaf7650898797405ae688d7eebb98ce68878057096826026eeb517674d09cffc44e7dfb1cac18bcc\
    312a4efcd3817b19cf76ad1ec1f33119e9070b39c56df1605e6a0a2ce0dc2092db698714413726bb64fceffda836fcb4\
    63077d14d648abf0423f68eee8a3726f4368be45c73db8dc59cd6c8b51e53001a992379db8850a237995994677b833a4\
    b0e4dd8395c85785c87e5a3275eaf0e3fee62dc082fa76aec82760ccf3ed0829dce6451cfe5f1874430a5abd95154429\
    2eda25ef5af877acf45b2bee9a487be850a39df1fd0188029cb0d4be8beedf078fcc59eb9c3f73291075cd817419624d\
    572da9b3f86e99070fcedc9b87c6089c11cf3c38771da3acd1a55e3046ef7467656bf96b383b8ca85cc691748d0379d1\
    29c358d1efcfc7f5406b7ddde3e482e18d56ae1d651497b18607ce23a35a6476034d433d47124a7f9b1d82565e9484e3\
    e2ef17f46ad259ad54c4fde9187282c7012648286dbcc46ae9eadbba8ee4077f00f520325bfa12c6a84dfedbf1e25391\
    956187a929f3405dad3ce264686a2e9a68b4ed6511f1d93f9259438c5e480ca9e216ddd93b26298375564a96e0c67f08\
    809addb90477dddd97a4c8ff94796fd7e0153a51a14810c3713396eaea96ed81fbea6204c49d21b6e63bf55c6477f4ed\
    9c9578a54baf044e51714d1c8219cbef7135bf461340f3d36ffd838283842125714ed5a7456c7b91dd02452a326f7f17\
    f96621269d37961a397c425245350ecac419428e98879e83af568c068d4f5e53db02dd350c63f87f2f08cfcde137bc50\
    47649d2bdffd40e0c512d7eeae34800044de1553ba1d793461fc9b29cd7e56586f353b0f0ff383a4ef6e4c50e80d1214\
    83b9187d25069ddd7725ed09a823ac1b3c7a65e922415ef9690f0395ab4e18180a6060683be4a1c9ad7300cae8ead738\
    5736880e55c017659a5a184c526b49881338c0e2c53c3a7c372befc4edaf24764d2a8ac65fa660970f48c7fb255ab672\
    5f3d207bb9a33823f88a476d41841e8b428dfd1d7a98bceebd781ba84391b35e77d720d3560269512ed6718bccfe51aa\
    22fae907c886f73d7f29f9215cd56b5a7b51ec4e0cbaea32773ba92af0509457021e2667a8bae90a13548baa236d7ba0\
    c2f2f617343b727791bef1f554608dbdbe077093d6e20000000000000000000000000000000000070c131c2127";

/// Whether `r` is the `Format` an exact-length check gives for `len` bytes.
fn refused_for_exact_length<T>(r: Result<T, Error>, len: usize) -> bool {
    matches!(r, Err(Error::Format(m)) if m.contains(&format!("must be {len} bytes, got")))
}

/// Whether `r` is the `Format` for a 54-byte private key that is not the seed
/// form for ML-DSA-65.
fn refused_as_not_the_seed_form<T>(r: Result<T, Error>) -> bool {
    matches!(r, Err(Error::Format(m)) if m.contains("seed form of RFC 9881"))
}

/// RFC 9881, Appendix C: the published private key in the seed form gives
/// the published public key.
#[test]
fn mldsa65_rfc9881_private_key_gives_its_public_key() {
    let private = seed_from_hex(MLDSA65_RFC9881_PKCS8);
    assert_eq!(
        mldsa65_public(&private).unwrap(),
        hex::decode(MLDSA65_RFC9881_PUBLIC).unwrap()
    );
}

/// NIST ACVP key generation: for each ML-DSA-65 case, the seed in the seed
/// form of RFC 9881 (its 22-byte prefix, then the seed) gives the expected
/// public key.
#[test]
fn mldsa65_acvp_key_generation() {
    let prefix = &hex::decode(MLDSA65_RFC9881_PKCS8).unwrap()[..22];
    for (seed, expected) in MLDSA65_ACVP_KEYGEN {
        let private = SecretBuf::from_vec([prefix, &hex::decode(seed).unwrap()].concat()).unwrap();
        assert_eq!(
            mldsa65_public(&private).unwrap(),
            hex::decode(expected).unwrap(),
            "seed {seed}"
        );
    }
}

/// Signatures made elsewhere: the signature of RFC 9881's self-signed
/// certificate over its TBSCertificate verifies with its public key, and
/// NIST's ACVP case with the empty context, which is not to verify, is `Auth`.
#[test]
fn mldsa65_signatures_made_elsewhere() {
    mldsa65_verify(
        &hex::decode(MLDSA65_RFC9881_PUBLIC).unwrap(),
        &hex::decode(MLDSA65_RFC9881_CERT_TBS).unwrap(),
        &hex::decode(MLDSA65_RFC9881_CERT_SIG).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        mldsa65_verify(
            &hex::decode(MLDSA65_ACVP_SIGVER_PK).unwrap(),
            &hex::decode(MLDSA65_ACVP_SIGVER_MESSAGE).unwrap(),
            &hex::decode(MLDSA65_ACVP_SIGVER_SIG).unwrap(),
        ),
        Err(Error::Auth)
    ));
}

/// A new key pair has the sizes of RFC 9881 and FIPS 204, its private key
/// begins with the same 22 bytes as RFC 9881's, it signs and verifies, and
/// its public key is the one `mldsa65_public` gives. Another message, a
/// signature with a bit changed and one that does not decode are `Auth`;
/// byte 3308 is the last count of the hints, and 0xff is above the 55 hints
/// ML-DSA-65 allows.
#[test]
fn mldsa65_roundtrip() {
    assert_eq!(
        (MLDSA65_PKCS8_LEN, MLDSA65_PUBLIC_LEN, MLDSA65_SIG_LEN),
        (54, 1952, 3309)
    );
    let (private, public) = mldsa65_keypair().unwrap();
    assert_eq!((private.len(), public.len()), (54, 1952));
    let prefix = hex::decode(MLDSA65_RFC9881_PKCS8).unwrap();
    assert!(private.expose(|b| b[..22] == prefix[..22]));
    assert_eq!(mldsa65_public(&private).unwrap(), public);
    let sig = mldsa65_sign(&private, b"a message").unwrap();
    assert_eq!(sig.len(), 3309);
    mldsa65_verify(&public, b"a message", &sig).unwrap();

    assert!(matches!(
        mldsa65_verify(&public, b"a messagE", &sig),
        Err(Error::Auth)
    ));
    let mut changed = sig.clone();
    changed[100] ^= 0x01;
    assert!(matches!(
        mldsa65_verify(&public, b"a message", &changed),
        Err(Error::Auth)
    ));
    let mut undecodable = sig.clone();
    undecodable[3308] = 0xff;
    assert!(matches!(
        mldsa65_verify(&public, b"a message", &undecodable),
        Err(Error::Auth)
    ));
}

/// Signing is randomized: two signatures over the same message differ.
#[test]
fn mldsa65_signing_is_randomized() {
    let (private, _public) = mldsa65_keypair().unwrap();
    let a = mldsa65_sign(&private, b"a message").unwrap();
    let b = mldsa65_sign(&private, b"a message").unwrap();
    assert_ne!(a, b);
}

/// A signature that holds under its own public key is `Auth` under another
/// key pair's public key.
#[test]
fn mldsa65_another_key_pairs_public_key_is_auth() {
    let (private, public) = mldsa65_keypair().unwrap();
    let sig = mldsa65_sign(&private, b"a message").unwrap();
    mldsa65_verify(&public, b"a message", &sig).unwrap();
    let (_private2, public2) = mldsa65_keypair().unwrap();
    assert!(matches!(
        mldsa65_verify(&public2, b"a message", &sig),
        Err(Error::Auth)
    ));
}

/// Each wrong length is `Format`, and so are two 54-byte private keys that
/// are not the seed form: one with another algorithm (ML-DSA-44's OID), and
/// one whose 32 bytes carry the tag of the expanded form (`04` in place of
/// `80`). A full expanded key (4060 bytes), a key with NULL parameters (56
/// bytes) and a hybrid private key (64 bytes) are not 54 bytes, so the length
/// check answers for them.
#[test]
fn mldsa65_refusals_give_format() {
    let (private, public) = mldsa65_keypair().unwrap();
    let sig = mldsa65_sign(&private, b"m").unwrap();
    let rfc9881 = hex::decode(MLDSA65_RFC9881_PKCS8).unwrap();

    let mut expanded = vec![0x30, 0x82, 0x0f, 0xd8, 0x02, 0x01, 0x00];
    expanded.extend_from_slice(&rfc9881[5..18]); // the AlgorithmIdentifier
    expanded.extend_from_slice(&[0x04, 0x82, 0x0f, 0xc4, 0x04, 0x82, 0x0f, 0xc0]);
    expanded.resize(4060, 0);
    let mut with_null = [&[0x30, 0x36], &rfc9881[2..5], &[0x30, 0x0d]].concat();
    with_null.extend_from_slice(&rfc9881[7..18]);
    with_null.extend_from_slice(&[0x05, 0x00]);
    with_null.extend_from_slice(&rfc9881[18..]);
    assert_eq!(with_null.len(), 56);
    let (hybrid, _) = mldsa65_ed25519_keypair().unwrap();
    let mut wrong_length = vec![
        SecretBuf::from_vec(rfc9881[..53].to_vec()).unwrap(),
        SecretBuf::from_vec([&rfc9881[..], &[0]].concat()).unwrap(),
        SecretBuf::from_vec(expanded).unwrap(),
        SecretBuf::from_vec(with_null).unwrap(),
    ];
    wrong_length.push(hybrid);
    for key in &wrong_length {
        assert!(
            refused_for_exact_length(mldsa65_public(key), 54),
            "public, {}",
            key.len()
        );
        assert!(
            refused_for_exact_length(mldsa65_sign(key, b"m"), 54),
            "sign, {}",
            key.len()
        );
    }

    let mut wrong_oid = rfc9881.clone();
    wrong_oid[17] = 0x11;
    let wrong_oid = SecretBuf::from_vec(wrong_oid).unwrap();
    assert!(refused_as_not_the_seed_form(mldsa65_public(&wrong_oid)));
    assert!(refused_as_not_the_seed_form(mldsa65_sign(&wrong_oid, b"m")));
    let mut expanded_tag = rfc9881.clone();
    expanded_tag[20] = 0x04;
    let expanded_tag = SecretBuf::from_vec(expanded_tag).unwrap();
    assert!(refused_as_not_the_seed_form(mldsa65_public(&expanded_tag)));
    assert!(refused_as_not_the_seed_form(mldsa65_sign(
        &expanded_tag,
        b"m"
    )));

    for key in [&public[..1951], &[&public[..], &[0]].concat()] {
        assert!(refused_for_exact_length(
            mldsa65_verify(key, b"m", &sig),
            1952
        ));
    }
    for s in [&sig[..3308], &[&sig[..], &[0]].concat()] {
        assert!(refused_for_exact_length(
            mldsa65_verify(&public, b"m", s),
            3309
        ));
    }
    let long = vec![0u8; krypto::MAX_DATA_BYTES + 1];
    assert!(refused_for_length(
        mldsa65_sign(&private, &long),
        krypto::MAX_DATA_BYTES
    ));
    assert!(refused_for_length(
        mldsa65_verify(&public, &long, &sig),
        krypto::MAX_DATA_BYTES
    ));
}

/// The checks come in their order: the message before the private key's
/// length, the length before its form; the message before the public key,
/// and the public key before the signature.
#[test]
fn mldsa65_the_checks_come_in_their_order() {
    let (private, public) = mldsa65_keypair().unwrap();
    let sig = mldsa65_sign(&private, b"m").unwrap();
    let long = vec![0u8; krypto::MAX_DATA_BYTES + 1];
    let mut wrong_oid_long = hex::decode(MLDSA65_RFC9881_PKCS8).unwrap();
    wrong_oid_long[17] = 0x11;
    wrong_oid_long.push(0);
    let wrong_oid_long = SecretBuf::from_vec(wrong_oid_long).unwrap();

    assert!(refused_for_length(
        mldsa65_sign(&wrong_oid_long, &long),
        krypto::MAX_DATA_BYTES
    ));
    assert!(refused_for_exact_length(
        mldsa65_sign(&wrong_oid_long, b"m"),
        54
    ));
    assert!(refused_for_length(
        mldsa65_verify(&public[..1951], &long, &sig[..3308]),
        krypto::MAX_DATA_BYTES
    ));
    assert!(refused_for_exact_length(
        mldsa65_verify(&public[..1951], b"m", &sig[..3308]),
        1952
    ));
}

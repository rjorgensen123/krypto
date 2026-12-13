// SPDX-License-Identifier: MIT OR Apache-2.0
//! `krypto-cli inspect`: what a file or a dump is, and how it was made,
//! without a key (0.8.0). Part 1 is what krypto makes, in this file; part 2 is
//! what others make, in the modules. `docs/Inspect.md` lists what is
//! recognized, and which of it is tested against real files.
//!
//! It tells what something is and which algorithm made it, never what it
//! holds: no key, no plaintext and no hash value is printed. The report keeps
//! only printable ASCII: any other character is removed where the report is
//! written, and the line says how many were (0.8.2).

use std::cell::Cell;

use krypto::hpke::{
    HPKE_AEAD_AES256GCM_ID, HPKE_HEADER_LEN, HPKE_KDF_ID, HPKE_KEM_X25519_ID, HPKE_KEM_XWING_ID,
    HPKE_TAG_LEN, HPKE_X25519_ENC_LEN, HPKE_XWING_ENC_LEN, HPKE_XWING_PUBLIC_LEN,
};
use krypto::sign::{
    MAX_ECDSA_P256_PKCS8_BYTES, MLDSA65_ED25519_PUBLIC_LEN, MLDSA65_ED25519_SIG_LEN,
    MLDSA65_PUBLIC_LEN, MLDSA65_SIG_LEN,
};
use krypto::{base64, blob_key_id, hex};

mod der;
mod files;
mod pgp;
mod pkix;
mod ssh;
mod text;

/// What `inspect` found: a name and the facts about it. `changed` is set for a
/// krypto blob whose header names a format version or an algorithm krypto does
/// not know, or whose header is cut short (0.9.0), which is exit 3, as for
/// `open`, and for a krypto HPKE envelope cut short past its magic, whose
/// header names a version or an algorithm krypto does not know, or longer than
/// the KEM its header names allows, which is `Auth` at `hpke_open` (0.10.0).
/// `too_deep` is set where the depth limit kept `inspect` from unwrapping
/// further, and the report says so (0.8.2). `refused` holds the library's
/// `Format` answer for a krypto blob larger than the largest blob, and for a
/// store file larger than `MAX_STORE_BYTES`: the report says it is too large,
/// and the command ends with that error, exit 1 (0.10.0).
pub struct Finding {
    pub what: String,
    pub facts: Vec<(&'static str, String)>,
    pub changed: bool,
    pub too_deep: bool,
    pub refused: Option<krypto::Error>,
}

impl Finding {
    fn new(what: impl Into<String>) -> Self {
        Finding {
            what: what.into(),
            facts: Vec::new(),
            changed: false,
            too_deep: false,
            refused: None,
        }
    }

    fn fact(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.facts.push((name, value.into()));
        self
    }

    /// The report: the name, then one fact per line. The name and each value
    /// go through [`visible`] here, so all text reaches the terminal by the
    /// same rule, also text taken from the input (0.8.2).
    pub fn report(&self) -> String {
        let mut out = visible(&self.what);
        for (name, value) in &self.facts {
            out += &format!("\n  {name:<11} {}", visible(value));
        }
        out
    }
}

/// `text` with only printable ASCII (0x20 to 0x7e) kept, so the input cannot
/// drive the terminal or add a line to the report. How many characters were
/// removed is said at the end, as `[3 characters not shown]` (0.8.2).
fn visible(text: &str) -> String {
    let kept: String = text.chars().filter(|c| matches!(c, ' '..='~')).collect();
    let removed = text.chars().count() - kept.chars().count();
    let marker = match removed {
        0 => return kept,
        1 => "[1 character not shown]".to_string(),
        n => format!("[{n} characters not shown]"),
    };
    if kept.is_empty() {
        marker
    } else {
        format!("{kept} {marker}")
    }
}

/// The last line of a report where the depth limit kept `inspect` from
/// unwrapping further (0.8.2).
const TOO_DEEP: &str = "stopped at the limit of two levels of unwrapping";

/// The most elements `inspect` reads in one structure: the DER elements inside
/// one constructed value, the OpenPGP packets of one input, and the arcs of one
/// OID. It keeps a crafted file from taking many times its size in memory
/// (0.9.0).
const MAX_ELEMENTS: usize = 4096;

thread_local! {
    /// What held more than [`MAX_ELEMENTS`] elements, once a structure has.
    /// Every later call of `der::children` and `pgp::packets` then gives `None`
    /// at once, and [`inspect`] refuses the input (0.9.0).
    static TOO_MANY: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// `Some(())` while a list of `count` elements may take one more. At
/// [`MAX_ELEMENTS`] it records `what` as too many and gives `None`, so the
/// structure is not read further (0.9.0).
fn one_more(count: usize, what: &'static str) -> Option<()> {
    if count < MAX_ELEMENTS {
        return Some(());
    }
    if TOO_MANY.get().is_none() {
        TOO_MANY.set(Some(what));
    }
    None
}

/// Whether a structure has held more than [`MAX_ELEMENTS`] elements (0.9.0).
fn too_many() -> bool {
    TOO_MANY.get().is_some()
}

/// What `input` is, or the message for an input with more than
/// [`MAX_ELEMENTS`] DER elements in one structure or OpenPGP packets, which
/// gets no report (0.9.0).
pub fn inspect(input: &[u8]) -> Result<Finding, String> {
    let found = inspect_at(input, 0);
    if let Some(what) = TOO_MANY.take() {
        return Err(format!(
            "inspect reads at most {MAX_ELEMENTS} {what}; the input has more"
        ));
    }
    Ok(if found.too_deep {
        found.fact("note", TOO_DEEP)
    } else {
        found
    })
}

fn inspect_at(input: &[u8], depth: u8) -> Finding {
    // Part 1: what krypto makes.
    let ours = [blob, hpke_envelope, store, pkcs8_p256, der_ecdsa_signature];
    if let Some(found) = ours.iter().find_map(|f| f(input)) {
        return found;
    }
    // Part 2: what others make, told from bytes. An age file is told by its
    // header, which is text even where the payload after it is not (0.10.0).
    let theirs = [
        files::from_magic,
        pkix::from_der,
        pgp::from_binary,
        text::age,
    ];
    if let Some(found) = theirs.iter().find_map(|f| f(input)) {
        return found;
    }
    // Too many elements: the reading ends here, and `inspect` gives no report.
    if too_many() {
        return Finding::new(NOT_RECOGNIZED);
    }
    let mut too_deep = false;
    if let Ok(text) = std::str::from_utf8(input) {
        let text = text.trim();
        if let Some(found) = phc_argon2id(text) {
            return found;
        }
        let found = pem(text, depth)
            .or_else(|| ssh::rfc4716(text))
            .or_else(|| ssh::putty(text))
            .or_else(|| ssh::public_line(text))
            .or_else(|| text::from_text(text));
        if let Some(found) = found {
            return found;
        }
        // Hex and base64 are unwrapped once or twice, never more; where the
        // limit stops them, the report says so (0.8.2).
        if depth < 2 {
            if let Some(found) = unwrapped(text, depth, &mut too_deep) {
                return found;
            }
        } else {
            too_deep = looks_wrapped(text);
        }
    }
    let mut found = by_length(input).unwrap_or_else(|| unknown(input));
    found.too_deep = too_deep;
    found
}

/// PEM: `-----BEGIN <label>-----`, base64, `-----END <label>-----`. The label
/// says what to look for; the content is told as DER or by its own format.
/// Content that could hold more wrapping is looked into at most two levels
/// deep, as for hex and base64; deeper, the block is told by its label, and
/// the report says the limit was reached (0.8.2).
fn pem(text: &str, depth: u8) -> Option<Finding> {
    let label = text.strip_prefix("-----BEGIN ")?.split("-----").next()?;
    if label.starts_with("PGP ") {
        return pgp::from_armor(text);
    }
    let body: String = text
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .filter(|l| !l.contains(':'))
        .map(str::trim)
        .collect();
    let bytes = base64::decode(&body).ok();
    let mut too_deep = false;
    let inner = bytes.as_deref().and_then(|b| match label {
        "OPENSSH PRIVATE KEY" => ssh::private_key(b),
        "SSH SIGNATURE" => ssh::signature(b),
        "RSA PUBLIC KEY" => pkix::pkcs1_public(b),
        _ if depth < 2 => {
            let inner = inspect_at(b, depth + 1);
            too_deep = inner.too_deep;
            Some(inner).filter(|f| f.what != NOT_RECOGNIZED)
        }
        _ => {
            too_deep = true;
            None
        }
    });
    let mut found = inner.unwrap_or_else(|| {
        let mut found = Finding::new(pem_label_name(label));
        found.too_deep = too_deep;
        found
    });
    found
        .facts
        .insert(0, ("wrapped in", format!("PEM ({label})")));
    // A legacy encrypted PEM key names its cipher in DEK-Info.
    if let Some(dek) = text.lines().find_map(|l| l.strip_prefix("DEK-Info: ")) {
        let cipher = dek.split(',').next().unwrap_or_default();
        found = found.fact("encrypted", cipher);
    }
    Some(found)
}

/// What a PEM label says the block is, for when its content cannot be read,
/// as with a key encrypted the legacy way.
fn pem_label_name(label: &str) -> String {
    match label {
        "RSA PRIVATE KEY" => "RSA private key (PKCS#1)",
        "EC PRIVATE KEY" => "EC private key (SEC1)",
        "DSA PRIVATE KEY" => "DSA private key",
        "PRIVATE KEY" => "private key (PKCS#8)",
        "ENCRYPTED PRIVATE KEY" => "encrypted private key (PKCS#8)",
        "PUBLIC KEY" => "public key (SubjectPublicKeyInfo)",
        "CERTIFICATE" => "X.509 certificate",
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
            "certificate signing request (PKCS#10)"
        }
        "X509 CRL" => "certificate revocation list (X.509 CRL)",
        "PKCS7" | "CMS" => "CMS / PKCS#7",
        "DH PARAMETERS" => "Diffie-Hellman parameters",
        "EC PARAMETERS" => "EC parameters",
        _ => return format!("PEM block: {label}"),
    }
    .to_string()
}

/// Seconds since 1970 as a UTC date and time.
fn date_time(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

fn alg_name(id: u8) -> &'static str {
    match id {
        1 => "AEGIS-256",
        2 => "XChaCha20-Poly1305",
        3 => "AES-256-GCM",
        _ => "unknown to this krypto",
    }
}

/// E1: a krypto blob, from `seal`.
fn blob(input: &[u8]) -> Option<Finding> {
    if !input.starts_with(b"FAFN") {
        return None;
    }
    let found = Finding::new("krypto blob (krypto::seal)");
    // Starts with `FAFN` but is cut short of the 54-byte header: a changed
    // blob, `Auth` since 0.9.0 — reported as cut short, flagged changed.
    if input.len() < 54 {
        let mut found = found.fact("header", "cut short");
        found.changed = true;
        return Some(found);
    }
    // `blob_key_id` reads the header as `open` does: `Auth` if a field was
    // changed to a value krypto does not know.
    Some(match blob_key_id(input) {
        Ok(id) => found
            .fact("format", input[4].to_string())
            .fact("algorithm", alg_name(input[5]))
            .fact("key id", hex::encode(&id).unwrap_or_else(|e| e.to_string()))
            .fact("bytes", input.len().to_string()),
        Err(krypto::Error::Auth) => {
            let mut found = found.fact(
                "header",
                "changed: a format or an algorithm this krypto does not know",
            );
            found.changed = true;
            found
        }
        // Larger than the largest blob, `MAX_OPEN_STDIN`; stdin for `inspect`
        // may hold more, up to the largest HPKE envelope. The library answers
        // `Format`: the report says the blob is too large, and the command
        // ends with that error, exit 1 (0.10.0).
        Err(e @ krypto::Error::Format(_)) if input.len() > crate::MAX_OPEN_STDIN => {
            let mut found = found.fact(
                "bytes",
                format!(
                    "{}, too large: a blob is at most {}",
                    input.len(),
                    crate::MAX_OPEN_STDIN
                ),
            );
            found.refused = Some(e);
            found
        }
        // Not reached: with the magic and the length checked above,
        // `blob_key_id` gives `Ok`, `Auth`, or `Format` for a blob larger
        // than the largest blob. Should it ever give something else, the
        // header does not read as `open` reads it: changed.
        Err(_) => {
            let mut found = found.fact("header", "changed");
            found.changed = true;
            found
        }
    })
}

/// The KEMs an HPKE envelope can name: the id, the name and the length of
/// `enc` (0.10.0).
const HPKE_KEMS: [(u16, &str, usize); 2] = [
    (
        HPKE_KEM_XWING_ID,
        "X-Wing (MLKEM768-X25519)",
        HPKE_XWING_ENC_LEN,
    ),
    (
        HPKE_KEM_X25519_ID,
        "DHKEM(X25519, HKDF-SHA256)",
        HPKE_X25519_ENC_LEN,
    ),
];

/// The KDFs an HPKE envelope can name: the id and the name (0.10.0).
const HPKE_KDFS: [(u16, &str); 1] = [(HPKE_KDF_ID, "HKDF-SHA256")];

/// The AEADs an HPKE envelope can name: the id, the name and the length of the
/// tag (0.10.0).
const HPKE_AEADS: [(u16, &str, usize); 1] = [(HPKE_AEAD_AES256GCM_ID, "AES-256-GCM", HPKE_TAG_LEN)];

/// An id of an HPKE envelope's header with its name, or as its number where
/// this krypto does not know it (0.10.0).
fn hpke_id(id: u16, name: Option<&str>) -> String {
    match name {
        Some(name) => format!("{name}, id {id:#06x}"),
        None => format!("id {id:#06x}, unknown to this krypto"),
    }
}

/// A krypto HPKE envelope, from `hpke::hpke_seal` (spec/SPEC-hpke.md §2): the
/// 11-byte header, `enc`, then `ciphertext || tag`. The header's version and
/// ids are shown, `enc`, the ciphertext and the tag only by their lengths. What
/// is wrong is said, and the envelope is flagged changed where `hpke_open`
/// answers `Auth` without a key: cut short of the header, of `enc` or of the
/// tag, an unknown version or id, or longer than the named KEM allows, as a
/// blob is (0.10.0).
fn hpke_envelope(input: &[u8]) -> Option<Finding> {
    // The layout version: the only one krypto writes and reads.
    const VERSION: u8 = 1;
    if !input.starts_with(b"FAFH") {
        return None;
    }
    let found = Finding::new("krypto HPKE envelope (krypto::hpke::hpke_seal)");
    let cut_short = |have: usize, want: usize| format!("cut short: {have} of {want} bytes");
    // Past the magic, each fault below is `Auth` at `hpke_open`: flagged
    // changed, as a blob's are.
    let changed = |mut found: Finding| {
        found.changed = true;
        found
    };
    if input.len() < HPKE_HEADER_LEN {
        return Some(changed(
            found.fact("header", cut_short(input.len(), HPKE_HEADER_LEN)),
        ));
    }
    let (header, rest) = input.split_at(HPKE_HEADER_LEN);
    let version = header[4];
    let found = found.fact("format", version.to_string());
    // A version this krypto does not know: its layout is not known either, so
    // nothing past the version byte is read.
    if version != VERSION {
        return Some(changed(
            found.fact("header", format!("unknown envelope version {version}")),
        ));
    }
    let id_at = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    let (kem_id, kdf_id, aead_id) = (id_at(5), id_at(7), id_at(9));
    let kem = HPKE_KEMS.iter().find(|(id, ..)| *id == kem_id);
    let kdf = HPKE_KDFS.iter().find(|(id, _)| *id == kdf_id);
    let aead = HPKE_AEADS.iter().find(|(id, ..)| *id == aead_id);
    let found = found
        .fact("kem", hpke_id(kem_id, kem.map(|(_, name, _)| *name)))
        .fact("kdf", hpke_id(kdf_id, kdf.map(|(_, name)| *name)))
        .fact("aead", hpke_id(aead_id, aead.map(|(_, name, _)| *name)));
    // An id this krypto does not know: nothing past the header is read, as
    // `hpke_open` reads no further, and the line of that id says so.
    let (Some((_, _, enc_len)), Some(_), Some((_, _, tag_len))) = (kem, kdf, aead) else {
        return Some(changed(found));
    };
    let (enc_len, tag_len) = (*enc_len, *tag_len);
    // Longer than the largest plaintext allows for the KEM the header names:
    // `Auth` at `hpke_open`, since krypto seals no such envelope (0.10.0).
    let kem_limit = krypto::MAX_DATA_BYTES + HPKE_HEADER_LEN + enc_len + tag_len;
    if input.len() > kem_limit {
        return Some(changed(found.fact(
            "bytes",
            format!(
                "{}, too large: an envelope for this KEM is at most {kem_limit}",
                input.len()
            ),
        )));
    }
    if rest.len() < enc_len {
        return Some(changed(found.fact("enc", cut_short(rest.len(), enc_len))));
    }
    let body = rest.len() - enc_len;
    if body < tag_len {
        return Some(changed(
            found
                .fact("enc", format!("{enc_len} bytes"))
                .fact("tag", cut_short(body, tag_len)),
        ));
    }
    Some(
        found
            .fact("enc", format!("{enc_len} bytes"))
            .fact("ciphertext", format!("{} bytes", body - tag_len))
            .fact("tag", format!("{tag_len} bytes")),
    )
}

/// E2: a store file, from `SecretStore`. The version byte at offset 4 picks
/// the header's size: 37 bytes for v1, 109 for v2 (key check, counter and
/// container MAC, spec/SPEC-secretstore.md). A v2 header's counter is shown
/// and its MACs are labeled present but not verified — `inspect` has no key.
fn store(input: &[u8]) -> Option<Finding> {
    const V1_HEADER: usize = 4 + 1 + 16 + 16;
    const V2_HEADER: usize = V1_HEADER + 32 + 8 + 32;
    const NAMES_SHOWN: usize = 20;
    if !input.starts_with(b"FST1") {
        return None;
    }
    let found = Finding::new("krypto store file (krypto::SecretStore)");
    // Larger than the largest store file, `MAX_STORE_BYTES`; stdin for
    // `inspect` may hold more. `SecretStore::open` answers `Format` before it
    // reads the header: the report says the file is too large, and the command
    // ends with that error, exit 1, as for a blob too large (0.10.0). The
    // library reads a store file only from a path, so the error is made here,
    // with the library's message.
    if input.len() > krypto::MAX_STORE_BYTES {
        let mut found = found.fact(
            "bytes",
            format!(
                "{}, too large: a store file is at most {}",
                input.len(),
                krypto::MAX_STORE_BYTES
            ),
        );
        found.refused = Some(krypto::Error::Format(format!(
            "store file is too big (> {} bytes)",
            krypto::MAX_STORE_BYTES
        )));
        return Some(found);
    }
    if input.len() < 5 {
        return Some(found.fact("header", "cut short"));
    }
    let ver = input[4];
    let header = match ver {
        1 => V1_HEADER,
        2 => V2_HEADER,
        // A version this krypto does not know: its header's size is not known
        // either, so nothing past the version byte is read.
        _ => {
            return Some(
                found
                    .fact("format", ver.to_string())
                    .fact("header", format!("unsupported store version {ver}")),
            )
        }
    };
    if input.len() < header {
        // A v2 file cut short of its header is a changed file: `Auth` at
        // `SecretStore::open` (spec/SPEC-secretstore.md §4), flagged changed
        // here as a blob cut short of its header is. A v1 header cut short is
        // `Format` there and is not flagged.
        let mut found = found.fact("header", "cut short");
        found.changed = ver == 2;
        return Some(found);
    }
    let mut found = found.fact("format", ver.to_string()).fact(
        "key id",
        hex::encode(&input[21..37]).unwrap_or_else(|e| e.to_string()),
    );
    if ver == 2 {
        let counter = u64::from_le_bytes(input[69..77].try_into().unwrap());
        found = found
            .fact("counter", counter.to_string())
            .fact("mac", "present, not verified");
    }
    let (count, names, algs, damaged) = entries_of(input, header, NAMES_SHOWN);
    found = found.fact("entries", count.to_string());
    if count > 0 {
        let mut shown = names.join(", ");
        if count > NAMES_SHOWN {
            shown += &format!(", and {} more", count - NAMES_SHOWN);
        }
        found = found
            .fact("names", shown)
            .fact("algorithm", algs.join(", "));
    }
    if let Some(at) = damaged {
        found = found.fact("damaged", format!("at byte {at}"));
    }
    Some(found)
}

/// The entries of a store file from `at` on, in the encoding v1 and v2 share
/// (`name_len u16LE | name | blob_len u32LE | blob`): how many there are, the
/// names of the first `keep`, the algorithms of the blobs, and where the file
/// is cut short, if it is. Only the names that are shown are kept (0.9.0).
fn entries_of(
    input: &[u8],
    mut at: usize,
    keep: usize,
) -> (usize, Vec<String>, Vec<&'static str>, Option<usize>) {
    let mut count = 0;
    let mut names = Vec::new();
    let mut algs = Vec::new();
    let mut damaged = None;
    while at < input.len() {
        let entry = (|| {
            let name_len = u16::from_le_bytes(input.get(at..at + 2)?.try_into().ok()?) as usize;
            let name = input.get(at + 2..at + 2 + name_len)?;
            let len_at = at + 2 + name_len;
            let blob_len = u32::from_le_bytes(input.get(len_at..len_at + 4)?.try_into().ok()?);
            let blob = input.get(len_at + 4..len_at + 4 + blob_len as usize)?;
            Some((name, blob, len_at + 4 + blob_len as usize))
        })();
        let Some((name, blob, next)) = entry else {
            damaged = Some(at);
            break;
        };
        if count < keep {
            names.push(String::from_utf8_lossy(name).into_owned());
        }
        count += 1;
        let alg = if blob.starts_with(b"FAFN") && blob.len() > 5 {
            alg_name(blob[5])
        } else {
            "not a krypto blob"
        };
        if !algs.contains(&alg) {
            algs.push(alg);
        }
        at = next;
    }
    (count, names, algs, damaged)
}

/// The content of the OID id-ecPublicKey, 1.2.840.10045.2.1.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// The content of the OID prime256v1 (P-256), 1.2.840.10045.3.1.7.
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// E4: a P-256 private key as krypto writes it, PKCS#8 DER: a PrivateKeyInfo,
/// `SEQUENCE { INTEGER 0, SEQUENCE { id-ecPublicKey, prime256v1 }, OCTET
/// STRING privateKey, … }`, of at most `MAX_ECDSA_P256_PKCS8_BYTES`, the
/// longest the library takes. Anything else is left to the readers that follow.
fn pkcs8_p256(input: &[u8]) -> Option<Finding> {
    if input.len() > MAX_ECDSA_P256_PKCS8_BYTES {
        return None;
    }
    let outer = der::whole(input).filter(|t| t.tag == der::SEQUENCE)?;
    let parts = der::children(outer.body)?;
    let [version, alg, key, ..] = parts.as_slice() else {
        return None;
    };
    let (oid, curve) = der::algorithm(alg)?;
    let p256 = version.tag == der::INTEGER
        && version.body == [0]
        && oid.body == OID_EC_PUBLIC_KEY
        && curve.is_some_and(|c| c.tag == der::OID && c.body == OID_P256)
        && key.tag == der::OCTET_STRING;
    p256.then(|| Finding::new("ECDSA P-256 private key (PKCS#8, DER)").fact("key", "not shown"))
}

/// E6: an ECDSA signature, DER: SEQUENCE { INTEGER r, INTEGER s }.
fn der_ecdsa_signature(input: &[u8]) -> Option<Finding> {
    let [0x30, len, 0x02, r_len, rest @ ..] = input else {
        return None;
    };
    let (len, r_len) = (*len as usize, *r_len as usize);
    let s_at = r_len;
    let (0x02, s_len) = (*rest.get(s_at)?, *rest.get(s_at + 1)? as usize) else {
        return None;
    };
    let fits = input.len() == 2 + len && len == 4 + r_len + s_len && r_len <= 33 && s_len <= 33;
    fits.then(|| {
        Finding::new("ECDSA signature (DER)").fact("curve", "P-256: r and s fit in 32 bytes")
    })
}

/// E3: a password hash as krypto's `password::hash` writes it.
fn phc_argon2id(text: &str) -> Option<Finding> {
    let rest = text.strip_prefix("$argon2id$")?;
    let mut parts = rest.split('$');
    let version = parts.next()?.strip_prefix("v=")?.to_string();
    let mut m = None;
    let mut t = None;
    let mut p = None;
    for kv in parts.next()?.split(',') {
        match kv.split_once('=')? {
            ("m", v) => m = v.parse::<u32>().ok(),
            ("t", v) => t = v.parse::<u32>().ok(),
            ("p", v) => p = v.parse::<u32>().ok(),
            _ => {}
        }
    }
    let (m, t, p) = (m?, t?, p?);
    let preset = match (m, t, p) {
        (65_536, 3, 2) => "interactive",
        (131_072, 3, 3) => "balanced",
        (262_144, 4, 4) => "high",
        _ => "none of krypto's presets",
    };
    Some(
        Finding::new("password hash (PHC string, Argon2id)")
            .fact("version", version)
            .fact("memory", format!("{} MiB (m={m})", m / 1024))
            .fact("iterations", t.to_string())
            .fact("lanes", p.to_string())
            .fact("preset", preset),
    )
}

/// E8: hex or base64 as krypto writes them, unwrapped. Hex is taken as hex;
/// base64 only when what it holds is recognized, since many words are valid
/// base64. Base64 not taken still sets `too_deep` where the depth limit
/// stopped the unwrapping inside it (0.8.2).
fn unwrapped(text: &str, depth: u8, too_deep: &mut bool) -> Option<Finding> {
    if text.len() >= 2 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(&text.to_ascii_lowercase()) {
            return Some(wrapped(inspect_at(&bytes, depth + 1), "hex"));
        }
    }
    if text.len() >= 8 {
        if let Ok(bytes) = base64::decode(text) {
            let inner = inspect_at(&bytes, depth + 1);
            if inner.what != NOT_RECOGNIZED {
                return Some(wrapped(inner, "base64"));
            }
            *too_deep = inner.too_deep;
        }
    }
    None
}

/// Whether [`unwrapped`] would try `text`: hex, or base64 that decodes. Its
/// tests are the same as there (0.8.2).
fn looks_wrapped(text: &str) -> bool {
    let hex = text.len() >= 2
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && hex::decode(&text.to_ascii_lowercase()).is_ok();
    hex || (text.len() >= 8 && base64::decode(text).is_ok())
}

fn wrapped(mut inner: Finding, how: &str) -> Finding {
    inner.facts.insert(0, ("wrapped in", how.to_string()));
    inner
}

/// E5, E6, E7: what krypto makes that only its length tells.
fn by_length(input: &[u8]) -> Option<Finding> {
    match input.len() {
        32 => Some(Finding::new("32 bytes").fact(
            "could be",
            "an Ed25519 or X25519 public key, an Ed25519 seed, an X25519 or X-Wing private \
             key, a krypto master key or a SHA-256 hash; the length alone cannot tell them apart",
        )),
        64 => Some(Finding::new("64 bytes").fact(
            "could be",
            "an Ed25519 signature, an ML-DSA-65 with Ed25519 private key (krypto's hybrid \
             signature) or a SHA-512 hash, or other data",
        )),
        65 if input[0] == 0x04 => Some(
            Finding::new("ECDSA P-256 public key (SEC1, uncompressed)")
                .fact("note", "by its length and first byte only"),
        ),
        // ML-DSA-65's public key and signature.
        MLDSA65_PUBLIC_LEN => Some(
            Finding::new(format!("{MLDSA65_PUBLIC_LEN} bytes"))
                .fact("could be", "an ML-DSA-65 public key")
                .fact("note", "by its length only"),
        ),
        MLDSA65_SIG_LEN => Some(
            Finding::new(format!("{MLDSA65_SIG_LEN} bytes"))
                .fact("could be", "an ML-DSA-65 signature")
                .fact("note", "by its length only"),
        ),
        // The hybrid signature's public key and signature (0.10.0).
        MLDSA65_ED25519_PUBLIC_LEN => Some(
            Finding::new(format!("{MLDSA65_ED25519_PUBLIC_LEN} bytes"))
                .fact(
                    "could be",
                    "an ML-DSA-65 with Ed25519 public key (krypto's hybrid signature)",
                )
                .fact("note", "by its length only"),
        ),
        MLDSA65_ED25519_SIG_LEN => Some(
            Finding::new(format!("{MLDSA65_ED25519_SIG_LEN} bytes"))
                .fact(
                    "could be",
                    "an ML-DSA-65 with Ed25519 signature (krypto's hybrid signature)",
                )
                .fact("note", "by its length only"),
        ),
        // An X-Wing public key, from krypto's HPKE (0.10.0).
        HPKE_XWING_PUBLIC_LEN => Some(
            Finding::new(format!("{HPKE_XWING_PUBLIC_LEN} bytes"))
                .fact("could be", "an X-Wing public key (krypto's HPKE)")
                .fact("note", "by its length only"),
        ),
        n => text::hash_by_length(n)
            .map(|hash| Finding::new(format!("{n} bytes")).fact("could be", hash)),
    }
}

const NOT_RECOGNIZED: &str = "not recognized";

fn unknown(input: &[u8]) -> Finding {
    let kind = if std::str::from_utf8(input).is_ok() {
        "text"
    } else if input.len() >= 256 && entropy(input) > 7.5 {
        "binary that looks random: encrypted, compressed or key material"
    } else {
        "binary"
    };
    Finding::new(NOT_RECOGNIZED)
        .fact("bytes", input.len().to_string())
        .fact("looks like", kind)
}

/// Shannon entropy in bits per byte: near 8 for random data.
fn entropy(input: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in input {
        counts[b as usize] += 1;
    }
    let n = input.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

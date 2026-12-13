// SPDX-License-Identifier: MIT OR Apache-2.0
//! krypto-cli — a small helper for those who use krypto (0.8.0).
//!
//! It checks what krypto and `krypto-py` made, checks values and measures
//! speed, from a shell. It is not a product and not a contract: no program
//! should build on it, and its commands change as the need does. In code, use
//! the crate, or `krypto-py` from Python.
//!
//! ```text
//! krypto-cli version                                         → the krypto version
//! krypto-cli inspect                                         file or dump → what krypto made it, and how
//! krypto-cli keyid  --key-file <f>                           → the key id (hex)
//! krypto-cli seal   --key-file <f> --context <s> --salt <s> [--alg aegis256|xchacha20|aes256gcm]
//!                                                            plaintext → blob
//! krypto-cli open   --key-file <f> --context <s> --salt <s>  blob → plaintext
//! krypto-cli mac    --key-file <f> --context <s> --salt <s>  data → HMAC-SHA256 (hex)
//! krypto-cli sha256                                          data → SHA-256 (hex)
//! krypto-cli verify --alg ed25519|p256|mldsa65|mldsa65-ed25519 --public <hex>
//!                   --signature <hex> [--context <s>]        message → exit 0, or 3
//! krypto-cli bench                                           → time per Argon2 preset, seal, open
//! ```
//!
//! Input comes on stdin, output goes to stdout. Each command takes only its own
//! flags. Exit codes: 0 ok · 1 I/O, input the command cannot take, a hardening,
//! locked memory or random source error, or internal
//! · 2 the call is wrong (also stdin over its limit, or a flag value krypto
//! refuses; the limit is 64 MiB, and (0.10.0) for `open` the largest blob,
//! 64 MiB + 86 bytes, and for `inspect` the largest HPKE envelope,
//! 64 MiB + 1147 bytes)
//! · 3 authentication failed (tampering, or the wrong context or salt;
//! for `verify`, the signature does not hold) · 4 the blob's key id is not this
//! key's (another key generation, or a changed key id).
//! Messages go to stderr, never with key material or plaintext.

use std::ffi::OsString;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::time::Instant;

use krypto::password::{self, Preset};
use krypto::{blob_key_id, hex, hmac_sha256, open, seal, sign, Alg, MasterKey, SecretBuf};
use zeroize::Zeroizing;

mod inspect;

/// The commands. `tests/docs.rs` reads this list and checks that `docs/Cli.md`
/// names each one.
const COMMANDS: [&str; 9] = [
    "version", "inspect", "keyid", "seal", "open", "mac", "sha256", "verify", "bench",
];

/// The flags each command takes; any other flag is a wrong call.
fn flags_of(command: &str) -> &'static [&'static str] {
    match command {
        "keyid" => &["--key-file"],
        "seal" => &["--key-file", "--context", "--salt", "--alg"],
        "open" | "mac" => &["--key-file", "--context", "--salt"],
        "verify" => &["--alg", "--public", "--signature", "--context"],
        _ => &[],
    }
}

fn main() -> ExitCode {
    // Best effort: the helper should run where prctl is not allowed, but says so.
    if let Err(e) = krypto::harden_process() {
        eprintln!("krypto-cli: warning: process hardening failed: {e}");
    }
    match utf8_args(std::env::args_os().skip(1)).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(fail) => {
            eprintln!("krypto-cli: {}", fail.msg);
            ExitCode::from(fail.code)
        }
    }
}

/// A failure: the exit code and the message for stderr.
struct Fail {
    code: u8,
    msg: String,
}

impl Fail {
    /// The call is wrong: exit 2.
    fn usage(msg: impl Into<String>) -> Self {
        Fail {
            code: 2,
            msg: msg.into(),
        }
    }

    /// I/O or internal: exit 1.
    fn io(msg: impl Into<String>) -> Self {
        Fail {
            code: 1,
            msg: msg.into(),
        }
    }

    /// A krypto error: `Auth` is 3, `WrongKey` 4, the rest 1.
    fn krypto(e: krypto::Error) -> Self {
        let code = match e {
            krypto::Error::Auth => 3,
            krypto::Error::WrongKey => 4,
            _ => 1,
        };
        Fail {
            code,
            msg: e.to_string(),
        }
    }

    /// A krypto error about something given on the command line: a `Format`
    /// error is a value krypto refuses, so the call is wrong (2); any other
    /// error has the code `Fail::krypto` gives it, so `Hardening` is 1.
    fn from_args(e: krypto::Error) -> Self {
        let refused = matches!(e, krypto::Error::Format(_));
        let mut fail = Fail::krypto(e);
        if refused {
            fail.code = 2;
        }
        fail
    }
}

/// The arguments as text. One that is not UTF-8 is a wrong call, told by its
/// position like an unknown flag, so nothing of it is repeated back.
fn utf8_args(args: impl Iterator<Item = OsString>) -> Result<Vec<String>, Fail> {
    args.enumerate()
        .map(|(i, arg)| {
            arg.into_string()
                .map_err(|_| Fail::usage(format!("argument {} is not UTF-8", i + 1)))
        })
        .collect()
}

/// The command and its flags, checked before anything is read. `help` is set
/// when `--help` or `-h` follows the command where a flag can stand; as the
/// value of a flag, it is that value (0.10.0).
struct Args {
    command: String,
    flags: Vec<(String, String)>,
    help: bool,
}

impl Args {
    fn get(&self, flag: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(f, _)| f == flag)
            .map(|(_, v)| v.as_str())
    }

    fn need(&self, flag: &str) -> Result<&str, Fail> {
        self.get(flag)
            .ok_or_else(|| Fail::usage(format!("`{}` needs {flag}", self.command)))
    }
}

/// Parse the command line. An unknown command or flag is told by its position,
/// so a secret typed in the wrong place is never repeated back.
fn parse(argv: Vec<String>) -> Result<Args, Fail> {
    let mut argv = argv.into_iter();
    let Some(command) = argv.next() else {
        return Err(Fail::usage(overview()));
    };
    let is_help = |a: &str| a == "-h" || a == "--help";
    if is_help(&command) {
        return Ok(Args {
            command,
            flags: Vec::new(),
            help: true,
        });
    }
    if !COMMANDS.contains(&command.as_str()) {
        return Err(Fail::usage(format!(
            "argument 1 is not a command; the commands are {} (see --help)",
            COMMANDS.join(", ")
        )));
    }
    let allowed = flags_of(&command);
    let mut flags: Vec<(String, String)> = Vec::new();
    let mut position = 1;
    while let Some(flag) = argv.next() {
        position += 1;
        // Help only where a flag can stand; where a flag expects its value,
        // `-h` or `--help` is that value (0.10.0).
        if is_help(&flag) {
            return Ok(Args {
                command,
                flags: Vec::new(),
                help: true,
            });
        }
        if !allowed.contains(&flag.as_str()) {
            let takes = if allowed.is_empty() {
                "no flags".to_string()
            } else {
                allowed.join(" ")
            };
            return Err(Fail::usage(format!(
                "argument {position} is not a flag `{command}` takes; it takes {takes}"
            )));
        }
        let value = argv
            .next()
            .ok_or_else(|| Fail::usage(format!("{flag} needs a value")))?;
        position += 1;
        if flags.iter().any(|(f, _)| *f == flag) {
            return Err(Fail::usage(format!("{flag} is given twice")));
        }
        flags.push((flag, value));
    }
    Ok(Args {
        command,
        flags,
        help: false,
    })
}

/// `krypto-cli --help`: what the tool is, the commands, and the exit codes.
fn overview() -> String {
    format!(
        "krypto-cli {} — a small helper for those who use krypto\n\
         \n\
         usage: krypto-cli <command> [flags]\n\
         \x20      krypto-cli <command> --help    the flags of one command\n\
         \n\
         commands:\n\
         \x20 version   the krypto version\n\
         \x20 inspect   tell what a file or dump on stdin is, and how it was made\n\
         \x20 keyid     the key id of a master key\n\
         \x20 seal      encrypt stdin\n\
         \x20 open      decrypt a blob on stdin\n\
         \x20 mac       HMAC-SHA256 of stdin\n\
         \x20 sha256    SHA-256 of stdin\n\
         \x20 verify    check an Ed25519, P-256, ML-DSA-65 or ML-DSA-65 with Ed25519\n\
         \x20           signature over stdin\n\
         \x20 bench     time Argon2 per preset, and seal and open, on this machine\n\
         \n\
         exit codes:\n\
         \x20 0  ok\n\
         \x20 1  I/O, input the command cannot take, a hardening, locked memory\n\
         \x20    or random source error, or an internal error\n\
         \x20 2  the call is wrong: also stdin over its limit, or a flag value krypto\n\
         \x20    refuses; the limit is 64 MiB, for open 64 MiB + 86 bytes (the\n\
         \x20    largest blob) and for inspect 64 MiB + 1147 bytes (the largest HPKE\n\
         \x20    envelope)\n\
         \x20 3  authentication failed: tampering, or the wrong context or salt;\n\
         \x20    for verify, the signature does not hold\n\
         \x20 4  the blob's key id is not this key's: another key generation, or a\n\
         \x20    changed key id\n\
         \n\
         A helper, not a product: in code, use the crate, or krypto-py from Python.",
        krypto::VERSION
    )
}

/// `krypto-cli <command> --help`: how to call it, and what each flag means.
fn help_of(command: &str) -> &'static str {
    match command {
        "version" => "usage: krypto-cli version\n\nPrints the krypto version.",
        "inspect" => {
            "usage: krypto-cli inspect < file\n\
             \n\
             Tells what a file or a dump is, and how it was made, without a key: the\n\
             format and the algorithms used. It knows what krypto makes (blobs, HPKE\n\
             envelopes, store files, password hashes, keys and signatures) and the common\n\
             formats from other tools: OpenPGP, X.509 and PKCS, SSH, encrypted files,\n\
             tokens, password hashes and compressed data. PEM and hex are unwrapped, and\n\
             base64 when what it holds is recognized; PEM, hex and base64 at most two\n\
             levels deep. It never shows a key, a plaintext or a hash value, except the\n\
             SHA-256 fingerprint of an SSH public key. A krypto blob whose header names a\n\
             format version or an algorithm krypto does not know, or whose header is cut\n\
             short, is exit 3, as for open, and so is a version 2 store file whose header\n\
             is cut short, and a krypto HPKE envelope that is cut short of its header,\n\
             its enc or its tag, whose header names a version or an algorithm krypto\n\
             does not know, or that is longer than the KEM its header names allows, as\n\
             for hpke_open. More than 4096 elements in one DER structure it reads, or\n\
             more than 4096 OpenPGP packets, is exit 1 with no report; a krypto blob\n\
             larger than the largest blob is exit 1 after a report that says so. An OID\n\
             of more than 4096 arcs is shown as too long. docs/Inspect.md lists what it\n\
             knows."
        }
        "keyid" => {
            "usage: krypto-cli keyid --key-file <file>\n\
             \n\
             Prints the key id of a master key, which says what key generation it is.\n\
             \n\
             \x20 --key-file <file>   the master key: a file of 32 to 4096 bytes"
        }
        "seal" => {
            "usage: krypto-cli seal --key-file <file> --context <text> --salt <text> \
             [--alg <name>] < plaintext > blob\n\
             \n\
             Encrypts stdin under the key derived from the master key, the context and\n\
             the salt, and writes the blob to stdout.\n\
             \n\
             \x20 --key-file <file>   the master key\n\
             \x20 --context <text>    what the key is for, as given to derive (my-app/tokens/v1)\n\
             \x20 --salt <text>       the salt given to derive\n\
             \x20 --alg <name>        aegis256 (the default), xchacha20 or aes256gcm"
        }
        "open" => {
            "usage: krypto-cli open --key-file <file> --context <text> --salt <text> < blob\n\
             \n\
             Decrypts a blob and writes the plaintext to stdout. A blob whose key id is\n\
             not this key's is exit 4: it is from another key generation, or its key id\n\
             was changed (the key id is not authenticated before the blob is opened). Any\n\
             other change to the blob, or the wrong context or salt, is exit 3.\n\
             \n\
             \x20 --key-file <file>   the master key\n\
             \x20 --context <text>    the context the blob was sealed with\n\
             \x20 --salt <text>       the salt the blob was sealed with"
        }
        "mac" => {
            "usage: krypto-cli mac --key-file <file> --context <text> --salt <text> < data\n\
             \n\
             Prints the HMAC-SHA256 of stdin under the derived key, in hex.\n\
             \n\
             \x20 --key-file <file>   the master key\n\
             \x20 --context <text>    what the key is for, as given to derive\n\
             \x20 --salt <text>       the salt given to derive"
        }
        "sha256" => "usage: krypto-cli sha256 < data\n\nPrints the SHA-256 of stdin, in hex.",
        "verify" => {
            "usage: krypto-cli verify --alg <alg> --public <hex> --signature <hex> \
             [--context <text>] < message\n\
             \n\
             Checks a signature over stdin: exit 0 if it holds, 3 if it does not.\n\
             \n\
             \x20 --alg <alg>          ed25519, p256 (ECDSA P-256 over SHA-256), mldsa65\n\
             \x20                      (ML-DSA-65), or mldsa65-ed25519 (ML-DSA-65 with\n\
             \x20                      Ed25519); ed25519 and p256 are on the way out\n\
             \x20 --public <hex>       the public key: 32 bytes for ed25519, SEC1 for p256;\n\
             \x20                      at most 130 characters; for mldsa65, 1952 bytes, at\n\
             \x20                      most 3904 characters; for mldsa65-ed25519, 1984\n\
             \x20                      bytes, at most 3968 characters\n\
             \x20 --signature <hex>    64 bytes for ed25519, DER for p256; at most 144\n\
             \x20                      characters; for mldsa65, 3309 bytes, at most 6618\n\
             \x20                      characters; for mldsa65-ed25519, 3373 bytes, at most\n\
             \x20                      6746 characters\n\
             \x20 --context <text>     for mldsa65-ed25519 only: the context the signature\n\
             \x20                      was made under, at most 255 bytes; empty when left out"
        }
        "bench" => {
            "usage: krypto-cli bench\n\
             \n\
             Times Argon2id for each preset (interactive, balanced, high), and seal and\n\
             open of 1 KiB, on this machine. It takes about a second; use it to choose a\n\
             preset."
        }
        _ => unreachable!("the command is checked in parse"),
    }
}

fn run(argv: Vec<String>) -> Result<(), Fail> {
    let args = parse(argv)?;
    if args.help {
        return match args.command.as_str() {
            "-h" | "--help" => line(&overview()),
            command => line(help_of(command)),
        };
    }
    match args.command.as_str() {
        "version" => line(krypto::VERSION),
        "inspect" => {
            // Too many elements in one structure is input `inspect` cannot
            // take: exit 1, with no report (0.9.0).
            let input = read_stdin(MAX_INSPECT_STDIN)?;
            let found = inspect::inspect(&input).map_err(|msg| Fail { code: 1, msg })?;
            line(&found.report())?;
            if found.changed {
                return Err(Fail::krypto(krypto::Error::Auth));
            }
            // A krypto blob larger than the largest blob, or a store file
            // larger than `MAX_STORE_BYTES`: the library's `Format` error,
            // exit 1, after the report (0.10.0).
            if let Some(e) = found.refused {
                return Err(Fail::krypto(e));
            }
            Ok(())
        }
        "keyid" => line(
            &hex::encode(&master(&args)?.key_id().map_err(Fail::krypto)?).map_err(Fail::krypto)?,
        ),
        "seal" | "open" | "mac" => aead(&args),
        "sha256" => {
            line(&hex::encode(&krypto::sha256(&read_stdin(MAX_STDIN)?)).map_err(Fail::krypto)?)
        }
        "verify" => verify(&args),
        "bench" => bench(),
        _ => unreachable!("the command is checked in parse"),
    }
}

fn master(args: &Args) -> Result<MasterKey, Fail> {
    MasterKey::from_secret_file(args.need("--key-file")?).map_err(Fail::krypto)
}

fn aead(args: &Args) -> Result<(), Fail> {
    let alg = match args.get("--alg") {
        None | Some("aegis256") => Alg::Aegis256,
        Some("xchacha20") => Alg::XChaCha20Poly1305,
        Some("aes256gcm") => Alg::Aes256Gcm,
        Some(_) => return Err(Fail::usage("--alg is aegis256, xchacha20 or aes256gcm")),
    };
    let master = master(args)?;
    let context = args.need("--context")?;
    let salt = args.need("--salt")?;
    let key = master
        .derive(context.as_bytes(), salt.as_bytes())
        .map_err(Fail::from_args)?;
    if args.command == "seal" {
        let id = master.key_id().map_err(Fail::krypto)?;
        let plaintext = read_stdin_secret()?;
        return out(&seal(&key, &id, &plaintext, alg).map_err(Fail::krypto)?);
    }
    let limit = match args.command.as_str() {
        "open" => MAX_OPEN_STDIN,
        _ => MAX_STDIN,
    };
    let input = read_stdin(limit)?;
    match args.command.as_str() {
        "open" => {
            // Another key generation is routing (4), not tampering (3), so the
            // key id in the blob is compared with this key's before opening. The
            // id is not authenticated: a forged one also gives 4 here, and `Auth`
            // only once the blob is opened with a key.
            let expected = master.key_id().map_err(Fail::krypto)?;
            if blob_key_id(&input).map_err(Fail::krypto)? != expected {
                return Err(Fail::krypto(krypto::Error::WrongKey));
            }
            open(&key, &input).map_err(Fail::krypto)?.expose(out)
        }
        _ => line(
            &hex::encode(&hmac_sha256(&key, &input).map_err(Fail::krypto)?)
                .map_err(Fail::krypto)?,
        ),
    }
}

fn verify(args: &Args) -> Result<(), Fail> {
    type Check = fn(&[u8], &[u8], &[u8]) -> Result<(), krypto::Error>;
    // `None` is the hybrid ML-DSA-65 with Ed25519, the one algorithm that
    // takes a context (0.10.0). Ed25519 and P-256 are on the way out; krypto-cli
    // verifies with them while krypto offers them.
    // Each algorithm with the longest `--public` and `--signature` it takes.
    #[allow(deprecated)]
    let (check, max_public, max_signature): (Option<Check>, usize, usize) =
        match args.need("--alg")? {
            "ed25519" => (
                Some(sign::ed25519_verify),
                MAX_PUBLIC_HEX,
                MAX_SIGNATURE_HEX,
            ),
            "p256" => (
                Some(sign::ecdsa_p256_verify),
                MAX_PUBLIC_HEX,
                MAX_SIGNATURE_HEX,
            ),
            "mldsa65" => (
                Some(sign::mldsa65_verify),
                MAX_MLDSA65_PUBLIC_HEX,
                MAX_MLDSA65_SIGNATURE_HEX,
            ),
            "mldsa65-ed25519" => (None, MAX_HYBRID_PUBLIC_HEX, MAX_HYBRID_SIGNATURE_HEX),
            _ => {
                return Err(Fail::usage(
                    "--alg for verify is ed25519, p256, mldsa65 or mldsa65-ed25519",
                ))
            }
        };
    let context = args.get("--context");
    if check.is_some() && context.is_some() {
        return Err(Fail::usage(
            "--context is for --alg mldsa65-ed25519 only; ed25519, p256 and mldsa65 take no \
             context",
        ));
    }
    let public = hex_arg(args, "--public", max_public)?;
    let signature = hex_arg(args, "--signature", max_signature)?;
    let message = read_stdin(MAX_STDIN)?;
    let checked = match check {
        Some(check) => check(&public, &message, &signature),
        None => {
            let context = context.unwrap_or_default().as_bytes();
            sign::mldsa65_ed25519_verify(&public, context, &message, &signature)
        }
    };
    checked.map_err(Fail::from_args)?;
    line("the signature holds")
}

/// The longest `--public` for `verify` with `ed25519` or `p256`, in
/// characters: the hex of the larger public key, a 65-byte P-256 point (0.9.0).
const MAX_PUBLIC_HEX: usize = 2 * sign::MAX_ECDSA_P256_PUBLIC_BYTES;

/// The longest `--signature` for `verify` with `ed25519` or `p256`, in
/// characters: the hex of the larger signature, a 72-byte P-256 DER signature
/// (0.9.0).
const MAX_SIGNATURE_HEX: usize = 2 * sign::MAX_ECDSA_P256_SIG_BYTES;

/// The longest `--public` for `verify` with `mldsa65`, in characters: the hex
/// of a 1952-byte public key.
const MAX_MLDSA65_PUBLIC_HEX: usize = 2 * sign::MLDSA65_PUBLIC_LEN;

/// The longest `--signature` for `verify` with `mldsa65`, in characters: the
/// hex of a 3309-byte signature.
const MAX_MLDSA65_SIGNATURE_HEX: usize = 2 * sign::MLDSA65_SIG_LEN;

/// The longest `--public` for `verify` with `mldsa65-ed25519`, in characters:
/// the hex of a 1984-byte public key (0.10.0).
const MAX_HYBRID_PUBLIC_HEX: usize = 2 * sign::MLDSA65_ED25519_PUBLIC_LEN;

/// The longest `--signature` for `verify` with `mldsa65-ed25519`, in
/// characters: the hex of a 3373-byte signature (0.10.0).
const MAX_HYBRID_SIGNATURE_HEX: usize = 2 * sign::MLDSA65_ED25519_SIG_LEN;

/// The value of `flag` as hex, at most `max` characters; longer is a wrong
/// call, refused before it is decoded (0.9.0).
fn hex_arg(args: &Args, flag: &str, max: usize) -> Result<Vec<u8>, Fail> {
    let value = args.need(flag)?;
    if value.chars().count() > max {
        return Err(Fail::usage(format!(
            "{flag} takes at most {max} characters"
        )));
    }
    hex::decode(value).map_err(|e| Fail::usage(format!("{flag} must be lowercase hex: {e}")))
}

/// Time per Argon2id preset, and per seal and open of 1 KiB, on this machine.
/// A fixed test password and a random key; nothing is kept.
fn bench() -> Result<(), Fail> {
    let pw = krypto::SecretString::from_string("krypto-cli bench".into()).map_err(Fail::krypto)?;
    let mut report = String::new();
    for (name, preset) in [
        ("interactive", Preset::Interactive),
        ("balanced", Preset::Balanced),
        ("high", Preset::High),
    ] {
        let start = Instant::now();
        password::derive_key(&pw, &[0u8; 16], preset).map_err(Fail::krypto)?;
        let ms = start.elapsed().as_secs_f64() * 1e3;
        report += &format!("argon2id {name:<12} {ms:>9.1} ms\n");
    }

    const ROUNDS: u32 = 1000;
    let master = MasterKey::from_bytes(SecretBuf::random(32).map_err(Fail::krypto)?)
        .map_err(Fail::krypto)?;
    let key = master
        .derive(b"krypto-cli/bench", b"bench")
        .map_err(Fail::krypto)?;
    let id = master.key_id().map_err(Fail::krypto)?;
    let plaintext = SecretBuf::random(1024).map_err(Fail::krypto)?;
    let start = Instant::now();
    let mut blob = Vec::new();
    for _ in 0..ROUNDS {
        blob = seal(&key, &id, &plaintext, Alg::Aegis256).map_err(Fail::krypto)?;
    }
    let seal_us = start.elapsed().as_secs_f64() * 1e6 / f64::from(ROUNDS);
    let start = Instant::now();
    for _ in 0..ROUNDS {
        open(&key, &blob).map_err(Fail::krypto)?;
    }
    let open_us = start.elapsed().as_secs_f64() * 1e6 / f64::from(ROUNDS);
    report += &format!("seal aegis256 1 KiB {seal_us:>9.1} µs\n");
    report += &format!("open aegis256 1 KiB {open_us:>9.1} µs\n");
    out(report.as_bytes())
}

/// The most stdin may hold, so an endless stream is not buffered without end:
/// for `seal` and every command that has no limit of its own below.
const MAX_STDIN: usize = 64 * 1024 * 1024;

/// The most stdin may hold for `open`: the largest blob the library makes and
/// opens, the blob of a plaintext of `MAX_DATA_BYTES` with its 54-byte header
/// and the longest tag, 32 bytes. The library's own constant is private
/// (0.10.0).
const MAX_OPEN_STDIN: usize = krypto::MAX_DATA_BYTES + 54 + 32;

/// The most stdin may hold for `inspect`: the largest HPKE envelope the library
/// makes and opens, which is larger than the largest blob (0.10.0).
const MAX_INSPECT_STDIN: usize = krypto::hpke::MAX_HPKE_ENVELOPE_BYTES;
const _: () = assert!(MAX_INSPECT_STDIN >= MAX_OPEN_STDIN);

/// The plaintext for `seal`, from stdin, without leaving copies of it behind.
/// On unix it is read from a duplicate of stdin's file descriptor, so no
/// buffer of the standard library holds it (0.10.0), and elsewhere through
/// the standard library's stdin. It is read in chunks into a buffer that is
/// wiped whenever it grows (a `Vec` that grows by itself frees the old buffer
/// unwiped), and handed to locked memory at the end, which wipes the last
/// buffer too.
fn read_stdin_secret() -> Result<SecretBuf, Fail> {
    let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    #[cfg(unix)]
    let mut stdin = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .map_err(|e| Fail::io(format!("reading stdin failed: {e}")))?;
    #[cfg(not(unix))]
    let mut stdin = std::io::stdin().lock();
    loop {
        let n = match stdin.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Fail::io(format!("reading stdin failed: {e}"))),
        };
        if buf.len() + n > MAX_STDIN {
            return Err(Fail::usage(format!("stdin is more than {MAX_STDIN} bytes")));
        }
        if buf.len() + n > buf.capacity() {
            let size = (buf.len() + n).max(2 * buf.capacity());
            let mut bigger = Zeroizing::new(Vec::with_capacity(size));
            bigger.extend_from_slice(&buf);
            buf = bigger;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    SecretBuf::from_vec(std::mem::take(&mut *buf)).map_err(Fail::krypto)
}

/// Stdin that is not a secret: a blob, data to hash or MAC, a message. More
/// than `limit` bytes is a wrong call, and the message names the limit.
fn read_stdin(limit: usize) -> Result<Vec<u8>, Fail> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(limit as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| Fail::io(format!("reading stdin failed: {e}")))?;
    if input.len() > limit {
        return Err(Fail::usage(format!("stdin is more than {limit} bytes")));
    }
    Ok(input)
}

/// All output goes through here. A closed stdout, as when the reader is `head`,
/// is an I/O error (exit 1), never a panic.
fn out(bytes: &[u8]) -> Result<(), Fail> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| Fail::io(format!("writing to stdout failed: {e}")))
}

fn line(text: &str) -> Result<(), Fail> {
    out(format!("{text}\n").as_bytes())
}

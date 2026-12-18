//! `leansphincs`: generate public keys, sign and verify with leanSPHINCS, the post-quantum signature scheme that
//! hegota-devnet-0's `LEANSPHINCS_VERIFIER` (0x81a3) checks. It wraps the `lean_sphincs` crate of leanVM at the
//! commit ethrex links, so a signature it makes is one the devnet accepts.
//!
//! Sizes: secret key 32 bytes, public key 36 bytes (`PK.seed || PK.root`), message 36 bytes, signature 5,646 bytes.
//! Secret keys are read from stdin as hex, never from the command line.
//!
//!   leansphincs pubkey                     < secret.hex   prints the public key
//!   leansphincs sign <message>             < secret.hex   prints the signature
//!   leansphincs verify <pubkey> <message> <signature>     prints true or false (exit code 0 or 1)

use std::io::Read;
use std::process::ExitCode;

use lean_sphincs::{
    LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE, SECRET_KEY_LEN, SIG_SIZE, key_gen, sign,
    verify,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("leansphincs: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[&str]) -> Result<ExitCode, String> {
    match args {
        ["pubkey"] => {
            let sk: [u8; SECRET_KEY_LEN] = read_secret()?;
            println!("0x{}", to_hex(&key_gen(&sk).to_bytes()));
            Ok(ExitCode::SUCCESS)
        }
        ["sign", message] => {
            let message: [u8; MESSAGE_LEN] = parse("message", message)?;
            let sk: [u8; SECRET_KEY_LEN] = read_secret()?;
            println!("0x{}", to_hex(&sign(&sk, &message).to_bytes()));
            Ok(ExitCode::SUCCESS)
        }
        ["verify", pk, message, signature] => {
            let pk: [u8; PUB_KEY_SIZE] = parse("public key", pk)?;
            let message: [u8; MESSAGE_LEN] = parse("message", message)?;
            let signature: [u8; SIG_SIZE] = parse("signature", signature)?;
            let ok = verify(
                &LeanSphincsPublicKey::from_bytes(&pk),
                &message,
                &LeanSphincsSignature::from_bytes(&signature),
            );
            println!("{ok}");
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        _ => Err("usage: leansphincs pubkey | sign <message> | verify <pubkey> <message> <signature>\n\
             (secret keys are read from stdin as hex)"
            .into()),
    }
}

fn read_secret<const LEN: usize>() -> Result<[u8; LEN], String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| format!("reading stdin: {e}"))?;
    parse("secret key", input.trim())
}

fn parse<const LEN: usize>(what: &str, hex: &str) -> Result<[u8; LEN], String> {
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    if hex.len() != 2 * LEN {
        return Err(format!("{what}: expected {LEN} bytes, got {} hex digits", hex.len()));
    }
    let mut out = [0u8; LEN];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| format!("{what}: not hex"))?;
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

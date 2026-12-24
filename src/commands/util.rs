//! Input helpers shared by commands: secrets from files, data from files/stdin, confirmation.

use super::Ctx;
use crate::error::{Error, Result};
use std::io::{IsTerminal, Read};

/// Longest auth value any TPM accepts (largest hash digest).
const MAX_AUTH: usize = 64;

/// Read a password from a file ('-' = stdin). One trailing newline is removed.
/// Secrets are never taken from flags or the environment (guideline A10).
pub fn read_auth(path: Option<&str>) -> Result<Vec<u8>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let mut v = if path == "-" {
        let mut b = Vec::new();
        std::io::stdin()
            .lock()
            .take(MAX_AUTH as u64 + 2)
            .read_to_end(&mut b)?;
        b
    } else {
        std::fs::read(path)
            .map_err(|e| Error::Usage(format!("cannot read auth file {path}: {e}")))?
    };
    if v.ends_with(b"\n") {
        v.pop();
        if v.ends_with(b"\r") {
            v.pop();
        }
    }
    if v.len() > MAX_AUTH {
        return Err(Error::Usage(format!(
            "auth value is longer than {MAX_AUTH} bytes"
        )));
    }
    Ok(v)
}

/// Read all input from a file or stdin ('-'). Refuses to wait on an interactive terminal.
pub fn read_input(path: &str) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    if path == "-" {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return Err(Error::Usage(
                "no input: pipe data in or pass --input FILE".into(),
            ));
        }
        stdin.lock().read_to_end(&mut b)?;
    } else {
        b = std::fs::read(path).map_err(|e| Error::Usage(format!("cannot read {path}: {e}")))?;
    }
    Ok(b)
}

/// Ask before a destructive action. `--force` skips; without a TTY (or with
/// `--no-input`) we refuse and say which flag to pass.
pub fn confirm(ctx: &Ctx, what: &str, force: bool) -> Result<()> {
    if force {
        return Ok(());
    }
    if ctx.no_input || !std::io::stdin().is_terminal() {
        return Err(Error::Refused(format!(
            "{what}; refusing without confirmation, pass --force to proceed"
        )));
    }
    eprint!("{what}. Type 'yes' to continue: ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if line.trim() == "yes" {
        Ok(())
    } else {
        Err(Error::Refused("aborted".into()))
    }
}

/// Decode a hex string (no separators, even length).
pub fn parse_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err(Error::Usage(format!(
            "'{s}' is not valid hex (need an even number of hex digits)"
        )));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| Error::Usage(format!("'{s}' is not valid hex")))
        })
        .collect()
}

/// Print a key description: human = fields then PEM, plain = PEM only, json = fields + `public_key_pem`.
pub fn print_key(ctx: &Ctx, mut items: Vec<(&'static str, crate::json::Json)>, pem: String) {
    use crate::json::Json;
    use crate::output::Format;
    match ctx.out.format {
        Format::Json => {
            items.push(("public_key_pem", Json::s(pem)));
            ctx.out.kv(&items);
        }
        Format::Plain => print!("{pem}"),
        Format::Human => {
            ctx.out.kv(&items);
            if !pem.is_empty() {
                println!();
                print!("{pem}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex_parsing() {
        assert_eq!(parse_hex("00ff10").unwrap(), vec![0, 255, 16]);
        assert!(parse_hex("abc").is_err());
        assert!(parse_hex("zz").is_err());
    }
}

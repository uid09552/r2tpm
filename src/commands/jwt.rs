//! JWT (JWS compact) signing with a TPM key and verification with a certificate.
//! RS256 and ES256 only. `kid` is the lowercase hex SHA-256 fingerprint of the certificate.

use super::Ctx;
use super::sign::{load_key, scheme};
use super::util::{read_auth, read_input};
use crate::cli::{JwtCmd, JwtSignArgs, JwtVerifyArgs};
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::{hex, write_output};
use crate::pem::{base64url, pem_to_der, unbase64};
use crate::tpm::Transport;
use crate::tpm::keys;
use crate::tpm::public::Key;
use crate::tpm::sig::{ALG_ECDSA, ALG_RSASSA, Signature};
use crate::tpm::types::parse_handle;
use crate::x509::{self, CertInfo};

const SHA256: u16 = 0x000B;

pub fn run(ctx: &Ctx, cmd: &JwtCmd) -> Result<()> {
    match cmd {
        JwtCmd::Sign(a) => sign_cmd(ctx, a),
        JwtCmd::Verify(a) => verify_cmd(ctx, a),
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn load_cert(path: &str) -> Result<CertInfo> {
    let data = std::fs::read(path)
        .map_err(|e| Error::Usage(format!("cannot read certificate {path}: {e}")))?;
    let der = pem_to_der(&data).ok_or_else(|| Error::Usage(format!("{path}: bad PEM")))?;
    x509::parse_cert(&der)
}

/// Lowercase hex SHA-256 of the certificate DER (computed by the TPM).
pub fn fingerprint(t: &mut dyn Transport, cert: &CertInfo) -> Result<String> {
    Ok(hex(&keys::hash(t, SHA256, &cert.der)?))
}

// ---- minimal JSON validation ----------------------------------------------

struct Scan<'a> {
    b: &'a [u8],
    i: usize,
}

fn bad(m: &str) -> Error {
    Error::Usage(format!("invalid JSON: {m}"))
}

impl Scan<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> Result<()> {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(bad(&format!("expected '{}'", c as char)))
        }
    }
    /// Returns the raw text between the quotes.
    fn string(&mut self) -> Result<&str> {
        self.eat(b'"')?;
        let start = self.i;
        loop {
            match self.b.get(self.i).copied() {
                None => return Err(bad("unterminated string")),
                Some(b'"') => break,
                Some(b'\\') => match self.b.get(self.i + 1) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => self.i += 2,
                    Some(b'u')
                        if self
                            .b
                            .get(self.i + 2..self.i + 6)
                            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) =>
                    {
                        self.i += 6
                    }
                    _ => return Err(bad("bad escape")),
                },
                Some(c) if c < 0x20 => return Err(bad("control character in string")),
                Some(_) => self.i += 1,
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| bad("not UTF-8"))?;
        self.i += 1;
        Ok(s)
    }
    fn value(&mut self, depth: u32) -> Result<()> {
        if depth > 32 {
            return Err(bad("nested too deeply"));
        }
        self.ws();
        match self.b.get(self.i) {
            Some(b'"') => self.string().map(|_| ()),
            Some(b'{') => self.object(depth).map(|_| ()),
            Some(b'[') => {
                self.i += 1;
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.value(depth + 1)?;
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(());
                        }
                        _ => return Err(bad("expected ',' or ']'")),
                    }
                }
            }
            Some(b't') => self.lit("true"),
            Some(b'f') => self.lit("false"),
            Some(b'n') => self.lit("null"),
            Some(b'-' | b'0'..=b'9') => {
                let st = self.i;
                while matches!(
                    self.b.get(self.i),
                    Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                ) {
                    self.i += 1;
                }
                std::str::from_utf8(&self.b[st..self.i])
                    .ok()
                    .and_then(|s| s.parse::<f64>().ok())
                    .map(|_| ())
                    .ok_or_else(|| bad("bad number"))
            }
            _ => Err(bad("unexpected character")),
        }
    }
    fn lit(&mut self, w: &str) -> Result<()> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(())
        } else {
            Err(bad("bad literal"))
        }
    }
    /// Parses an object, returning (raw key, raw value text) pairs.
    fn object(&mut self, depth: u32) -> Result<Vec<(String, String)>> {
        self.eat(b'{')?;
        let mut out = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(out);
        }
        loop {
            self.ws();
            let k = self.string()?.to_string();
            self.ws();
            self.eat(b':')?;
            self.ws();
            let st = self.i;
            self.value(depth + 1)?;
            out.push((k, String::from_utf8_lossy(&self.b[st..self.i]).into_owned()));
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(out);
                }
                _ => return Err(bad("expected ',' or '}'")),
            }
        }
    }
}

/// Validate `s` as one JSON object and return its top-level members as raw text.
pub fn members(s: &str) -> Result<Vec<(String, String)>> {
    let mut p = Scan {
        b: s.as_bytes(),
        i: 0,
    };
    p.ws();
    if p.b.get(p.i) != Some(&b'{') {
        return Err(Error::Usage("payload must be a JSON object".into()));
    }
    let m = p.object(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(bad("data after the object"));
    }
    Ok(m)
}

fn get<'a>(m: &'a [(String, String)], k: &str) -> Option<&'a str> {
    m.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

fn unquote(v: &str) -> Option<&str> {
    v.strip_prefix('"')?
        .strip_suffix('"')
        .filter(|s| !s.contains('\\'))
}

fn num(v: &str) -> Option<i64> {
    v.parse::<f64>()
        .ok()
        .filter(|f| f.is_finite())
        .map(|f| f as i64)
}

/// Add `iat` (and `exp`) to the payload text unless already present.
fn with_claims(payload: &str, now: u64, expires_in: Option<u64>) -> Result<String> {
    let m = members(payload)?;
    let mut add = Vec::new();
    if get(&m, "iat").is_none() {
        add.push(format!("\"iat\":{now}"));
    }
    if let Some(e) = expires_in {
        if get(&m, "exp").is_some() {
            return Err(Error::Usage("payload already has an exp claim".into()));
        }
        add.push(format!("\"exp\":{}", now.saturating_add(e)));
    }
    if add.is_empty() {
        return Ok(payload.trim().to_string());
    }
    let rest = payload.trim().trim_start_matches('{');
    let claims = add.join(",");
    Ok(if m.is_empty() {
        format!("{{{claims}}}")
    } else {
        format!("{{{claims},{rest}")
    })
}

// ---- sign -------------------------------------------------------------------

pub fn sign_token(
    t: &mut dyn Transport,
    handle: u32,
    key_auth: &[u8],
    cert: &CertInfo,
    payload: &str,
    expires_in: Option<u64>,
) -> Result<String> {
    let public = load_key(t, handle)?;
    let alg = match &public.key {
        Key::Rsa { bits, .. } if *bits >= 2048 => "RS256",
        Key::Ecc { curve: 3, .. } => "ES256",
        _ => {
            return Err(Error::Usage(format!(
                "JWT signing needs an rsa2048 or ecc-p256 key, not {}",
                public.label()
            )));
        }
    };
    if public.spki().as_deref() != Some(&cert.spki[..]) {
        return Err(Error::Usage(format!(
            "the certificate does not belong to key 0x{handle:08x}"
        )));
    }
    let kid_bytes = keys::hash(t, SHA256, &cert.der)?;
    let header = format!(
        "{{\"alg\":\"{alg}\",\"typ\":\"JWT\",\"kid\":\"{}\",\"x5t#S256\":\"{}\"}}",
        hex(&kid_bytes),
        base64url(&kid_bytes)
    );
    let body = with_claims(payload, now(), expires_in)?;
    let input = format!(
        "{}.{}",
        base64url(header.as_bytes()),
        base64url(body.as_bytes())
    );
    let digest = keys::hash(t, SHA256, input.as_bytes())?;
    let sig = keys::sign(t, handle, key_auth, &digest, scheme(&public)?, SHA256)?;
    let raw = match sig.sig_alg {
        ALG_ECDSA => {
            let pad = |v: &[u8]| [vec![0u8; 32usize.saturating_sub(v.len())], v.to_vec()].concat();
            [pad(&sig.parts[0]), pad(&sig.parts[1])].concat()
        }
        _ => sig.parts[0].clone(),
    };
    Ok(format!("{input}.{}", base64url(&raw)))
}

fn sign_cmd(ctx: &Ctx, a: &JwtSignArgs) -> Result<()> {
    let handle = parse_handle(&a.key)?;
    let cert = load_cert(&a.cert)?;
    let auth = read_auth(a.auth_file.as_deref())?;
    let payload = String::from_utf8(read_input(&a.payload)?)
        .map_err(|_| Error::Usage("payload is not UTF-8".into()))?;
    let mut t = ctx.transport()?;
    let token = sign_token(&mut *t, handle, &auth, &cert, &payload, a.expires_in)?;
    write_output(&a.output, format!("{token}\n").as_bytes())
}

// ---- verify -----------------------------------------------------------------

pub struct Verified {
    pub alg: String,
    pub kid: String,
    pub payload: String,
}

fn b64_part(s: &str) -> Result<Vec<u8>> {
    if s.is_empty()
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(Error::Protocol("token is not valid base64url".into()));
    }
    unbase64(s).ok_or_else(|| Error::Protocol("token is not valid base64url".into()))
}

pub fn verify_token(
    t: &mut dyn Transport,
    cert: &CertInfo,
    token: &str,
    now: u64,
) -> Result<Verified> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    let [h, p, s] = parts[..] else {
        return Err(Error::Protocol(
            "token must have three dot-separated parts".into(),
        ));
    };
    let header = String::from_utf8(b64_part(h)?)
        .map_err(|_| Error::Protocol("header is not UTF-8".into()))?;
    let payload = String::from_utf8(b64_part(p)?)
        .map_err(|_| Error::Protocol("payload is not UTF-8".into()))?;
    let sig_bytes = b64_part(s)?;
    let hm = members(&header).map_err(|e| Error::Protocol(e.to_string()))?;
    let alg = get(&hm, "alg").and_then(unquote).unwrap_or("").to_string();
    let kid = get(&hm, "kid").and_then(unquote).unwrap_or("").to_string();

    let key = x509::spki_to_key(&cert.spki)?;
    let (expected_alg, sig) = match &key {
        Key::Rsa { modulus, .. } => {
            if sig_bytes.len() != modulus.len() {
                return Err(Error::Protocol("signature has the wrong length".into()));
            }
            (
                "RS256",
                Signature {
                    sig_alg: ALG_RSASSA,
                    hash: SHA256,
                    parts: vec![sig_bytes],
                },
            )
        }
        Key::Ecc { curve: 3, .. } => {
            if sig_bytes.len() != 64 {
                return Err(Error::Protocol("signature has the wrong length".into()));
            }
            (
                "ES256",
                Signature {
                    sig_alg: ALG_ECDSA,
                    hash: SHA256,
                    parts: vec![sig_bytes[..32].to_vec(), sig_bytes[32..].to_vec()],
                },
            )
        }
        _ => {
            return Err(Error::Usage(
                "certificate key must be RSA or ECC P-256".into(),
            ));
        }
    };
    if alg != expected_alg {
        return Err(Error::Protocol(format!(
            "token algorithm '{alg}' does not match the certificate key ({expected_alg})"
        )));
    }
    let fp = fingerprint(t, cert)?;
    if kid != fp {
        return Err(Error::Protocol(format!(
            "token was issued for a different certificate (kid {kid})"
        )));
    }
    let digest = keys::hash(t, SHA256, format!("{h}.{p}").as_bytes())?;
    let handle = keys::load_external(t, &key)?;
    let ok = keys::verify(t, handle, &digest, &sig);
    let _ = keys::flush(t, handle);
    if !ok? {
        return Err(Error::Protocol("signature is invalid".into()));
    }
    let pm = members(&payload).map_err(|e| Error::Protocol(e.to_string()))?;
    if let Some(exp) = get(&pm, "exp").and_then(num) {
        if now as i64 >= exp {
            return Err(Error::Protocol("token has expired".into()));
        }
    }
    if let Some(nbf) = get(&pm, "nbf").and_then(num) {
        if (now as i64) < nbf {
            return Err(Error::Protocol("token is not valid yet (nbf)".into()));
        }
    }
    Ok(Verified { alg, kid, payload })
}

fn verify_cmd(ctx: &Ctx, a: &JwtVerifyArgs) -> Result<()> {
    let cert = load_cert(&a.cert)?;
    let token = String::from_utf8(read_input(&a.input)?)
        .map_err(|_| Error::Usage("token is not UTF-8".into()))?;
    let mut t = ctx.transport()?;
    let v = verify_token(&mut *t, &cert, &token, now())?;
    ctx.out.kv(&[
        ("valid", Json::Bool(true)),
        ("alg", Json::s(v.alg)),
        ("kid", Json::s(v.kid)),
        ("payload", Json::s(v.payload)),
    ]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_validates() {
        let m = members(r#" {"a":1,"b":{"c":[1,2,{"d":null}]},"e":"x\"y"} "#).unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!(get(&m, "a"), Some("1"));
        assert!(members("[1]").is_err());
        assert!(members(r#"{"a":1} x"#).is_err());
        assert!(members(r#"{"a":}"#).is_err());
        assert!(members(r#"{"a":"\q"}"#).is_err());
        assert!(members("{\"a\":\"\n\"}").is_err());
        assert!(members(&format!("{}1{}", "[".repeat(40), "]".repeat(40))).is_err());
    }

    #[test]
    fn claims_are_added_once() {
        assert_eq!(
            with_claims("{}", 10, Some(5)).unwrap(),
            r#"{"iat":10,"exp":15}"#
        );
        assert_eq!(
            with_claims(r#"{"sub":"a"}"#, 10, None).unwrap(),
            r#"{"iat":10,"sub":"a"}"#
        );
        assert_eq!(
            with_claims(r#"{"iat":1}"#, 10, None).unwrap(),
            r#"{"iat":1}"#
        );
        assert!(with_claims(r#"{"exp":1}"#, 10, Some(5)).is_err());
        assert!(with_claims("not json", 10, None).is_err());
    }
}

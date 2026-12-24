//! Minimal DER reader + X.509 summary + SubjectPublicKeyInfo encoder. No crates.
//! Only what's needed to list/show certificates and public keys.

use crate::error::{Error, Result};

pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// Whole TLV including header.
    pub raw: &'a [u8],
}

fn bad(m: &str) -> Error {
    Error::Protocol(format!("invalid DER: {m}"))
}

/// Parse one TLV from the front of `buf`; returns it and the remainder.
pub fn parse(buf: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    if buf.len() < 2 {
        return Err(bad("truncated header"));
    }
    let tag = buf[0];
    let (len, hdr) = if buf[1] < 0x80 {
        (buf[1] as usize, 2)
    } else {
        let n = (buf[1] & 0x7f) as usize;
        if n == 0 || n > 4 || buf.len() < 2 + n {
            return Err(bad("bad length"));
        }
        (
            buf[2..2 + n]
                .iter()
                .fold(0usize, |a, b| a << 8 | *b as usize),
            2 + n,
        )
    };
    let end = hdr
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| bad("length exceeds data"))?;
    Ok((
        Tlv {
            tag,
            content: &buf[hdr..end],
            raw: &buf[..end],
        },
        &buf[end..],
    ))
}

fn expect<'a>(buf: &mut &'a [u8], tag: u8) -> Result<Tlv<'a>> {
    let (t, rest) = parse(buf)?;
    if t.tag != tag {
        return Err(bad("unexpected tag"));
    }
    *buf = rest;
    Ok(t)
}

// ---- encoding -------------------------------------------------------------

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|x| *x == 0)
            .collect();
        v.push(0x80 | b.len() as u8);
        v.extend(b);
    }
    v.extend_from_slice(content);
    v
}

/// DER INTEGER from unsigned big-endian bytes.
pub fn uint(bytes: &[u8]) -> Vec<u8> {
    let s: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    let mut c = Vec::new();
    if s.is_empty() || s[0] & 0x80 != 0 {
        c.push(0);
    }
    c.extend(s);
    tlv(0x02, &c)
}

const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

pub fn spki_rsa(modulus: &[u8], exponent: u32) -> Vec<u8> {
    let alg = tlv(0x30, &[tlv(0x06, OID_RSA), vec![0x05, 0x00]].concat());
    let key = tlv(
        0x30,
        &[uint(modulus), uint(&exponent.to_be_bytes())].concat(),
    );
    tlv(
        0x30,
        &[alg, tlv(0x03, &[&[0u8][..], &key].concat())].concat(),
    )
}

/// `curve` is the TPM_ECC_CURVE id (3 = P-256, 4 = P-384, 5 = P-521).
pub fn spki_ec(curve: u16, x: &[u8], y: &[u8]) -> Option<Vec<u8>> {
    let (oid, size) = match curve {
        3 => (OID_P256, 32usize),
        4 => (OID_P384, 48),
        5 => (OID_P521, 66),
        _ => return None,
    };
    let pad = |v: &[u8]| [vec![0u8; size.saturating_sub(v.len())], v.to_vec()].concat();
    let point = [&[0u8, 4][..], &pad(x), &pad(y)].concat();
    let alg = tlv(0x30, &[tlv(0x06, OID_EC), tlv(0x06, oid)].concat());
    Some(tlv(0x30, &[alg, tlv(0x03, &point)].concat()))
}

/// Parse a SubjectPublicKeyInfo (RSA, or EC on P-256/384/521) into a TPM-style key.
pub fn spki_to_key(spki: &[u8]) -> Result<crate::tpm::public::Key> {
    use crate::tpm::public::Key;
    let mut s = parse(spki)?.0.content;
    let alg = expect(&mut s, 0x30)?;
    let bits = expect(&mut s, 0x03)?;
    let key = bits
        .content
        .split_first()
        .filter(|(unused, _)| **unused == 0)
        .map(|(_, k)| k)
        .ok_or_else(|| bad("bad BIT STRING"))?;
    let mut a = alg.content;
    let oid = expect(&mut a, 0x06)?;
    let strip = |b: &[u8]| {
        b.iter()
            .copied()
            .skip_while(|x| *x == 0)
            .collect::<Vec<u8>>()
    };
    if oid.content == OID_RSA {
        let mut k = expect(&mut &key[..], 0x30)?.content;
        let n = strip(expect(&mut k, 0x02)?.content);
        let e = strip(expect(&mut k, 0x02)?.content);
        if e.len() > 4 || n.is_empty() {
            return Err(bad("unsupported RSA key"));
        }
        let exponent = e.iter().fold(0u32, |a, b| a << 8 | *b as u32);
        let bits = (n.len() * 8) as u16;
        Ok(Key::Rsa {
            bits,
            exponent,
            modulus: n,
        })
    } else if oid.content == OID_EC {
        let curve_oid = expect(&mut a, 0x06)?;
        let (curve, size) = match curve_oid.content {
            c if c == OID_P256 => (3u16, 32usize),
            c if c == OID_P384 => (4, 48),
            c if c == OID_P521 => (5, 66),
            _ => return Err(bad("unsupported EC curve")),
        };
        if key.len() != 1 + 2 * size || key[0] != 4 {
            return Err(bad("unsupported EC point encoding"));
        }
        Ok(Key::Ecc {
            curve,
            x: key[1..1 + size].to_vec(),
            y: key[1 + size..].to_vec(),
        })
    } else {
        Err(bad("unsupported public key algorithm"))
    }
}

// ---- certificate summary --------------------------------------------------

pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub key_alg: String,
    pub serial: String,
    /// DER of SubjectPublicKeyInfo, comparable with spki_rsa/spki_ec output.
    pub spki: Vec<u8>,
    /// Certificate DER trimmed to its real length.
    pub der: Vec<u8>,
}

pub fn parse_cert(data: &[u8]) -> Result<CertInfo> {
    let (cert, _) = parse(data)?;
    if cert.tag != 0x30 {
        return Err(bad("not a SEQUENCE"));
    }
    let mut c = cert.content;
    let tbs = expect(&mut c, 0x30)?;
    let mut t = tbs.content;
    if t.first() == Some(&0xA0) {
        expect(&mut t, 0xA0)?;
    }
    let serial = expect(&mut t, 0x02)?;
    expect(&mut t, 0x30)?; // signature alg
    let issuer = expect(&mut t, 0x30)?;
    let validity = expect(&mut t, 0x30)?;
    let subject = expect(&mut t, 0x30)?;
    let spki = expect(&mut t, 0x30)?;
    let mut v = validity.content;
    let nb = parse(v)?;
    v = nb.1;
    let na = parse(v)?;
    Ok(CertInfo {
        subject: name_string(subject.content),
        issuer: name_string(issuer.content),
        not_before: date(&nb.0),
        not_after: date(&na.0),
        key_alg: key_label(spki.content).unwrap_or_else(|_| "unknown".into()),
        serial: serial.content.iter().map(|b| format!("{b:02x}")).collect(),
        spki: spki.raw.to_vec(),
        der: cert.raw.to_vec(),
    })
}

fn date(t: &Tlv) -> String {
    let s = String::from_utf8_lossy(t.content);
    let (y, rest) = match t.tag {
        0x17 if s.len() >= 6 => {
            let yy: u32 = s[..2].parse().unwrap_or(0);
            (
                format!("{}{}", if yy < 50 { 20 } else { 19 }, &s[..2]),
                &s[2..],
            )
        }
        0x18 if s.len() >= 8 => (s[..4].to_string(), &s[4..]),
        _ => return s.into_owned(),
    };
    if rest.len() < 4 {
        return s.into_owned();
    }
    format!("{y}-{}-{}", &rest[..2], &rest[2..4])
}

fn name_string(mut rdns: &[u8]) -> String {
    let mut parts = Vec::new();
    while !rdns.is_empty() {
        let Ok((set, rest)) = parse(rdns) else { break };
        rdns = rest;
        let mut atvs = set.content;
        while let Ok((atv, r)) = parse(atvs) {
            atvs = r;
            let mut c = atv.content;
            if let (Ok(oid), Ok((val, _))) = (expect(&mut c, 0x06), parse(c)) {
                let short = match oid.content {
                    [0x55, 0x04, 0x03] => "CN".to_string(),
                    [0x55, 0x04, 0x06] => "C".into(),
                    [0x55, 0x04, 0x07] => "L".into(),
                    [0x55, 0x04, 0x08] => "ST".into(),
                    [0x55, 0x04, 0x0A] => "O".into(),
                    [0x55, 0x04, 0x0B] => "OU".into(),
                    o => oid_string(o),
                };
                parts.push(format!("{short}={}", String::from_utf8_lossy(val.content)));
            }
        }
    }
    if parts.is_empty() {
        "(empty)".into()
    } else {
        parts.join(", ")
    }
}

pub fn oid_string(o: &[u8]) -> String {
    let Some((&first, rest)) = o.split_first() else {
        return String::new();
    };
    let mut s = format!("{}.{}", first / 40, first % 40);
    let mut acc: u64 = 0;
    for b in rest {
        acc = acc << 7 | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            s.push_str(&format!(".{acc}"));
            acc = 0;
        }
    }
    s
}

fn key_label(spki_content: &[u8]) -> Result<String> {
    let mut c = spki_content;
    let alg = expect(&mut c, 0x30)?;
    let bits = expect(&mut c, 0x03)?;
    let mut a = alg.content;
    let oid = expect(&mut a, 0x06)?;
    if oid.content == OID_RSA {
        let inner = bits.content.get(1..).ok_or_else(|| bad("empty key"))?;
        let (seq, _) = parse(inner)?;
        let mut s = seq.content;
        let n = expect(&mut s, 0x02)?;
        let len = n.content.iter().skip_while(|b| **b == 0).count();
        Ok(format!("rsa{}", len * 8))
    } else if oid.content == OID_EC {
        let curve = expect(&mut a, 0x06)?;
        Ok(match curve.content {
            OID_P256 => "ecc-p256".into(),
            OID_P384 => "ecc-p384".into(),
            OID_P521 => "ecc-p521".into(),
            o => format!("ecc-{}", oid_string(o)),
        })
    } else {
        Ok(oid_string(oid.content))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::pem::base64;

    // openssl-generated self-signed P-256 cert, CN=Test EK, O=Acme
    const CERT_B64: &str = "MIIBlzCCAT2gAwIBAgIUbFuyuHJS3oj/T+zteV3aPQVX2v8wCgYIKoZIzj0EAwIwITEQMA4GA1UEAwwHVGVzdCBFSzENMAsGA1UECgwEQWNtZTAeFw0yNjEyMjQwNzU4MDlaFw0zNjEyMjEwNzU4MDlaMCExEDAOBgNVBAMMB1Rlc3QgRUsxDTALBgNVBAoMBEFjbWUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT3EjXigPr+feQddMzrG+NLv/g0GlCwVdLiSNNUSeoLDA36qsa0yYPRpdltN/Tfb8UlZtLypH3GyYNwDBON65ezo1MwUTAdBgNVHQ4EFgQUnI6xIq0YGg8/bA+JZPkbtDofHmkwHwYDVR0jBBgwFoAUnI6xIq0YGg8/bA+JZPkbtDofHmkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEAzhsrcj2DPmRhMlqGo2y8t4C73lG8/LhwFIfywIVOIQcCIGYhMUcIafSTSVBAXn/q5SOCqrubVd9urp1gci9eTjps";

    pub(crate) fn cert_der() -> Vec<u8> {
        let t: Vec<u8> = CERT_B64.bytes().collect();
        let mut out = Vec::new();
        let (mut acc, mut n) = (0u32, 0);
        for b in t {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => continue,
            } as u32;
            acc = acc << 6 | v;
            n += 6;
            if n >= 8 {
                n -= 8;
                out.push((acc >> n) as u8);
                acc &= (1 << n) - 1;
            }
        }
        out
    }

    #[test]
    fn parses_certificate() {
        let mut der = cert_der();
        let real = der.len();
        der.extend_from_slice(&[0; 40]); // NV padding must be ignored
        let c = parse_cert(&der).unwrap();
        assert_eq!(c.subject, "CN=Test EK, O=Acme");
        assert_eq!(c.issuer, c.subject);
        assert_eq!(c.key_alg, "ecc-p256");
        assert_eq!(c.der.len(), real);
        assert!(c.not_after > c.not_before);
        assert_eq!(base64(&c.der).len() % 4, 0);
    }

    #[test]
    fn spki_ec_matches_certificate_encoding() {
        let c = parse_cert(&cert_der()).unwrap();
        // The point is the last 65 bytes of the SPKI: 04 || x || y.
        let pt = &c.spki[c.spki.len() - 64..];
        let rebuilt = spki_ec(3, &pt[..32], &pt[32..]).unwrap();
        assert_eq!(rebuilt, c.spki);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_cert(&[0x30, 0x05, 1, 2]).is_err());
        assert!(parse_cert(&[]).is_err());
    }

    #[test]
    fn integer_encoding() {
        assert_eq!(uint(&[0x00, 0x80]), vec![2, 2, 0, 0x80]);
        assert_eq!(uint(&[0x01, 0x00, 0x01]), vec![2, 3, 1, 0, 1]);
    }
}

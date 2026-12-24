//! Base64 + PEM armour (encode only; decode is not needed yet).

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Base64url without padding (RFC 4648 section 5), as used by JWS.
pub fn base64url(data: &[u8]) -> String {
    base64(data)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// Decode base64 or base64url (padding optional, whitespace ignored). None on any other character.
pub fn unbase64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// DER from either PEM text (first block) or raw DER bytes.
pub fn pem_to_der(data: &[u8]) -> Option<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Some(data.to_vec());
    };
    let Some(start) = text.find("-----BEGIN ") else {
        return Some(data.to_vec());
    };
    let body = &text[start..];
    let b = body.find("-----\n").or_else(|| body.find("-----\r\n"))? + 5;
    let end = body.find("-----END ")?;
    unbase64(body.get(b..end)?)
}

pub fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64url_and_decode() {
        assert_eq!(super::base64url(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(super::unbase64("-__-").unwrap(), vec![0xfb, 0xff, 0xfe]);
        assert_eq!(super::unbase64("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(super::unbase64("Zm9vYg").unwrap(), b"foob");
        assert!(super::unbase64("Zm9*").is_none());
        let p = super::pem("CERTIFICATE", b"hello world");
        assert_eq!(super::pem_to_der(p.as_bytes()).unwrap(), b"hello world");
        assert_eq!(super::pem_to_der(&[0x30, 0x03]).unwrap(), vec![0x30, 0x03]);
    }

    #[test]
    fn base64_vectors() {
        assert_eq!(super::base64(b""), "");
        assert_eq!(super::base64(b"f"), "Zg==");
        assert_eq!(super::base64(b"fo"), "Zm8=");
        assert_eq!(super::base64(b"foo"), "Zm9v");
        assert_eq!(super::base64(b"foobar"), "Zm9vYmFy");
    }
}

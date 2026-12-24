//! Constants and small lookup tables (TPM 2.0 Part 2).

use crate::error::{Error, Result};

pub const CAP_ALGS: u32 = 0;
pub const CAP_HANDLES: u32 = 1;
pub const CAP_PCRS: u32 = 5;
pub const CAP_PROPERTIES: u32 = 6;

pub const HT_TRANSIENT: u32 = 0x8000_0000;
pub const HT_PERSISTENT: u32 = 0x8100_0000;
pub const HT_NV: u32 = 0x0100_0000;

pub const RH_OWNER: u32 = 0x4000_0001;
pub const RH_LOCKOUT: u32 = 0x4000_000A;
pub const RH_PLATFORM: u32 = 0x4000_000C;
pub const RS_PW: u32 = 0x4000_0009;

// TPM_PT_* property tags
pub const PT_FAMILY: u32 = 0x100;
pub const PT_REVISION: u32 = 0x102;
pub const PT_YEAR: u32 = 0x104;
pub const PT_MANUFACTURER: u32 = 0x105;
pub const PT_VENDOR_1: u32 = 0x106;
pub const PT_FIRMWARE_1: u32 = 0x10B;
pub const PT_FIRMWARE_2: u32 = 0x10C;
pub const PT_NV_BUFFER_MAX: u32 = 0x12C;
pub const PT_PERMANENT: u32 = 0x200;
pub const PT_HR_NV_INDEX: u32 = 0x202;
pub const PT_HR_LOADED: u32 = 0x203;
pub const PT_HR_TRANSIENT_AVAIL: u32 = 0x207;
pub const PT_HR_PERSISTENT: u32 = 0x208;
pub const PT_HR_PERSISTENT_AVAIL: u32 = 0x209;
pub const PT_LOCKOUT_COUNTER: u32 = 0x20E;
pub const PT_MAX_AUTH_FAIL: u32 = 0x20F;
pub const PT_LOCKOUT_INTERVAL: u32 = 0x210;
pub const PT_LOCKOUT_RECOVERY: u32 = 0x211;

/// Parse a handle / NV index: must be \`0x\`-prefixed hex.
pub fn parse_handle(s: &str) -> Result<u32> {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .ok_or_else(|| {
            Error::Usage(format!(
                "'{s}' is not a valid handle; use hex with a 0x prefix, e.g. 0x81010001"
            ))
        })
}

pub fn parse_hash(name: &str) -> Result<u16> {
    match name.to_ascii_lowercase().as_str() {
        "sha1" => Ok(0x04),
        "sha256" => Ok(0x0B),
        "sha384" => Ok(0x0C),
        "sha512" => Ok(0x0D),
        _ => Err(Error::Usage(format!(
            "unknown hash '{name}'; use sha1, sha256, sha384 or sha512"
        ))),
    }
}

/// Digest length in bytes of a hash algorithm id.
pub fn digest_len(alg: u16) -> Option<usize> {
    match alg {
        0x04 => Some(20),
        0x0B => Some(32),
        0x0C => Some(48),
        0x0D => Some(64),
        _ => None,
    }
}

pub fn alg_name(a: u16) -> Option<&'static str> {
    Some(match a {
        0x01 => "rsa",
        0x04 => "sha1",
        0x05 => "hmac",
        0x06 => "aes",
        0x08 => "keyedhash",
        0x0A => "xor",
        0x0B => "sha256",
        0x0C => "sha384",
        0x0D => "sha512",
        0x12 => "sm3_256",
        0x13 => "sm4",
        0x14 => "rsassa",
        0x15 => "rsaes",
        0x16 => "rsapss",
        0x17 => "oaep",
        0x18 => "ecdsa",
        0x19 => "ecdh",
        0x1A => "ecdaa",
        0x1B => "sm2",
        0x1C => "ecschnorr",
        0x23 => "ecc",
        0x25 => "symcipher",
        0x40 => "ctr",
        0x41 => "ofb",
        0x42 => "cbc",
        0x43 => "cfb",
        0x44 => "ecb",
        _ => return None,
    })
}

/// Name of a TPM_RC value (format-one codes ignore the parameter/handle/session bits).
pub fn rc_name(rc: u32) -> Option<&'static str> {
    let code = if rc & 0x80 != 0 {
        (rc & 0x3F) | 0x80
    } else {
        rc & 0xF7F
    };
    Some(match code {
        0x100 => "TPM_RC_INITIALIZE",
        0x101 => "TPM_RC_FAILURE",
        0x143 => "TPM_RC_COMMAND_CODE",
        0x146 => "TPM_RC_NV_RANGE",
        0x148 => "TPM_RC_NV_LOCKED",
        0x149 => "TPM_RC_NV_AUTHORIZATION",
        0x14A => "TPM_RC_NV_UNINITIALIZED",
        0x14B => "TPM_RC_NV_SPACE",
        0x14C => "TPM_RC_NV_DEFINED",
        0x082 => "TPM_RC_ATTRIBUTES",
        0x083 => "TPM_RC_HASH",
        0x084 => "TPM_RC_VALUE",
        0x087 => "TPM_RC_KEY_SIZE",
        0x08A => "TPM_RC_TYPE",
        0x092 => "TPM_RC_SCHEME",
        0x09B => "TPM_RC_SIGNATURE",
        0x08B => "TPM_RC_HANDLE",
        0x08E => "TPM_RC_AUTH_FAIL",
        0x095 => "TPM_RC_SIZE",
        0x0A2 => "TPM_RC_BAD_AUTH",
        0x921 => "TPM_RC_LOCKOUT",
        0x922 => "TPM_RC_RETRY",
        _ => return None,
    })
}

/// True if \`rc\` says "the handle in the command does not exist / is invalid".
pub fn is_handle_error(rc: u32) -> bool {
    rc & 0x80 != 0 && rc & 0x3F == 0x0B
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handles() {
        assert_eq!(parse_handle("0x81010001").unwrap(), 0x8101_0001);
        assert!(parse_handle("81010001").is_err());
        assert!(parse_handle("0xzz").is_err());
    }
    #[test]
    fn rc_decoding() {
        assert_eq!(rc_name(0x18B), Some("TPM_RC_HANDLE")); // handle #1
        assert!(is_handle_error(0x18B));
        assert_eq!(rc_name(0x14A), Some("TPM_RC_NV_UNINITIALIZED"));
        assert!(!is_handle_error(0x14A));
    }
}

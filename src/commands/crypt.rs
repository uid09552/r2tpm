//! encrypt / decrypt: RSA-OAEP(SHA-256) for RSA keys, AES-CFB (random IV prepended) for AES keys.

use super::util::{read_auth, read_input};
use super::{Ctx, not_found_if_missing};
use crate::cli::CryptArgs;
use crate::error::{Error, Result};
use crate::output::write_output;
use crate::tpm::command::read_public;
use crate::tpm::keys::*;
use crate::tpm::public::Key;
use crate::tpm::types::parse_handle;

const OAEP_HASH: u16 = 0x000B; // SHA-256
const IV_LEN: usize = 16;

pub fn run(ctx: &Ctx, a: &CryptArgs, decrypt: bool) -> Result<()> {
    let handle = parse_handle(&a.key)?;
    let auth = read_auth(a.auth_file.as_deref())?;
    let data = read_input(&a.input)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let rp = not_found_if_missing(read_public(t, handle), || {
        format!("no key at 0x{handle:08x} (see: r2tpm key list)")
    })?;
    let p = &rp.public;
    // For symmetric keys the `sign` attribute is what permits encryption.
    let needed = if matches!(p.key, Key::Sym { .. }) && !decrypt {
        SIGN
    } else {
        DECRYPT
    };
    if p.attributes & needed == 0 || p.attributes & RESTRICTED != 0 {
        return Err(Error::Usage(format!(
            "key 0x{handle:08x} ({}) is not permitted to encrypt/decrypt",
            p.label()
        )));
    }
    let out = match &p.key {
        Key::Rsa { bits, .. } => {
            let max = (*bits as usize / 8).saturating_sub(2 * 32 + 2); // OAEP with SHA-256
            if !decrypt && data.len() > max {
                return Err(Error::Usage(format!(
                    "input is {} bytes; {} key 0x{handle:08x} can encrypt at most {max}",
                    data.len(),
                    p.label()
                )));
            }
            if decrypt {
                rsa_decrypt(t, handle, &auth, &data, OAEP_HASH)?
            } else {
                rsa_encrypt(t, handle, &data, OAEP_HASH)?
            }
        }
        Key::Sym { .. } if decrypt => {
            if data.len() < IV_LEN {
                return Err(Error::Usage(
                    "input is too short to contain the 16-byte IV".into(),
                ));
            }
            aes_cfb(t, handle, &auth, &data[IV_LEN..], true, &data[..IV_LEN])?
        }
        Key::Sym { .. } => {
            let iv = crate::tpm::command::get_random(t, IV_LEN)?;
            let ct = aes_cfb(t, handle, &auth, &data, false, &iv)?;
            [iv, ct].concat()
        }
        _ => {
            return Err(Error::Usage(format!(
                "{} keys cannot encrypt or decrypt",
                p.label()
            )));
        }
    };
    write_output(&a.output, &out)?;
    Ok(())
}

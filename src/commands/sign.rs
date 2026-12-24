//! sign / verify: the TPM hashes the input, then signs (RSASSA or ECDSA, chosen by key type).

use super::util::{read_auth, read_input};
use super::{Ctx, not_found_if_missing};
use crate::cli::{SignArgs, VerifyArgs};
use crate::error::{Error, Result};
use crate::output::write_output;
use crate::tpm::Transport;
use crate::tpm::command::read_public;
use crate::tpm::keys::{self, SIGN};
use crate::tpm::public::{Key, Public};
use crate::tpm::sig::{ALG_ECDSA, ALG_RSASSA, Signature};
use crate::tpm::types::{parse_handle, parse_hash};

fn check_format(f: &str) -> Result<bool> {
    match f {
        "tpm" => Ok(false),
        "der" => Ok(true),
        _ => Err(Error::Usage(format!(
            "unknown format '{f}'; use tpm or der"
        ))),
    }
}

pub(super) fn scheme(p: &Public) -> Result<u16> {
    match p.key {
        Key::Rsa { .. } => Ok(ALG_RSASSA),
        Key::Ecc { .. } => Ok(ALG_ECDSA),
        _ => Err(Error::Usage(format!("{} keys cannot sign", p.label()))),
    }
}

pub(super) fn load_key(t: &mut dyn Transport, handle: u32) -> Result<Public> {
    let rp = not_found_if_missing(read_public(t, handle), || {
        format!("no key at 0x{handle:08x} (see: r2tpm key list)")
    })?;
    if rp.public.attributes & SIGN == 0 {
        return Err(Error::Usage(format!(
            "key 0x{handle:08x} ({}) is not permitted to sign",
            rp.public.label()
        )));
    }
    Ok(rp.public)
}

pub fn sign(ctx: &Ctx, a: &SignArgs) -> Result<()> {
    let handle = parse_handle(&a.key)?;
    let hash = parse_hash(&a.hash)?;
    let der = check_format(&a.format)?;
    let auth = read_auth(a.auth_file.as_deref())?;
    let data = read_input(&a.input)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let public = load_key(t, handle)?;
    let digest = keys::hash(t, hash, &data)?;
    let sig = keys::sign(t, handle, &auth, &digest, scheme(&public)?, hash)?;
    write_output(&a.output, &if der { sig.to_der() } else { sig.to_tpm() })
}

pub fn verify(ctx: &Ctx, a: &VerifyArgs) -> Result<()> {
    let handle = parse_handle(&a.key)?;
    let hash = parse_hash(&a.hash)?;
    let der = check_format(&a.format)?;
    let data = read_input(&a.input)?;
    let sig_bytes = std::fs::read(&a.signature)
        .map_err(|e| Error::Usage(format!("cannot read {}: {e}", a.signature)))?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let public = load_key(t, handle)?;
    let sig = if der {
        Signature::from_der(scheme(&public)?, hash, &sig_bytes)?
    } else {
        Signature::from_tpm(&sig_bytes)?
    };
    let digest = keys::hash(t, sig.hash, &data)?;
    if keys::verify(t, handle, &digest, &sig)? {
        println!("valid");
        Ok(())
    } else {
        println!("invalid");
        Err(Error::Protocol(
            "signature does not match the data and key".into(),
        ))
    }
}

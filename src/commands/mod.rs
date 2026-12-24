//! Command dispatch. One module per noun; each exposes `run`.
//! Unbuilt features return Error::NotImplemented so the CLI surface is
//! complete and stable before the implementation is (docs/features.md).

mod cert;
mod clock;
mod crypt;
mod docs;
mod ek;
mod hash;
mod identity;
mod idevid;
mod info;
mod jwt;
mod key;
mod license;
mod license_enforce;
mod license_state;
mod lockout;
mod nv;
mod pcr;
mod quote;
mod random;
mod serve;
mod sign;
mod slots;
mod util;
mod webui;

use crate::cli::Command;
use crate::error::{Error, Result};
use crate::output::Output;
use crate::tpm::{DeviceTransport, Transport};

pub struct Ctx {
    pub out: Output,
    pub device: Option<String>,
    pub no_input: bool,
}

impl Ctx {
    /// Open the TPM lazily so --help and usage errors never touch hardware.
    pub fn transport(&self) -> Result<Box<dyn Transport>> {
        let t: Box<dyn Transport> =
            match self.device.as_deref().and_then(|d| d.strip_prefix("tcp:")) {
                Some(addr) => Box::new(crate::tpm::tcp::TcpTransport::open(addr)?),
                None => Box::new(DeviceTransport::open(self.device.as_deref())?),
            };
        Ok(if self.out.debug {
            Box::new(Traced(t))
        } else {
            t
        })
    }
}

/// --debug: print command/response codes only, never payloads.
struct Traced(Box<dyn Transport>);

impl Transport for Traced {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        let code = |b: &[u8]| {
            b.get(6..10)
                .map_or(0, |x| u32::from_be_bytes(x.try_into().unwrap()))
        };
        eprintln!(
            "debug: -> command 0x{:08x} ({} bytes)",
            code(command),
            command.len()
        );
        let r = self.0.transact(command)?;
        eprintln!("debug: <- response 0x{:08x} ({} bytes)", code(&r), r.len());
        Ok(r)
    }
}

pub fn run(ctx: &Ctx, cmd: &Command) -> Result<()> {
    use Command::*;
    match cmd {
        Random(a) => random::run(ctx, a),
        Docs(a) => docs::run(ctx, a),
        Info => info::run(ctx),
        Clock => clock::run(ctx),
        Jwt(c) => jwt::run(ctx, c),
        License(c) => license::run(ctx, c),
        Serve(a) => serve::run(ctx, a),
        Lockout(c) => lockout::run(ctx, c),
        Slots => slots::run(ctx),
        Pcr(c) => pcr::run(ctx, c),
        Ek(c) => ek::run(ctx, c),
        Idevid(c) => idevid::run(ctx, c),
        Cert(c) => cert::run(ctx, c),
        Nv(c) => nv::run(ctx, c),
        Key(c) => key::run(ctx, c),
        Encrypt(a) => crypt::run(ctx, a, false),
        Decrypt(a) => crypt::run(ctx, a, true),
        Sign(a) => sign::sign(ctx, a),
        Verify(a) => sign::verify(ctx, a),
        Hash(a) => hash::run(ctx, a),
        Quote(a) => quote::run(ctx, a),
    }
}

/// Map a "handle does not exist" TPM error to NotFound with a friendly message.
fn not_found_if_missing<T>(r: Result<T>, what: impl FnOnce() -> String) -> Result<T> {
    match r {
        Err(Error::Tpm { rc, .. }) if crate::tpm::types::is_handle_error(rc) => {
            Err(Error::NotFound(what()))
        }
        other => other,
    }
}

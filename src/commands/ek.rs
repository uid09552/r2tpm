use super::Ctx;
use super::identity::{self, Scope};
use super::key::OWNER_PERSISTENT;
use super::util::{print_key, read_auth};
use crate::cli::EkCmd;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::hex;
use crate::tpm::command::get_handles;
use crate::tpm::keys::{RH_ENDORSEMENT, create_primary, ek_template, evict_control, flush};
use crate::tpm::public::Public;
use crate::tpm::types::*;

/// EK keys: persistent handle range reserved for EKs by the TCG provisioning
/// guidance; certificates: TCG EK Credential Profile NV range.
pub(super) fn scope() -> Scope {
    Scope {
        name: "EK",
        handles: 0x8101_0000..=0x8101_FFFF,
        nv: super::cert::EK_NV,
    }
}

pub fn run(ctx: &Ctx, cmd: &EkCmd) -> Result<()> {
    match cmd {
        EkCmd::List => identity::list(ctx, &scope()),
        EkCmd::Show(h) => identity::show(ctx, &scope(), h.handle.as_deref()),
        EkCmd::Create {
            alg,
            persist,
            endorsement_auth_file,
            owner_auth_file,
        } => create(
            ctx,
            alg,
            persist.as_deref(),
            endorsement_auth_file.as_deref(),
            owner_auth_file.as_deref(),
        ),
    }
}

fn create(
    ctx: &Ctx,
    alg: &str,
    persist: Option<&str>,
    endorsement_auth: Option<&str>,
    owner_auth: Option<&str>,
) -> Result<()> {
    let ecc = match alg {
        "rsa2048" => false,
        "ecc-p256" => true,
        "ecc-p384" => {
            return Err(Error::Usage(
                "ecc-p384 EKs are not supported yet; use rsa2048 or ecc-p256".into(),
            ));
        }
        _ => {
            return Err(Error::Usage(format!(
                "unknown EK algorithm '{alg}'; use rsa2048 or ecc-p256"
            )));
        }
    };
    let persist = persist
        .map(|h| {
            let h = parse_handle(h)?;
            if !OWNER_PERSISTENT.contains(&h) {
                return Err(Error::Usage(format!(
                    "handle 0x{h:08x} is outside the owner persistent range 0x{:08x}-0x{:08x}",
                    OWNER_PERSISTENT.start(),
                    OWNER_PERSISTENT.end()
                )));
            }
            Ok(h)
        })
        .transpose()?;
    let e_auth = read_auth(endorsement_auth)?;
    let o_auth = read_auth(owner_auth)?;

    let mut t = ctx.transport()?;
    let t = &mut *t;
    if let Some(h) = persist {
        if get_handles(t, HT_PERSISTENT)?.contains(&h) {
            return Err(Error::Usage(format!(
                "handle 0x{h:08x} is already in use; see: r2tpm key list"
            )));
        }
    }
    ctx.out.info("creating endorsement key...");
    let primary = create_primary(t, RH_ENDORSEMENT, &e_auth, &ek_template(ecc))?;
    let persisted = match persist {
        Some(h) => evict_control(t, &o_auth, primary.handle, h),
        None => Ok(()),
    };
    if let Err(e) = flush(t, primary.handle) {
        ctx.out
            .debug(&format!("flush 0x{:08x}: {e}", primary.handle));
    }
    persisted?;

    let public = Public::parse(&primary.public)?;
    let pem = public
        .spki()
        .map(|s| crate::pem::pem("PUBLIC KEY", &s))
        .unwrap_or_default();
    match persist {
        Some(h) => ctx.out.info(&format!("persisted EK at 0x{h:08x}")),
        None => ctx.out.info("EK was not persisted (derived from the endorsement seed; recreate any time). Use --persist HANDLE to store it"),
    }
    print_key(
        ctx,
        vec![
            (
                "handle",
                Json::s(persist.map_or("-".into(), |h| format!("0x{h:08x}"))),
            ),
            ("alg", Json::s(public.label())),
            ("name", Json::s(hex(&primary.name))),
        ],
        pem,
    );
    Ok(())
}

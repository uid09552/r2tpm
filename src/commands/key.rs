use super::util::{confirm, print_key, read_auth};
use super::{Ctx, not_found_if_missing};
use crate::cli::KeyCmd;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::hex;
use crate::tpm::Transport;
use crate::tpm::command::{get_handles, read_public};
use crate::tpm::keys::{create as keys_create, *};
use crate::tpm::types::*;
use std::ops::RangeInclusive;

/// Persistent handles reserved for the owner (TPM 2.0 Part 1 / TCG registry).
pub(super) const OWNER_PERSISTENT: RangeInclusive<u32> = 0x8100_0000..=0x817F_FFFF;

pub fn run(ctx: &Ctx, cmd: &KeyCmd) -> Result<()> {
    match cmd {
        KeyCmd::List { all } => list(ctx, *all),
        KeyCmd::Create {
            alg,
            persist,
            owner_auth_file,
            key_auth_file,
        } => create(
            ctx,
            alg,
            persist,
            owner_auth_file.as_deref(),
            key_auth_file.as_deref(),
        ),
        KeyCmd::Show(h) => show(ctx, h.handle.as_deref()),
        KeyCmd::Flush(h) => flush_cmd(ctx, h.handle.as_deref()),
        KeyCmd::Delete {
            handle,
            force,
            owner_auth_file,
        } => delete(ctx, handle, *force, owner_auth_file.as_deref()),
    }
}

fn list(ctx: &Ctx, all: bool) -> Result<()> {
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let mut targets = vec![("persistent", get_handles(t, HT_PERSISTENT)?)];
    if all {
        targets.push(("transient", get_handles(t, HT_TRANSIENT)?));
    }
    let mut rows = Vec::new();
    for (kind, handles) in targets {
        for h in handles {
            let (alg, name) = match read_public(t, h) {
                Ok(rp) => (rp.public.label(), hex(&rp.name)),
                Err(e) => {
                    ctx.out.debug(&format!("ReadPublic 0x{h:08x} failed: {e}"));
                    ("?".into(), "?".into())
                }
            };
            rows.push(vec![format!("0x{h:08x}"), kind.into(), alg, name]);
        }
    }
    ctx.out.table(&["handle", "kind", "alg", "name"], &rows);
    Ok(())
}

fn owner_persistent(handle: &str) -> Result<u32> {
    let h = parse_handle(handle)?;
    if !OWNER_PERSISTENT.contains(&h) {
        return Err(Error::Usage(format!(
            "handle 0x{h:08x} is outside the owner persistent range 0x{:08x}-0x{:08x}",
            OWNER_PERSISTENT.start(),
            OWNER_PERSISTENT.end()
        )));
    }
    Ok(h)
}

fn create(
    ctx: &Ctx,
    alg: &str,
    persist: &str,
    owner_auth: Option<&str>,
    key_auth: Option<&str>,
) -> Result<()> {
    let alg = KeyAlg::parse(alg)?;
    let persist = owner_persistent(persist)?;
    let owner_auth = read_auth(owner_auth)?;
    let key_auth = read_auth(key_auth)?;

    let mut t = ctx.transport()?;
    let t = &mut *t;
    if get_handles(t, HT_PERSISTENT)?.contains(&persist) {
        return Err(Error::Usage(format!(
            "handle 0x{persist:08x} is already in use; pick another or run: r2tpm key delete 0x{persist:08x}"
        )));
    }
    ctx.out.info("creating key...");

    // Every transient object we load is flushed on all paths, success or not.
    let mut loaded = Vec::new();
    let result = build(t, alg, persist, &owner_auth, &key_auth, &mut loaded);
    for h in loaded {
        if let Err(e) = flush(t, h) {
            ctx.out.debug(&format!("flush 0x{h:08x}: {e}"));
        }
    }
    let rp = result?;
    ctx.out.info(&format!("persisted key at 0x{persist:08x}"));
    ctx.out.kv(&[
        ("handle", Json::s(format!("0x{persist:08x}"))),
        ("alg", Json::s(rp.public.label())),
        ("name", Json::s(hex(&rp.name))),
    ]);
    Ok(())
}

fn build(
    t: &mut dyn Transport,
    alg: KeyAlg,
    persist: u32,
    owner_auth: &[u8],
    key_auth: &[u8],
    loaded: &mut Vec<u32>,
) -> Result<crate::tpm::command::ReadPublic> {
    let parent = create_primary(t, RH_OWNER, owner_auth, &parent_template())?.handle;
    loaded.push(parent);
    let (private, public) = keys_create(t, parent, &[], key_auth, &child_template(alg))?;
    let child = load(t, parent, &[], &private, &public)?;
    loaded.push(child);
    evict_control(t, owner_auth, child, persist)?;
    read_public(t, persist)
}

fn flush_cmd(ctx: &Ctx, handle: Option<&str>) -> Result<()> {
    let h = parse_handle(
        handle.ok_or_else(|| Error::Usage("key flush needs a HANDLE, e.g. 0x80000001".into()))?,
    )?;
    if h >> 24 != 0x80 {
        return Err(Error::Usage(format!(
            "0x{h:08x} is not a transient handle (0x80xxxxxx); use `key delete` for persistent keys"
        )));
    }
    let mut t = ctx.transport()?;
    not_found_if_missing(flush(&mut *t, h), || {
        format!("no transient object at 0x{h:08x}")
    })?;
    ctx.out.info(&format!("flushed 0x{h:08x}"));
    Ok(())
}

fn delete(ctx: &Ctx, handle: &str, force: bool, owner_auth: Option<&str>) -> Result<()> {
    let h = owner_persistent(handle)?;
    let owner_auth = read_auth(owner_auth)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let rp = not_found_if_missing(read_public(t, h), || {
        format!("no persistent key at 0x{h:08x} (see: r2tpm key list)")
    })?;
    confirm(
        ctx,
        &format!(
            "This permanently deletes {} key 0x{h:08x}",
            rp.public.label()
        ),
        force,
    )?;
    evict_control(t, &owner_auth, h, h)?;
    ctx.out.info(&format!("deleted key 0x{h:08x}"));
    Ok(())
}

fn show(ctx: &Ctx, handle: Option<&str>) -> Result<()> {
    let h = parse_handle(
        handle.ok_or_else(|| Error::Usage("key show needs a HANDLE, e.g. 0x81000001".into()))?,
    )?;
    let mut t = ctx.transport()?;
    let rp = not_found_if_missing(read_public(&mut *t, h), || {
        format!("no key at 0x{h:08x} (see: r2tpm key list)")
    })?;
    let pem = rp
        .public
        .spki()
        .map(|s| crate::pem::pem("PUBLIC KEY", &s))
        .unwrap_or_default();
    let items = vec![
        ("handle", Json::s(format!("0x{h:08x}"))),
        ("alg", Json::s(rp.public.label())),
        ("name", Json::s(hex(&rp.name))),
        ("can_sign", Json::Bool(rp.public.attributes & SIGN != 0)),
        (
            "can_decrypt",
            Json::Bool(rp.public.attributes & DECRYPT != 0),
        ),
        (
            "restricted",
            Json::Bool(rp.public.attributes & RESTRICTED != 0),
        ),
    ];
    print_key(ctx, items, pem);
    Ok(())
}

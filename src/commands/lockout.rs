use super::Ctx;
use super::util::{confirm, read_auth};
use crate::cli::LockoutCmd;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::tpm::Transport;
use crate::tpm::command::*;
use crate::tpm::types::*;
use std::collections::HashMap;

pub fn run(ctx: &Ctx, cmd: &LockoutCmd) -> Result<()> {
    match cmd {
        LockoutCmd::Show => show(ctx),
        LockoutCmd::Reset { lockout_auth_file } => reset(ctx, lockout_auth_file.as_deref()),
        LockoutCmd::Set {
            max_tries,
            interval,
            recovery,
            force,
            lockout_auth_file,
        } => set(
            ctx,
            [*max_tries, *interval, *recovery],
            *force,
            lockout_auth_file.as_deref(),
        ),
    }
}

/// (failed counter, max, interval, recovery, permanent flags)
fn state(t: &mut dyn Transport) -> Result<[u32; 5]> {
    let mut p: HashMap<u32, u32> = get_properties(t, PT_LOCKOUT_COUNTER, 4)?
        .into_iter()
        .collect();
    p.extend(get_properties(t, PT_PERMANENT, 1)?);
    let g = |k: u32| p.get(&k).copied().unwrap_or(0);
    Ok([
        g(PT_LOCKOUT_COUNTER),
        g(PT_MAX_AUTH_FAIL),
        g(PT_LOCKOUT_INTERVAL),
        g(PT_LOCKOUT_RECOVERY),
        g(PT_PERMANENT),
    ])
}

fn show(ctx: &Ctx) -> Result<()> {
    let mut t = ctx.transport()?;
    print_state(ctx, &mut *t)
}

fn print_state(ctx: &Ctx, t: &mut dyn Transport) -> Result<()> {
    let s = state(t)?;
    ctx.out.kv(&[
        ("in_lockout", Json::Bool(s[4] >> 9 & 1 == 1)),
        ("lockout_auth_set", Json::Bool(s[4] >> 2 & 1 == 1)),
        ("failed_attempts", Json::Int(s[0] as u64)),
        ("max_tries", Json::Int(s[1] as u64)),
        ("interval_s", Json::Int(s[2] as u64)),
        ("recovery_s", Json::Int(s[3] as u64)),
    ]);
    Ok(())
}

fn reset(ctx: &Ctx, auth_file: Option<&str>) -> Result<()> {
    let auth = read_auth(auth_file)?;
    let mut t = ctx.transport()?;
    da_lock_reset(&mut *t, &auth)?;
    ctx.out.info("failed-attempt counter reset to 0");
    Ok(())
}

fn set(ctx: &Ctx, new: [Option<u32>; 3], force: bool, auth_file: Option<&str>) -> Result<()> {
    if new.iter().all(Option::is_none) {
        return Err(Error::Usage(
            "give at least one of --max-tries, --interval, --recovery".into(),
        ));
    }
    if new[0] == Some(0) {
        return Err(Error::Usage(
            "--max-tries 0 would lock the TPM against all password use; use 1 or more".into(),
        ));
    }
    let auth = read_auth(auth_file)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let cur = state(t)?;
    let v = [
        new[0].unwrap_or(cur[1]),
        new[1].unwrap_or(cur[2]),
        new[2].unwrap_or(cur[3]),
    ];
    confirm(
        ctx,
        &format!(
            "This changes the lockout policy from {}/{}s/{}s to max_tries={}, interval={}s, recovery={}s",
            cur[1], cur[2], cur[3], v[0], v[1], v[2]
        ),
        force,
    )?;
    da_parameters(t, &auth, v[0], v[1], v[2])?;
    ctx.out.info("lockout parameters updated");
    print_state(ctx, t)
}

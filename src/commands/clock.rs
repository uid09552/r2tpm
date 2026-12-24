use super::Ctx;
use crate::error::Result;
use crate::json::Json;
use crate::tpm::command::{get_properties, read_clock};
use crate::tpm::types::*;

/// "1d 02:03:04.567" from milliseconds.
pub(super) fn human(ms: u64) -> String {
    let (s, ms) = (ms / 1000, ms % 1000);
    let (d, s) = (s / 86400, s % 86400);
    format!(
        "{d}d {:02}:{:02}:{:02}.{ms:03}",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

pub fn run(ctx: &Ctx) -> Result<()> {
    let mut t = ctx.transport()?;
    let c = read_clock(&mut *t)?;
    let p: std::collections::HashMap<u32, u32> = get_properties(&mut *t, PT_LOCKOUT_COUNTER, 4)?
        .into_iter()
        .collect();
    let g = |k: u32| Json::Int(p.get(&k).copied().unwrap_or(0) as u64);
    ctx.out.kv(&[
        ("time_ms", Json::Int(c.time)),
        ("time", Json::s(human(c.time))),
        ("clock_ms", Json::Int(c.clock)),
        ("clock", Json::s(human(c.clock))),
        ("reset_count", Json::Int(c.reset_count as u64)),
        ("restart_count", Json::Int(c.restart_count as u64)),
        ("clock_safe", Json::Bool(c.safe)),
        ("lockout_counter", g(PT_LOCKOUT_COUNTER)),
        ("max_auth_fail", g(PT_MAX_AUTH_FAIL)),
        ("lockout_interval_s", g(PT_LOCKOUT_INTERVAL)),
        ("lockout_recovery_s", g(PT_LOCKOUT_RECOVERY)),
    ]);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn formats_duration() {
        assert_eq!(super::human(90_061_007), "1d 01:01:01.007");
    }
}

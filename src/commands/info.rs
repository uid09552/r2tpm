use super::Ctx;
use crate::error::Result;
use crate::json::Json;
use crate::output::hex;
use crate::tpm::command::*;
use crate::tpm::types::*;
use std::collections::HashMap;

fn ascii(v: u32) -> String {
    v.to_be_bytes()
        .iter()
        .filter(|b| **b != 0)
        .map(|b| *b as char)
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn run(ctx: &Ctx) -> Result<()> {
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let mut p: HashMap<u32, u32> = get_properties(t, PT_FAMILY, 64)?.into_iter().collect();
    p.extend(get_properties(t, PT_PERMANENT, 32)?);
    let g = |k: u32| p.get(&k).copied();

    let vendor: String = (0..4)
        .filter_map(|i| g(PT_VENDOR_1 + i))
        .map(ascii)
        .collect();
    let banks: Vec<Json> = get_pcr_banks(t)?
        .iter()
        .map(|(h, _)| Json::s(alg_name(*h).map_or(format!("0x{h:04x}"), str::to_string)))
        .collect();
    let algs: Vec<Json> = get_algorithms(t)?
        .into_iter()
        .filter_map(alg_name)
        .map(Json::s)
        .collect();
    let perm = g(PT_PERMANENT).unwrap_or(0);
    let rev = g(PT_REVISION).unwrap_or(0);
    let fw1 = g(PT_FIRMWARE_1).unwrap_or(0);
    let n = |k: u32| Json::Int(g(k).unwrap_or(0) as u64);

    ctx.out.kv(&[
        (
            "family",
            Json::s(g(PT_FAMILY).map(ascii).unwrap_or_default()),
        ),
        (
            "spec_revision",
            Json::s(format!("{}.{:02}", rev / 100, rev % 100)),
        ),
        ("spec_year", n(PT_YEAR)),
        (
            "manufacturer",
            Json::s(g(PT_MANUFACTURER).map(ascii).unwrap_or_default()),
        ),
        ("vendor", Json::s(vendor)),
        (
            "firmware",
            Json::s(format!("{}.{}", fw1 >> 16, fw1 & 0xFFFF)),
        ),
        (
            "firmware_raw",
            Json::s(format!(
                "{}:{}",
                hex(&fw1.to_be_bytes()),
                hex(&g(PT_FIRMWARE_2).unwrap_or(0).to_be_bytes())
            )),
        ),
        ("pcr_banks", Json::Arr(banks)),
        ("algorithms", Json::Arr(algs)),
        ("nv_buffer_max", n(PT_NV_BUFFER_MAX)),
        ("owner_auth_set", Json::Bool(perm & 1 != 0)),
        ("endorsement_auth_set", Json::Bool(perm & 2 != 0)),
        ("lockout_auth_set", Json::Bool(perm & 4 != 0)),
        ("in_lockout", Json::Bool(perm & (1 << 9) != 0)),
        ("lockout_counter", n(PT_LOCKOUT_COUNTER)),
        ("lockout_max_tries", n(PT_MAX_AUTH_FAIL)),
        ("lockout_interval_s", n(PT_LOCKOUT_INTERVAL)),
        ("lockout_recovery_s", n(PT_LOCKOUT_RECOVERY)),
    ]);
    Ok(())
}

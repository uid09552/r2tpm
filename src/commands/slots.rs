use super::Ctx;
use crate::error::Result;
use crate::tpm::command::get_properties;
use crate::tpm::types::*;
use std::collections::HashMap;

pub fn run(ctx: &Ctx) -> Result<()> {
    let mut t = ctx.transport()?;
    let p: HashMap<u32, u32> = get_properties(&mut *t, PT_PERMANENT, 32)?
        .into_iter()
        .collect();
    let g = |k: u32| p.get(&k).map_or("?".to_string(), u32::to_string);
    let rows = vec![
        vec![
            "transient".into(),
            g(PT_HR_LOADED),
            g(PT_HR_TRANSIENT_AVAIL),
            "0x80000000".into(),
        ],
        vec![
            "persistent".into(),
            g(PT_HR_PERSISTENT),
            g(PT_HR_PERSISTENT_AVAIL),
            "0x81000000".into(),
        ],
        vec![
            "nv".into(),
            g(PT_HR_NV_INDEX),
            "-".into(),
            "0x01000000".into(),
        ],
    ];
    ctx.out
        .table(&["type", "used", "available", "range_start"], &rows);
    ctx.out
        .info("list the occupied slots with: r2tpm key list --all | r2tpm nv list");
    Ok(())
}

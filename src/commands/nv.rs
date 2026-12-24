use super::util::{confirm, read_auth, read_input};
use super::{Ctx, not_found_if_missing};
use crate::cli::{CounterCmd, NvCmd};
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::{Format, hex, write_output};
use crate::tpm::Transport;
use crate::tpm::command::*;
use crate::tpm::types::*;
use std::io::IsTerminal;

pub fn run(ctx: &Ctx, cmd: &NvCmd) -> Result<()> {
    match cmd {
        NvCmd::List => list(ctx),
        NvCmd::Read {
            index,
            output,
            auth_file,
        } => read(ctx, index, output.as_deref(), auth_file.as_deref()),
        NvCmd::Write {
            index,
            input,
            auth_file,
        } => write(ctx, index, input, auth_file.as_deref()),
        NvCmd::Define {
            index,
            size,
            dry_run,
            owner_auth_file,
            index_auth_file,
        } => define(
            ctx,
            index,
            *size,
            *dry_run,
            owner_auth_file.as_deref(),
            index_auth_file.as_deref(),
        ),
        NvCmd::Counter(c) => counter(ctx, c),
        NvCmd::Undefine {
            index,
            force,
            owner_auth_file,
        } => undefine(ctx, index, *force, owner_auth_file.as_deref()),
    }
}

const ATTRS: [(u32, &str); 18] = [
    (0, "ppwrite"),
    (1, "ownerwrite"),
    (2, "authwrite"),
    (3, "policywrite"),
    (10, "policy_delete"),
    (11, "writelocked"),
    (12, "writeall"),
    (13, "writedefine"),
    (14, "write_stclear"),
    (15, "globallock"),
    (16, "ppread"),
    (17, "ownerread"),
    (18, "authread"),
    (19, "policyread"),
    (25, "no_da"),
    (26, "orderly"),
    (30, "platformcreate"),
    (28, "readlocked"),
];

fn attr_names(a: u32) -> String {
    let v: Vec<&str> = ATTRS
        .iter()
        .filter(|(b, _)| a >> b & 1 == 1)
        .map(|(_, n)| *n)
        .collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(",")
    }
}

fn type_name(t: u32) -> &'static str {
    match t {
        0 => "ordinary",
        1 => "counter",
        2 => "bits",
        4 => "extend",
        8 => "pin-fail",
        9 => "pin-pass",
        _ => "unknown",
    }
}

fn list(ctx: &Ctx) -> Result<()> {
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let mut rows = Vec::new();
    for h in get_handles(t, HT_NV)? {
        let nv = nv_read_public(t, h)?;
        rows.push(vec![
            format!("0x{h:08x}"),
            type_name(nv.nv_type()).into(),
            nv.size.to_string(),
            nv.written().to_string(),
            attr_names(nv.attributes),
        ]);
    }
    ctx.out
        .table(&["index", "type", "size", "written", "attributes"], &rows);
    Ok(())
}

/// Read chunk size: TPM_PT_NV_BUFFER_MAX, falling back to a size every TPM accepts.
pub fn chunk_size(t: &mut dyn Transport) -> u16 {
    match get_properties(t, PT_NV_BUFFER_MAX, 1) {
        Ok(p) => p
            .iter()
            .find(|(k, _)| *k == PT_NV_BUFFER_MAX)
            .map_or(512, |(_, v)| (*v).min(1024) as u16),
        Err(_) => 512,
    }
}

/// Read a complete, written NV index.
pub fn read_index(t: &mut dyn Transport, index: u32, auth: &[u8]) -> Result<(NvPublic, Vec<u8>)> {
    let nv = not_found_if_missing(nv_read_public(t, index), || {
        format!("NV index 0x{index:08x} is not defined (see: r2tpm nv list)")
    })?;
    if !nv.written() {
        return Err(Error::NotFound(format!(
            "NV index 0x{index:08x} is defined but has never been written"
        )));
    }
    let chunk = chunk_size(t);
    let data = nv_read_all(t, &nv, chunk, auth)?;
    Ok((nv, data))
}

fn read(ctx: &Ctx, index: &str, output: Option<&str>, auth_file: Option<&str>) -> Result<()> {
    let index = parse_handle(index)?;
    let auth = read_auth(auth_file)?;
    let mut t = ctx.transport()?;
    let (nv, data) = read_index(&mut *t, index, &auth)?;
    match output {
        Some(path) => {
            write_output(path, &data)?;
            if path != "-" {
                ctx.out
                    .info(&format!("wrote {} bytes to {path}", data.len()));
            }
        }
        None if ctx.out.format == Format::Json => ctx.out.kv(&[
            ("index", Json::s(format!("0x{index:08x}"))),
            ("size", Json::Int(nv.size as u64)),
            ("data", Json::s(hex(&data))),
        ]),
        None if std::io::stdout().is_terminal() || ctx.out.format == Format::Plain => {
            println!("{}", hex(&data))
        }
        None => write_output("-", &data)?,
    }
    Ok(())
}

/// Indexes an owner may define (TCG registry: 0x01000000-0x01BFFFFF).
const OWNER_NV: std::ops::RangeInclusive<u32> = 0x0100_0000..=0x01BF_FFFF;
const MAX_DEFINE_SIZE: u16 = 2048;

fn owner_index(s: &str) -> Result<u32> {
    let i = parse_handle(s)?;
    if !OWNER_NV.contains(&i) {
        return Err(Error::Usage(format!(
            "NV index 0x{i:08x} is outside the owner range 0x{:08x}-0x{:08x}",
            OWNER_NV.start(),
            OWNER_NV.end()
        )));
    }
    Ok(i)
}

fn write(ctx: &Ctx, index: &str, input: &str, auth_file: Option<&str>) -> Result<()> {
    let idx = parse_handle(index)?;
    let auth = read_auth(auth_file)?;
    let data = read_input(input)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let nv = not_found_if_missing(nv_read_public(t, idx), || {
        format!("NV index 0x{idx:08x} is not defined (see: r2tpm nv list)")
    })?;
    if nv.nv_type() != 0 {
        return Err(Error::Usage(format!(
            "NV index 0x{idx:08x} is a {} index; only ordinary indexes can be written",
            type_name(nv.nv_type())
        )));
    }
    if data.len() > nv.size as usize {
        return Err(Error::Usage(format!(
            "input is {} bytes but index 0x{idx:08x} holds only {}",
            data.len(),
            nv.size
        )));
    }
    let chunk = chunk_size(t);
    nv_write_all(t, &nv, &data, chunk, &auth)?;
    ctx.out.info(&format!(
        "wrote {} bytes to NV index 0x{idx:08x}",
        data.len()
    ));
    Ok(())
}

fn define(
    ctx: &Ctx,
    index: &str,
    size: u16,
    dry_run: bool,
    owner_auth: Option<&str>,
    index_auth: Option<&str>,
) -> Result<()> {
    let idx = owner_index(index)?;
    if size == 0 || size > MAX_DEFINE_SIZE {
        return Err(Error::Usage(format!(
            "--size must be between 1 and {MAX_DEFINE_SIZE} bytes"
        )));
    }
    let owner_auth = read_auth(owner_auth)?;
    let index_pw = read_auth(index_auth)?;
    if dry_run {
        ctx.out.kv(&[
            ("index", Json::s(format!("0x{idx:08x}"))),
            ("size", Json::Int(size as u64)),
            ("type", Json::s("ordinary")),
            ("attributes", Json::s(attr_names(NV_DEFAULT_ATTRS))),
            (
                "index_password",
                Json::s(if index_pw.is_empty() { "none" } else { "set" }),
            ),
        ]);
        ctx.out.info("dry run: the TPM was not changed");
        return Ok(());
    }
    let mut t = ctx.transport()?;
    let t = &mut *t;
    if get_handles(t, HT_NV)?.contains(&idx) {
        return Err(Error::Usage(format!(
            "NV index 0x{idx:08x} already exists; remove it first with: r2tpm nv undefine 0x{idx:08x}"
        )));
    }
    nv_define(t, &owner_auth, idx, size, NV_DEFAULT_ATTRS, &index_pw)?;
    ctx.out.info(&format!("defined NV index 0x{idx:08x} ({size} bytes); write it with: r2tpm nv write 0x{idx:08x} -i FILE"));
    Ok(())
}

fn undefine(ctx: &Ctx, index: &str, force: bool, owner_auth: Option<&str>) -> Result<()> {
    let idx = parse_handle(index)?;
    let owner_auth = read_auth(owner_auth)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let nv = not_found_if_missing(nv_read_public(t, idx), || {
        format!("NV index 0x{idx:08x} is not defined (see: r2tpm nv list)")
    })?;
    confirm(
        ctx,
        &format!(
            "This permanently deletes NV index 0x{idx:08x} ({} bytes) and its data",
            nv.size
        ),
        force,
    )?;
    nv_undefine(t, &owner_auth, idx)?;
    ctx.out.info(&format!("removed NV index 0x{idx:08x}"));
    Ok(())
}

fn counter(ctx: &Ctx, cmd: &CounterCmd) -> Result<()> {
    match cmd {
        CounterCmd::Define {
            index,
            dry_run,
            owner_auth_file,
            index_auth_file,
        } => counter_define(
            ctx,
            index,
            *dry_run,
            owner_auth_file.as_deref(),
            index_auth_file.as_deref(),
        ),
        CounterCmd::Increment { index, auth_file } => {
            counter_increment(ctx, index, auth_file.as_deref())
        }
        CounterCmd::Read { index, auth_file } => counter_read(ctx, index, auth_file.as_deref()),
    }
}

fn counter_define(
    ctx: &Ctx,
    index: &str,
    dry_run: bool,
    owner_auth: Option<&str>,
    index_auth: Option<&str>,
) -> Result<()> {
    let idx = owner_index(index)?;
    let owner_auth = read_auth(owner_auth)?;
    let index_pw = read_auth(index_auth)?;
    let attrs = NV_DEFAULT_ATTRS | NV_TYPE_COUNTER;
    if dry_run {
        ctx.out.kv(&[
            ("index", Json::s(format!("0x{idx:08x}"))),
            ("type", Json::s("counter")),
            ("size", Json::Int(8)),
            ("attributes", Json::s(attr_names(attrs))),
        ]);
        ctx.out.info("dry run: the TPM was not changed");
        return Ok(());
    }
    let mut t = ctx.transport()?;
    let t = &mut *t;
    if get_handles(t, HT_NV)?.contains(&idx) {
        return Err(Error::Usage(format!(
            "NV index 0x{idx:08x} already exists; remove it first with: r2tpm nv undefine 0x{idx:08x}"
        )));
    }
    nv_define(t, &owner_auth, idx, 8, attrs, &index_pw)?;
    ctx.out.info(&format!(
        "defined counter 0x{idx:08x}; start it with: r2tpm nv counter increment 0x{idx:08x}"
    ));
    Ok(())
}

fn counter_index(t: &mut dyn Transport, idx: u32) -> Result<NvPublic> {
    let nv = not_found_if_missing(nv_read_public(t, idx), || {
        format!("NV index 0x{idx:08x} is not defined (see: r2tpm nv list)")
    })?;
    if nv.nv_type() != 1 {
        return Err(Error::Usage(format!(
            "NV index 0x{idx:08x} is a {} index, not a counter",
            type_name(nv.nv_type())
        )));
    }
    Ok(nv)
}

fn counter_value(t: &mut dyn Transport, idx: u32, auth: &[u8]) -> Result<u64> {
    let (_, data) = read_index(t, idx, auth)?;
    let b: [u8; 8] = data
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| Error::Protocol("counter value is not 8 bytes".into()))?;
    Ok(u64::from_be_bytes(b))
}

fn print_counter(ctx: &Ctx, idx: u32, value: u64) {
    ctx.out.kv(&[
        ("index", Json::s(format!("0x{idx:08x}"))),
        ("value", Json::Int(value)),
    ]);
}

fn counter_increment(ctx: &Ctx, index: &str, auth_file: Option<&str>) -> Result<()> {
    let idx = parse_handle(index)?;
    let auth = read_auth(auth_file)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let nv = counter_index(t, idx)?;
    nv_increment(t, &nv, &auth)?;
    let value = counter_value(t, idx, &auth)?;
    print_counter(ctx, idx, value);
    Ok(())
}

fn counter_read(ctx: &Ctx, index: &str, auth_file: Option<&str>) -> Result<()> {
    let idx = parse_handle(index)?;
    let auth = read_auth(auth_file)?;
    let mut t = ctx.transport()?;
    let t = &mut *t;
    counter_index(t, idx)?;
    let value = counter_value(t, idx, &auth)?;
    print_counter(ctx, idx, value);
    Ok(())
}

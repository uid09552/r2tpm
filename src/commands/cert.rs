use super::{Ctx, nv};
use crate::cli::CertCmd;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::{Format, write_output};
use crate::pem::pem;
use crate::tpm::Transport;
use crate::tpm::command::*;
use crate::tpm::types::*;
use crate::x509::{CertInfo, parse_cert};
use std::ops::RangeInclusive;

/// TCG EK certificate range (EK Credential Profile) and IDevID/IAK range.
/// Unverified ends of range are scanned best-effort; see docs/features.md.
pub const EK_NV: RangeInclusive<u32> = 0x01C0_0000..=0x01C0_FFFF;
pub const IDEVID_NV: RangeInclusive<u32> = 0x01C9_0000..=0x01C9_FFFF;

pub struct Found {
    pub index: u32,
    pub info: CertInfo,
}

/// Find X.509 certificates stored in NV indexes within `ranges`.
/// Indexes that cannot be read or do not hold a certificate are skipped.
pub fn scan(
    ctx: &Ctx,
    t: &mut dyn Transport,
    ranges: &[RangeInclusive<u32>],
) -> Result<Vec<Found>> {
    let mut out = Vec::new();
    let chunk = nv::chunk_size(t);
    for h in get_handles(t, HT_NV)?
        .into_iter()
        .filter(|h| ranges.iter().any(|r| r.contains(h)))
    {
        let nv = nv_read_public(t, h)?;
        if !nv.written() || nv.nv_type() != 0 || nv.size < 32 {
            continue;
        }
        let data = match nv_read_all(t, &nv, chunk, &[]) {
            Ok(d) => d,
            Err(e) => {
                ctx.out.debug(&format!("skip 0x{h:08x}: {e}"));
                continue;
            }
        };
        match parse_cert(&data) {
            Ok(info) => out.push(Found { index: h, info }),
            Err(_) => ctx.out.debug(&format!("skip 0x{h:08x}: not a certificate")),
        }
    }
    Ok(out)
}

pub fn run(ctx: &Ctx, cmd: &CertCmd) -> Result<()> {
    match cmd {
        CertCmd::List => list(ctx),
        CertCmd::Show {
            index,
            format,
            output,
        } => show(ctx, index, format, output.as_deref()),
    }
}

fn list(ctx: &Ctx) -> Result<()> {
    let mut t = ctx.transport()?;
    let certs = scan(ctx, &mut *t, &[EK_NV, IDEVID_NV])?;
    let rows: Vec<Vec<String>> = certs
        .iter()
        .map(|c| {
            vec![
                format!("0x{:08x}", c.index),
                c.info.subject.clone(),
                c.info.issuer.clone(),
                c.info.not_after.clone(),
                c.info.key_alg.clone(),
            ]
        })
        .collect();
    ctx.out
        .table(&["index", "subject", "issuer", "not_after", "key"], &rows);
    if rows.is_empty() {
        ctx.out
            .info("no certificates found in the TCG NV ranges; try: r2tpm nv list");
    }
    Ok(())
}

pub fn fields(index: u32, c: &CertInfo) -> Vec<(&'static str, Json)> {
    vec![
        ("certificate_index", Json::s(format!("0x{index:08x}"))),
        ("subject", Json::s(c.subject.clone())),
        ("issuer", Json::s(c.issuer.clone())),
        ("serial", Json::s(c.serial.clone())),
        ("not_before", Json::s(c.not_before.clone())),
        ("not_after", Json::s(c.not_after.clone())),
        ("key", Json::s(c.key_alg.clone())),
    ]
}

fn show(ctx: &Ctx, index: &str, format: &str, output: Option<&str>) -> Result<()> {
    let idx = parse_handle(index)?;
    if format != "pem" && format != "der" {
        return Err(Error::Usage(format!(
            "unknown format '{format}'; use pem or der"
        )));
    }
    let mut t = ctx.transport()?;
    let (_, data) = nv::read_index(&mut *t, idx, &[])?;
    let info = parse_cert(&data).map_err(|_| {
        Error::NotFound(format!(
            "NV index 0x{idx:08x} does not contain an X.509 certificate"
        ))
    })?;
    let bytes = if format == "der" {
        info.der.clone()
    } else {
        pem("CERTIFICATE", &info.der).into_bytes()
    };

    if let Some(path) = output {
        write_output(path, &bytes)?;
        if path != "-" {
            ctx.out.info(&format!("wrote certificate to {path}"));
        }
    } else if ctx.out.format == Format::Json {
        let mut f = fields(idx, &info);
        f.push(("pem", Json::s(pem("CERTIFICATE", &info.der))));
        ctx.out.kv(&f);
    } else {
        write_output("-", &bytes)?;
    }
    Ok(())
}

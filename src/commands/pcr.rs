use super::Ctx;
use super::util::{confirm, parse_hex};
use crate::cli::{PcrBank, PcrCmd};
use crate::error::{Error, Result};
use crate::output::hex;
use crate::tpm::command::{get_pcr_banks, pcr_extend, pcr_read};
use crate::tpm::types::*;

pub fn run(ctx: &Ctx, cmd: &PcrCmd) -> Result<()> {
    match cmd {
        PcrCmd::List(b) | PcrCmd::Read(b) => show(ctx, b),
        PcrCmd::Extend {
            index,
            digest,
            bank,
            force,
        } => extend(ctx, *index, digest, bank, *force),
    }
}

fn show(ctx: &Ctx, b: &PcrBank) -> Result<()> {
    let bank = parse_hash(&b.bank)?;
    if let Some(i) = b.index.iter().find(|i| **i > 23) {
        return Err(Error::Usage(format!("PCR index {i} out of range (0-23)")));
    }
    let mut t = ctx.transport()?;
    let banks = get_pcr_banks(&mut *t)?;
    let Some((_, present)) = banks.iter().find(|(h, _)| *h == bank) else {
        let avail: Vec<_> = banks.iter().filter_map(|(h, _)| alg_name(*h)).collect();
        return Err(Error::NotFound(format!(
            "PCR bank {} is not allocated; available: {}",
            b.bank,
            avail.join(", ")
        )));
    };
    let wanted: Vec<u8> = if b.index.is_empty() {
        present.clone()
    } else {
        b.index.clone()
    };
    if let Some(i) = wanted.iter().find(|i| !present.contains(i)) {
        return Err(Error::NotFound(format!(
            "PCR {i} does not exist in bank {}",
            b.bank
        )));
    }
    let rows: Vec<Vec<String>> = pcr_read(&mut *t, bank, &wanted)?
        .into_iter()
        .map(|(i, d)| vec![b.bank.to_lowercase(), i.to_string(), hex(&d)])
        .collect();
    ctx.out.table(&["bank", "index", "value"], &rows);
    Ok(())
}

fn extend(ctx: &Ctx, index: u8, digest: &str, bank: &str, force: bool) -> Result<()> {
    let alg = parse_hash(bank)?;
    if index > 23 {
        return Err(Error::Usage(format!(
            "PCR index {index} out of range (0-23)"
        )));
    }
    let digest = parse_hex(digest)?;
    let want = digest_len(alg).unwrap_or(0);
    if digest.len() != want {
        return Err(Error::Usage(format!(
            "a {bank} digest is {want} bytes ({} hex digits), got {}",
            want * 2,
            digest.len() * 2
        )));
    }
    if index < 16 {
        confirm(
            ctx,
            &format!(
                "Extending PCR {index} changes the measured-boot state until the next reboot and cannot be undone"
            ),
            force,
        )?;
    }
    let mut t = ctx.transport()?;
    pcr_extend(&mut *t, index, alg, &digest)?;
    ctx.out.info(&format!("extended PCR {index} ({bank})"));
    let rows: Vec<Vec<String>> = pcr_read(&mut *t, alg, &[index])?
        .into_iter()
        .map(|(i, d)| vec![bank.to_lowercase(), i.to_string(), hex(&d)])
        .collect();
    ctx.out.table(&["bank", "index", "value"], &rows);
    Ok(())
}

//! quote: signed attestation of PCR values (TPM2_Quote).

use super::Ctx;
use super::sign::{load_key, scheme};
use super::util::{parse_hex, read_auth};
use crate::cli::QuoteArgs;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::{hex, write_output};
use crate::tpm::command::{get_pcr_banks, pcr_read};
use crate::tpm::keys;
use crate::tpm::marshal::Reader;
use crate::tpm::types::*;

const TPM_GENERATED: u32 = 0xFF54_4347;
const ST_ATTEST_QUOTE: u16 = 0x8018;
const MAX_NONCE: usize = 64;

/// The fields of a TPMS_ATTEST of type QUOTE that we report.
#[derive(Debug, PartialEq)]
pub struct QuoteInfo {
    pub signer: Vec<u8>,
    pub nonce: Vec<u8>,
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub firmware: u64,
    pub pcr_digest: Vec<u8>,
}

pub fn parse_attest(buf: &[u8]) -> Result<QuoteInfo> {
    let mut r = Reader::new(buf);
    if r.u32()? != TPM_GENERATED {
        return Err(Error::Protocol(
            "attestation does not start with TPM_GENERATED_VALUE".into(),
        ));
    }
    if r.u16()? != ST_ATTEST_QUOTE {
        return Err(Error::Protocol("attestation is not a quote".into()));
    }
    let signer = r.tpm2b()?.to_vec();
    let nonce = r.tpm2b()?.to_vec();
    let clock = (r.u32()? as u64) << 32 | r.u32()? as u64;
    let reset_count = r.u32()?;
    let restart_count = r.u32()?;
    r.u8()?; // safe
    let firmware = (r.u32()? as u64) << 32 | r.u32()? as u64;
    let n = r.u32()?; // pcrSelect: TPML_PCR_SELECTION
    for _ in 0..n {
        r.u16()?;
        let size = r.u8()?;
        for _ in 0..size {
            r.u8()?;
        }
    }
    let pcr_digest = r.tpm2b()?.to_vec();
    Ok(QuoteInfo {
        signer,
        nonce,
        clock,
        reset_count,
        restart_count,
        firmware,
        pcr_digest,
    })
}

pub fn run(ctx: &Ctx, a: &QuoteArgs) -> Result<()> {
    let handle = parse_handle(&a.key)?;
    let bank = parse_hash(&a.bank)?;
    let hash = parse_hash(&a.hash)?;
    let mut pcrs = a.pcr.clone();
    pcrs.sort_unstable();
    pcrs.dedup();
    if pcrs.is_empty() {
        return Err(Error::Usage("--pcr is required, e.g. --pcr 0,1,7".into()));
    }
    if let Some(i) = pcrs.iter().find(|i| **i > 23) {
        return Err(Error::Usage(format!("PCR index {i} out of range (0-23)")));
    }
    let nonce = a
        .nonce
        .as_deref()
        .map(parse_hex)
        .transpose()?
        .unwrap_or_default();
    if nonce.len() > MAX_NONCE {
        return Err(Error::Usage(format!(
            "--nonce is longer than {MAX_NONCE} bytes"
        )));
    }
    let auth = read_auth(a.auth_file.as_deref())?;
    if nonce.is_empty() {
        ctx.out.info("warning: no --nonce given; the quote can be replayed. Pass a fresh random nonce from the verifier");
    }

    let mut t = ctx.transport()?;
    let t = &mut *t;
    let public = load_key(t, handle)?;
    let banks = get_pcr_banks(t)?;
    let Some((_, present)) = banks.iter().find(|(h, _)| *h == bank) else {
        return Err(Error::NotFound(format!(
            "PCR bank {} is not allocated (see: r2tpm info)",
            a.bank
        )));
    };
    if let Some(i) = pcrs.iter().find(|i| !present.contains(i)) {
        return Err(Error::NotFound(format!(
            "PCR {i} does not exist in bank {}",
            a.bank
        )));
    }

    let values = pcr_read(t, bank, &pcrs)?;
    let (attest, sig) = keys::quote(
        t,
        handle,
        &auth,
        &nonce,
        scheme(&public)?,
        hash,
        bank,
        &pcrs,
    )?;
    let q = parse_attest(&attest)?;
    if q.nonce != nonce {
        return Err(Error::Protocol(
            "the TPM returned a quote for a different nonce".into(),
        ));
    }
    let expected = keys::hash(
        t,
        hash,
        &values
            .iter()
            .flat_map(|(_, d)| d.clone())
            .collect::<Vec<u8>>(),
    )?;
    if expected != q.pcr_digest {
        ctx.out.info("warning: PCR values changed while the quote was taken; the listed values do not match the signed digest. Run again");
    }

    if let Some(p) = &a.attest_out {
        write_output(p, &attest)?;
    }
    if let Some(p) = &a.signature_out {
        write_output(p, &sig.to_tpm())?;
    }
    let pcr_list = pcrs.iter().map(|i| Json::Int(*i as u64)).collect();
    let pcr_values = values
        .iter()
        .map(|(i, d)| Json::s(format!("{i}={}", hex(d))))
        .collect();
    ctx.out.kv(&[
        ("key", Json::s(format!("0x{handle:08x}"))),
        ("bank", Json::s(a.bank.to_lowercase())),
        ("pcrs", Json::Arr(pcr_list)),
        ("pcr_values", Json::Arr(pcr_values)),
        ("pcr_digest", Json::s(hex(&q.pcr_digest))),
        ("nonce", Json::s(hex(&q.nonce))),
        ("clock_ms", Json::Int(q.clock)),
        ("reset_count", Json::Int(q.reset_count as u64)),
        ("restart_count", Json::Int(q.restart_count as u64)),
        ("firmware", Json::s(format!("{:#018x}", q.firmware))),
        ("signer_name", Json::s(hex(&q.signer))),
        (
            "signature_alg",
            Json::s(alg_name(sig.sig_alg).unwrap_or("?")),
        ),
        ("attest", Json::s(hex(&attest))),
        ("signature", Json::s(hex(&sig.to_tpm()))),
    ]);
    if a.attest_out.is_none() && a.signature_out.is_none() {
        ctx.out.info("to verify later, save the evidence with --attest-out FILE --signature-out FILE, then: r2tpm verify --key HANDLE -i FILE --signature FILE");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm::marshal::Writer;

    #[test]
    fn parses_quote_attest() {
        let mut w = Writer::new();
        w.u32(TPM_GENERATED)
            .u16(ST_ATTEST_QUOTE)
            .tpm2b(&[0, 0x0B, 1])
            .tpm2b(&[7, 8]);
        w.u32(0).u32(1234).u32(2).u32(3).u8(1).u32(0).u32(99);
        w.u32(1)
            .u16(0x0B)
            .u8(3)
            .raw(&[0x83, 0, 0])
            .tpm2b(&[0xAB; 32]);
        let q = parse_attest(&w.into_vec()).unwrap();
        assert_eq!(q.nonce, vec![7, 8]);
        assert_eq!(
            (q.clock, q.reset_count, q.restart_count, q.firmware),
            (1234, 2, 3, 99)
        );
        assert_eq!(q.pcr_digest, vec![0xAB; 32]);
    }

    #[test]
    fn rejects_non_quote() {
        assert!(parse_attest(&[0, 0, 0, 0, 0, 0]).is_err());
        let mut w = Writer::new();
        w.u32(TPM_GENERATED).u16(0x8021);
        assert!(parse_attest(&w.into_vec()).is_err());
    }
}

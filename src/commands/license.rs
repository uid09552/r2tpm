//! Offline license validation (docs/licensing.md, phase 1): issuer signature (ES256 over
//! the RFC 8785 canonical form), schema, validity window, and device binding to this TPM's
//! EK and IDevID. Runtime state, NV-counter freshness and checkpoints are later phases.

use super::Ctx;
use super::identity;
use super::license_state::{self as ls, EpochPolicy, FileStore, Policy, StateTpm, Store};
use super::util::read_input;
use crate::cli::{
    LicenseCheckArgs, LicenseCheckpointArgs, LicenseCmd, LicenseEnforceArgs, LicenseEnrollArgs,
    LicenseStateArgs, LicenseStatusArgs, LicenseTemplateArgs, LicenseValidateArgs,
};
use crate::error::{Error, Result};
use crate::json::Json;
use crate::jsonval::{self, Val};
use crate::output::{Format, hex, write_output};
use crate::pem::{pem_to_der, unbase64};
use crate::tpm::Transport;
use crate::tpm::keys::{self, RH_ENDORSEMENT, create_primary, ek_template, flush};
use crate::tpm::public::{Key, Public};
use crate::tpm::sig::{ALG_ECDSA, Signature};
use crate::x509;

const SHA256: u16 = 0x000B;
const MAX_LICENSE: usize = 1 << 20;

pub fn run(ctx: &Ctx, cmd: &LicenseCmd) -> Result<()> {
    match cmd {
        LicenseCmd::Validate(a) => validate(ctx, a),
        LicenseCmd::Fingerprint => fingerprint(ctx),
        LicenseCmd::Template(a) => template(ctx, a),
        LicenseCmd::Enroll(a) => enroll(ctx, a),
        LicenseCmd::Status(a) => status(ctx, a),
        LicenseCmd::Checkpoint(a) => checkpoint_cmd(ctx, a),
        LicenseCmd::Check(a) => check_cmd(ctx, a),
        LicenseCmd::Canonicalize { file, output } => {
            let doc = jsonval::parse(&read_text(file)?)?;
            write_output(output, signed_bytes(&doc)?.as_bytes())
        }
    }
}

fn read_text(path: &str) -> Result<String> {
    let b = read_input(path)?;
    if b.len() > MAX_LICENSE {
        return Err(Error::Usage("license file is larger than 1 MiB".into()));
    }
    String::from_utf8(b).map_err(|_| Error::Usage("license is not UTF-8".into()))
}

/// The exact bytes the issuer signs: canonical JSON of the license without "signature".
pub fn signed_bytes(doc: &Val) -> Result<String> {
    match doc {
        Val::Obj(m) => Ok(jsonval::canonical(&Val::Obj(
            m.iter()
                .filter(|(k, _)| k != "signature")
                .cloned()
                .collect(),
        ))),
        _ => Err(Error::Usage("license must be a JSON object".into())),
    }
}

// ---- time (RFC 3339, UTC "Z" only) -------------------------------------------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > dim[(mo - 1) as usize]
        || h > 23
        || mi > 59
        || se > 59
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

pub fn format_time(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400));
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

// ---- device fingerprints -----------------------------------------------------

fn sha256(t: &mut dyn Transport, data: &[u8]) -> Result<String> {
    Ok(format!("sha256:{}", hex(&keys::hash(t, SHA256, data)?)))
}

/// Canonical SPKI DER of a key (re-encoded, so certificate and TPM forms agree).
fn canonical_spki(spki: &[u8]) -> Option<Vec<u8>> {
    let k = x509::spki_to_key(spki).ok()?;
    match k {
        Key::Rsa {
            exponent, modulus, ..
        } => Some(x509::spki_rsa(&modulus, exponent)),
        Key::Ecc { curve, x, y } => x509::spki_ec(curve, &x, &y),
        _ => None,
    }
}

pub struct DevKey {
    pub kind: &'static str,
    pub alg: String,
    pub source: String,
    pub fingerprint: String,
}

/// EKs already on the TPM: persistent handles and EK certificates in NV.
fn stored_eks(ctx: &Ctx, t: &mut dyn Transport) -> Result<Vec<DevKey>> {
    let mut out = Vec::new();
    for e in identity::collect(ctx, t, &super::ek::scope())? {
        let Some(spki) = canonical_spki(&e.spki) else {
            continue;
        };
        let source = match (e.handle, &e.cert) {
            (Some(h), _) => format!("persistent 0x{h:08x}"),
            (None, Some(c)) => format!("certificate 0x{:08x}", c.index),
            _ => continue,
        };
        out.push(DevKey {
            kind: "ek",
            alg: e.alg.clone(),
            fingerprint: sha256(t, &spki)?,
            source,
        });
    }
    Ok(out)
}

/// EK derived from the endorsement seed with the TCG template (needs an empty endorsement password).
fn derived_ek(t: &mut dyn Transport, ecc: bool) -> Option<DevKey> {
    let p = create_primary(t, RH_ENDORSEMENT, &[], &ek_template(ecc)).ok()?;
    let _ = flush(t, p.handle);
    let public = Public::parse(&p.public).ok()?;
    let fingerprint = sha256(t, &public.spki()?).ok()?;
    Some(DevKey {
        kind: "ek",
        alg: public.label(),
        source: "derived (TCG template)".into(),
        fingerprint,
    })
}

fn idevids(ctx: &Ctx, t: &mut dyn Transport) -> Result<Vec<DevKey>> {
    let mut out = Vec::new();
    for e in identity::collect(ctx, t, &super::idevid::scope())? {
        if let Some(c) = &e.cert {
            out.push(DevKey {
                kind: "idevid",
                alg: e.alg.clone(),
                source: format!("certificate 0x{:08x}", c.index),
                fingerprint: sha256(t, &c.info.der)?,
            });
        }
    }
    Ok(out)
}

fn all_eks(ctx: &Ctx, t: &mut dyn Transport) -> Result<Vec<DevKey>> {
    let mut eks = stored_eks(ctx, t)?;
    for ecc in [false, true] {
        if let Some(d) = derived_ek(t, ecc) {
            if !eks.iter().any(|e| e.fingerprint == d.fingerprint) {
                eks.push(d);
            }
        }
    }
    Ok(eks)
}

fn fingerprint(ctx: &Ctx) -> Result<()> {
    let mut t = ctx.transport()?;
    let t = &mut *t;
    let mut rows: Vec<DevKey> = all_eks(ctx, t)?;
    rows.extend(idevids(ctx, t)?);
    ctx.out.table(
        &["kind", "alg", "source", "fingerprint"],
        &rows
            .iter()
            .map(|d| {
                vec![
                    d.kind.into(),
                    d.alg.clone(),
                    d.source.clone(),
                    d.fingerprint.clone(),
                ]
            })
            .collect::<Vec<_>>(),
    );
    if !rows.iter().any(|d| d.kind == "idevid") {
        ctx.out.info("no IDevID certificate found on this TPM");
    }
    Ok(())
}

// ---- template ------------------------------------------------------------------

fn q(s: &str) -> String {
    jsonval::canonical(&Val::Str(s.to_string()))
}

fn template(ctx: &Ctx, a: &LicenseTemplateArgs) -> Result<()> {
    let ecc = match a.ek_alg.as_str() {
        "rsa2048" => false,
        "ecc-p256" => true,
        o => {
            return Err(Error::Usage(format!(
                "unknown EK algorithm '{o}'; use rsa2048 or ecc-p256"
            )));
        }
    };
    let (ek, idevid) = if a.no_device {
        (
            "sha256:<64 hex digits: SHA-256 of the EK public key (SPKI DER)>".to_string(),
            None,
        )
    } else {
        let mut t = ctx.transport()?;
        let t = &mut *t;
        let want = if ecc { "ecc-p256" } else { "rsa2048" };
        let ek = stored_eks(ctx, t)?
            .into_iter()
            .find(|e| e.alg == want)
            .or_else(|| derived_ek(t, ecc))
            .ok_or_else(|| {
                Error::NotFound(format!("no {want} EK found or derivable on this TPM"))
            })?;
        let id = idevids(ctx, t)?.into_iter().next();
        if id.is_none() {
            ctx.out.info("no IDevID certificate on this TPM: idevid_certificate_fingerprint is null (license will not bind an IDevID)");
        }
        (ek.fingerprint, id.map(|d| d.fingerprint))
    };
    let now = super::jwt::now() as i64;
    let issued = format_time(now - now % 60);
    let until = format_time(now - now % 60 + a.valid_days as i64 * 86400);
    let license_id = a
        .license_id
        .clone()
        .unwrap_or_else(|| format!("LIC-{}-000001", &issued[..4]));
    let idevid = idevid.map_or("null".to_string(), |f| q(&f));
    let doc = format!(
        r#"{{
  "schema_version": 1,
  "license_id": {lid},
  "product": {product},
  "issued_at": {issued},
  "valid_until": {until},
  "device_binding": {{
    "ek_fingerprint": {ek},
    "idevid_certificate_fingerprint": {idevid}
  }},
  "entitlements": {{
    "runtime_limit_seconds": {runtime},
    "features": ["feature-a", "feature-b"],
    "data": {{
      "customer": "ACME Corp",
      "site": "plant-7",
      "limits": {{ "max_connections": 16, "max_tags": 5000 }},
      "options": {{ "anything": ["arbitrary JSON, signed with the license"] }}
    }}
  }},
  "signature": {{
    "algorithm": "ES256",
    "key_id": {kid},
    "value": ""
  }}
}}
"#,
        lid = q(&license_id),
        product = q(&a.product),
        issued = q(&issued),
        until = q(&until),
        ek = q(&ek),
        runtime = a.runtime_limit_seconds,
        kid = q(&a.key_id),
    );
    jsonval::parse(&doc)?; // the template must itself be valid
    write_output(&a.output, doc.as_bytes())
}

// ---- validate ------------------------------------------------------------------

struct Check {
    name: &'static str,
    status: &'static str,
    detail: String,
}

fn pass(name: &'static str, d: impl Into<String>) -> Check {
    Check {
        name,
        status: "pass",
        detail: d.into(),
    }
}
fn fail(name: &'static str, d: impl Into<String>) -> Check {
    Check {
        name,
        status: "FAIL",
        detail: d.into(),
    }
}
fn skip(name: &'static str, d: impl Into<String>) -> Check {
    Check {
        name,
        status: "skip",
        detail: d.into(),
    }
}
fn warn(name: &'static str, d: impl Into<String>) -> Check {
    Check {
        name,
        status: "warn",
        detail: d.into(),
    }
}

#[derive(Debug)]
struct License<'a> {
    id: &'a str,
    product: &'a str,
    issued_at: i64,
    valid_until: i64,
    ek: &'a str,
    idevid: Option<&'a str>,
    entitlements: &'a Val,
    alg: &'a str,
    key_id: &'a str,
    sig: &'a str,
}

fn is_fp(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

fn schema(doc: &Val) -> std::result::Result<License<'_>, String> {
    fn s<'a>(v: Option<&'a Val>, name: &str) -> std::result::Result<&'a str, String> {
        v.and_then(Val::str)
            .filter(|s| !s.is_empty())
            .ok_or(format!("'{name}' must be a non-empty string"))
    }
    if !matches!(doc, Val::Obj(_)) {
        return Err("license must be a JSON object".into());
    }
    match doc.get("schema_version").and_then(Val::int) {
        Some(1) => {}
        Some(v) => return Err(format!("unsupported schema_version {v} (supported: 1)")),
        None => return Err("'schema_version' must be an integer".into()),
    }
    let time = |name: &str| -> std::result::Result<i64, String> {
        let v = s(doc.get(name), name)?;
        parse_time(v).ok_or(format!(
            "'{name}' must be RFC 3339 UTC like 2027-01-31T00:00:00Z, got '{v}'"
        ))
    };
    let (issued_at, valid_until) = (time("issued_at")?, time("valid_until")?);
    if issued_at >= valid_until {
        return Err("'issued_at' must be before 'valid_until'".into());
    }
    let db = doc
        .get("device_binding")
        .ok_or("'device_binding' is missing")?;
    let ek = s(db.get("ek_fingerprint"), "device_binding.ek_fingerprint")?;
    if !is_fp(ek) {
        return Err(
            "device_binding.ek_fingerprint must be 'sha256:' + 64 lowercase hex digits".into(),
        );
    }
    let idevid = match db.get("idevid_certificate_fingerprint") {
        None | Some(Val::Null) => None,
        Some(Val::Str(f)) if is_fp(f) => Some(f.as_str()),
        _ => return Err("device_binding.idevid_certificate_fingerprint must be null or 'sha256:' + 64 lowercase hex digits".into()),
    };
    let ent = doc
        .get("entitlements")
        .filter(|v| matches!(v, Val::Obj(_)))
        .ok_or("'entitlements' must be an object")?;
    if let Some(r) = ent.get("runtime_limit_seconds") {
        if r.int().is_none_or(|n| n < 0) {
            return Err("entitlements.runtime_limit_seconds must be a non-negative integer".into());
        }
    }
    if let Some(f) = ent.get("features") {
        let Val::Arr(a) = f else {
            return Err("entitlements.features must be an array of strings".into());
        };
        if a.iter().any(|x| x.str().is_none()) {
            return Err("entitlements.features must be an array of strings".into());
        }
    }
    let sig = doc.get("signature").ok_or("'signature' is missing")?;
    Ok(License {
        id: s(doc.get("license_id"), "license_id")?,
        product: s(doc.get("product"), "product")?,
        issued_at,
        valid_until,
        ek,
        idevid,
        entitlements: ent,
        alg: s(sig.get("algorithm"), "signature.algorithm")?,
        key_id: s(sig.get("key_id"), "signature.key_id")?,
        sig: s(sig.get("value"), "signature.value")?,
    })
}

/// `ID=FILE`: a PEM/DER public key (SPKI) or certificate; must be ECC P-256.
fn issuer_keys(specs: &[String]) -> Result<Vec<(String, Key)>> {
    let mut out: Vec<(String, Key)> = Vec::new();
    for s in specs {
        let (id, path) = s
            .split_once('=')
            .filter(|(i, p)| !i.is_empty() && !p.is_empty())
            .ok_or_else(|| Error::Usage(format!("--issuer-key wants KEY_ID=FILE, got '{s}'")))?;
        let data = std::fs::read(path)
            .map_err(|e| Error::Usage(format!("cannot read issuer key {path}: {e}")))?;
        let der = pem_to_der(&data).ok_or_else(|| Error::Usage(format!("{path}: bad PEM")))?;
        let key = x509::spki_to_key(&der)
            .or_else(|_| x509::parse_cert(&der).and_then(|c| x509::spki_to_key(&c.spki)))
            .map_err(|_| Error::Usage(format!("{path}: not a public key or certificate")))?;
        if !matches!(key, Key::Ecc { curve: 3, .. }) {
            return Err(Error::Usage(format!(
                "{path}: issuer key must be ECC P-256 (ES256)"
            )));
        }
        if out.iter().any(|(i, _)| i == id) {
            return Err(Error::Usage(format!("key id '{id}' given twice")));
        }
        out.push((id.to_string(), key));
    }
    if out.is_empty() {
        return Err(Error::Usage(
            "give at least one --issuer-key KEY_ID=FILE".into(),
        ));
    }
    Ok(out)
}

fn verify_es256(t: &mut dyn Transport, key: &Key, msg: &[u8], sig: &[u8]) -> Result<bool> {
    let sig = if sig.len() == 64 {
        Signature {
            sig_alg: ALG_ECDSA,
            hash: SHA256,
            parts: vec![sig[..32].to_vec(), sig[32..].to_vec()],
        }
    } else {
        Signature::from_der(ALG_ECDSA, SHA256, sig)?
    };
    let digest = keys::hash(t, SHA256, msg)?;
    let h = keys::load_external(t, key)?;
    let r = keys::verify(t, h, &digest, &sig);
    let _ = flush(t, h);
    r
}

fn check_signature(t: &mut dyn Transport, doc: &Val, l: &License, keys: &[(String, Key)]) -> Check {
    const N: &str = "signature";
    match l.alg {
        "ES256" | "ECDSA-P256-SHA256" => {}
        "Ed25519" => {
            return fail(
                N,
                "Ed25519 is not supported yet; sign with ES256 (ECDSA P-256, SHA-256)",
            );
        }
        a => return fail(N, format!("unsupported algorithm '{a}'")),
    }
    let Some((_, key)) = keys.iter().find(|(id, _)| id == l.key_id) else {
        let known: Vec<&str> = keys.iter().map(|(i, _)| i.as_str()).collect();
        return fail(
            N,
            format!(
                "unknown key_id '{}' (trusted: {})",
                l.key_id,
                known.join(", ")
            ),
        );
    };
    let Some(sig) = unbase64(l.sig).filter(|s| !s.is_empty()) else {
        return fail(N, "signature.value is not base64");
    };
    let msg = match signed_bytes(doc) {
        Ok(m) => m,
        Err(e) => return fail(N, e.to_string()),
    };
    match verify_es256(t, key, msg.as_bytes(), &sig) {
        Ok(true) => pass(N, format!("ES256 by '{}'", l.key_id)),
        Ok(false) => fail(N, "signature does not match the license content"),
        Err(e) => fail(N, format!("cannot verify: {e}")),
    }
}

/// Find the EK with fingerprint `fp`: stored EKs first, then the TCG-derived ones.
pub(super) fn find_ek(
    ctx: &Ctx,
    t: &mut dyn Transport,
    fp: &str,
) -> Result<(Option<DevKey>, bool)> {
    let mut eks = stored_eks(ctx, t)?;
    if let Some(i) = eks.iter().position(|e| e.fingerprint == fp) {
        return Ok((Some(eks.swap_remove(i)), true));
    }
    for ecc in [true, false] {
        if let Some(d) = derived_ek(t, ecc) {
            if d.fingerprint == fp {
                return Ok((Some(d), true));
            }
            eks.push(d);
        }
    }
    Ok((None, !eks.is_empty()))
}

fn parse_check_time(a: &LicenseCheckArgs) -> Result<(i64, &'static str)> {
    Ok(match &a.time {
        Some(s) => (
            parse_time(s).ok_or_else(|| {
                Error::Usage(format!(
                    "--time wants RFC 3339 UTC like 2027-01-31T00:00:00Z, got '{s}'"
                ))
            })?,
            "given time",
        ),
        None => (super::jwt::now() as i64, "OS clock, not trusted time"),
    })
}

/// Run every phase-1 check. Returns the checks and, if the schema is valid, the parsed license.
fn evaluate<'d>(
    ctx: &Ctx,
    t: &mut dyn Transport,
    doc: &'d Val,
    a: &LicenseCheckArgs,
    device_check: bool,
    with_validity: bool,
) -> Result<(Vec<Check>, Option<License<'d>>)> {
    let keys = issuer_keys(&a.issuer_key)?;
    let (now, clock) = parse_check_time(a)?;
    let mut checks = Vec::new();
    let l = match schema(doc) {
        Ok(l) => l,
        Err(e) => {
            checks.push(fail("schema", e));
            return Ok((checks, None));
        }
    };
    checks.push(pass("schema", format!("v1, license {}", l.id)));
    checks.push(check_signature(t, doc, &l, &keys));
    checks.push(match &a.product {
        None => skip("product", "no --product given"),
        Some(p) if p == l.product => pass("product", p.clone()),
        Some(p) => fail(
            "product",
            format!("license is for '{}', not '{p}'", l.product),
        ),
    });
    let window = format!(
        "{} .. {} at {} ({clock})",
        format_time(l.issued_at),
        format_time(l.valid_until),
        format_time(now)
    );
    checks.push(if !with_validity {
        skip("validity", "checked below against the TPM time floor")
    } else if a.no_time_check {
        skip("validity", "--no-time-check")
    } else if now < l.issued_at {
        fail("validity", format!("not valid yet: {window}"))
    } else if now >= l.valid_until {
        fail("validity", format!("expired: {window}"))
    } else {
        pass("validity", window)
    });
    if !device_check {
        checks.push(skip("ek binding", "--no-device-check"));
        checks.push(skip("idevid binding", "--no-device-check"));
        return Ok((checks, Some(l)));
    }
    checks.push(match find_ek(ctx, t, l.ek)? {
        (Some(e), _) => pass("ek binding", format!("{} EK ({})", e.alg, e.source)),
        (None, false) => fail("ek binding", "no EK found or derivable on this TPM"),
        (None, true) => fail(
            "ek binding",
            "license is bound to a different TPM (EK fingerprint does not match)",
        ),
    });
    checks.push(match l.idevid {
        None if a.require_idevid => fail(
            "idevid binding",
            "license does not bind an IDevID, but --require-idevid is set",
        ),
        None => skip("idevid binding", "license does not bind an IDevID"),
        Some(f) => match idevids(ctx, t)?.iter().find(|d| d.fingerprint == f) {
            Some(d) => pass("idevid binding", d.source.clone()),
            None => fail(
                "idevid binding",
                "no IDevID certificate with this fingerprint on this device",
            ),
        },
    });
    if l.idevid.is_some() {
        checks.push(warn(
            "idevid chain",
            "chain and EK-to-IDevID binding are not verified yet (docs/licensing.md LIC-ID-04/05)",
        ));
    }
    Ok((checks, Some(l)))
}

fn validate(ctx: &Ctx, a: &LicenseValidateArgs) -> Result<()> {
    issuer_keys(&a.check.issuer_key)?; // usage errors before touching the TPM
    parse_check_time(&a.check)?;
    let doc = match jsonval::parse(&read_text(&a.check.file)?) {
        Ok(d) => d,
        Err(e) => return report(ctx, &[fail("schema", e.to_string())], None),
    };
    let mut t = ctx.transport()?;
    let (checks, l) = evaluate(ctx, &mut *t, &doc, &a.check, !a.no_device_check, true)?;
    report(ctx, &checks, l.as_ref())
}

fn report(ctx: &Ctx, checks: &[Check], l: Option<&License>) -> Result<()> {
    let failed = checks.iter().filter(|c| c.status == "FAIL").count();
    let valid = failed == 0;
    // Entitlements are only released for a valid license, so callers cannot act on forged data.
    let ent = l
        .filter(|_| valid)
        .map(|l| jsonval::canonical(l.entitlements));
    match ctx.out.format {
        Format::Json => {
            // entitlements are embedded as canonical JSON (they may hold any JSON value).
            let checks_json = Json::Arr(
                checks
                    .iter()
                    .map(|c| {
                        Json::Obj(vec![
                            ("check".into(), Json::s(c.name)),
                            ("result".into(), Json::s(c.status)),
                            ("detail".into(), Json::s(c.detail.clone())),
                        ])
                    })
                    .collect(),
            );
            println!(
                "{{\"valid\":{valid},\"license_id\":{},\"product\":{},\"checks\":{},\"entitlements\":{}}}",
                l.map_or("null".into(), |l| q(l.id)),
                l.map_or("null".into(), |l| q(l.product)),
                checks_json.compact(),
                ent.as_deref().unwrap_or("null"),
            );
        }
        _ => {
            ctx.out.table(
                &["check", "result", "detail"],
                &checks
                    .iter()
                    .map(|c| vec![c.name.into(), c.status.into(), c.detail.clone()])
                    .collect::<Vec<_>>(),
            );
            if ctx.out.format == Format::Human {
                println!();
            }
            ctx.out.kv(&[
                ("verdict", Json::s(if valid { "VALID" } else { "INVALID" })),
                ("entitlements", Json::s(ent.unwrap_or_else(|| "-".into()))),
            ]);
        }
    }
    if valid {
        Ok(())
    } else {
        Err(Error::Protocol(format!(
            "license is not valid ({failed} check(s) failed)"
        )))
    }
}

// ---- phase 2: enrollment, status, checkpoint ------------------------------------

/// The TPM side of the state protocol: NV counter, HMAC state key, clock.
struct Backend<'a> {
    t: &'a mut dyn Transport,
    nv_index: u32,
    key: u32,
    key_auth: Vec<u8>,
}

impl StateTpm for Backend<'_> {
    fn counter(&mut self) -> Result<Option<u64>> {
        use crate::tpm::command::{nv_read_all, nv_read_public};
        let nv = match nv_read_public(self.t, self.nv_index) {
            Ok(nv) => nv,
            Err(Error::Tpm { rc, .. }) if crate::tpm::types::is_handle_error(rc) => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        if nv.nv_type() != 1 {
            return Err(Error::Protocol(format!(
                "NV index 0x{:08x} is not a counter",
                self.nv_index
            )));
        }
        if !nv.written() {
            return Ok(None);
        }
        let d = nv_read_all(self.t, &nv, 512, &[])?;
        let b: [u8; 8] = d
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| Error::Protocol("NV counter value is not 8 bytes".into()))?;
        Ok(Some(u64::from_be_bytes(b)))
    }
    fn increment(&mut self) -> Result<()> {
        let nv = crate::tpm::command::nv_read_public(self.t, self.nv_index)?;
        crate::tpm::command::nv_increment(self.t, &nv, &[])
    }
    fn mac(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        keys::hmac(self.t, self.key, &self.key_auth, msg)
    }
    fn clock(&mut self) -> Result<crate::tpm::command::ClockInfo> {
        crate::tpm::command::read_clock(self.t)
    }
}

fn default_state_dir() -> String {
    if cfg!(windows) {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        format!("{base}\\r2tpm")
    } else {
        "/var/lib/r2tpm".into()
    }
}

struct Where {
    dir: std::path::PathBuf,
    nv_index: u32,
    key: u32,
    key_auth: Vec<u8>,
}

fn locate(a: &LicenseStateArgs) -> Result<Where> {
    let nv_index = crate::tpm::types::parse_handle(&a.nv_index)?;
    if !(0x0100_0000..=0x01BF_FFFF).contains(&nv_index) {
        return Err(Error::Usage(format!(
            "--nv-index 0x{nv_index:08x} is outside the owner NV range 0x01000000-0x01bfffff"
        )));
    }
    let key = crate::tpm::types::parse_handle(&a.state_key)?;
    if !super::key::OWNER_PERSISTENT.contains(&key) {
        return Err(Error::Usage(format!(
            "--state-key 0x{key:08x} is outside the owner persistent range 0x81000000-0x817fffff"
        )));
    }
    Ok(Where {
        dir: a.state_dir.clone().unwrap_or_else(default_state_dir).into(),
        nv_index,
        key,
        key_auth: super::util::read_auth(a.state_key_auth_file.as_deref())?,
    })
}

/// Reuse an existing HMAC key at `w.key`, or create one (secret generated inside the TPM).
fn ensure_state_key(
    ctx: &Ctx,
    t: &mut dyn Transport,
    w: &Where,
    owner_auth: &[u8],
    new_auth: &[u8],
) -> Result<&'static str> {
    use crate::tpm::command::{get_handles, read_public};
    if get_handles(t, crate::tpm::types::HT_PERSISTENT)?.contains(&w.key) {
        let rp = read_public(t, w.key)?;
        if rp.public.alg_type != keys::ALG_KEYEDHASH || rp.public.attributes & keys::SIGN == 0 {
            return Err(Error::Usage(format!(
                "handle 0x{:08x} holds a {} key, not an HMAC state key; choose another --state-key",
                w.key,
                rp.public.label()
            )));
        }
        return Ok("existing");
    }
    ctx.out.info("creating state key...");
    let mut loaded = Vec::new();
    let r = (|| -> Result<()> {
        let parent = create_primary(
            t,
            crate::tpm::types::RH_OWNER,
            owner_auth,
            &keys::parent_template(),
        )?
        .handle;
        loaded.push(parent);
        let (private, public) = keys::create(
            t,
            parent,
            &[],
            new_auth,
            &keys::hmac_template(new_auth.is_empty()),
        )?;
        let child = keys::load(t, parent, &[], &private, &public)?;
        loaded.push(child);
        keys::evict_control(t, owner_auth, child, w.key)
    })();
    for h in loaded {
        let _ = flush(t, h);
    }
    r.map(|_| "created")
}

fn enroll(ctx: &Ctx, a: &LicenseEnrollArgs) -> Result<()> {
    use crate::tpm::command::{
        NV_DEFAULT_ATTRS, NV_NO_DA, NV_TYPE_COUNTER, nv_define, nv_increment, nv_read_public,
        nv_undefine,
    };
    let w = locate(&a.state)?;
    let owner_auth = super::util::read_auth(a.owner_auth_file.as_deref())?;
    let new_auth = super::util::read_auth(a.new_state_key_auth_file.as_deref())?;
    issuer_keys(&a.check.issuer_key)?;
    let doc = jsonval::parse(&read_text(&a.check.file)?)?;
    let mut tr = ctx.transport()?;
    let t = &mut *tr;

    // 1. the license must pass every check, including the device binding
    let (checks, l) = evaluate(ctx, t, &doc, &a.check, true, true)?;
    let Some(l) = l.filter(|_| !checks.iter().any(|c| c.status == "FAIL")) else {
        return report(ctx, &checks, None);
    };

    // 2. refuse to overwrite an existing enrollment unless --reenroll
    let mut store = FileStore { dir: w.dir.clone() };
    let exists = nv_read_public(t, w.nv_index).is_ok();
    let slots = store.read(ls::Slot::A)?.is_some() || store.read(ls::Slot::B)?.is_some();
    if (exists || slots) && !a.reenroll {
        return Err(Error::Usage(format!(
            "this device is already enrolled (NV index 0x{:08x} {}, state in {}): see r2tpm license status, or use --reenroll to start over",
            w.nv_index,
            if exists { "exists" } else { "missing" },
            w.dir.display()
        )));
    }
    if a.reenroll && (exists || slots) {
        super::util::confirm(
            ctx,
            &format!(
                "This removes NV counter 0x{:08x} and the license state in {}; consumed runtime is reset by the new enrollment",
                w.nv_index,
                w.dir.display()
            ),
            a.force,
        )?;
        if exists {
            nv_undefine(t, &owner_auth, w.nv_index)?;
        }
        store.remove(ls::Slot::A)?;
        store.remove(ls::Slot::B)?;
    }
    std::fs::create_dir_all(&w.dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&w.dir, std::fs::Permissions::from_mode(0o700))?;
    }

    // 3. state key, 4. NV counter (first increment initialises it)
    let key = ensure_state_key(ctx, t, &w, &owner_auth, &new_auth)?;
    nv_define(
        t,
        &owner_auth,
        w.nv_index,
        8,
        // no password on the counter, so DA protection adds nothing; a lockout must not
        // block the license check (power cuts raise the DA counter)
        NV_DEFAULT_ATTRS | NV_TYPE_COUNTER | NV_NO_DA,
        &[],
    )?;
    let nv = nv_read_public(t, w.nv_index)?;
    nv_increment(t, &nv, &[])?;

    // 5. clock, 6. first state
    let digest = sha256(t, jsonval::canonical(&doc).as_bytes())?;
    let mut b = Backend {
        t,
        nv_index: w.nv_index,
        key: w.key,
        key_auth: w.key_auth.clone(),
    };
    let clock = b.clock()?;
    if !clock.safe && !a.allow_unsafe_clock {
        return Err(Error::Protocol("TPM clock is not safe (clockSafe=false); enrollment refused (--allow-unsafe-clock to override)".into()));
    }
    let counter = b.counter()?.ok_or_else(|| {
        Error::Protocol("NV counter has no value after the first increment".into())
    })?;
    let limit = l
        .entitlements
        .get("runtime_limit_seconds")
        .and_then(Val::int)
        .map(|s| s as u64 * 1000);
    let state = ls::State {
        generation: 1,
        license_id: l.id.to_string(),
        license_digest: digest,
        nv_index: w.nv_index,
        nv_counter: counter,
        clock_ms: clock.clock,
        reset_count: clock.reset_count,
        restart_count: clock.restart_count,
        consumed_ms: 0,
        runtime_limit_ms: limit,
        epoch_changes: 0,
        last_observed_utc_ms: now_ms(),
        ek_fingerprint: l.ek.to_string(),
        idevid_fingerprint: l.idevid.map(str::to_string),
    };
    ls::write_initial(&mut b, &mut store, &state)?;
    ctx.out.info(&format!(
        "enrolled; state key {key}, record runtime with: r2tpm license checkpoint"
    ));
    print_state(ctx, &state, ls::Slot::A, &[], &[])
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn device_check(ctx: &Ctx, t: &mut dyn Transport, s: &ls::State) -> Result<()> {
    match find_ek(ctx, t, &s.ek_fingerprint)? {
        (Some(_), _) => Ok(()),
        _ => Err(Error::Protocol(
            "license state belongs to a different TPM (EK fingerprint does not match)".into(),
        )),
    }
}

fn status(ctx: &Ctx, a: &LicenseStatusArgs) -> Result<()> {
    let w = locate(&a.state)?;
    let store = FileStore { dir: w.dir.clone() };
    let mut tr = ctx.transport()?;
    let mut b = Backend {
        t: &mut *tr,
        nv_index: w.nv_index,
        key: w.key,
        key_auth: w.key_auth.clone(),
    };
    let cur = ls::recover(&mut b, &store, w.nv_index)?;
    let clock = b.clock()?;
    if !a.no_device_check {
        device_check(ctx, &mut *tr, &cur.state)?;
    }
    let s = &cur.state;
    let same = clock.reset_count == s.reset_count && clock.restart_count == s.restart_count;
    let pending = if same {
        clock.clock.saturating_sub(s.clock_ms)
    } else {
        0
    };
    let extra = vec![
        ("clock_safe", Json::Bool(clock.safe)),
        ("same_epoch", Json::Bool(same)),
        ("uncounted_since_checkpoint_ms", Json::Int(pending)),
    ];
    print_state(ctx, s, cur.slot, &extra, &cur.notes)
}

fn checkpoint_cmd(ctx: &Ctx, a: &LicenseCheckpointArgs) -> Result<()> {
    let w = locate(&a.state)?;
    let policy = Policy {
        epoch: epoch_policy(&a.policy.epoch_policy),
        allow_unsafe_clock: a.policy.allow_unsafe_clock,
    };
    let mut store = FileStore { dir: w.dir.clone() };
    let mut tr = ctx.transport()?;
    if !a.no_device_check {
        let mut b = Backend {
            t: &mut *tr,
            nv_index: w.nv_index,
            key: w.key,
            key_auth: w.key_auth.clone(),
        };
        let cur = ls::recover(&mut b, &store, w.nv_index)?;
        device_check(ctx, &mut *tr, &cur.state)?;
    }
    let mut b = Backend {
        t: &mut *tr,
        nv_index: w.nv_index,
        key: w.key,
        key_auth: w.key_auth.clone(),
    };
    let c = ls::checkpoint(&mut b, &mut store, w.nv_index, policy, now_ms())?;
    let extra = vec![
        ("elapsed_counted_ms", Json::Int(c.elapsed_ms)),
        ("epoch_changed", Json::Bool(c.epoch_changed)),
    ];
    print_state(ctx, &c.state, c.slot, &extra, &c.notes)
}

fn print_state(
    ctx: &Ctx,
    s: &ls::State,
    slot: ls::Slot,
    extra: &[(&str, Json)],
    notes: &[String],
) -> Result<()> {
    let remaining = s.remaining_ms();
    let mut items: Vec<(&str, Json)> = vec![
        ("license_id", Json::s(s.license_id.clone())),
        ("generation", Json::Int(s.generation)),
        ("slot", Json::s(slot.name())),
        ("nv_index", Json::s(format!("0x{:08x}", s.nv_index))),
        ("nv_counter", Json::Int(s.nv_counter)),
        ("consumed_ms", Json::Int(s.consumed_ms)),
        ("consumed", Json::s(super::clock::human(s.consumed_ms))),
        (
            "limit_ms",
            s.runtime_limit_ms.map_or(Json::s("none"), Json::Int),
        ),
        (
            "remaining_ms",
            remaining.map_or(Json::s("unlimited"), Json::Int),
        ),
        ("runtime_expired", Json::Bool(remaining == Some(0))),
        ("epoch_changes", Json::Int(s.epoch_changes)),
        ("checkpoint_clock_ms", Json::Int(s.clock_ms)),
        (
            "checkpoint_utc",
            Json::s(format_time((s.last_observed_utc_ms / 1000) as i64)),
        ),
    ];
    items.extend(extra.iter().cloned());
    if ctx.out.format == Format::Json || !notes.is_empty() {
        items.push((
            "notes",
            Json::Arr(notes.iter().map(|n| Json::s(n.clone())).collect()),
        ));
    }
    ctx.out.kv(&items);
    Ok(())
}

// ---- phase 3: enforcement decision --------------------------------------------

fn epoch_policy(s: &str) -> EpochPolicy {
    match s {
        "strict" => EpochPolicy::Strict,
        "rebase" => EpochPolicy::Rebase,
        _ => EpochPolicy::Continue,
    }
}

fn check_cmd(ctx: &Ctx, a: &LicenseEnforceArgs) -> Result<()> {
    use super::license_enforce::{self as en, Calendar, Decision, OsClockPolicy};
    let w = locate(&a.state)?;
    issuer_keys(&a.check.issuer_key)?;
    let (trusted, _) = parse_check_time(&a.check)?;
    let calendar = if a.check.no_time_check {
        Calendar::Ignore
    } else if a.check.time.is_some() {
        Calendar::Trusted(trusted)
    } else {
        Calendar::Os
    };
    let epoch = epoch_policy(&a.policy.epoch_policy);
    let os_policy = if a.os_clock_policy == "restrict" {
        OsClockPolicy::Restrict
    } else {
        OsClockPolicy::Warn
    };
    let doc = match jsonval::parse(&read_text(&a.check.file)?) {
        Ok(d) => d,
        Err(e) => return report(ctx, &[fail("schema", e.to_string())], None),
    };
    let mut tr = ctx.transport()?;
    // 1. license authenticity and device binding (phase 1)
    let (checks, l) = evaluate(ctx, &mut *tr, &doc, &a.check, true, false)?;
    let failures: Vec<String> = checks
        .iter()
        .filter(|c| c.status == "FAIL")
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    let digest = sha256(&mut *tr, jsonval::canonical(&doc).as_bytes())?;
    // 2. state integrity and freshness (phase 2), 3. TPM clock
    let store = FileStore { dir: w.dir.clone() };
    let mut b = Backend {
        t: &mut *tr,
        nv_index: w.nv_index,
        key: w.key,
        key_auth: w.key_auth.clone(),
    };
    let rec = match ls::recover(&mut b, &store, w.nv_index) {
        Err(ls::StateError::Other(e)) => return Err(e),
        r => r,
    };
    let clock = b.clock()?;
    // 4. decide (phase 3)
    let v = en::decide(&en::Facts {
        license_failures: failures,
        period: l.as_ref().map(|l| (l.issued_at, l.valid_until)),
        license_id: l.as_ref().map(|l| l.id),
        license_digest: &digest,
        license_ek: l.as_ref().map(|l| l.ek),
        state: rec.as_ref().map(|c| &c.state),
        clock,
        now_os_ms: now_ms(),
        calendar,
        epoch_policy: epoch,
        allow_unsafe_clock: a.policy.allow_unsafe_clock,
        os_clock_policy: os_policy,
        tolerance_ms: a.clock_tolerance.saturating_mul(1000),
    });
    let mut rows: Vec<Vec<String>> = checks
        .iter()
        .filter(|c| c.name != "validity")
        .map(|c| vec![c.name.into(), c.status.into(), c.detail.clone()])
        .collect();
    rows.extend(
        v.rows
            .iter()
            .map(|r| vec![r.name.into(), r.status.into(), r.detail.clone()]),
    );

    // 5. record runtime when allowed (or expired: consumption is still real)
    let mut generation = None;
    if a.checkpoint && matches!(v.decision, Decision::Allow | Decision::Expired) {
        let policy = Policy {
            epoch,
            allow_unsafe_clock: a.policy.allow_unsafe_clock,
        };
        let mut store = store;
        let c = ls::checkpoint(&mut b, &mut store, w.nv_index, policy, now_ms())?;
        rows.push(vec![
            "checkpoint".into(),
            "pass".into(),
            format!(
                "generation {} in slot {}",
                c.state.generation,
                c.slot.name()
            ),
        ]);
        generation = Some(c.state.generation);
    }

    let allowed = v.decision == Decision::Allow;
    let ent = l
        .as_ref()
        .filter(|_| allowed)
        .map(|l| jsonval::canonical(l.entitlements));
    let opt = |o: Option<u64>| o.map_or("null".to_string(), |n| n.to_string());
    match ctx.out.format {
        Format::Json => {
            let rows_json = Json::Arr(
                rows.iter()
                    .map(|r| {
                        Json::Obj(vec![
                            ("check".into(), Json::s(r[0].clone())),
                            ("result".into(), Json::s(r[1].clone())),
                            ("detail".into(), Json::s(r[2].clone())),
                        ])
                    })
                    .collect(),
            );
            println!(
                "{{\"decision\":{},\"allowed\":{allowed},\"license_id\":{},\"consumed_ms\":{},\"remaining_ms\":{},\"checkpoint_generation\":{},\"checks\":{},\"entitlements\":{}}}",
                q(v.decision.name()),
                l.as_ref().map_or("null".into(), |l| q(l.id)),
                opt(v.consumed_ms),
                opt(v.remaining_ms),
                opt(generation),
                rows_json.compact(),
                ent.as_deref().unwrap_or("null"),
            );
        }
        _ => {
            ctx.out.table(&["check", "result", "detail"], &rows);
            if ctx.out.format == Format::Human {
                println!();
            }
            ctx.out.kv(&[
                ("decision", Json::s(v.decision.name())),
                (
                    "consumed",
                    Json::s(v.consumed_ms.map_or("-".into(), super::clock::human)),
                ),
                (
                    "remaining",
                    Json::s(match (v.consumed_ms, v.remaining_ms) {
                        (None, _) => "-".into(),
                        (Some(_), None) => "unlimited".into(),
                        (Some(_), Some(r)) => super::clock::human(r),
                    }),
                ),
                ("entitlements", Json::s(ent.unwrap_or_else(|| "-".into()))),
            ]);
        }
    }
    let why = || {
        v.rows
            .iter()
            .filter(|r| r.status == "FAIL")
            .map(|r| format!("{}: {}", r.name, r.detail))
            .collect::<Vec<_>>()
            .join("; ")
    };
    match v.decision {
        Decision::Allow => Ok(()),
        Decision::Restricted => Err(Error::Restricted(format!("restricted mode: {}", why()))),
        Decision::Expired => Err(Error::Expired(format!("license expired: {}", why()))),
        Decision::NotEnrolled => Err(Error::NotFound(why())),
        Decision::Reenroll => Err(Error::Protocol(format!(
            "re-enrollment required: {}",
            why()
        ))),
        Decision::Deny => Err(Error::Protocol(format!("license denied: {}", why()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_roundtrip() {
        for s in [
            "1970-01-01T00:00:00Z",
            "2000-02-29T12:34:56Z",
            "2026-12-24T23:59:59Z",
            "2100-03-01T00:00:00Z",
        ] {
            assert_eq!(format_time(parse_time(s).unwrap()), s);
        }
        assert_eq!(parse_time("1970-01-02T00:00:00Z"), Some(86400));
        assert_eq!(parse_time("2026-12-01T00:00:00Z"), Some(1796083200));
        for s in [
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-01 00:00:00Z",
            "2026-12-01T00:00:00+01:00",
            "2026-12-01T24:00:00Z",
        ] {
            assert!(parse_time(s).is_none(), "{s}");
        }
    }

    fn doc(extra: &str) -> Val {
        jsonval::parse(&format!(
            r#"{{"schema_version":1,"license_id":"L1","product":"p","issued_at":"2026-01-01T00:00:00Z","valid_until":"2027-01-01T00:00:00Z",
               "device_binding":{{"ek_fingerprint":"sha256:{}"{extra}}},"entitlements":{{"runtime_limit_seconds":10,"features":["a"],"data":{{"x":[1,{{"y":null}}]}}}},
               "signature":{{"algorithm":"ES256","key_id":"k","value":"AAAA"}}}}"#,
            "a".repeat(64)
        ))
        .unwrap()
    }

    #[test]
    fn schema_accepts_and_rejects() {
        let d = doc("");
        let l = schema(&d).unwrap();
        assert_eq!((l.id, l.idevid, l.key_id), ("L1", None, "k"));
        assert!(schema(&doc(r#","idevid_certificate_fingerprint":null"#)).is_ok());
        assert!(schema(&doc(r#","idevid_certificate_fingerprint":"sha256:ABC""#)).is_err());
        let bad = jsonval::parse(r#"{"schema_version":2}"#).unwrap();
        assert!(schema(&bad).unwrap_err().contains("schema_version 2"));
    }

    #[test]
    fn signed_bytes_exclude_signature_and_are_canonical() {
        let d = doc("");
        let s = signed_bytes(&d).unwrap();
        assert!(!s.contains("signature"));
        assert!(s.starts_with("{\"device_binding\":"));
        assert!(s.contains("\"data\":{\"x\":[1,{\"y\":null}]}"));
    }
}

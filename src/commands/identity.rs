//! Shared logic for `ek` and `idevid`: persistent keys in a handle range,
//! matched with certificates in an NV range by comparing public keys.

use super::Ctx;
use super::cert::{self, Found};
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::{Format, hex};
use crate::pem::pem;
use crate::tpm::Transport;
use crate::tpm::command::{get_handles, read_public};
use crate::tpm::types::*;
use std::ops::RangeInclusive;

pub struct Scope {
    pub name: &'static str,
    pub handles: RangeInclusive<u32>,
    pub nv: RangeInclusive<u32>,
}

pub struct Entry {
    pub handle: Option<u32>,
    pub name: Option<Vec<u8>>,
    pub alg: String,
    pub spki: Vec<u8>,
    pub cert: Option<Found>,
}

pub fn collect(ctx: &Ctx, t: &mut dyn Transport, scope: &Scope) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for h in get_handles(t, HT_PERSISTENT)?
        .into_iter()
        .filter(|h| scope.handles.contains(h))
    {
        let rp = read_public(t, h)?;
        entries.push(Entry {
            handle: Some(h),
            name: Some(rp.name.clone()),
            alg: rp.public.label(),
            spki: rp.public.spki().unwrap_or_default(),
            cert: None,
        });
    }
    let mut certs = cert::scan(ctx, t, std::slice::from_ref(&scope.nv))?;
    for e in entries.iter_mut() {
        if let Some(i) = certs
            .iter()
            .position(|c| !e.spki.is_empty() && c.info.spki == e.spki)
        {
            e.cert = Some(certs.remove(i));
        }
    }
    for c in certs {
        entries.push(Entry {
            handle: None,
            name: None,
            alg: c.info.key_alg.clone(),
            spki: c.info.spki.clone(),
            cert: Some(c),
        });
    }
    Ok(entries)
}

pub fn list(ctx: &Ctx, scope: &Scope) -> Result<()> {
    let entries = collect(ctx, &mut *ctx.transport()?, scope)?;
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                e.handle.map_or("-".into(), |h| format!("0x{h:08x}")),
                e.alg.clone(),
                e.name.as_deref().map_or("-".into(), hex),
                e.cert
                    .as_ref()
                    .map_or("-".into(), |c| format!("0x{:08x}", c.index)),
            ]
        })
        .collect();
    ctx.out
        .table(&["handle", "alg", "name", "certificate"], &rows);
    if rows.is_empty() {
        ctx.out.info(&format!(
            "no {} found (no persistent key in 0x{:08x}-0x{:08x}, no certificate in NV)",
            scope.name,
            scope.handles.start(),
            scope.handles.end()
        ));
    }
    Ok(())
}

pub fn show(ctx: &Ctx, scope: &Scope, handle: Option<&str>) -> Result<()> {
    let want = handle.map(parse_handle).transpose()?;
    let entries = collect(ctx, &mut *ctx.transport()?, scope)?;
    let entry = match want {
        Some(h) => entries
            .iter()
            .find(|e| e.handle == Some(h))
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "no {} at handle 0x{h:08x} (see: r2tpm {} list)",
                    scope.name,
                    cmd_name(scope)
                ))
            })?,
        None => entries.first().ok_or_else(|| {
            Error::NotFound(format!(
                "no {} found (see: r2tpm {} list)",
                scope.name,
                cmd_name(scope)
            ))
        })?,
    };
    if want.is_none() && entries.len() > 1 {
        ctx.out.info(&format!(
            "showing the first of {} entries; pass a handle to choose",
            entries.len()
        ));
    }

    let mut items: Vec<(&str, Json)> = vec![
        (
            "handle",
            Json::s(entry.handle.map_or("-".into(), |h| format!("0x{h:08x}"))),
        ),
        ("alg", Json::s(entry.alg.clone())),
        (
            "name",
            Json::s(entry.name.as_deref().map_or("-".into(), hex)),
        ),
    ];
    if let Some(c) = &entry.cert {
        items.extend(cert::fields(c.index, &c.info));
    }
    let key_pem = (!entry.spki.is_empty()).then(|| pem("PUBLIC KEY", &entry.spki));
    let cert_pem = entry.cert.as_ref().map(|c| pem("CERTIFICATE", &c.info.der));

    match ctx.out.format {
        Format::Json => {
            items.push(("public_key_pem", key_pem.map_or(Json::s(""), Json::s)));
            if let Some(p) = cert_pem {
                items.push(("certificate_pem", Json::s(p)));
            }
            ctx.out.kv(&items);
        }
        Format::Plain => {
            print!(
                "{}{}",
                key_pem.unwrap_or_default(),
                cert_pem.unwrap_or_default()
            );
        }
        Format::Human => {
            ctx.out.kv(&items);
            println!();
            print!(
                "{}{}",
                key_pem.unwrap_or_default(),
                cert_pem.unwrap_or_default()
            );
        }
    }
    Ok(())
}

fn cmd_name(scope: &Scope) -> &'static str {
    if scope.name == "EK" { "ek" } else { "idevid" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Output;
    use crate::tpm::fake::FakeTpm;

    #[test]
    fn matches_persistent_ek_with_nv_certificate() {
        let (mut tpm, _) = FakeTpm::with_ek();
        let ctx = Ctx {
            out: Output::new(false, false, true, false),
            device: None,
            no_input: true,
        };
        let scope = Scope {
            name: "EK",
            handles: 0x8101_0000..=0x8101_FFFF,
            nv: cert::EK_NV,
        };
        let entries = collect(&ctx, &mut tpm, &scope).unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.handle, Some(0x8101_0001));
        assert_eq!(e.alg, "ecc-p256");
        let c = e.cert.as_ref().expect("certificate matched by public key");
        assert_eq!(c.index, 0x01C0_000A);
        assert_eq!(c.info.subject, "CN=Test EK, O=Acme");
    }

    #[test]
    fn certificate_without_persistent_key_still_listed() {
        let (mut tpm, _) = FakeTpm::with_ek();
        tpm.keys.clear();
        let ctx = Ctx {
            out: Output::new(false, false, true, false),
            device: None,
            no_input: true,
        };
        let scope = Scope {
            name: "EK",
            handles: 0x8101_0000..=0x8101_FFFF,
            nv: cert::EK_NV,
        };
        let entries = collect(&ctx, &mut tpm, &scope).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].handle, None);
        assert!(entries[0].cert.is_some());
    }
}

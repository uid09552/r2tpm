//! Stateful fake TPM for tests: answers the read-only commands used by Milestone 1.

use super::Transport;
use super::command::*;
use super::marshal::{Reader, Writer};
use super::types::*;
use crate::error::Result;

pub struct FakeTpm {
    /// (index, attributes, data)
    pub nv: Vec<(u32, u32, Vec<u8>)>,
    /// (handle, TPMT_PUBLIC bytes)
    pub keys: Vec<(u32, Vec<u8>)>,
}

fn ok(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(tag).u32(10 + body.len() as u32).u32(0).raw(body);
    w.into_vec()
}

fn err(rc: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(TPM_ST_NO_SESSIONS).u32(10).u32(rc);
    w.into_vec()
}

impl FakeTpm {
    /// A TPM with one persistent ECC P-256 EK (0x81010001) and its certificate at 0x01C0000A.
    pub fn with_ek() -> (FakeTpm, Vec<u8>) {
        let cert = crate::x509::tests::cert_der();
        let info = crate::x509::parse_cert(&cert).unwrap();
        let pt = &info.spki[info.spki.len() - 64..];
        let mut w = Writer::new();
        w.u16(0x23).u16(0x0B).u32(0x000300B2).tpm2b(&[0xAA; 32]);
        w.u16(0x10)
            .u16(0x10)
            .u16(3)
            .u16(0x10)
            .tpm2b(&pt[..32])
            .tpm2b(&pt[32..]);
        let public = w.into_vec();
        let attrs = NV_OWNERREAD | NV_PPREAD | NV_WRITTEN;
        let tpm = FakeTpm {
            nv: vec![(0x01C0_000A, attrs, cert.clone())],
            keys: vec![(0x8101_0001, public)],
        };
        (tpm, cert)
    }

    fn nv_public(&self, index: u32) -> Option<&(u32, u32, Vec<u8>)> {
        self.nv.iter().find(|n| n.0 == index)
    }
}

impl Transport for FakeTpm {
    fn transact(&mut self, c: &[u8]) -> Result<Vec<u8>> {
        let cc = u32::from_be_bytes(c[6..10].try_into().unwrap());
        let u32_at = |o: usize| u32::from_be_bytes(c[o..o + 4].try_into().unwrap());
        Ok(match cc {
            CC_GET_CAPABILITY => {
                let (cap, prop) = (u32_at(10), u32_at(14));
                let mut w = Writer::new();
                w.u8(0).u32(cap);
                match cap {
                    CAP_HANDLES => {
                        let all: Vec<u32> = self
                            .nv
                            .iter()
                            .map(|n| n.0)
                            .chain(self.keys.iter().map(|k| k.0))
                            .collect();
                        let hs: Vec<u32> = all
                            .into_iter()
                            .filter(|h| h >> 24 == prop >> 24 && *h >= prop)
                            .collect();
                        w.u32(hs.len() as u32);
                        hs.iter().for_each(|h| {
                            w.u32(*h);
                        });
                    }
                    CAP_PROPERTIES => {
                        w.u32(1).u32(PT_NV_BUFFER_MAX).u32(512);
                    }
                    _ => {
                        w.u32(0);
                    }
                }
                ok(TPM_ST_NO_SESSIONS, &w.into_vec())
            }
            CC_NV_READ_PUBLIC => match self.nv_public(u32_at(10)) {
                Some((idx, attrs, data)) => {
                    let mut p = Writer::new();
                    p.u32(*idx)
                        .u16(0x0B)
                        .u32(*attrs)
                        .tpm2b(&[])
                        .u16(data.len() as u16);
                    let mut w = Writer::new();
                    w.tpm2b(&p.into_vec()).tpm2b(&[0; 34]);
                    ok(TPM_ST_NO_SESSIONS, &w.into_vec())
                }
                None => err(0x18B),
            },
            CC_READ_PUBLIC => match self.keys.iter().find(|k| k.0 == u32_at(10)) {
                Some((_, public)) => {
                    let mut w = Writer::new();
                    w.tpm2b(public).tpm2b(&[0x00, 0x0B, 1, 2, 3]).tpm2b(&[]);
                    ok(TPM_ST_NO_SESSIONS, &w.into_vec())
                }
                None => err(0x18B),
            },
            CC_NV_READ => {
                let index = u32_at(14);
                let auth_size = u32_at(18) as usize;
                let mut r = Reader::new(&c[22 + auth_size..]);
                let (n, off) = (r.u16().unwrap() as usize, r.u16().unwrap() as usize);
                match self.nv_public(index) {
                    Some((_, _, data)) => {
                        let mut p = Writer::new();
                        p.tpm2b(&data[off..(off + n).min(data.len())]);
                        let p = p.into_vec();
                        let mut w = Writer::new();
                        w.u32(p.len() as u32).raw(&p).raw(&[0; 5]);
                        ok(TPM_ST_SESSIONS, &w.into_vec())
                    }
                    None => err(0x18B),
                }
            }
            _ => err(0x143),
        })
    }
}

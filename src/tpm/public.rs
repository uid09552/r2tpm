//! TPMT_PUBLIC parsing (subset) and conversion to SubjectPublicKeyInfo.

use super::marshal::Reader;
use crate::error::Result;
use crate::x509;

pub enum Key {
    Rsa {
        bits: u16,
        exponent: u32,
        modulus: Vec<u8>,
    },
    Ecc {
        curve: u16,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    Sym {
        bits: u16,
    },
    Other,
}

#[allow(dead_code)] // name_alg is parsed for completeness
pub struct Public {
    pub alg_type: u16,
    pub name_alg: u16,
    pub attributes: u32,
    pub key: Key,
}

const NULL: u16 = 0x10;

fn skip_sym(r: &mut Reader) -> Result<()> {
    if r.u16()? != NULL {
        r.u16()?; // keyBits
        r.u16()?; // mode
    }
    Ok(())
}

fn skip_scheme(r: &mut Reader, ecdaa: bool) -> Result<()> {
    let s = r.u16()?;
    if s != NULL {
        r.u16()?; // hashAlg
        if ecdaa && s == 0x1A {
            r.u16()?;
        }
    }
    Ok(())
}

impl Public {
    pub fn parse(buf: &[u8]) -> Result<Public> {
        let mut r = Reader::new(buf);
        let alg_type = r.u16()?;
        let name_alg = r.u16()?;
        let attributes = r.u32()?;
        r.tpm2b()?; // authPolicy
        let key = match alg_type {
            0x0001 => {
                skip_sym(&mut r)?;
                skip_scheme(&mut r, false)?;
                let bits = r.u16()?;
                let e = r.u32()?;
                let modulus = r.tpm2b()?.to_vec();
                Key::Rsa {
                    bits,
                    exponent: if e == 0 { 65537 } else { e },
                    modulus,
                }
            }
            0x0023 => {
                skip_sym(&mut r)?;
                skip_scheme(&mut r, true)?;
                let curve = r.u16()?;
                skip_scheme(&mut r, false)?; // KDF scheme has the same shape
                let x = r.tpm2b()?.to_vec();
                let y = r.tpm2b()?.to_vec();
                Key::Ecc { curve, x, y }
            }
            0x0025 => {
                let alg = r.u16()?;
                let bits = if alg != NULL { r.u16()? } else { 0 };
                Key::Sym { bits }
            }
            _ => Key::Other,
        };
        Ok(Public {
            alg_type,
            name_alg,
            attributes,
            key,
        })
    }

    pub fn label(&self) -> String {
        match &self.key {
            Key::Rsa { bits, .. } => format!("rsa{bits}"),
            Key::Ecc { curve, .. } => match curve {
                3 => "ecc-p256".into(),
                4 => "ecc-p384".into(),
                5 => "ecc-p521".into(),
                c => format!("ecc-curve{c}"),
            },
            Key::Sym { bits } => format!("aes{bits}"),
            Key::Other => match self.alg_type {
                0x0008 => "keyedhash".into(),
                t => format!("type-0x{t:04x}"),
            },
        }
    }

    /// DER SubjectPublicKeyInfo, or None for non-asymmetric keys.
    pub fn spki(&self) -> Option<Vec<u8>> {
        match &self.key {
            Key::Rsa {
                exponent, modulus, ..
            } => Some(x509::spki_rsa(modulus, *exponent)),
            Key::Ecc { curve, x, y } => x509::spki_ec(*curve, x, y),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm::marshal::Writer;

    #[test]
    fn parses_rsa_ek_template_shape() {
        let mut w = Writer::new();
        w.u16(1).u16(0x0B).u32(0x000300B2).tpm2b(&[0xAA; 32]); // type, nameAlg, attrs, policy
        w.u16(6).u16(128).u16(0x43); // AES-128-CFB
        w.u16(NULL); // scheme
        w.u16(2048).u32(0).tpm2b(&[0x80; 256]);
        let p = Public::parse(&w.into_vec()).unwrap();
        assert_eq!(p.label(), "rsa2048");
        assert!(p.spki().unwrap().len() > 256);
    }

    #[test]
    fn parses_ecc() {
        let mut w = Writer::new();
        w.u16(0x23).u16(0x0B).u32(0).tpm2b(&[]);
        w.u16(NULL)
            .u16(NULL)
            .u16(3)
            .u16(NULL)
            .tpm2b(&[1; 32])
            .tpm2b(&[2; 32]);
        let p = Public::parse(&w.into_vec()).unwrap();
        assert_eq!(p.label(), "ecc-p256");
        assert_eq!(p.spki().unwrap().len(), 91);
    }
}

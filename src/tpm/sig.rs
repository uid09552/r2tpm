//! TPMT_SIGNATURE (RSA and ECDSA subset) and conversion to/from DER-style formats.

use super::marshal::{Reader, Writer};
use crate::error::{Error, Result};
use crate::x509;

pub const ALG_RSASSA: u16 = 0x14;
pub const ALG_ECDSA: u16 = 0x18;

pub struct Signature {
    pub sig_alg: u16,
    pub hash: u16,
    /// RSA: [signature]; ECDSA: [r, s]
    pub parts: Vec<Vec<u8>>,
}

impl Signature {
    pub fn from_tpm(buf: &[u8]) -> Result<Signature> {
        let mut r = Reader::new(buf);
        let sig_alg = r.u16()?;
        let hash = r.u16()?;
        let parts = match sig_alg {
            ALG_RSASSA | 0x16 => vec![r.tpm2b()?.to_vec()],
            ALG_ECDSA => vec![r.tpm2b()?.to_vec(), r.tpm2b()?.to_vec()],
            a => {
                return Err(Error::Protocol(format!(
                    "unsupported signature algorithm 0x{a:04x}"
                )));
            }
        };
        Ok(Signature {
            sig_alg,
            hash,
            parts,
        })
    }

    pub fn to_tpm(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.sig_alg).u16(self.hash);
        for p in &self.parts {
            w.tpm2b(p);
        }
        w.into_vec()
    }

    /// RSA: the raw PKCS#1 signature. ECDSA: DER `SEQUENCE { r INTEGER, s INTEGER }`.
    pub fn to_der(&self) -> Vec<u8> {
        match self.sig_alg {
            ALG_ECDSA => x509::tlv(
                0x30,
                &[x509::uint(&self.parts[0]), x509::uint(&self.parts[1])].concat(),
            ),
            _ => self.parts[0].clone(),
        }
    }

    pub fn from_der(sig_alg: u16, hash: u16, data: &[u8]) -> Result<Signature> {
        let parts = if sig_alg == ALG_ECDSA {
            let (seq, _) = x509::parse(data)?;
            let (r, rest) = x509::parse(seq.content)?;
            let (s, _) = x509::parse(rest)?;
            if seq.tag != 0x30 || r.tag != 2 || s.tag != 2 {
                return Err(Error::Protocol("not a DER ECDSA signature".into()));
            }
            let strip = |b: &[u8]| {
                b.iter()
                    .copied()
                    .skip_while(|x| *x == 0)
                    .collect::<Vec<u8>>()
            };
            vec![strip(r.content), strip(s.content)]
        } else {
            vec![data.to_vec()]
        };
        Ok(Signature {
            sig_alg,
            hash,
            parts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_roundtrips_through_tpm_and_der() {
        let s = Signature {
            sig_alg: ALG_ECDSA,
            hash: 0x0B,
            parts: vec![vec![0x80; 32], vec![0x01; 32]],
        };
        let tpm = s.to_tpm();
        let back = Signature::from_tpm(&tpm).unwrap();
        assert_eq!(back.parts, s.parts);
        let der = s.to_der();
        assert_eq!(der[0], 0x30);
        let again = Signature::from_der(ALG_ECDSA, 0x0B, &der).unwrap();
        assert_eq!(again.parts, s.parts);
    }

    #[test]
    fn rsa_der_is_raw_signature() {
        let s = Signature {
            sig_alg: ALG_RSASSA,
            hash: 0x0B,
            parts: vec![vec![9; 256]],
        };
        assert_eq!(s.to_der(), vec![9; 256]);
        assert_eq!(Signature::from_tpm(&s.to_tpm()).unwrap().parts, s.parts);
    }
}

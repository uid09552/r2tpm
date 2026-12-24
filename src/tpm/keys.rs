//! Key lifecycle, hashing, signing and encryption commands (Milestone 2).
//! Password sessions only (auth value sent as the session HMAC field).

use super::Transport;
use super::command::*;
use super::marshal::{Reader, Writer};
use super::sig::Signature;
use super::types::*;
use crate::error::{Error, Result};

pub const CC_EVICT_CONTROL: u32 = 0x0000_0120;
pub const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub const CC_SEQUENCE_COMPLETE: u32 = 0x0000_013E;
pub const CC_CREATE: u32 = 0x0000_0153;
pub const CC_LOAD: u32 = 0x0000_0157;
pub const CC_SEQUENCE_UPDATE: u32 = 0x0000_015C;
pub const CC_RSA_DECRYPT: u32 = 0x0000_0159;
pub const CC_LOAD_EXTERNAL: u32 = 0x0000_0167;
pub const CC_HMAC: u32 = 0x0000_0155;
pub const CC_SIGN: u32 = 0x0000_015D;
pub const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const CC_RSA_ENCRYPT: u32 = 0x0000_0174;
pub const CC_VERIFY_SIGNATURE: u32 = 0x0000_0177;
pub const CC_HASH: u32 = 0x0000_017D;
pub const CC_HASH_SEQUENCE_START: u32 = 0x0000_0186;
pub const CC_ENCRYPT_DECRYPT2: u32 = 0x0000_0193;

pub const RH_NULL: u32 = 0x4000_0007;
pub const RH_ENDORSEMENT: u32 = 0x4000_000B;
pub const CC_QUOTE: u32 = 0x0000_0158;
const ALG_NULL: u16 = 0x0010;
const ALG_AES: u16 = 0x0006;
const ALG_CFB: u16 = 0x0043;
const ALG_OAEP: u16 = 0x0017;
const ST_HASHCHECK: u16 = 0x8024;
/// Largest buffer every TPM must accept (TPM_PT_MAX_DIGEST_BUFFER minimum).
pub const MAX_BUFFER: usize = 1024;

// TPMA_OBJECT bits
const FIXED_TPM: u32 = 1 << 1;
const FIXED_PARENT: u32 = 1 << 4;
const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const USER_WITH_AUTH: u32 = 1 << 6;
const NO_DA: u32 = 1 << 10;
pub const RESTRICTED: u32 = 1 << 16;
pub const DECRYPT: u32 = 1 << 17;
pub const SIGN: u32 = 1 << 18;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyAlg {
    Rsa2048,
    EccP256,
    Aes128,
    Aes256,
}

impl KeyAlg {
    pub fn parse(s: &str) -> Result<KeyAlg> {
        match s {
            "rsa2048" => Ok(KeyAlg::Rsa2048),
            "ecc-p256" => Ok(KeyAlg::EccP256),
            "aes128" => Ok(KeyAlg::Aes128),
            "aes256" => Ok(KeyAlg::Aes256),
            _ => Err(Error::Usage(format!(
                "unknown key algorithm '{s}'; use rsa2048, ecc-p256, aes128 or aes256"
            ))),
        }
    }
}

/// TPMT_PUBLIC for the storage parent (ECC P-256 SRK template, TCG TPM v2.0 Provisioning Guidance).
pub fn parent_template() -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(0x0023).u16(0x000B);
    w.u32(
        FIXED_TPM
            | FIXED_PARENT
            | SENSITIVE_DATA_ORIGIN
            | USER_WITH_AUTH
            | NO_DA
            | RESTRICTED
            | DECRYPT,
    );
    w.tpm2b(&[]); // authPolicy
    w.u16(ALG_AES).u16(128).u16(ALG_CFB); // symmetric
    w.u16(ALG_NULL); // scheme
    w.u16(3).u16(ALG_NULL); // curve P-256, kdf
    w.tpm2b(&[]).tpm2b(&[]); // unique x, y
    w.into_vec()
}

/// TPMT_PUBLIC for a general-purpose child key.
pub fn child_template(alg: KeyAlg) -> Vec<u8> {
    let base = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH;
    let mut w = Writer::new();
    match alg {
        KeyAlg::Rsa2048 => {
            w.u16(0x0001)
                .u16(0x000B)
                .u32(base | DECRYPT | SIGN)
                .tpm2b(&[]);
            w.u16(ALG_NULL).u16(ALG_NULL).u16(2048).u32(0).tpm2b(&[]);
        }
        KeyAlg::EccP256 => {
            w.u16(0x0023).u16(0x000B).u32(base | SIGN).tpm2b(&[]);
            w.u16(ALG_NULL)
                .u16(ALG_NULL)
                .u16(3)
                .u16(ALG_NULL)
                .tpm2b(&[])
                .tpm2b(&[]);
        }
        KeyAlg::Aes128 | KeyAlg::Aes256 => {
            let bits = if alg == KeyAlg::Aes128 { 128 } else { 256 };
            // For symmetric keys: decrypt = may decrypt, sign = may encrypt.
            w.u16(0x0025)
                .u16(0x000B)
                .u32(base | DECRYPT | SIGN)
                .tpm2b(&[]);
            w.u16(ALG_AES).u16(bits).u16(ALG_NULL).tpm2b(&[]);
        }
    }
    w.into_vec()
}

pub const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_HMAC: u16 = 0x0005;

/// TPMT_PUBLIC for an HMAC-SHA-256 keyed-hash key whose secret is generated inside the TPM.
///
/// `no_da`: exempt the key from dictionary-attack lockout. Use it only for a key without a
/// password: there is nothing to guess, and a lockout (e.g. caused by repeated power loss)
/// must not stop the license check.
pub fn hmac_template(no_da: bool) -> Vec<u8> {
    let mut w = Writer::new();
    let da = if no_da { NO_DA } else { 0 };
    w.u16(ALG_KEYEDHASH)
        .u16(0x000B)
        .u32(FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | SIGN | da)
        .tpm2b(&[]);
    w.u16(ALG_HMAC).u16(0x000B); // scheme HMAC, SHA-256
    w.tpm2b(&[]); // unique
    w.into_vec()
}

/// TPM2_HMAC with a loaded keyed-hash key (data up to MAX_BUFFER bytes).
pub fn hmac(t: &mut dyn Transport, key: u32, key_auth: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > MAX_BUFFER {
        return Err(Error::Usage(format!(
            "HMAC input is larger than {MAX_BUFFER} bytes"
        )));
    }
    let mut p = Writer::new();
    p.tpm2b(data).u16(0x000B);
    let r = execute_pw(t, CC_HMAC, &[key], &[key_auth], &p.into_vec(), 0, "HMAC")?;
    digest_from(&r.params)
}

/// PolicySecret(TPM_RH_ENDORSEMENT) digest used by the TCG default EK templates (SHA-256).
const EK_POLICY_SHA256: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];

/// TCG EK Credential Profile default template (RSA-2048 or ECC P-256, SHA-256 name).
pub fn ek_template(ecc: bool) -> Vec<u8> {
    let attrs = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | (1 << 7) /* adminWithPolicy */ | RESTRICTED | DECRYPT;
    let mut w = Writer::new();
    w.u16(if ecc { 0x0023 } else { 0x0001 })
        .u16(0x000B)
        .u32(attrs)
        .tpm2b(&EK_POLICY_SHA256);
    w.u16(ALG_AES).u16(128).u16(ALG_CFB).u16(ALG_NULL); // symmetric, scheme
    if ecc {
        w.u16(3).u16(ALG_NULL).tpm2b(&[0; 32]).tpm2b(&[0; 32]);
    } else {
        w.u16(2048).u32(0).tpm2b(&[0; 256]);
    }
    w.into_vec()
}

fn sensitive_create(user_auth: &[u8]) -> Vec<u8> {
    let mut inner = Writer::new();
    inner.tpm2b(user_auth).tpm2b(&[]);
    let mut w = Writer::new();
    w.tpm2b(&inner.into_vec());
    w.into_vec()
}

pub struct Primary {
    pub handle: u32,
    /// TPMT_PUBLIC as returned by the TPM (with the unique field filled in).
    pub public: Vec<u8>,
    pub name: Vec<u8>,
}

/// CreatePrimary in `hierarchy`; returns the transient object.
pub fn create_primary(
    t: &mut dyn Transport,
    hierarchy: u32,
    hierarchy_auth: &[u8],
    template: &[u8],
) -> Result<Primary> {
    let mut p = Writer::new();
    p.raw(&sensitive_create(&[]))
        .tpm2b(template)
        .tpm2b(&[])
        .u32(0);
    let r = execute_pw(
        t,
        CC_CREATE_PRIMARY,
        &[hierarchy],
        &[hierarchy_auth],
        &p.into_vec(),
        1,
        "CreatePrimary",
    )?;
    let mut rd = Reader::new(&r.params);
    let public = rd.tpm2b()?.to_vec();
    rd.tpm2b()?; // creationData
    rd.tpm2b()?; // creationHash
    rd.u16()?; // creationTicket: tag, hierarchy, digest
    rd.u32()?;
    rd.tpm2b()?;
    let name = rd.tpm2b()?.to_vec();
    Ok(Primary {
        handle: r.handles[0],
        public,
        name,
    })
}

/// Create a child under `parent`; returns (private, public) blob contents (TPM2B inner bytes).
pub fn create(
    t: &mut dyn Transport,
    parent: u32,
    parent_auth: &[u8],
    key_auth: &[u8],
    template: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut p = Writer::new();
    p.raw(&sensitive_create(key_auth))
        .tpm2b(template)
        .tpm2b(&[])
        .u32(0);
    let r = execute_pw(
        t,
        CC_CREATE,
        &[parent],
        &[parent_auth],
        &p.into_vec(),
        0,
        "Create",
    )?;
    let mut rd = Reader::new(&r.params);
    let private = rd.tpm2b()?.to_vec();
    let public = rd.tpm2b()?.to_vec();
    Ok((private, public))
}

pub fn load(
    t: &mut dyn Transport,
    parent: u32,
    parent_auth: &[u8],
    private: &[u8],
    public: &[u8],
) -> Result<u32> {
    let mut p = Writer::new();
    p.tpm2b(private).tpm2b(public);
    Ok(execute_pw(
        t,
        CC_LOAD,
        &[parent],
        &[parent_auth],
        &p.into_vec(),
        1,
        "Load",
    )?
    .handles[0])
}

/// TPM2_LoadExternal: load only a public key (verify-only, in the NULL hierarchy).
pub fn load_external(t: &mut dyn Transport, key: &super::public::Key) -> Result<u32> {
    use super::public::Key;
    let mut p = Writer::new();
    p.u16(match key {
        Key::Rsa { .. } => 0x0001,
        _ => 0x0023,
    })
    .u16(0x000B)
    .u32(SIGN)
    .tpm2b(&[])
    .u16(ALG_NULL);
    match key {
        Key::Rsa {
            bits,
            exponent,
            modulus,
        } => {
            p.u16(ALG_NULL)
                .u16(*bits)
                .u32(if *exponent == 65537 { 0 } else { *exponent })
                .tpm2b(modulus);
        }
        Key::Ecc { curve, x, y } => {
            p.u16(ALG_NULL).u16(*curve).u16(ALG_NULL).tpm2b(x).tpm2b(y);
        }
        _ => {
            return Err(Error::Usage(
                "only RSA and ECC public keys can be loaded".into(),
            ));
        }
    }
    let mut body = Writer::new();
    body.tpm2b(&[]).tpm2b(&p.into_vec()).u32(RH_NULL);
    Ok(execute_h(t, CC_LOAD_EXTERNAL, &body.into_vec(), 1, "LoadExternal")?.handles[0])
}

/// EvictControl: persist a transient object at `persistent`, or remove a persistent one
/// (when `object == persistent`).
pub fn evict_control(
    t: &mut dyn Transport,
    owner_auth: &[u8],
    object: u32,
    persistent: u32,
) -> Result<()> {
    let mut p = Writer::new();
    p.u32(persistent);
    execute_pw(
        t,
        CC_EVICT_CONTROL,
        &[RH_OWNER, object],
        &[owner_auth],
        &p.into_vec(),
        0,
        "EvictControl",
    )?;
    Ok(())
}

/// TPM2_Quote: returns (TPMS_ATTEST bytes, signature).
#[allow(clippy::too_many_arguments)]
pub fn quote(
    t: &mut dyn Transport,
    key: u32,
    key_auth: &[u8],
    nonce: &[u8],
    scheme: u16,
    hash_alg: u16,
    bank: u16,
    pcrs: &[u8],
) -> Result<(Vec<u8>, Signature)> {
    let mut bm = [0u8; 3];
    for i in pcrs {
        bm[(*i / 8) as usize] |= 1 << (*i % 8);
    }
    let mut p = Writer::new();
    p.tpm2b(nonce).u16(scheme).u16(hash_alg);
    p.u32(1).u16(bank).u8(3).raw(&bm);
    let r = execute_pw(t, CC_QUOTE, &[key], &[key_auth], &p.into_vec(), 0, "Quote")?;
    let mut rd = Reader::new(&r.params);
    let attest = rd.tpm2b()?.to_vec();
    Ok((attest, Signature::from_tpm(rd.remaining())?))
}

pub fn flush(t: &mut dyn Transport, handle: u32) -> Result<()> {
    execute(t, CC_FLUSH_CONTEXT, &handle.to_be_bytes(), "FlushContext")?;
    Ok(())
}

// ---- hashing --------------------------------------------------------------

fn digest_from(params: &[u8]) -> Result<Vec<u8>> {
    Ok(Reader::new(params).tpm2b()?.to_vec())
}

/// Hash `data` on the TPM; uses a hash sequence when it does not fit one buffer.
pub fn hash(t: &mut dyn Transport, alg: u16, data: &[u8]) -> Result<Vec<u8>> {
    if data.len() <= MAX_BUFFER {
        let mut p = Writer::new();
        p.tpm2b(data).u16(alg).u32(RH_NULL);
        return digest_from(&execute(t, CC_HASH, &p.into_vec(), "Hash")?);
    }
    let mut p = Writer::new();
    p.tpm2b(&[]).u16(alg);
    let seq = execute_h(
        t,
        CC_HASH_SEQUENCE_START,
        &p.into_vec(),
        1,
        "HashSequenceStart",
    )?
    .handles[0];
    let run = |t: &mut dyn Transport| -> Result<Vec<u8>> {
        let mut chunks = data.chunks(MAX_BUFFER).peekable();
        while let Some(c) = chunks.next() {
            let mut p = Writer::new();
            if chunks.peek().is_some() {
                p.tpm2b(c);
                execute_pw(
                    t,
                    CC_SEQUENCE_UPDATE,
                    &[seq],
                    &[&[]],
                    &p.into_vec(),
                    0,
                    "SequenceUpdate",
                )?;
            } else {
                p.tpm2b(c).u32(RH_NULL);
                let r = execute_pw(
                    t,
                    CC_SEQUENCE_COMPLETE,
                    &[seq],
                    &[&[]],
                    &p.into_vec(),
                    0,
                    "SequenceComplete",
                )?;
                return digest_from(&r.params);
            }
        }
        unreachable!("data is non-empty here")
    };
    let r = run(t);
    if r.is_err() {
        let _ = flush(t, seq); // a completed sequence is consumed; flushing it again just fails
    }
    r
}

// ---- sign / verify --------------------------------------------------------

pub fn sign(
    t: &mut dyn Transport,
    key: u32,
    key_auth: &[u8],
    digest: &[u8],
    scheme: u16,
    hash_alg: u16,
) -> Result<Signature> {
    let mut p = Writer::new();
    p.tpm2b(digest).u16(scheme).u16(hash_alg);
    p.u16(ST_HASHCHECK).u32(RH_NULL).tpm2b(&[]); // null validation ticket
    let r = execute_pw(t, CC_SIGN, &[key], &[key_auth], &p.into_vec(), 0, "Sign")?;
    Signature::from_tpm(&r.params)
}

/// Ok(true) valid, Ok(false) signature does not match, Err for anything else.
pub fn verify(t: &mut dyn Transport, key: u32, digest: &[u8], sig: &Signature) -> Result<bool> {
    let mut p = Writer::new();
    p.u32(key).tpm2b(digest).raw(&sig.to_tpm());
    match execute(t, CC_VERIFY_SIGNATURE, &p.into_vec(), "VerifySignature") {
        Ok(_) => Ok(true),
        Err(Error::Tpm { rc, .. }) if rc & 0x80 != 0 && rc & 0x3F == 0x1B => Ok(false),
        Err(e) => Err(e),
    }
}

// ---- encrypt / decrypt ----------------------------------------------------

pub fn rsa_encrypt(t: &mut dyn Transport, key: u32, msg: &[u8], hash_alg: u16) -> Result<Vec<u8>> {
    let mut p = Writer::new();
    p.u32(key).tpm2b(msg).u16(ALG_OAEP).u16(hash_alg).tpm2b(&[]);
    digest_from(&execute(t, CC_RSA_ENCRYPT, &p.into_vec(), "RSA_Encrypt")?)
}

pub fn rsa_decrypt(
    t: &mut dyn Transport,
    key: u32,
    key_auth: &[u8],
    ct: &[u8],
    hash_alg: u16,
) -> Result<Vec<u8>> {
    let mut p = Writer::new();
    p.tpm2b(ct).u16(ALG_OAEP).u16(hash_alg).tpm2b(&[]);
    let r = execute_pw(
        t,
        CC_RSA_DECRYPT,
        &[key],
        &[key_auth],
        &p.into_vec(),
        0,
        "RSA_Decrypt",
    )?;
    digest_from(&r.params)
}

/// AES-CFB over `data` in buffer-sized chunks, chaining the IV. Returns the output.
pub fn aes_cfb(
    t: &mut dyn Transport,
    key: u32,
    key_auth: &[u8],
    data: &[u8],
    decrypt: bool,
    iv: &[u8],
) -> Result<Vec<u8>> {
    let (mut out, mut iv) = (Vec::with_capacity(data.len()), iv.to_vec());
    for chunk in data.chunks(MAX_BUFFER) {
        let mut p = Writer::new();
        p.tpm2b(chunk).u8(decrypt as u8).u16(ALG_CFB).tpm2b(&iv);
        let r = execute_pw(
            t,
            CC_ENCRYPT_DECRYPT2,
            &[key],
            &[key_auth],
            &p.into_vec(),
            0,
            "EncryptDecrypt2",
        )?;
        let mut rd = Reader::new(&r.params);
        out.extend_from_slice(rd.tpm2b()?);
        iv = rd.tpm2b()?.to_vec();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm::public::Public;

    #[test]
    fn templates_parse_back() {
        assert_eq!(
            Public::parse(&parent_template()).unwrap().label(),
            "ecc-p256"
        );
        assert_eq!(
            Public::parse(&child_template(KeyAlg::Rsa2048))
                .unwrap()
                .label(),
            "rsa2048"
        );
        assert_eq!(
            Public::parse(&child_template(KeyAlg::EccP256))
                .unwrap()
                .label(),
            "ecc-p256"
        );
        assert_eq!(
            Public::parse(&child_template(KeyAlg::Aes256))
                .unwrap()
                .label(),
            "aes256"
        );
    }

    #[test]
    fn ek_templates_match_tcg_profile() {
        let rsa = Public::parse(&ek_template(false)).unwrap();
        assert_eq!(rsa.label(), "rsa2048");
        assert_eq!(rsa.attributes, 0x0003_00B2);
        assert_eq!(
            Public::parse(&ek_template(true)).unwrap().label(),
            "ecc-p256"
        );
        // authPolicy follows type(2) nameAlg(2) attrs(4) size(2)
        assert_eq!(&ek_template(false)[10..14], &[0x83, 0x71, 0x97, 0x67]);
    }

    #[test]
    fn child_attributes() {
        let p = Public::parse(&child_template(KeyAlg::Rsa2048)).unwrap();
        assert!(
            p.attributes & SIGN != 0
                && p.attributes & DECRYPT != 0
                && p.attributes & RESTRICTED == 0
        );
    }

    #[test]
    fn key_alg_names() {
        assert_eq!(KeyAlg::parse("aes128").unwrap(), KeyAlg::Aes128);
        assert!(KeyAlg::parse("des").is_err());
    }
}

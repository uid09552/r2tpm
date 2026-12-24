//! Typed TPM commands. Each command: build params -> transact -> parse.

use super::Transport;
use super::marshal::{Reader, Writer};
use super::public::Public;
use super::types::*;
use crate::error::{Error, Result};

pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;
pub const CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
pub const CC_READ_PUBLIC: u32 = 0x0000_0173;
pub const CC_NV_READ: u32 = 0x0000_014E;
pub const CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const CC_READ_CLOCK: u32 = 0x0000_0181;
pub const CC_DA_LOCK_RESET: u32 = 0x0000_0139;
pub const CC_DA_PARAMETERS: u32 = 0x0000_013A;
pub const CC_GET_RANDOM: u32 = 0x0000_017B;
pub const CC_PCR_READ: u32 = 0x0000_017E;
pub const CC_PCR_EXTEND: u32 = 0x0000_0182;
pub const CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
pub const CC_NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
pub const CC_NV_INCREMENT: u32 = 0x0000_0134;
pub const CC_NV_WRITE: u32 = 0x0000_0137;

pub struct Reply {
    pub handles: Vec<u32>,
    pub params: Vec<u8>,
}

fn parse_response(resp: &[u8], n_handles: usize, context: &'static str) -> Result<Reply> {
    let mut r = Reader::new(resp);
    let tag = r.u16()?;
    let size = r.u32()? as usize;
    let rc = r.u32()?;
    if size != resp.len() {
        return Err(Error::Protocol(
            "response size does not match header".into(),
        ));
    }
    if rc != 0 {
        return Err(Error::Tpm { rc, context });
    }
    let handles = (0..n_handles)
        .map(|_| r.u32())
        .collect::<Result<Vec<_>>>()?;
    let params = if tag == TPM_ST_SESSIONS {
        let n = r.u32()? as usize; // parameterSize; the auth area after it is ignored
        r.remaining()
            .get(..n)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| Error::Protocol("truncated response parameters".into()))?
    } else {
        r.remaining().to_vec()
    };
    Ok(Reply { handles, params })
}

/// Transmit, re-sending when the TPM says it is busy (TPM_RC_RETRY / TPM_RC_TESTING).
fn send(
    t: &mut dyn Transport,
    cmd: &[u8],
    n_handles: usize,
    context: &'static str,
) -> Result<Reply> {
    let mut attempt = 0u32;
    loop {
        match parse_response(&t.transact(cmd)?, n_handles, context) {
            Err(Error::Tpm {
                rc: 0x922 | 0x90A, ..
            }) if attempt < 8 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10 << attempt.min(5)));
            }
            r => return r,
        }
    }
}

/// Send a no-session command. `params` = handles followed by parameters.
pub fn execute(
    t: &mut dyn Transport,
    cc: u32,
    params: &[u8],
    context: &'static str,
) -> Result<Vec<u8>> {
    Ok(execute_h(t, cc, params, 0, context)?.params)
}

/// Like `execute`, for commands whose response starts with `n_handles` handles.
pub fn execute_h(
    t: &mut dyn Transport,
    cc: u32,
    params: &[u8],
    n_handles: usize,
    context: &'static str,
) -> Result<Reply> {
    let mut w = Writer::new();
    w.u16(TPM_ST_NO_SESSIONS)
        .u32(10 + params.len() as u32)
        .u32(cc)
        .raw(params);
    send(t, &w.into_vec(), n_handles, context)
}

/// Send a command whose first `auths.len()` handles are authorised by password
/// sessions carrying those auth values. `handles` is the full handle area;
/// `params` the parameters after the authorization area.
pub fn execute_pw(
    t: &mut dyn Transport,
    cc: u32,
    handles: &[u32],
    auths: &[&[u8]],
    params: &[u8],
    n_resp_handles: usize,
    context: &'static str,
) -> Result<Reply> {
    let mut auth = Writer::new();
    for a in auths {
        auth.u32(RS_PW).tpm2b(&[]).u8(1).tpm2b(a); // session, nonce, continueSession, hmac=password
    }
    let auth = auth.into_vec();
    let total = 10 + 4 * handles.len() + 4 + auth.len() + params.len();
    let mut w = Writer::new();
    w.u16(TPM_ST_SESSIONS).u32(total as u32).u32(cc);
    for h in handles {
        w.u32(*h);
    }
    w.u32(auth.len() as u32).raw(&auth).raw(params);
    send(t, &w.into_vec(), n_resp_handles, context)
}

// ---- GetRandom ------------------------------------------------------------

/// TPM2_GetRandom: the TPM may return fewer bytes than asked, so loop.
pub fn get_random(t: &mut dyn Transport, len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let want = (len - out.len()).min(u16::MAX as usize) as u16;
        let mut p = Writer::new();
        p.u16(want);
        let body = execute(t, CC_GET_RANDOM, &p.into_vec(), "GetRandom")?;
        let got = Reader::new(&body).tpm2b()?.to_vec();
        if got.is_empty() {
            return Err(Error::Protocol("TPM returned no random bytes".into()));
        }
        out.extend_from_slice(&got);
    }
    out.truncate(len);
    Ok(out)
}

// ---- ReadClock ------------------------------------------------------------

/// TPMS_TIME_INFO with its embedded TPMS_CLOCK_INFO.
#[derive(Debug, Clone, PartialEq)]
pub struct ClockInfo {
    /// Milliseconds since the TPM was last powered on (restarts at every power cycle).
    pub time: u64,
    /// Milliseconds the TPM has run in total; survives reboots, only a TPM Clear/owner action may advance it irregularly.
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: bool,
}

/// TPM2_ReadClock: no authorisation needed.
pub fn read_clock(t: &mut dyn Transport) -> Result<ClockInfo> {
    let body = execute(t, CC_READ_CLOCK, &[], "ReadClock")?;
    let mut r = Reader::new(&body);
    Ok(ClockInfo {
        time: r.u64()?,
        clock: r.u64()?,
        reset_count: r.u32()?,
        restart_count: r.u32()?,
        safe: r.u8()? != 0,
    })
}

// ---- Dictionary-attack lockout -------------------------------------------

/// TPM2_DictionaryAttackLockReset: clears the failed-attempt counter.
pub fn da_lock_reset(t: &mut dyn Transport, lockout_auth: &[u8]) -> Result<()> {
    execute_pw(
        t,
        CC_DA_LOCK_RESET,
        &[RH_LOCKOUT],
        &[lockout_auth],
        &[],
        0,
        "DictionaryAttackLockReset",
    )?;
    Ok(())
}

/// TPM2_DictionaryAttackParameters: max failures, seconds per forgiven failure, seconds of lockout.
pub fn da_parameters(
    t: &mut dyn Transport,
    lockout_auth: &[u8],
    max_tries: u32,
    interval: u32,
    recovery: u32,
) -> Result<()> {
    let mut p = Writer::new();
    p.u32(max_tries).u32(interval).u32(recovery);
    execute_pw(
        t,
        CC_DA_PARAMETERS,
        &[RH_LOCKOUT],
        &[lockout_auth],
        &p.into_vec(),
        0,
        "DictionaryAttackParameters",
    )?;
    Ok(())
}

// ---- GetCapability --------------------------------------------------------

pub struct CapData {
    pub more: bool,
    pub data: Vec<u8>,
}

pub fn get_capability(
    t: &mut dyn Transport,
    cap: u32,
    property: u32,
    count: u32,
) -> Result<CapData> {
    let mut p = Writer::new();
    p.u32(cap).u32(property).u32(count);
    let body = execute(t, CC_GET_CAPABILITY, &p.into_vec(), "GetCapability")?;
    let mut r = Reader::new(&body);
    let more = r.u8()? != 0;
    if r.u32()? != cap {
        return Err(Error::Protocol(
            "GetCapability returned a different capability".into(),
        ));
    }
    Ok(CapData {
        more,
        data: r.remaining().to_vec(),
    })
}

/// All handles of the type of `first` (e.g. HT_PERSISTENT), ascending.
pub fn get_handles(t: &mut dyn Transport, first: u32) -> Result<Vec<u32>> {
    let (mut out, mut next) = (Vec::new(), first);
    loop {
        let d = get_capability(t, CAP_HANDLES, next, 64)?;
        let mut r = Reader::new(&d.data);
        let n = r.u32()?;
        let mut last = None;
        for _ in 0..n {
            let h = r.u32()?;
            out.push(h);
            last = Some(h);
        }
        match last {
            Some(l) if d.more && l < u32::MAX => next = l + 1,
            _ => return Ok(out),
        }
    }
}

/// TPM_PT_* values starting at `first`.
pub fn get_properties(t: &mut dyn Transport, first: u32, count: u32) -> Result<Vec<(u32, u32)>> {
    let d = get_capability(t, CAP_PROPERTIES, first, count)?;
    let mut r = Reader::new(&d.data);
    let n = r.u32()?;
    (0..n).map(|_| Ok((r.u32()?, r.u32()?))).collect()
}

pub fn get_algorithms(t: &mut dyn Transport) -> Result<Vec<u16>> {
    let d = get_capability(t, CAP_ALGS, 0, 128)?;
    let mut r = Reader::new(&d.data);
    let n = r.u32()?;
    (0..n)
        .map(|_| {
            let a = r.u16()?;
            r.u32()?;
            Ok(a)
        })
        .collect()
}

fn read_selection(r: &mut Reader) -> Result<Vec<(u16, Vec<u8>)>> {
    let n = r.u32()?;
    (0..n)
        .map(|_| {
            let hash = r.u16()?;
            let size = r.u8()? as usize;
            let bytes = (0..size).map(|_| r.u8()).collect::<Result<Vec<_>>>()?;
            Ok((hash, bytes))
        })
        .collect()
}

fn bitmap_to_indexes(bm: &[u8]) -> Vec<u8> {
    (0..bm.len() * 8)
        .filter(|i| bm[i / 8] >> (i % 8) & 1 == 1)
        .map(|i| i as u8)
        .collect()
}

/// Allocated PCR banks: (hash alg, PCR indexes present).
pub fn get_pcr_banks(t: &mut dyn Transport) -> Result<Vec<(u16, Vec<u8>)>> {
    let d = get_capability(t, CAP_PCRS, 0, 1)?;
    let sel = read_selection(&mut Reader::new(&d.data))?;
    Ok(sel
        .into_iter()
        .map(|(h, bm)| (h, bitmap_to_indexes(&bm)))
        .filter(|(_, i)| !i.is_empty())
        .collect())
}

// ---- PCR_Read -------------------------------------------------------------

/// Read the given PCRs (0..=23) of one bank; returns (index, digest) sorted by index.
pub fn pcr_read(t: &mut dyn Transport, bank: u16, indexes: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    let mut remaining: Vec<u8> = indexes.to_vec();
    let mut out = Vec::new();
    while !remaining.is_empty() {
        let mut bm = [0u8; 3];
        for i in remaining.iter().take(8) {
            bm[(*i / 8) as usize] |= 1 << (*i % 8);
        }
        let mut p = Writer::new();
        p.u32(1).u16(bank).u8(3).raw(&bm);
        let body = execute(t, CC_PCR_READ, &p.into_vec(), "PCR_Read")?;
        let mut r = Reader::new(&body);
        r.u32()?; // pcrUpdateCounter
        let sel = read_selection(&mut r)?;
        let n = r.u32()?;
        let digests = (0..n)
            .map(|_| Ok(r.tpm2b()?.to_vec()))
            .collect::<Result<Vec<_>>>()?;
        let got: Vec<u8> = sel
            .first()
            .map(|(_, b)| bitmap_to_indexes(b))
            .unwrap_or_default();
        if got.is_empty() || got.len() != digests.len() {
            return Err(Error::Protocol(
                "PCR_Read returned inconsistent data".into(),
            ));
        }
        for (i, d) in got.into_iter().zip(digests) {
            remaining.retain(|x| *x != i);
            out.push((i, d));
        }
    }
    out.sort_by_key(|(i, _)| *i);
    Ok(out)
}

// ---- ReadPublic / NV ------------------------------------------------------

pub struct ReadPublic {
    pub public: Public,
    /// TPM2B_NAME: nameAlg || H(TPMT_PUBLIC). A stable key fingerprint.
    pub name: Vec<u8>,
}

pub fn read_public(t: &mut dyn Transport, handle: u32) -> Result<ReadPublic> {
    let body = execute(t, CC_READ_PUBLIC, &handle.to_be_bytes(), "ReadPublic")?;
    let mut r = Reader::new(&body);
    let public = Public::parse(r.tpm2b()?)?;
    let name = r.tpm2b()?.to_vec();
    Ok(ReadPublic { public, name })
}

pub const NV_PPREAD: u32 = 1 << 16;
pub const NV_OWNERREAD: u32 = 1 << 17;
pub const NV_AUTHREAD: u32 = 1 << 18;
pub const NV_WRITTEN: u32 = 1 << 29;
pub const NV_PPWRITE: u32 = 1 << 0;
pub const NV_OWNERWRITE: u32 = 1 << 1;
pub const NV_AUTHWRITE: u32 = 1 << 2;

#[allow(dead_code)] // name_alg is parsed for completeness
pub struct NvPublic {
    pub index: u32,
    pub name_alg: u16,
    pub attributes: u32,
    pub size: u16,
}

impl NvPublic {
    pub fn written(&self) -> bool {
        self.attributes & NV_WRITTEN != 0
    }
    /// 0 ordinary, 1 counter, 2 bits, 4 extend, 8 pin-fail, 9 pin-pass
    pub fn nv_type(&self) -> u32 {
        self.attributes >> 4 & 0xF
    }
}

pub fn nv_read_public(t: &mut dyn Transport, index: u32) -> Result<NvPublic> {
    let body = execute(t, CC_NV_READ_PUBLIC, &index.to_be_bytes(), "NV_ReadPublic")?;
    let mut r = Reader::new(&body);
    let mut p = Reader::new(r.tpm2b()?);
    let index = p.u32()?;
    let name_alg = p.u16()?;
    let attributes = p.u32()?;
    p.tpm2b()?; // authPolicy
    let size = p.u16()?;
    Ok(NvPublic {
        index,
        name_alg,
        attributes,
        size,
    })
}

/// Read a whole NV index using an empty-password session. The authorising
/// hierarchy/handle is chosen from the index's read attributes.
pub fn nv_read_all(
    t: &mut dyn Transport,
    nv: &NvPublic,
    chunk: u16,
    auth_value: &[u8],
) -> Result<Vec<u8>> {
    let auth = if nv.attributes & NV_AUTHREAD != 0 {
        nv.index
    } else if nv.attributes & NV_OWNERREAD != 0 {
        RH_OWNER
    } else if nv.attributes & NV_PPREAD != 0 {
        RH_PLATFORM
    } else {
        return Err(Error::Protocol(format!(
            "NV index 0x{:08x} needs a policy or auth value to read; not supported yet",
            nv.index
        )));
    };
    let chunk = chunk.clamp(16, 1024);
    let mut out = Vec::with_capacity(nv.size as usize);
    while out.len() < nv.size as usize {
        let n = (nv.size as usize - out.len()).min(chunk as usize) as u16;
        let mut p = Writer::new();
        p.u16(n).u16(out.len() as u16);
        let body = execute_pw(
            t,
            CC_NV_READ,
            &[auth, nv.index],
            &[auth_value],
            &p.into_vec(),
            0,
            "NV_Read",
        )?
        .params;
        let got = Reader::new(&body).tpm2b()?.to_vec();
        if got.is_empty() {
            return Err(Error::Protocol("NV_Read returned no data".into()));
        }
        out.extend_from_slice(&got);
    }
    Ok(out)
}

// ---- PCR_Extend -----------------------------------------------------------

/// Extend one PCR of one bank. `digest` must have the bank's digest length.
pub fn pcr_extend(t: &mut dyn Transport, index: u8, bank: u16, digest: &[u8]) -> Result<()> {
    let mut p = Writer::new();
    p.u32(1).u16(bank).raw(digest);
    execute_pw(
        t,
        CC_PCR_EXTEND,
        &[index as u32],
        &[&[]],
        &p.into_vec(),
        0,
        "PCR_Extend",
    )?;
    Ok(())
}

// ---- NV define / write / undefine ----------------------------------------

/// Default attributes for indexes created by `nv define`: readable and writable by
/// the owner hierarchy or by the index password.
pub const NV_DEFAULT_ATTRS: u32 = NV_OWNERWRITE | NV_AUTHWRITE | NV_OWNERREAD | NV_AUTHREAD;

pub fn nv_define(
    t: &mut dyn Transport,
    owner_auth: &[u8],
    index: u32,
    size: u16,
    attrs: u32,
    index_auth: &[u8],
) -> Result<()> {
    let mut public = Writer::new();
    public
        .u32(index)
        .u16(0x000B)
        .u32(attrs)
        .tpm2b(&[])
        .u16(size);
    let mut p = Writer::new();
    p.tpm2b(index_auth).tpm2b(&public.into_vec());
    execute_pw(
        t,
        CC_NV_DEFINE_SPACE,
        &[RH_OWNER],
        &[owner_auth],
        &p.into_vec(),
        0,
        "NV_DefineSpace",
    )?;
    Ok(())
}

/// TPMA_NV_NO_DA: the index is not subject to dictionary-attack lockout.
pub const NV_NO_DA: u32 = 1 << 25;

/// NV type field for counters (bits 4-7 of the attributes).
pub const NV_TYPE_COUNTER: u32 = 1 << 4;

/// Pick the authorising handle for a write-class command from the index's write attributes.
fn nv_write_auth_handle(nv: &NvPublic) -> Result<u32> {
    if nv.attributes & NV_AUTHWRITE != 0 {
        Ok(nv.index)
    } else if nv.attributes & NV_OWNERWRITE != 0 {
        Ok(RH_OWNER)
    } else if nv.attributes & NV_PPWRITE != 0 {
        Ok(RH_PLATFORM)
    } else {
        Err(Error::Protocol(format!(
            "NV index 0x{:08x} needs a policy to write; not supported yet",
            nv.index
        )))
    }
}

/// TPM2_NV_Increment: add one to a counter index (the first call initialises it).
pub fn nv_increment(t: &mut dyn Transport, nv: &NvPublic, auth_value: &[u8]) -> Result<()> {
    let auth = nv_write_auth_handle(nv)?;
    execute_pw(
        t,
        CC_NV_INCREMENT,
        &[auth, nv.index],
        &[auth_value],
        &[],
        0,
        "NV_Increment",
    )?;
    Ok(())
}

pub fn nv_undefine(t: &mut dyn Transport, owner_auth: &[u8], index: u32) -> Result<()> {
    execute_pw(
        t,
        CC_NV_UNDEFINE_SPACE,
        &[RH_OWNER, index],
        &[owner_auth],
        &[],
        0,
        "NV_UndefineSpace",
    )?;
    Ok(())
}

/// Write `data` at offset 0 in buffer-sized chunks. `auth_value` is the password of
/// whichever entity the index's write attributes select (the index itself, else the owner).
pub fn nv_write_all(
    t: &mut dyn Transport,
    nv: &NvPublic,
    data: &[u8],
    chunk: u16,
    auth_value: &[u8],
) -> Result<()> {
    let auth = nv_write_auth_handle(nv)?;
    let chunk = chunk.clamp(16, 1024) as usize;
    for (i, part) in data.chunks(chunk).enumerate() {
        let mut p = Writer::new();
        p.tpm2b(part).u16((i * chunk) as u16);
        execute_pw(
            t,
            CC_NV_WRITE,
            &[auth, nv.index],
            &[auth_value],
            &p.into_vec(),
            0,
            "NV_Write",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mock {
        responses: Vec<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }
    impl Mock {
        fn new(r: Vec<Vec<u8>>) -> Self {
            Mock {
                responses: r,
                sent: vec![],
            }
        }
    }
    impl Transport for Mock {
        fn transact(&mut self, c: &[u8]) -> Result<Vec<u8>> {
            self.sent.push(c.to_vec());
            Ok(self.responses.remove(0))
        }
    }

    fn resp(body: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(TPM_ST_NO_SESSIONS)
            .u32(10 + body.len() as u32)
            .u32(0)
            .raw(body);
        w.into_vec()
    }
    fn resp_sessions(params: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        let auth = [0u8; 5]; // dummy trailing auth area
        w.u16(TPM_ST_SESSIONS)
            .u32(10 + 4 + params.len() as u32 + auth.len() as u32)
            .u32(0);
        w.u32(params.len() as u32).raw(params).raw(&auth);
        w.into_vec()
    }
    fn tpm2b(d: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.tpm2b(d);
        w.into_vec()
    }

    #[test]
    fn get_random_loops_until_satisfied() {
        let mut m = Mock::new(vec![resp(&tpm2b(&[1, 2, 3])), resp(&tpm2b(&[4, 5, 6]))]);
        assert_eq!(get_random(&mut m, 5).unwrap(), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn tpm_error_is_reported() {
        let mut w = Writer::new();
        w.u16(TPM_ST_NO_SESSIONS).u32(10).u32(0x101);
        let mut m = Mock::new(vec![w.into_vec()]);
        assert!(matches!(
            get_random(&mut m, 1),
            Err(Error::Tpm { rc: 0x101, .. })
        ));
    }

    fn handles_resp(more: bool, hs: &[u32]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(more as u8).u32(CAP_HANDLES).u32(hs.len() as u32);
        for h in hs {
            w.u32(*h);
        }
        resp(&w.into_vec())
    }

    #[test]
    fn get_handles_pages_through_more_data() {
        let mut m = Mock::new(vec![
            handles_resp(true, &[0x8101_0001]),
            handles_resp(false, &[0x8101_0002]),
        ]);
        assert_eq!(
            get_handles(&mut m, HT_PERSISTENT).unwrap(),
            vec![0x8101_0001, 0x8101_0002]
        );
        // second request starts after the last handle seen
        assert_eq!(&m.sent[1][14..18], &0x8101_0002u32.to_be_bytes());
    }

    #[test]
    fn pcr_read_batches_and_sorts() {
        let page = |idx: &[u8]| {
            let mut bm = [0u8; 3];
            for i in idx {
                bm[(*i / 8) as usize] |= 1 << (*i % 8);
            }
            let mut w = Writer::new();
            w.u32(7)
                .u32(1)
                .u16(0x0B)
                .u8(3)
                .raw(&bm)
                .u32(idx.len() as u32);
            for i in idx {
                w.tpm2b(&[*i; 32]);
            }
            resp(&w.into_vec())
        };
        let want: Vec<u8> = (0..10).collect();
        let mut m = Mock::new(vec![page(&[0, 1, 2, 3, 4, 5, 6, 7]), page(&[8, 9])]);
        let got = pcr_read(&mut m, 0x0B, &want).unwrap();
        assert_eq!(got.len(), 10);
        assert_eq!(got[9], (9, vec![9; 32]));
    }

    #[test]
    fn nv_read_all_chunks_and_uses_auth_handle() {
        let nv = NvPublic {
            index: 0x01C0_0002,
            name_alg: 0x0B,
            attributes: NV_OWNERREAD | NV_WRITTEN,
            size: 20,
        };
        let mut m = Mock::new(vec![
            resp_sessions(&tpm2b(&[7; 16])),
            resp_sessions(&tpm2b(&[8; 4])),
        ]);
        let data = nv_read_all(&mut m, &nv, 16, &[]).unwrap();
        assert_eq!(data.len(), 20);
        assert_eq!(&data[16..], &[8; 4]);
        let cmd = &m.sent[0];
        assert_eq!(&cmd[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(&cmd[10..14], &RH_OWNER.to_be_bytes());
        assert_eq!(&cmd[14..18], &0x01C0_0002u32.to_be_bytes());
        assert_eq!(
            u32::from_be_bytes(cmd[2..6].try_into().unwrap()) as usize,
            cmd.len()
        );
    }

    #[test]
    fn nv_read_refuses_policy_only_index() {
        let nv = NvPublic {
            index: 1,
            name_alg: 0x0B,
            attributes: 1 << 19,
            size: 4,
        };
        assert!(nv_read_all(&mut Mock::new(vec![]), &nv, 64, &[]).is_err());
    }

    #[test]
    fn password_session_carries_auth_value() {
        let mut m = Mock::new(vec![resp_sessions(&[])]);
        execute_pw(
            &mut m,
            0x1234,
            &[RH_OWNER, 0x8000_0001],
            &[b"pw"],
            &[],
            0,
            "T",
        )
        .unwrap();
        let c = &m.sent[0];
        assert_eq!(&c[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(
            u32::from_be_bytes(c[2..6].try_into().unwrap()) as usize,
            c.len()
        );
        // one TPMS_AUTH_COMMAND: handle(4) nonce(2) attrs(1) hmac(2+len)
        assert_eq!(&c[18..22], &(4 + 2 + 1 + 2 + 2u32).to_be_bytes());
        assert_eq!(&c[22..26], &RS_PW.to_be_bytes());
        assert_eq!(&c[c.len() - 4..], &[0, 2, b'p', b'w']);
    }

    #[test]
    fn read_clock_parses() {
        let mut b = Writer::new();
        b.raw(&5000u64.to_be_bytes())
            .raw(&9000u64.to_be_bytes())
            .u32(2)
            .u32(3)
            .u8(1);
        let mut m = Mock::new(vec![resp(&b.into_vec())]);
        let c = read_clock(&mut m).unwrap();
        assert_eq!(
            (c.time, c.clock, c.reset_count, c.restart_count, c.safe),
            (5000, 9000, 2, 3, true)
        );
    }

    #[test]
    fn busy_tpm_is_retried() {
        let mut busy = Writer::new();
        busy.u16(TPM_ST_NO_SESSIONS).u32(10).u32(0x922);
        let mut m = Mock::new(vec![busy.into_vec(), resp(&tpm2b(&[1]))]);
        assert_eq!(get_random(&mut m, 1).unwrap(), vec![1]);
        assert_eq!(m.sent.len(), 2);
    }
}

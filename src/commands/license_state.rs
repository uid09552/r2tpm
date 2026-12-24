//! License state, phase 2 of docs/licensing.md: two MAC-protected state slots whose
//! freshness is anchored in a TPM NV counter. The NV counter is the commit point:
//! a slot is the current state exactly when its `nv_counter` equals the TPM counter.
//!
//! The protocol is generic over `StateTpm` and `Store`, so it is unit-tested against a
//! simulated TPM with power loss injected at every write and TPM-command boundary.

use crate::error::{Error, Result};
use crate::jsonval::{self, Val};
use crate::pem::{base64, unbase64};
use crate::tpm::command::ClockInfo;

pub const DOMAIN: &[u8] = b"rust2tpm-license-state-v1\0";
const MAX_SAFE: u64 = 1 << 53;

// ---- abstractions -------------------------------------------------------------

pub trait StateTpm {
    /// Current counter value; None if the index is missing or was never incremented.
    fn counter(&mut self) -> Result<Option<u64>>;
    fn increment(&mut self) -> Result<()>;
    /// HMAC-SHA-256 with the TPM-resident state key.
    fn mac(&mut self, msg: &[u8]) -> Result<Vec<u8>>;
    fn clock(&mut self) -> Result<ClockInfo>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }
    pub fn file(self) -> &'static str {
        match self {
            Slot::A => "license-state-a.json",
            Slot::B => "license-state-b.json",
        }
    }
}

pub trait Store {
    fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>>;
    /// Must be durable when it returns Ok (written, flushed, renamed into place).
    fn write(&mut self, slot: Slot, data: &[u8]) -> Result<()>;
    fn remove(&mut self, slot: Slot) -> Result<()>;
}

// ---- state --------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub generation: u64,
    pub license_id: String,
    /// sha256: of the canonical license including its signature.
    pub license_digest: String,
    pub nv_index: u32,
    pub nv_counter: u64,
    pub clock_ms: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub consumed_ms: u64,
    pub runtime_limit_ms: Option<u64>,
    /// How often the TPM lifecycle changed between checkpoints (time not counted then).
    pub epoch_changes: u64,
    pub last_observed_utc_ms: u64,
    pub ek_fingerprint: String,
    pub idevid_fingerprint: Option<String>,
}

fn int(n: u64) -> Result<Val> {
    if n > MAX_SAFE {
        return Err(Error::Protocol(format!(
            "value {n} is too large for license state"
        )));
    }
    Ok(Val::Int(n as i64))
}

fn obj(m: Vec<(&str, Val)>) -> Val {
    Val::Obj(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

impl State {
    fn to_val(&self) -> Result<Val> {
        let opt_s = |o: &Option<String>| o.clone().map_or(Val::Null, Val::Str);
        Ok(obj(vec![
            ("schema_version", Val::Int(1)),
            ("generation", int(self.generation)?),
            ("license_id", Val::Str(self.license_id.clone())),
            ("license_digest", Val::Str(self.license_digest.clone())),
            (
                "tpm",
                obj(vec![
                    ("nv_index", Val::Str(format!("0x{:08x}", self.nv_index))),
                    ("nv_counter", int(self.nv_counter)?),
                    ("clock_ms", int(self.clock_ms)?),
                    ("reset_count", int(self.reset_count.into())?),
                    ("restart_count", int(self.restart_count.into())?),
                ]),
            ),
            (
                "runtime",
                obj(vec![
                    ("consumed_ms", int(self.consumed_ms)?),
                    (
                        "limit_ms",
                        self.runtime_limit_ms.map_or(Ok(Val::Null), int)?,
                    ),
                    ("epoch_changes", int(self.epoch_changes)?),
                ]),
            ),
            ("last_observed_utc_ms", int(self.last_observed_utc_ms)?),
            (
                "device",
                obj(vec![
                    ("ek_fingerprint", Val::Str(self.ek_fingerprint.clone())),
                    (
                        "idevid_certificate_fingerprint",
                        opt_s(&self.idevid_fingerprint),
                    ),
                ]),
            ),
        ]))
    }

    fn from_val(v: &Val) -> std::result::Result<State, String> {
        let u = |v: Option<&Val>, n: &str| -> std::result::Result<u64, String> {
            v.and_then(Val::int)
                .filter(|i| *i >= 0)
                .map(|i| i as u64)
                .ok_or(format!("bad '{n}'"))
        };
        let s = |v: Option<&Val>, n: &str| -> std::result::Result<String, String> {
            v.and_then(Val::str)
                .map(str::to_string)
                .ok_or(format!("bad '{n}'"))
        };
        if v.get("schema_version").and_then(Val::int) != Some(1) {
            return Err("unsupported state schema_version".into());
        }
        let tpm = v.get("tpm").ok_or("missing 'tpm'")?;
        let rt = v.get("runtime").ok_or("missing 'runtime'")?;
        let dev = v.get("device").ok_or("missing 'device'")?;
        let nv_index = s(tpm.get("nv_index"), "tpm.nv_index")?;
        let nv_index = u32::from_str_radix(nv_index.trim_start_matches("0x"), 16)
            .map_err(|_| "bad 'tpm.nv_index'")?;
        Ok(State {
            generation: u(v.get("generation"), "generation")?,
            license_id: s(v.get("license_id"), "license_id")?,
            license_digest: s(v.get("license_digest"), "license_digest")?,
            nv_index,
            nv_counter: u(tpm.get("nv_counter"), "tpm.nv_counter")?,
            clock_ms: u(tpm.get("clock_ms"), "tpm.clock_ms")?,
            reset_count: u(tpm.get("reset_count"), "tpm.reset_count")? as u32,
            restart_count: u(tpm.get("restart_count"), "tpm.restart_count")? as u32,
            consumed_ms: u(rt.get("consumed_ms"), "runtime.consumed_ms")?,
            runtime_limit_ms: match rt.get("limit_ms") {
                None | Some(Val::Null) => None,
                l => Some(u(l, "runtime.limit_ms")?),
            },
            epoch_changes: u(rt.get("epoch_changes"), "runtime.epoch_changes")?,
            last_observed_utc_ms: u(v.get("last_observed_utc_ms"), "last_observed_utc_ms")?,
            ek_fingerprint: s(dev.get("ek_fingerprint"), "device.ek_fingerprint")?,
            idevid_fingerprint: dev
                .get("idevid_certificate_fingerprint")
                .and_then(Val::str)
                .map(str::to_string),
        })
    }

    pub fn remaining_ms(&self) -> Option<u64> {
        self.runtime_limit_ms
            .map(|l| l.saturating_sub(self.consumed_ms))
    }
}

fn mac_input(body: &Val) -> Vec<u8> {
    [DOMAIN, jsonval::canonical(body).as_bytes()].concat()
}

/// Serialize with MAC: canonical JSON of the state plus "mac".
pub fn encode(tpm: &mut dyn StateTpm, s: &State) -> Result<Vec<u8>> {
    let body = s.to_val()?;
    let mac = tpm.mac(&mac_input(&body))?;
    let Val::Obj(mut m) = body else {
        unreachable!()
    };
    m.push(("mac".into(), Val::Str(base64(&mac))));
    Ok((jsonval::canonical(&Val::Obj(m)) + "\n").into_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

#[derive(Debug)]
pub enum SlotState {
    Missing,
    Invalid(String),
    Valid(State),
}

pub fn decode(tpm: &mut dyn StateTpm, data: &[u8]) -> Result<SlotState> {
    let invalid = |m: &str| Ok(SlotState::Invalid(m.to_string()));
    let Ok(text) = std::str::from_utf8(data) else {
        return invalid("not UTF-8");
    };
    let Ok(Val::Obj(m)) = jsonval::parse(text) else {
        return invalid("not a JSON object");
    };
    let Some(mac) = m
        .iter()
        .find(|(k, _)| k == "mac")
        .and_then(|(_, v)| v.str())
        .and_then(unbase64)
    else {
        return invalid("missing or malformed mac");
    };
    let body = Val::Obj(m.into_iter().filter(|(k, _)| k != "mac").collect());
    // Errors talking to the TPM are real errors, not "invalid slot".
    if !ct_eq(&tpm.mac(&mac_input(&body))?, &mac) {
        return invalid("MAC does not match (modified, or written with another key)");
    }
    match State::from_val(&body) {
        Ok(s) => Ok(SlotState::Valid(s)),
        Err(e) => invalid(&e),
    }
}

// ---- recovery -------------------------------------------------------------------

/// Why the committed state could not be established. The enforcement policy maps these to
/// different responses (docs/licensing.md section 8).
#[derive(Debug)]
pub enum StateError {
    /// Neither state nor NV counter: never enrolled.
    NotEnrolled(String),
    /// State exists but the NV counter is gone: TPM cleared or index removed.
    CounterMissing(String),
    /// Counter exists but no state file: deleted.
    StateMissing(String),
    /// No slot passes MAC / schema checks.
    Tampered(String),
    /// Valid states exist but all are older than the counter.
    Rollback(String),
    /// A valid state is ahead of the counter and none matches: incomplete update.
    Inconsistent(String),
    /// TPM or I/O failure while reading.
    Other(Error),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateError::NotEnrolled(m)
            | StateError::CounterMissing(m)
            | StateError::StateMissing(m)
            | StateError::Tampered(m)
            | StateError::Rollback(m)
            | StateError::Inconsistent(m) => f.write_str(m),
            StateError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl From<Error> for StateError {
    fn from(e: Error) -> Self {
        StateError::Other(e)
    }
}

impl From<StateError> for Error {
    fn from(e: StateError) -> Self {
        match e {
            StateError::NotEnrolled(m) => Error::NotFound(m),
            StateError::Other(e) => e,
            other => Error::Protocol(other.to_string()),
        }
    }
}

#[derive(Debug)]
pub struct Current {
    pub state: State,
    pub slot: Slot,
    pub notes: Vec<String>,
}

pub fn read_slots(tpm: &mut dyn StateTpm, store: &dyn Store) -> Result<[(Slot, SlotState); 2]> {
    let mut one = |s: Slot| -> Result<(Slot, SlotState)> {
        Ok((
            s,
            match store.read(s)? {
                None => SlotState::Missing,
                Some(d) => decode(tpm, &d)?,
            },
        ))
    };
    Ok([one(Slot::A)?, one(Slot::B)?])
}

/// Select the committed state: the valid slot whose nv_counter equals the TPM counter.
/// Never falls back to an older state.
pub fn recover(
    tpm: &mut dyn StateTpm,
    store: &dyn Store,
    nv_index: u32,
) -> std::result::Result<Current, StateError> {
    let counter = tpm.counter()?;
    let slots = read_slots(tpm, store)?;
    let present = slots.iter().any(|(_, s)| !matches!(s, SlotState::Missing));
    let Some(c) = counter else {
        return Err(if present {
            StateError::CounterMissing(format!(
                "NV counter 0x{nv_index:08x} is missing or was never incremented, but license state exists: \
                 the TPM was cleared or the index removed; re-enrollment required"
            ))
        } else {
            StateError::NotEnrolled(
                "not enrolled: no license state and no NV counter (run: r2tpm license enroll)"
                    .into(),
            )
        });
    };
    let mut notes = Vec::new();
    let mut valid: Vec<(Slot, &State)> = Vec::new();
    for (slot, s) in &slots {
        match s {
            SlotState::Missing => {}
            SlotState::Invalid(r) => notes.push(format!("slot {} rejected: {r}", slot.name())),
            SlotState::Valid(st) if st.nv_index != nv_index => notes.push(format!(
                "slot {} rejected: belongs to NV index 0x{:08x}",
                slot.name(),
                st.nv_index
            )),
            SlotState::Valid(st) => valid.push((*slot, st)),
        }
    }
    if let Some((slot, st)) = valid
        .iter()
        .filter(|(_, s)| s.nv_counter == c)
        .max_by_key(|(_, s)| s.generation)
    {
        for (o, s) in valid.iter().filter(|(o, _)| o != slot) {
            if s.nv_counter > c {
                notes.push(format!(
                    "slot {}: uncommitted update (counter {}) ignored",
                    o.name(),
                    s.nv_counter
                ));
            }
        }
        return Ok(Current {
            state: (*st).clone(),
            slot: *slot,
            notes,
        });
    }
    let detail = if !notes.is_empty() {
        format!(" ({})", notes.join("; "))
    } else {
        String::new()
    };
    Err(match valid.iter().map(|(_, s)| s.nv_counter).max() {
        None if !present => StateError::StateMissing(format!(
            "license state is missing but the device is enrolled (NV counter is {c}); failing closed, re-enrollment required"
        )),
        None => StateError::Tampered(format!("no valid license state{detail}")),
        Some(n) if n < c => StateError::Rollback(format!(
            "rollback detected: newest valid state has counter {n} but the TPM counter is {c} \
             (an old state was restored, or a newer state was deleted or modified){detail}"
        )),
        Some(n) => StateError::Inconsistent(format!(
            "inconsistent: state counter {n} is ahead of the TPM counter {c} and no committed state exists{detail}"
        )),
    })
}

// ---- checkpoint -------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochPolicy {
    /// Lifecycle change: keep counting when the clock is continuous (orderly reboot or resume:
    /// the TPM saves Clock, so it continues); a regressed clock is rebased (default).
    Continue,
    /// Lifecycle change: count no time for that interval, keep consumption, continue.
    Rebase,
    /// Lifecycle change: refuse (restricted mode) until recovery.
    Strict,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub epoch: EpochPolicy,
    pub allow_unsafe_clock: bool,
}

/// How much TPM time since `prev` may be counted.
#[derive(Debug, PartialEq, Eq)]
pub enum Elapsed {
    Counted(u64),
    /// Nothing counted for this interval; the baseline moves to the current clock.
    Rebased(String),
    /// Time cannot be trusted: restricted mode.
    Refused(String),
}

/// The single time-accounting rule, shared by `checkpoint` and the enforcement decision.
///
/// Measured TPM behaviour (swtpm; confirm on target hardware): an orderly reboot or resume
/// increments resetCount/restartCount and Clock continues; a power cut restarts Clock from
/// its last NV-saved value with clockSafe=false until it passes that value again. A regressed
/// Clock only ever under-reports, so a forward delta is a safe lower bound.
pub fn elapsed(prev: &State, c: &ClockInfo, policy: Policy) -> Elapsed {
    let same_epoch = c.reset_count == prev.reset_count && c.restart_count == prev.restart_count;
    if !c.safe && !policy.allow_unsafe_clock {
        return Elapsed::Refused("clockSafe is false: TPM time cannot be trusted".into());
    }
    if !same_epoch {
        let what = format!(
            "TPM reset/restart since the last checkpoint (reset {}->{}, restart {}->{})",
            prev.reset_count, c.reset_count, prev.restart_count, c.restart_count
        );
        match policy.epoch {
            EpochPolicy::Strict => return Elapsed::Refused(format!("{what}; strict epoch policy")),
            EpochPolicy::Rebase => {
                return Elapsed::Rebased(format!("{what}; interval not counted"));
            }
            EpochPolicy::Continue => {}
        }
    }
    if c.clock < prev.clock_ms {
        if same_epoch && c.safe {
            return Elapsed::Refused(format!(
                "TPM clock went backwards ({} < {} ms) without a reset",
                c.clock, prev.clock_ms
            ));
        }
        return Elapsed::Rebased(format!(
            "TPM clock regressed after a power loss ({} < {} ms); interval not counted",
            c.clock, prev.clock_ms
        ));
    }
    Elapsed::Counted(c.clock - prev.clock_ms)
}

#[derive(Debug)]
pub struct Checkpoint {
    pub state: State,
    pub slot: Slot,
    pub elapsed_ms: u64,
    pub epoch_changed: bool,
    pub notes: Vec<String>,
}

pub fn checkpoint(
    tpm: &mut dyn StateTpm,
    store: &mut dyn Store,
    nv_index: u32,
    policy: Policy,
    now_utc_ms: u64,
) -> Result<Checkpoint> {
    let cur = recover(tpm, store, nv_index)?;
    let s = &cur.state;
    let c = tpm.clock()?;
    let mut notes = cur.notes.clone();
    let same_epoch = c.reset_count == s.reset_count && c.restart_count == s.restart_count;
    let elapsed_ms = match elapsed(s, &c, policy) {
        Elapsed::Counted(d) => d,
        Elapsed::Rebased(why) => {
            notes.push(why);
            0
        }
        Elapsed::Refused(why) => {
            return Err(Error::Restricted(format!(
                "restricted mode, checkpoint refused: {why}"
            )));
        }
    };
    if !c.safe {
        notes.push("clockSafe is false: counted only as far as the clock advanced".into());
    }
    let next = State {
        generation: s.generation + 1,
        nv_counter: s.nv_counter + 1,
        clock_ms: c.clock,
        reset_count: c.reset_count,
        restart_count: c.restart_count,
        consumed_ms: s.consumed_ms.saturating_add(elapsed_ms),
        epoch_changes: s.epoch_changes + u64::from(!same_epoch),
        // Monotonic floor of real time: TPM time elapsed is a lower bound, so setting the
        // OS clock back cannot move this value backwards.
        last_observed_utc_ms: now_utc_ms.max(s.last_observed_utc_ms.saturating_add(elapsed_ms)),
        ..s.clone()
    };
    let slot = cur.slot.other();
    // 1. durable write of the candidate into the inactive slot
    store.write(slot, &encode(tpm, &next)?)?;
    // 2. commit: exactly one increment
    tpm.increment()?;
    // 3. verify
    let after = tpm.counter()?;
    if after != Some(next.nv_counter) {
        return Err(Error::Protocol(format!(
            "NV counter is {after:?} after the increment, expected {}: inconsistent",
            next.nv_counter
        )));
    }
    Ok(Checkpoint {
        state: next,
        slot,
        elapsed_ms,
        epoch_changed: !same_epoch,
        notes,
    })
}

/// Enrollment: write the first state to slot A and drop slot B.
pub fn write_initial(tpm: &mut dyn StateTpm, store: &mut dyn Store, s: &State) -> Result<()> {
    store.write(Slot::A, &encode(tpm, s)?)?;
    store.remove(Slot::B)
}

// ---- file store -----------------------------------------------------------------

pub struct FileStore {
    pub dir: std::path::PathBuf,
}

impl FileStore {
    fn sync_dir(&self) -> Result<()> {
        #[cfg(unix)]
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

impl Store for FileStore {
    fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>> {
        match std::fs::read(self.dir.join(slot.file())) {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn write(&mut self, slot: Slot, data: &[u8]) -> Result<()> {
        use std::io::Write;
        let tmp = self.dir.join(format!(".{}.tmp", slot.file()));
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, self.dir.join(slot.file()))?;
        self.sync_dir()
    }
    fn remove(&mut self, slot: Slot) -> Result<()> {
        match std::fs::remove_file(self.dir.join(slot.file())) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

// ---- tests: simulated TPM with power-loss injection --------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, PartialEq)]
    enum IncCrash {
        Before,
        After,
    }

    struct Sim {
        counter: Option<u64>,
        key: u64,
        clock: ClockInfo,
        crash_increment: Option<IncCrash>,
    }

    impl Sim {
        fn new() -> Sim {
            Sim {
                counter: None,
                key: 0x5eed,
                clock: ClockInfo {
                    time: 0,
                    clock: 1_000,
                    reset_count: 3,
                    restart_count: 0,
                    safe: true,
                },
                crash_increment: None,
            }
        }
        fn advance(&mut self, ms: u64) {
            self.clock.clock += ms;
            self.clock.time += ms;
        }
    }

    impl StateTpm for Sim {
        fn counter(&mut self) -> Result<Option<u64>> {
            Ok(self.counter)
        }
        fn increment(&mut self) -> Result<()> {
            match self.crash_increment.take() {
                Some(IncCrash::Before) => Err(Error::Device("power loss".into())),
                Some(IncCrash::After) => {
                    self.counter = Some(self.counter.map_or(1, |c| c + 1));
                    Err(Error::Device("power loss".into()))
                }
                None => {
                    self.counter = Some(self.counter.map_or(1, |c| c + 1));
                    Ok(())
                }
            }
        }
        fn mac(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
            // keyed FNV-1a, stretched to 32 bytes: deterministic and sensitive to every byte
            let mut out = Vec::new();
            for round in 0..4u64 {
                let mut h: u64 = 0xcbf29ce484222325 ^ self.key ^ round;
                for b in msg {
                    h = (h ^ *b as u64).wrapping_mul(0x100000001b3);
                }
                out.extend(h.to_be_bytes());
            }
            Ok(out)
        }
        fn clock(&mut self) -> Result<ClockInfo> {
            Ok(self.clock.clone())
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum WriteCrash {
        Before,
        Torn,
        After,
    }

    #[derive(Default)]
    struct Mem {
        a: Option<Vec<u8>>,
        b: Option<Vec<u8>>,
        crash: Option<WriteCrash>,
    }

    impl Mem {
        fn slot(&mut self, s: Slot) -> &mut Option<Vec<u8>> {
            match s {
                Slot::A => &mut self.a,
                Slot::B => &mut self.b,
            }
        }
    }

    impl Store for Mem {
        fn read(&self, s: Slot) -> Result<Option<Vec<u8>>> {
            Ok(match s {
                Slot::A => self.a.clone(),
                Slot::B => self.b.clone(),
            })
        }
        fn write(&mut self, s: Slot, d: &[u8]) -> Result<()> {
            match self.crash.take() {
                Some(WriteCrash::Before) => Err(Error::Device("power loss".into())),
                Some(WriteCrash::Torn) => {
                    *self.slot(s) = Some(d[..d.len() / 2].to_vec());
                    Err(Error::Device("power loss".into()))
                }
                Some(WriteCrash::After) => {
                    *self.slot(s) = Some(d.to_vec());
                    Err(Error::Device("power loss".into()))
                }
                None => {
                    *self.slot(s) = Some(d.to_vec());
                    Ok(())
                }
            }
        }
        fn remove(&mut self, s: Slot) -> Result<()> {
            *self.slot(s) = None;
            Ok(())
        }
    }

    const NV: u32 = 0x0180_0001;
    const POLICY: Policy = Policy {
        epoch: EpochPolicy::Rebase,
        allow_unsafe_clock: false,
    };

    fn enrolled() -> (Sim, Mem) {
        let mut tpm = Sim::new();
        let mut store = Mem::default();
        tpm.increment().unwrap();
        let c = tpm.clock.clone();
        let s = State {
            generation: 1,
            license_id: "LIC-1".into(),
            license_digest: format!("sha256:{}", "ab".repeat(32)),
            nv_index: NV,
            nv_counter: tpm.counter.unwrap(),
            clock_ms: c.clock,
            reset_count: c.reset_count,
            restart_count: c.restart_count,
            consumed_ms: 0,
            runtime_limit_ms: Some(10_000),
            epoch_changes: 0,
            last_observed_utc_ms: 1,
            ek_fingerprint: format!("sha256:{}", "cd".repeat(32)),
            idevid_fingerprint: None,
        };
        write_initial(&mut tpm, &mut store, &s).unwrap();
        (tpm, store)
    }

    fn generation(tpm: &mut Sim, store: &Mem) -> u64 {
        recover(tpm, store, NV).unwrap().state.generation
    }

    #[test]
    fn enroll_and_checkpoints_alternate_slots_and_count_time() {
        let (mut tpm, mut store) = enrolled();
        let cur = recover(&mut tpm, &store, NV).unwrap();
        assert_eq!((cur.state.generation, cur.slot), (1, Slot::A));
        tpm.advance(1500);
        let c = checkpoint(&mut tpm, &mut store, NV, POLICY, 2).unwrap();
        assert_eq!(
            (c.slot, c.elapsed_ms, c.state.consumed_ms),
            (Slot::B, 1500, 1500)
        );
        tpm.advance(500);
        let c = checkpoint(&mut tpm, &mut store, NV, POLICY, 3).unwrap();
        assert_eq!(
            (c.slot, c.state.consumed_ms, c.state.generation),
            (Slot::A, 2000, 3)
        );
        assert_eq!(c.state.remaining_ms(), Some(8000));
        assert_eq!(c.state.nv_counter, tpm.counter.unwrap());
    }

    #[test]
    fn modified_state_is_rejected_and_never_falls_back() {
        let (mut tpm, mut store) = enrolled();
        tpm.advance(100);
        checkpoint(&mut tpm, &mut store, NV, POLICY, 2).unwrap(); // current = B, A = older
        let b = String::from_utf8(store.b.clone().unwrap()).unwrap();
        store.b = Some(
            b.replace("\"consumed_ms\":100", "\"consumed_ms\":0")
                .into_bytes(),
        );
        let e = recover(&mut tpm, &store, NV).unwrap_err().to_string();
        assert!(
            e.contains("rollback detected") && e.contains("MAC does not match"),
            "{e}"
        );
        // same with the only slot modified
        let (mut tpm, mut store) = enrolled();
        let a = String::from_utf8(store.a.clone().unwrap()).unwrap();
        store.a = Some(a.replace("LIC-1", "LIC-2").into_bytes());
        assert!(
            recover(&mut tpm, &store, NV)
                .unwrap_err()
                .to_string()
                .contains("no valid license state")
        );
    }

    #[test]
    fn old_state_replay_is_rollback() {
        let (mut tpm, mut store) = enrolled();
        let old = store.a.clone();
        tpm.advance(100);
        checkpoint(&mut tpm, &mut store, NV, POLICY, 2).unwrap();
        tpm.advance(100);
        checkpoint(&mut tpm, &mut store, NV, POLICY, 3).unwrap();
        store.a = old.clone();
        store.b = old; // full snapshot restore of an old state
        let e = recover(&mut tpm, &store, NV).unwrap_err().to_string();
        assert!(e.contains("rollback detected"), "{e}");
    }

    #[test]
    fn counter_ahead_or_missing_fails_closed() {
        let (mut tpm, mut store) = enrolled();
        tpm.increment().unwrap(); // somebody bumped the counter
        assert!(
            recover(&mut tpm, &store, NV)
                .unwrap_err()
                .to_string()
                .contains("rollback detected")
        );
        // counter gone (TPM clear) while state exists
        let (mut tpm, store2) = enrolled();
        tpm.counter = None;
        assert!(
            recover(&mut tpm, &store2, NV)
                .unwrap_err()
                .to_string()
                .contains("re-enrollment required")
        );
        // state deleted while enrolled
        store.a = None;
        store.b = None;
        let mut tpm = Sim::new();
        tpm.increment().unwrap();
        assert!(
            recover(&mut tpm, &store, NV)
                .unwrap_err()
                .to_string()
                .contains("failing closed")
        );
        // nothing at all: not enrolled (exit 5)
        let mut fresh = Sim::new();
        assert!(matches!(
            recover(&mut fresh, &Mem::default(), NV),
            Err(StateError::NotEnrolled(_))
        ));
    }

    #[test]
    fn state_for_another_nv_index_is_rejected() {
        let (mut tpm, store) = enrolled();
        assert!(recover(&mut tpm, &store, 0x0180_0002).is_err());
    }

    /// Power loss at every boundary of a checkpoint: afterwards recovery yields the old or the
    /// new committed state, never an older one, and the next checkpoint succeeds.
    #[test]
    fn power_loss_at_every_boundary() {
        let cases: [(&str, Option<WriteCrash>, Option<IncCrash>, u64); 5] = [
            ("before slot write", Some(WriteCrash::Before), None, 2),
            ("torn slot write", Some(WriteCrash::Torn), None, 2),
            (
                "after durable write, before NV increment",
                Some(WriteCrash::After),
                None,
                2,
            ),
            ("NV increment lost", None, Some(IncCrash::Before), 2),
            (
                "after NV increment, before verification",
                None,
                Some(IncCrash::After),
                3,
            ),
        ];
        for (name, wc, ic, expect_gen) in cases {
            let (mut tpm, mut store) = enrolled();
            tpm.advance(10);
            checkpoint(&mut tpm, &mut store, NV, POLICY, 2).unwrap(); // generation 2 in slot B
            tpm.advance(10);
            store.crash = wc;
            tpm.crash_increment = ic;
            assert!(
                checkpoint(&mut tpm, &mut store, NV, POLICY, 3).is_err(),
                "{name}: crash expected"
            );
            assert_eq!(generation(&mut tpm, &store), expect_gen, "{name}");
            tpm.advance(10);
            let c = checkpoint(&mut tpm, &mut store, NV, POLICY, 4)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(c.state.generation, expect_gen + 1, "{name}");
        }
    }

    #[test]
    fn epoch_and_clock_policies() {
        // lifecycle change, rebase: no time counted, consumption kept
        let (mut tpm, mut store) = enrolled();
        tpm.advance(100);
        checkpoint(&mut tpm, &mut store, NV, POLICY, 2).unwrap();
        tpm.clock.reset_count += 1;
        tpm.advance(5000);
        let c = checkpoint(&mut tpm, &mut store, NV, POLICY, 3).unwrap();
        assert_eq!(
            (c.elapsed_ms, c.state.consumed_ms, c.state.epoch_changes),
            (0, 100, 1)
        );
        assert!(c.epoch_changed);
        tpm.advance(50);
        assert_eq!(
            checkpoint(&mut tpm, &mut store, NV, POLICY, 4)
                .unwrap()
                .elapsed_ms,
            50
        );
        // strict: refused
        let strict = Policy {
            epoch: EpochPolicy::Strict,
            ..POLICY
        };
        tpm.clock.restart_count += 1;
        assert!(
            checkpoint(&mut tpm, &mut store, NV, strict, 5)
                .unwrap_err()
                .to_string()
                .contains("strict")
        );
        // unsafe clock: refused unless allowed, then nothing counted
        let (mut tpm, mut store) = enrolled();
        tpm.clock.safe = false;
        tpm.advance(100);
        assert!(checkpoint(&mut tpm, &mut store, NV, POLICY, 2).is_err());
        let lax = Policy {
            allow_unsafe_clock: true,
            ..POLICY
        };
        assert_eq!(
            checkpoint(&mut tpm, &mut store, NV, lax, 2)
                .unwrap()
                .elapsed_ms,
            100
        );
        // clock backwards in the same epoch
        let (mut tpm, mut store) = enrolled();
        tpm.clock.clock -= 1;
        assert!(
            checkpoint(&mut tpm, &mut store, NV, POLICY, 2)
                .unwrap_err()
                .to_string()
                .contains("backwards")
        );
    }

    #[test]
    fn continue_policy_counts_across_orderly_reboot_and_rebases_power_cuts() {
        let cont = Policy {
            epoch: EpochPolicy::Continue,
            allow_unsafe_clock: false,
        };
        let (mut tpm, mut store) = enrolled();
        // orderly reboot: reset_count+1, clock continuous and safe -> counted
        tpm.clock.reset_count += 1;
        tpm.advance(700);
        let c = checkpoint(&mut tpm, &mut store, NV, cont, 2).unwrap();
        assert_eq!(
            (c.elapsed_ms, c.state.consumed_ms, c.state.epoch_changes),
            (700, 700, 1)
        );
        // resume from hibernate: restart_count+1 -> counted
        tpm.clock.restart_count += 1;
        tpm.advance(300);
        assert_eq!(
            checkpoint(&mut tpm, &mut store, NV, cont, 3)
                .unwrap()
                .elapsed_ms,
            300
        );
        // power cut: clock regressed, unsafe -> refused by default (exit 9)
        tpm.clock.reset_count += 1;
        tpm.clock.restart_count = 0;
        tpm.clock.clock -= 200;
        tpm.clock.safe = false;
        let e = checkpoint(&mut tpm, &mut store, NV, cont, 4).unwrap_err();
        assert!(matches!(e, Error::Restricted(_)), "{e}");
        // allowed: interval rebased, consumption kept, baseline moves to the regressed clock
        let lax = Policy {
            allow_unsafe_clock: true,
            ..cont
        };
        let c = checkpoint(&mut tpm, &mut store, NV, lax, 4).unwrap();
        assert_eq!((c.elapsed_ms, c.state.consumed_ms), (0, 1000));
        assert!(
            c.notes.iter().any(|n| n.contains("regressed")),
            "{:?}",
            c.notes
        );
        // clock safe again and moving forward: counted from the new baseline
        tpm.clock.safe = true;
        tpm.advance(50);
        assert_eq!(
            checkpoint(&mut tpm, &mut store, NV, cont, 5)
                .unwrap()
                .elapsed_ms,
            50
        );
    }

    #[test]
    fn utc_floor_never_moves_backwards() {
        let (mut tpm, mut store) = enrolled();
        tpm.advance(10_000);
        let a = checkpoint(&mut tpm, &mut store, NV, POLICY, 1_000_000)
            .unwrap()
            .state
            .last_observed_utc_ms;
        tpm.advance(5_000);
        // OS clock set back by a lot: the floor still advances by the TPM time
        let b = checkpoint(&mut tpm, &mut store, NV, POLICY, 1)
            .unwrap()
            .state
            .last_observed_utc_ms;
        assert_eq!(b, a + 5_000);
    }

    #[test]
    fn uncommitted_candidate_is_reported_not_used() {
        let (mut tpm, mut store) = enrolled();
        store.crash = Some(WriteCrash::After);
        let _ = checkpoint(&mut tpm, &mut store, NV, POLICY, 2);
        // the failed checkpoint wrote B but never committed it
        let cur = recover(&mut tpm, &store, NV).unwrap();
        assert_eq!(cur.slot, Slot::A);
        assert!(
            cur.notes.iter().any(|n| n.contains("uncommitted")),
            "{:?}",
            cur.notes
        );
    }
}

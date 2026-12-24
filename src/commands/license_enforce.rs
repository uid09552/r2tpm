//! Phase 3 of docs/licensing.md: the allow/deny decision. Pure function over facts that the
//! command gathers (license checks, recovered state, TPM clock, OS clock), so every time and
//! state scenario is unit-tested without a TPM.

use super::license_state::{Elapsed, EpochPolicy, Policy, State, StateError, elapsed};
use crate::tpm::command::ClockInfo;

/// Ordered by severity: the worst finding decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    Allow,
    Restricted,
    Expired,
    NotEnrolled,
    Reenroll,
    Deny,
}

impl Decision {
    pub fn name(self) -> &'static str {
        match self {
            Decision::Allow => "ALLOW",
            Decision::Restricted => "RESTRICTED",
            Decision::Expired => "EXPIRED",
            Decision::NotEnrolled => "NOT_ENROLLED",
            Decision::Reenroll => "REENROLL",
            Decision::Deny => "DENY",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Calendar {
    /// Caller supplied a trusted time (seconds since the epoch).
    Trusted(i64),
    /// OS clock, raised to the TPM-derived floor (rollback-resistant).
    Os,
    /// Calendar period not checked.
    Ignore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsClockPolicy {
    Warn,
    Restrict,
}

pub struct Facts<'a> {
    /// Failed phase-1 checks (signature, binding, schema...), empty if the license is good.
    pub license_failures: Vec<String>,
    /// issued_at / valid_until in seconds, if the schema was valid.
    pub period: Option<(i64, i64)>,
    pub license_id: Option<&'a str>,
    pub license_digest: &'a str,
    pub license_ek: Option<&'a str>,
    pub state: std::result::Result<&'a State, &'a StateError>,
    pub clock: ClockInfo,
    pub now_os_ms: u64,
    pub calendar: Calendar,
    pub epoch_policy: EpochPolicy,
    pub allow_unsafe_clock: bool,
    pub os_clock_policy: OsClockPolicy,
    pub tolerance_ms: u64,
}

#[derive(Debug)]
pub struct Row {
    pub name: &'static str,
    pub status: &'static str,
    pub detail: String,
}

#[derive(Debug)]
pub struct Verdict {
    pub decision: Decision,
    pub rows: Vec<Row>,
    pub consumed_ms: Option<u64>,
    pub remaining_ms: Option<u64>,
}

fn secs(ms: u64) -> String {
    format!("{:.1} s", ms as f64 / 1000.0)
}

pub fn decide(f: &Facts) -> Verdict {
    let mut d = Decision::Allow;
    let mut rows = Vec::new();
    let mut row = |d0: &mut Decision, name, status, detail: String, to: Decision| {
        *d0 = (*d0).max(to);
        rows.push(Row {
            name,
            status,
            detail,
        });
    };

    if !f.license_failures.is_empty() {
        row(
            &mut d,
            "license",
            "FAIL",
            f.license_failures.join("; "),
            Decision::Deny,
        );
    }

    // ---- state -------------------------------------------------------------
    let state = match f.state {
        Ok(s) => Some(s),
        Err(e) => {
            let to = match e {
                StateError::NotEnrolled(_) => Decision::NotEnrolled,
                StateError::CounterMissing(_) | StateError::StateMissing(_) => Decision::Reenroll,
                StateError::Inconsistent(_) => Decision::Restricted,
                StateError::Tampered(_) | StateError::Rollback(_) | StateError::Other(_) => {
                    Decision::Deny
                }
            };
            row(&mut d, "state", "FAIL", e.to_string(), to);
            None
        }
    };
    let Some(s) = state else {
        return Verdict {
            decision: d,
            rows,
            consumed_ms: None,
            remaining_ms: None,
        };
    };
    let same_license =
        f.license_id == Some(s.license_id.as_str()) && f.license_digest == s.license_digest;
    if !same_license {
        row(
            &mut d,
            "state",
            "FAIL",
            format!(
                "state belongs to license '{}', not this license file (re-enroll for a renewed license)",
                s.license_id
            ),
            Decision::Reenroll,
        );
    } else if f.license_ek.is_some_and(|e| e != s.ek_fingerprint) {
        row(
            &mut d,
            "state",
            "FAIL",
            "state was enrolled for a different EK".into(),
            Decision::Deny,
        );
    } else {
        row(
            &mut d,
            "state",
            "pass",
            format!("generation {}, counter {}", s.generation, s.nv_counter),
            Decision::Allow,
        );
    }

    // ---- TPM clock and epoch (same rule as checkpoint) ---------------------
    let c = &f.clock;
    let policy = Policy {
        epoch: f.epoch_policy,
        allow_unsafe_clock: f.allow_unsafe_clock,
    };
    let same_epoch = c.reset_count == s.reset_count && c.restart_count == s.restart_count;
    if c.safe {
        row(
            &mut d,
            "tpm clock",
            "pass",
            "clockSafe".into(),
            Decision::Allow,
        );
    } else if f.allow_unsafe_clock {
        row(
            &mut d,
            "tpm clock",
            "warn",
            "clockSafe is false: counted only as far as the clock advanced".into(),
            Decision::Allow,
        );
    }
    let pending = match elapsed(s, c, policy) {
        Elapsed::Counted(ms) => {
            let detail = if same_epoch {
                "same TPM epoch".to_string()
            } else {
                "TPM reset/restart since the last checkpoint; clock continuous, time counted"
                    .to_string()
            };
            row(&mut d, "epoch", "pass", detail, Decision::Allow);
            ms
        }
        Elapsed::Rebased(why) => {
            row(&mut d, "epoch", "warn", why, Decision::Allow);
            0
        }
        Elapsed::Refused(why) => {
            row(
                &mut d,
                if c.safe { "epoch" } else { "tpm clock" },
                "FAIL",
                why,
                Decision::Restricted,
            );
            0
        }
    };

    // ---- runtime ----------------------------------------------------------
    let consumed = s.consumed_ms.saturating_add(pending);
    let remaining = s.runtime_limit_ms.map(|l| l.saturating_sub(consumed));
    match (s.runtime_limit_ms, remaining) {
        (None, _) => row(
            &mut d,
            "runtime",
            "pass",
            "no runtime limit".into(),
            Decision::Allow,
        ),
        (Some(l), Some(0)) => row(
            &mut d,
            "runtime",
            "FAIL",
            format!("used {} of {}", secs(consumed), secs(l)),
            Decision::Expired,
        ),
        (Some(_), Some(r)) => row(
            &mut d,
            "runtime",
            "pass",
            format!("{} remaining", secs(r)),
            Decision::Allow,
        ),
        _ => {}
    }

    // ---- OS clock vs TPM (secondary signal) --------------------------------
    let floor_ms = s.last_observed_utc_ms.saturating_add(pending);
    let wall = f.now_os_ms as i128 - s.last_observed_utc_ms as i128;
    let tol = f.tolerance_ms as i128;
    let suspicious = |why: String| -> (&'static str, String, Decision) {
        match f.os_clock_policy {
            OsClockPolicy::Warn => ("warn", why, Decision::Allow),
            OsClockPolicy::Restrict => ("FAIL", why, Decision::Restricted),
        }
    };
    let (st, detail, to) = if wall < -tol {
        suspicious(format!(
            "OS clock is {} behind the last checkpoint (set back?)",
            secs((-wall) as u64)
        ))
    } else if pending > 0 && wall + tol < pending as i128 {
        suspicious(format!(
            "OS clock advanced {} but the TPM {} (set back?)",
            secs(wall.max(0) as u64),
            secs(pending)
        ))
    } else if pending > 0 && wall > pending as i128 + tol {
        (
            "warn",
            format!(
                "OS clock advanced {} more than the TPM (adjustment, sleep or shutdown)",
                secs((wall - pending as i128) as u64)
            ),
            Decision::Allow,
        )
    } else {
        (
            "pass",
            format!("consistent within {}", secs(f.tolerance_ms)),
            Decision::Allow,
        )
    };
    row(&mut d, "os clock", st, detail, to);

    // ---- calendar period ----------------------------------------------------
    if let Some((from, until)) = f.period {
        let (now, how) = match f.calendar {
            Calendar::Trusted(t) => (Some(t), "trusted time"),
            Calendar::Os => (
                Some((f.now_os_ms.max(floor_ms) / 1000) as i64),
                "OS clock, raised to the TPM floor",
            ),
            Calendar::Ignore => (None, ""),
        };
        match now {
            None => row(
                &mut d,
                "calendar",
                "skip",
                "--no-time-check".into(),
                Decision::Allow,
            ),
            Some(n) if n < from => row(
                &mut d,
                "calendar",
                "FAIL",
                format!("not valid yet ({how})"),
                Decision::Deny,
            ),
            Some(n) if n >= until => row(
                &mut d,
                "calendar",
                "FAIL",
                format!("valid_until passed ({how})"),
                Decision::Expired,
            ),
            Some(n) => row(
                &mut d,
                "calendar",
                "pass",
                format!("{} days left ({how})", (until - n) / 86400),
                Decision::Allow,
            ),
        }
    }
    Verdict {
        decision: d,
        rows,
        consumed_ms: Some(consumed),
        remaining_ms: remaining,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:aa";
    const DAY: i64 = 86400;
    const T0_MS: u64 = 1_800_000_000_000; // last checkpoint, OS time

    fn state() -> State {
        State {
            generation: 5,
            license_id: "L".into(),
            license_digest: DIGEST.into(),
            nv_index: 1,
            nv_counter: 5,
            clock_ms: 100_000,
            reset_count: 2,
            restart_count: 0,
            consumed_ms: 50_000,
            runtime_limit_ms: Some(1_000_000),
            epoch_changes: 0,
            last_observed_utc_ms: T0_MS,
            ek_fingerprint: "sha256:ek".into(),
            idevid_fingerprint: None,
        }
    }

    /// TPM advanced `tpm_ms` since the checkpoint, OS clock advanced `wall_ms`.
    fn run<'a>(
        s: &'a State,
        clock: ClockInfo,
        wall_ms: i64,
        tweak: impl FnOnce(&mut Facts<'a>),
    ) -> Verdict {
        let st = Ok(s);
        let mut f = Facts {
            license_failures: vec![],
            period: Some((
                (T0_MS / 1000) as i64 - DAY,
                (T0_MS / 1000) as i64 + 30 * DAY,
            )),
            license_id: Some("L"),
            license_digest: DIGEST,
            license_ek: Some("sha256:ek"),
            state: st,
            clock,
            now_os_ms: (T0_MS as i64 + wall_ms) as u64,
            calendar: Calendar::Os,
            epoch_policy: EpochPolicy::Rebase,
            allow_unsafe_clock: false,
            os_clock_policy: OsClockPolicy::Warn,
            tolerance_ms: 120_000,
        };
        tweak(&mut f);
        decide(&f)
    }

    fn clock(s: &State, tpm_ms: u64) -> ClockInfo {
        ClockInfo {
            time: 0,
            clock: s.clock_ms + tpm_ms,
            reset_count: s.reset_count,
            restart_count: s.restart_count,
            safe: true,
        }
    }

    fn status(v: &Verdict, name: &str) -> &'static str {
        v.rows
            .iter()
            .find(|r| r.name == name)
            .map_or("-", |r| r.status)
    }

    #[test]
    fn normal_elapsed_time_allows_and_counts() {
        let s = state();
        let v = run(&s, clock(&s, 60_000), 60_000, |_| {});
        assert_eq!(v.decision, Decision::Allow, "{:?}", v.rows);
        assert_eq!(
            (v.consumed_ms, v.remaining_ms),
            (Some(110_000), Some(890_000))
        );
        assert_eq!(status(&v, "os clock"), "pass");
    }

    #[test]
    fn os_clock_backwards_is_flagged_and_cannot_extend_the_calendar() {
        let s = state();
        // set back 10 days, while the license expires in 30: still allowed, flagged
        let v = run(&s, clock(&s, 60_000), -10 * DAY * 1000, |_| {});
        assert_eq!(
            (v.decision, status(&v, "os clock")),
            (Decision::Allow, "warn")
        );
        // with policy restrict it is restricted mode
        let v = run(&s, clock(&s, 60_000), -10 * DAY * 1000, |f| {
            f.os_clock_policy = OsClockPolicy::Restrict
        });
        assert_eq!(v.decision, Decision::Restricted);
        // calendar uses the TPM floor: a license that expired since the last checkpoint stays expired
        let v = run(
            &s,
            clock(&s, 2 * DAY as u64 * 1000),
            -100 * DAY * 1000,
            |f| {
                f.period = Some((0, (T0_MS / 1000) as i64 + DAY));
            },
        );
        assert_eq!(v.decision, Decision::Expired, "{:?}", v.rows);
    }

    #[test]
    fn os_clock_slower_than_tpm_is_flagged() {
        let s = state();
        let v = run(&s, clock(&s, 3_600_000), 60_000, |_| {});
        assert_eq!(status(&v, "os clock"), "warn");
        assert!(v.rows.iter().any(|r| r.detail.contains("set back")));
    }

    #[test]
    fn os_clock_forward_and_ntp_jitter() {
        let s = state();
        // forward jump (or long shutdown): warning only
        let v = run(&s, clock(&s, 60_000), 5 * DAY * 1000, |_| {});
        assert_eq!(
            (v.decision, status(&v, "os clock")),
            (Decision::Allow, "warn")
        );
        // NTP correction within tolerance: clean
        let v = run(&s, clock(&s, 60_000), 60_000 - 30_000, |_| {});
        assert_eq!(status(&v, "os clock"), "pass");
    }

    #[test]
    fn tpm_clock_backwards_unsafe_and_epoch_changes() {
        let s = state();
        let mut c = clock(&s, 0);
        c.clock -= 1;
        assert_eq!(run(&s, c, 0, |_| {}).decision, Decision::Restricted);
        let mut c = clock(&s, 1000);
        c.safe = false;
        let v = run(&s, c.clone(), 1000, |_| {});
        assert_eq!(v.decision, Decision::Restricted);
        let v = run(&s, c, 1000, |f| f.allow_unsafe_clock = true);
        assert_eq!((v.decision, v.consumed_ms), (Decision::Allow, Some(51_000)));
        // TPM reset (reboot): rebase allows, counts nothing across it; strict restricts
        let mut c = clock(&s, 999_999);
        c.reset_count += 1;
        let v = run(&s, c.clone(), 3_600_000, |_| {});
        assert_eq!(
            (v.decision, v.consumed_ms, status(&v, "epoch")),
            (Decision::Allow, Some(50_000), "warn")
        );
        assert_eq!(
            run(&s, c, 0, |f| f.epoch_policy = EpochPolicy::Strict).decision,
            Decision::Restricted
        );
        // continue policy: orderly reboot with a continuous clock is counted
        let mut c = clock(&s, 10_000);
        c.reset_count += 1;
        let v = run(&s, c, 10_000, |f| f.epoch_policy = EpochPolicy::Continue);
        assert_eq!(
            (v.decision, v.consumed_ms, status(&v, "epoch")),
            (Decision::Allow, Some(60_000), "pass")
        );
        // continue policy, power cut: clock regressed and unsafe -> restricted; allowed -> rebased
        let mut c = clock(&s, 0);
        c.reset_count += 1;
        c.clock -= 500;
        c.safe = false;
        let v = run(&s, c.clone(), 0, |f| f.epoch_policy = EpochPolicy::Continue);
        assert_eq!(
            (v.decision, status(&v, "tpm clock")),
            (Decision::Restricted, "FAIL")
        );
        let v = run(&s, c, 0, |f| {
            f.epoch_policy = EpochPolicy::Continue;
            f.allow_unsafe_clock = true;
        });
        assert_eq!(
            (v.decision, v.consumed_ms, status(&v, "epoch")),
            (Decision::Allow, Some(50_000), "warn")
        );
        // TPM restart (resume)
        let mut c = clock(&s, 10);
        c.restart_count += 1;
        assert_eq!(
            run(&s, c, 10, |f| f.epoch_policy = EpochPolicy::Strict).decision,
            Decision::Restricted
        );
    }

    #[test]
    fn runtime_and_calendar_expiry() {
        let s = state();
        let v = run(&s, clock(&s, 950_000), 950_000, |_| {});
        assert_eq!((v.decision, v.remaining_ms), (Decision::Expired, Some(0)));
        let v = run(&s, clock(&s, 1000), 1000, |f| {
            f.calendar = Calendar::Trusted((T0_MS / 1000) as i64 + 31 * DAY)
        });
        assert_eq!(v.decision, Decision::Expired);
        let v = run(&s, clock(&s, 1000), 1000, |f| {
            f.calendar = Calendar::Trusted(0)
        });
        assert_eq!(v.decision, Decision::Deny); // not valid yet
        let v = run(&s, clock(&s, 1000), 1000, |f| {
            f.calendar = Calendar::Ignore;
            f.period = Some((0, 1));
        });
        assert_eq!(v.decision, Decision::Allow);
        let mut unlimited = state();
        unlimited.runtime_limit_ms = None;
        assert_eq!(
            run(&unlimited, clock(&unlimited, 5_000_000), 5_000_000, |_| {}).decision,
            Decision::Allow
        );
    }

    #[test]
    fn state_problems_map_to_policy() {
        let s = state();
        let c = clock(&s, 0);
        let cases = [
            (StateError::Rollback("r".into()), Decision::Deny),
            (StateError::Tampered("t".into()), Decision::Deny),
            (StateError::CounterMissing("c".into()), Decision::Reenroll),
            (StateError::StateMissing("m".into()), Decision::Reenroll),
            (StateError::Inconsistent("i".into()), Decision::Restricted),
            (StateError::NotEnrolled("n".into()), Decision::NotEnrolled),
        ];
        for (e, want) in cases {
            let v = run(&s, c.clone(), 0, |f| f.state = Err(&e));
            assert_eq!(v.decision, want, "{e}");
        }
        // renewed license file (different digest): re-enroll
        assert_eq!(
            run(&s, c.clone(), 0, |f| f.license_digest = "sha256:bb").decision,
            Decision::Reenroll
        );
        // license failures always deny, and deny dominates
        let v = run(&s, c, 0, |f| {
            f.license_failures = vec!["signature".into()];
            f.calendar = Calendar::Trusted(i64::MAX / 2);
        });
        assert_eq!(v.decision, Decision::Deny);
    }
}

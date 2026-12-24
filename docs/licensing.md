# Requirement: TPM-based offline license enforcement

Status: **phases 1–3 implemented**:

- license validation (`validate`, `fingerprint`, `template`, `canonicalize`);
- license state with NV-counter freshness (`enroll`, `status`, `checkpoint`);
- enforcement with one decision and exit code (`check`): runtime and calendar limits, TPM epoch handling, OS-clock comparison.

Phase 4 (recovery modes beyond re-enrollment) is planned. Each requirement has an ID; the status column tracks implementation.

**Step-by-step guide with commands** (OpenSSL issuer key, signing, verifying, enrolling, enforcing): [license-guide.md](license-guide.md).

## The algorithm in short

**1. The license (who may run, and what).** The issuer writes a JSON license naming this device by its TPM's EK fingerprint (and optionally its IDevID certificate), and listing the entitlements, including free-form `data`. The issuer signs the canonical form (RFC 8785) of everything except the signature with its private key (ES256). The device trusts only the issuer's public key. `validate` therefore detects:

- **an edited license:** the signature no longer matches;
- **a forged license:** nobody else has the issuer key;
- **a license copied to another device:** its EK fingerprint is not this TPM's.

**2. Enrollment (once per device).** After the license validates, r2tpm creates two things in the TPM:

- **a state key:** an HMAC key whose secret never leaves the TPM;
- **an NV counter:** a number that can only go up, never down or back.

r2tpm then writes state #1 (license id, consumed runtime 0, TPM clock reading, counter value) to `license-state-a.json` and signs it with the state key.

**3. Checkpoint (periodically, e.g. every 10 minutes and at shutdown).**

1. Find the current state: the slot whose recorded counter equals the TPM counter.
2. Add the TPM-clock time since the last checkpoint to the consumed runtime.
3. Write the next state, with counter + 1, to the other slot.
4. Increment the TPM counter. This single TPM step is the commit.

```text
 slot a: state #n, counter = C        TPM counter = C      <- current
 write slot b: state #n+1, counter = C+1                   (not yet valid)
 TPM counter := C+1                                        <- commit: slot b is current
```

**4. Check (every start and periodically).** `r2tpm license check` answers "may I run?" with one decision:

1. Validate the license (step 1) and recover the current state (step 3, item 1).
2. Ask the TPM how much time has passed since the last checkpoint (one shared rule, below).
3. `consumed + pending ≥ limit` gives **EXPIRED** (exit 8).
4. Calendar: `now = max(OS clock, floor)`, where `floor = last observed UTC + TPM time counted since`. If `now ≥ valid_until`, the result is **EXPIRED**. Setting the OS clock back cannot get below the floor.
5. The OS clock moved much less than the TPM clock means it was set back: a warning, or **RESTRICTED** with `--os-clock-policy restrict`.
6. Otherwise **ALLOW** (exit 0), and the entitlements are released. `--checkpoint` commits the state too.

The time rule, shared by `check` and `checkpoint` so they cannot disagree:

| TPM reading compared with the last checkpoint | `continue` (default) | `rebase` | `strict` |
|---|---|---|---|
| Same epoch, clock forward | counted | counted | counted |
| Reset/restart, clock forward (orderly reboot, resume) | counted | not counted | RESTRICTED |
| Clock went back after a reset (power cut) | not counted (rebased) | not counted | RESTRICTED |
| Clock went back with no reset | RESTRICTED | RESTRICTED | RESTRICTED |
| `clockSafe` false | RESTRICTED unless `--allow-unsafe-clock` (then only forward progress counts) | same | same |

Why `continue` is safe: the TPM saves its clock to NV at an orderly shutdown and periodically. After a reboot it continues from there, and after a power cut it restarts from the last saved value, which is lower. The clock can therefore only under-report, never over-report. A forward delta is a safe lower bound for real powered time. Measured with swtpm (confirm on your target TPM):

| Event | resetCount | restartCount | Clock | clockSafe |
|---|---|---|---|---|
| Orderly reboot (`Shutdown(CLEAR)`, `Startup(CLEAR)`) | +1 | 0 | continues | true |
| Resume (`Shutdown(STATE)`, `Startup(STATE)`) | — | +1 | continues | true |
| Power cut (no shutdown) | +1 | 0 | back to the last NV save | false until the clock passes it again |

**5. Why this is safe.**

| Attack or event | What happens |
|---|---|
| Editing a state file | The HMAC fails. Nobody can recompute it without the TPM key. |
| Restoring an old copy (backup, snapshot) | Its counter is lower than the TPM counter, so it is rejected as rollback. The counter cannot be lowered. |
| Deleting the state | The counter still exists, so the device knows it was enrolled and fails closed. |
| Power loss at any point | Before the commit, the old slot is still current. After it, the new slot is. No state is ever lost or doubled. |
| Changing the OS clock | Runtime is measured with the TPM clock, which software cannot set. Calendar expiry uses the floor, which only moves forward. Setting the clock back is detected by comparing it with the TPM. |
| Rebooting | Consumed runtime is stored, so it is not reset, and the TPM clock continues across an orderly reboot. |
| Cutting the power | The clock is unsafe until it passes its last saved value: RESTRICTED. After that, the lost interval is not counted. Checkpoints keep it short. |
| Clearing or replacing the TPM | The counter, the key or the EK is gone, so re-enrollment is required. |

**What it cannot do.**

- **Powered-off time.** The TPM clock stops while the device is off, so the floor does not advance then. A device kept switched off, with its OS clock set back, can run past `valid_until` by up to the time it spent off. Exact calendar expiry needs trusted time (`--time`).
- **Administrator actions.** An administrator with TPM access can delete the counter or stop the program. That shows up as a failure, never as a valid license.

### Sequence diagram: time protection

The whole lifecycle, from issuing the license to expiry, including the reboot, power-cut, clock and rollback cases.

```mermaid
sequenceDiagram
    autonumber
    actor Issuer
    participant Check as r2tpm license check
    participant OS as OS clock
    participant Files as state files a and b
    participant TPM

    rect rgba(120,120,120,0.12)
    Note over Issuer,TPM: Issue and enroll (once)
    Check->>TPM: read EK public key
    Check-->>Issuer: EK fingerprint (sha256 of SPKI DER)
    Issuer->>Issuer: write license, sign RFC 8785 bytes with issuer.key (ES256)
    Issuer-->>Check: license.json
    Check->>TPM: LoadExternal(issuer.pub) and VerifySignature
    Check->>TPM: create HMAC state key, define NV counter, increment to 1
    Check->>TPM: ReadClock
    TPM-->>Check: clock, resetCount, restartCount, safe
    Check->>OS: read UTC
    Check->>TPM: HMAC(state 1)
    Check->>Files: write slot a: counter 1, clock, consumed 0, last_utc
    end

    rect rgba(80,160,80,0.12)
    Note over Check,TPM: Normal check with checkpoint
    Check->>TPM: NV read counter = C
    Check->>Files: read both slots, current = slot with counter C
    Check->>TPM: HMAC(slot) equals stored mac?
    Check->>TPM: ReadClock (same epoch, safe)
    Note right of Check: pending = clock - clock_prev<br/>expired if consumed + pending reaches the limit
    Check->>OS: read UTC
    Note right of Check: floor = last_utc + pending<br/>now = max(OS UTC, floor)<br/>expired if now reaches valid_until
    Check->>Files: write next state (counter C+1) to the other slot, fsync, rename
    Check->>TPM: NV increment to C+1 (the commit)
    Check-->>Check: ALLOW, exit 0, entitlements released
    end

    rect rgba(200,150,40,0.12)
    Note over Check,OS: OS clock set back (Windows time, NTP tampering)
    OS->>OS: admin sets the date back
    Check->>TPM: ReadClock: clock advanced by pending
    Check->>OS: read UTC: moved back, or much less than pending
    Note right of Check: OS delta smaller than TPM delta minus tolerance<br/>calendar still uses the floor, which never goes back
    Check-->>Check: warn (default) or RESTRICTED exit 9 (--os-clock-policy restrict)
    end

    rect rgba(80,120,200,0.12)
    Note over Check,TPM: Orderly reboot
    TPM->>TPM: Shutdown saves Clock to NV, Startup: resetCount + 1
    Check->>TPM: ReadClock: resetCount changed, clock continued, safe
    Note right of Check: continue: count clock - clock_prev<br/>rebase: count nothing, strict: RESTRICTED
    Check-->>Check: ALLOW, consumption not reset
    end

    rect rgba(200,80,80,0.12)
    Note over Check,TPM: Power cut (no orderly shutdown)
    TPM->>TPM: Clock restarts from the last NV save, safe = false
    Check->>TPM: ReadClock: safe false
    Check-->>Check: RESTRICTED exit 9 (diagnostics only)
    TPM->>TPM: clock passes the saved value, safe = true
    Check->>TPM: ReadClock: clock below clock_prev, reset changed
    Note right of Check: rebased: the lost interval is not counted<br/>consumed and the UTC floor are kept
    Check-->>Check: ALLOW
    end

    rect rgba(160,80,200,0.12)
    Note over Check,TPM: Rollback attempts
    Files->>Files: restore a backup or VM snapshot (older slots)
    Check->>TPM: NV read counter = C+n
    Note right of Check: no slot has counter C+n (they have older values)
    Check-->>Check: DENY exit 4 (rollback)
    Files->>Files: edit consumed_ms in a slot
    Check->>TPM: HMAC(slot) differs from stored mac
    Check-->>Check: DENY exit 4 (tampered)
    end

    rect rgba(120,120,120,0.12)
    Note over Issuer,TPM: Expiry and renewal
    Check->>TPM: ReadClock
    Note right of Check: consumed + pending reaches the limit,<br/>or max(OS UTC, floor) reaches valid_until
    Check-->>Check: EXPIRED exit 8
    Issuer-->>Check: new license (new license_id)
    Check-->>Check: DENY exit 4: state belongs to another license, reenroll
    Check->>TPM: enroll --reenroll: undefine and redefine the counter, write a new state 1
    end
```

## Configuration (flags)

Every value has a default for the common case of one license per device; all can be changed.

| Flag | Default | Used by | Meaning |
|---|---|---|---|
| `--issuer-key KEY_ID=FILE` (repeatable) | — (required) | validate, enroll, check | Trusted issuer public key or certificate (ECC P-256). The license's `key_id` selects one. |
| `--product NAME` | not checked | validate, enroll, check | Require this product. |
| `--time RFC3339` | OS clock | validate, enroll, check | Evaluate the validity window at a trusted time. |
| `--no-time-check` | off | validate, enroll, check | Ignore `issued_at` / `valid_until`. |
| `--require-idevid` | off | validate, enroll, check | Fail if the license does not bind an IDevID certificate. |
| `--no-device-check` | off | validate, status, checkpoint | Skip the EK / IDevID comparison with this TPM. |
| `--state-dir DIR` | `/var/lib/r2tpm`, Windows `%ProgramData%\r2tpm` | enroll, status, checkpoint, check | Where `license-state-a.json` and `-b.json` live (directory mode 0700, files 0600). |
| `--nv-index INDEX` | `0x01800001` | enroll, status, checkpoint, check | NV counter index (owner range `0x01000000`–`0x01bfffff`). |
| `--state-key HANDLE` | `0x81000180` | enroll, status, checkpoint, check | Persistent handle of the HMAC state key (owner range `0x81000000`–`0x817fffff`). Reused if it already holds an HMAC key. |
| `--state-key-auth-file FILE` | empty password | enroll, status, checkpoint, check | Password of the state key. |
| `--new-state-key-auth-file FILE` | empty password | enroll | Password for a newly created state key. |
| `--owner-auth-file FILE` | empty password | enroll | Owner hierarchy password (creates the key and counter). |
| `--epoch-policy continue\|rebase\|strict` | `continue` | check, checkpoint | After a TPM reset or restart: `continue` counts time while the clock is continuous, `rebase` counts nothing for that interval, `strict` gives RESTRICTED. See the time rule above. |
| `--allow-unsafe-clock` | off | enroll, check, checkpoint | Proceed when `clockSafe` is false. Only forward clock progress is counted. |
| `--clock-tolerance SECONDS` | `120` | check | Allowed difference between OS-clock and TPM-clock progress (NTP steps, scheduling). |
| `--os-clock-policy warn\|restrict` | `warn` | check | What to do when the OS clock looks set back. |
| `--checkpoint` | off | check | Also commit the state when the decision is ALLOW or EXPIRED. |
| `--reenroll` + `--force` | off | enroll | Remove the counter and the state and start over (an authenticated admin action). |

## 1. Goal

Enforce a license on a Windows or Linux industrial edge device, offline, using its TPM 2.0.

The mechanism must protect against:

- modification or forgery of the license file;
- copying a license to another device, or replacing the device identity with another TPM;
- rolling back local license state (backup, disk snapshot, replay of an older valid state);
- manipulating the OS clock, or restarting to reset consumed runtime;
- manipulating or replacing the local state file;
- TPM reset, TPM replacement, or loss of TPM-protected state;
- repeated crashes during state updates.

It must keep five properties apart. No single TPM feature provides all of them:

| # | Property | Question | Mechanism |
|---|---|---|---|
| P1 | License authenticity | Was the license issued by the licensing authority? | Issuer digital signature |
| P2 | Device identity | Is this the device the license was issued for? | EK fingerprint, IDevID certificate + challenge |
| P3 | State integrity | Was the local state modified? | HMAC with a TPM-protected key |
| P4 | State freshness | Is the local state the latest committed one? | TPM NV counter |
| P5 | Time integrity | Was elapsed time manipulated? | TPM clock, OS-clock comparison |

**Core rule:** never rely on a single timestamp or a single MAC.

## 2. Trust anchors and device identity

| Element | Purpose | Trust source |
|---|---|---|
| EK public key fingerprint | Identifies the TPM | Provisioning / manufacturer |
| EK certificate | Manufacturer provenance of the EK, where available | Manufacturer CA |
| IDevID certificate | Manufacturer-provisioned device identity | Manufacturer IDevID CA |
| IDevID public key | Device identity key | IDevID certificate |
| License issuer public key | Verifies license signatures | Embedded or securely provisioned |
| TPM NV counter | Protects local state against rollback | TPM |
| TPM clock | Elapsed time during powered operation | TPM |

| ID | Requirement | Status |
|---|---|---|
| LIC-ID-01 | Fingerprints are SHA-256 over canonical DER. **EK fingerprint** = SHA-256 of the EK public key as SubjectPublicKeyInfo DER. **IDevID fingerprint** = SHA-256 of the IDevID certificate DER. Written as `sha256:` + 64 lowercase hex digits. Certificate and public-key fingerprints are never mixed. | done |
| LIC-ID-02 | At runtime, read the EK from the TPM, compute its fingerprint and compare it with the license. EKs are found as persistent keys (0x8101xxxx), EK certificates in NV, or by deriving them from the TCG templates (RSA-2048, ECC P-256). | done |
| LIC-ID-03 | Read the IDevID certificate and compare its fingerprint with the license, when the license binds one (`idevid_certificate_fingerprint` not null). | done |
| LIC-ID-04 | Validate the IDevID certificate chain against the manufacturer trust anchor, its validity period and its constraints. | planned (validate prints `warn`) |
| LIC-ID-05 | Verify the manufacturer-established EK-to-IDevID binding (provisioning record or authenticated attestation). Never assume it from two independent fingerprints. If the platform cannot provide it, document that. | planned |
| LIC-ID-06 | Optional stronger check: a TPM-backed IDevID challenge-response with an unpredictable challenge, verified against the IDevID public key. | planned |

A certificate stored on disk alone is not proof that the matching private key is in the TPM.

## 3. License file

The license is a JSON document signed by the licensing authority with its private key. The device holds the trusted public key. A shared secret embedded in the application must never be used as the signing key.

### 3.1 Schema (version 1)

```json
{
  "schema_version": 1,
  "license_id": "LIC-2026-000123",
  "product": "industrial-edge-runtime",
  "issued_at": "2026-12-01T00:00:00Z",
  "valid_until": "2027-12-01T00:00:00Z",
  "device_binding": {
    "ek_fingerprint": "sha256:<64 hex>",
    "idevid_certificate_fingerprint": "sha256:<64 hex> or null"
  },
  "entitlements": {
    "runtime_limit_seconds": 31536000,
    "features": ["feature-a", "feature-b"],
    "data": { "any": "JSON chosen by the issuer, covered by the signature" }
  },
  "signature": {
    "algorithm": "ES256",
    "key_id": "license-issuer-2026",
    "value": "<base64 ECDSA P-256 signature, raw r||s (64 bytes) or DER>"
  }
}
```

| Field | Rule |
|---|---|
| `schema_version` | Integer, must be 1. Other versions are rejected. |
| `license_id`, `product` | Non-empty strings. |
| `issued_at`, `valid_until` | RFC 3339 UTC with `Z` and whole seconds. `issued_at` < `valid_until`. |
| `device_binding.ek_fingerprint` | Required, LIC-ID-01 format. |
| `device_binding.idevid_certificate_fingerprint` | LIC-ID-01 format, or `null` / absent if the license does not bind an IDevID. The field is signed, so an attacker cannot remove it. |
| `entitlements.runtime_limit_seconds` | Optional non-negative integer. |
| `entitlements.features` | Optional array of strings. |
| `entitlements.data` | Optional, any JSON value. Arbitrary issuer-defined entitlement data, covered by the signature, released to the application only after successful validation. |
| `signature` | `algorithm`, `key_id`, `value` (strings). |

Unknown fields are allowed and are covered by the signature.

### 3.2 Signature

| ID | Requirement | Status |
|---|---|---|
| LIC-SIG-01 | The signature covers the whole license except the `signature` member. | done |
| LIC-SIG-02 | The signed bytes are deterministic: RFC 8785 (JCS) canonical JSON. To make the canonical form unambiguous, numbers must be integers with magnitude ≤ 2^53, duplicate keys are rejected, and nesting is limited to 32 levels. | done |
| LIC-SIG-03 | Supported algorithm: `ES256` (ECDSA P-256 with SHA-256; alias `ECDSA-P256-SHA256`). The device verifies with the TPM (TPM2_LoadExternal of the public key, TPM2_VerifySignature). | done |
| LIC-SIG-04 | `Ed25519`. | planned (rejected with a clear message) |
| LIC-SIG-05 | The trusted key is selected by `key_id`. Unknown algorithms, unknown key ids, malformed signatures and unsupported schema versions are rejected. Several issuer keys can be trusted at once (key rotation). | done |
| LIC-SIG-06 | Never sign arbitrary JSON text and then re-serialize it differently for verification. `r2tpm license canonicalize` prints exactly the bytes to sign. | done |

Issuer workflow (the private key never touches the device):

```sh
r2tpm license canonicalize lic.json -o lic.payload
openssl dgst -sha256 -sign issuer.key lic.payload | base64 -w0   # -> signature.value
```

### 3.3 Validation

| ID | Requirement | Status |
|---|---|---|
| LIC-VAL-01 | Check the product (`--product`). | done |
| LIC-VAL-02 | Check `license_id` and `schema_version`. | done |
| LIC-VAL-03 | Compare the license EK fingerprint with the actual TPM EK, and the IDevID fingerprint with the device IDevID. A license copied to another TPM or device fails. | done |
| LIC-VAL-04 | Check the entitlements' types. | done |
| LIC-VAL-05 | Check the validity period according to the trusted-time policy. Today this uses the OS clock, or a trusted time passed with `--time`. The output says which was used. | done (trusted time source: planned) |
| LIC-VAL-06 | Entitlements (including `data`) are released to the caller only when every check passed. | done |

## 4. TPM responsibilities

| TPM feature | Responsibility | Does not provide |
|---|---|---|
| EK | TPM identity | Trusted wall-clock time |
| IDevID key | Device identity challenge-response | License authenticity |
| TPM clock | Powered elapsed-time measurement | Powered-off elapsed time |
| resetCount / restartCount | TPM lifecycle information | A permanent, unique boot counter |
| clockSafe | Whether TPM clock information is safe | Proof against every physical attack |
| NV counter | Monotonic state generation | Time measurement |
| TPM-protected key | State authentication | Replay protection by itself |

| ID | Requirement | Status |
|---|---|---|
| LIC-TPM-01 | Read time with TPM2_ReadClock: `clock`, `resetCount`, `restartCount`, `safe` (`r2tpm clock`). The TPM clock is the authoritative elapsed-time source within one clock epoch. The OS wall clock is never the authoritative runtime counter. | building block done |
| LIC-TPM-02 | State freshness uses an NV counter index (`TPMA_NV_COUNTER`; `r2tpm nv counter`). Choose the index after checking the TPM's NV space and ownership policy. A cleared or removed index must never be silently recreated with old state accepted. | building block done |
| LIC-TPM-03 | State authentication uses HMAC-SHA-256 with a random 256-bit key held in the TPM (keyed-hash object), with the HMAC computed by the TPM. If the key is ever unsealed into process memory, document that exposure. | done: TPM2_HMAC with a persistent keyed-hash key generated inside the TPM; the key never leaves it |
| LIC-TPM-05 | Dictionary-attack lockout must not block licensing. Every power cut after a DA-protected object was used raises the DA counter: three cuts with the default `maxTries` locked out a DA-protected counter in testing. The NV counter (no password) is created with `TPMA_NV_NO_DA`, and the state key with `noDA` when it has no password. A state key with a password stays DA-protected. | done |
| LIC-TPM-04 | Do not increment the NV counter every second or every loop iteration (write endurance, latency). Use periodic checkpoints and security-relevant transitions only. | done: one increment per `checkpoint`; the caller chooses the interval |

## 5. Persistent state (phase 2 — done)

Two alternating slots, `license-state-a.json` and `license-state-b.json`. Each contains:

```json
{
  "schema_version": 1,
  "generation": 42,
  "license_id": "LIC-2026-000123",
  "tpm": { "nv_counter": 42, "clock_ms": 1312108095, "reset_count": 93, "restart_count": 8 },
  "runtime": { "consumed_ms": 10831422 },
  "last_observed_utc_ms": 1798100000000,
  "device": { "ek_fingerprint": "sha256:...", "idevid_certificate_fingerprint": "sha256:..." },
  "mac": "BASE64_HMAC"
}
```

| ID | Requirement | Status |
|---|---|---|
| LIC-ST-01 | The MAC is HMAC-SHA-256 over the RFC 8785 form of every field except `mac`, prefixed with the domain-separation string `rust2tpm-license-state-v1` and a 0 byte. | done |
| LIC-ST-02 | A valid MAC is not enough: the generation and NV counter must also agree with the TPM. | done |
| LIC-ST-03 | State also records `nv_index`, `license_digest` (SHA-256 of the canonical license including its signature), `runtime.limit_ms` and `runtime.epoch_changes`, so it cannot be reused for another counter or license. | done |
| LIC-ST-04 | Writes are durable and atomic: temporary file, fsync, rename, fsync of the directory (Unix). On Windows the directory fsync is not available from std; the rename is still atomic. | done |

## 6. State update protocol (phase 2 — done)

**Initialization** (an explicit enrollment operation, never automatic):

1. Verify the license signature.
2. Verify the EK and IDevID binding.
3. Create the TPM-protected state key.
4. Define the NV counter.
5. Read the TPM clock and lifecycle counters.
6. Initialize the state with the current NV counter value.
7. Write and durably flush the state.
8. Store a second recoverable copy if needed.

A missing or cleared NV counter is never initialized automatically when an earlier enrollment is expected.

**Checkpoint:**

1. Read the NV counter.
2. Read the TPM clock.
3. Require `clockSafe`.
4. Compute the elapsed time since the last accepted checkpoint.
5. Compute the new consumed runtime.
6. Build the next state with generation + 1.
7. Set its expected NV value to current + 1.
8. Compute its HMAC.
9. Write it to the inactive slot.
10. Flush the file and its directory.
11. Increment the NV counter exactly once.
12. Re-read the NV counter.
13. Verify that it equals the expected value.
14. Mark the slot committed, if a commit marker is used.

The old slot stays available until the new one is verified.

**Recovery:** on startup, read both slots and the NV counter. Verify each slot's HMAC, license id and device identity, then select the newest valid state whose expected NV value equals the TPM counter.

- **Counter = last committed + 1, and a valid candidate exists for that value:** complete the commit.
- **Counter ahead, no matching state:** the state is inconsistent. Never roll back or reset.
- **State ahead of the counter:** it is an uncommitted candidate, not the latest state.

| ID | Requirement | Status |
|---|---|---|
| LIC-UP-01 | Implement the two-slot protocol above. The NV counter is the commit marker: a slot is committed exactly when its `nv_counter` equals the TPM counter. | done |
| LIC-UP-02 | Test power loss at every write and TPM-command boundary (section 11). | done: unit tests with a simulated TPM; swtpm tests for snapshot rollback, edits, deletion and a bumped counter |
| LIC-UP-03 | Enrollment refuses an enrolled device (counter or state present) unless `--reenroll`, which needs confirmation or `--force`. | done |

## 7. Runtime algorithm (phase 3 — done)

Startup:

1. Verify the license (phase 1).
2. Read the TPM clock and require `clockSafe`.
3. Read the NV counter and both state slots, and verify the HMACs and bindings.
4. Run recovery and the counter-consistency checks.
5. Compare the lifecycle counters with the saved ones and decide whether the clock epoch is unchanged.
6. Compute the runtime.
7. Enforce the limits.

A new state is never created silently for an enrolled device with missing or inconsistent state.

| ID | Requirement | Status |
|---|---|---|
| LIC-RT-01 | Same epoch and safe clock: `elapsed = clock_now − clock_prev`, `consumed += elapsed`. Reject the update if the clock went backwards. | done: a clock that went back without a reset gives RESTRICTED |
| LIC-RT-02 | A change in `resetCount` / `restartCount` may invalidate the baseline. Never compute elapsed time across a discontinuity, never reset consumed runtime to zero, and enter restricted or recovery mode. Verify the real lifecycle behaviour on the supported hardware. A normal reboot must not automatically invalidate a license. | done: measured on swtpm (see "The algorithm in short", step 4). `continue` counts only a continuous forward clock, and a regressed clock is rebased, never counted. `strict` gives RESTRICTED. Consumption is never reset. |
| LIC-RT-03 | Compare `delta_wall` (OS UTC) with `delta_tpm` within one epoch. Negative, much smaller, or much larger values signal manipulation, shutdown or discontinuity. The OS clock is a secondary signal only. The tolerance (e.g. 120 s for testing) must be calibrated. | done: `--clock-tolerance`. OS clock behind gives warn or RESTRICTED (`--os-clock-policy`); ahead gives a warning only. |
| LIC-RT-04 | Runtime licenses: `remaining = allowed − consumed`; expired when `consumed ≥ allowed`. | done: EXPIRED, exit 8 (pending time included) |
| LIC-RT-05 | Calendar licenses need a trusted time source (online sync, an issuer time token, or an authenticated enterprise time service), or an explicitly accepted limitation. The TPM clock never counts as secure calendar time. | done: `--time` is trusted. Otherwise `max(OS UTC, floor)`, with the accepted limitation that powered-off time is not counted (section 12). |
| LIC-RT-06 | One decision with distinct exit codes: ALLOW 0, EXPIRED 8, RESTRICTED 9, DENY 4, NOT ENROLLED 5. The most severe check wins. Entitlements only for ALLOW. | done |

## 8. Recovery policy (phase 4)

| Response | When |
|---|---|
| **Hard failure** (reject) | Invalid signature, license bound to another device, EK or IDevID unverifiable, state authentication fails with no valid recovery state, NV counter shows rollback, invalid entitlements. |
| **Restricted mode** (diagnostics only, never reset runtime or issue a license) | Unsafe TPM clock, lifecycle change makes elapsed time incomputable, incomplete recovery, no trusted calendar time. |
| **Re-enrollment** (authenticated admin or issuer process, producing a new enrollment record and, if needed, a re-issued license) | TPM cleared or replaced, NV index missing or redefined, legitimate identity change, recovery cannot establish the latest state. |

## 9. Attack scenarios

| Attack | Detection | Expected behaviour | Phase |
|---|---|---|---|
| Modify license JSON | Signature | Reject | 1 ✔ |
| Forge license | No issuer private key | Reject | 1 ✔ |
| Copy license to another TPM | EK fingerprint | Reject | 1 ✔ |
| Copy license to another device | IDevID fingerprint / binding | Reject | 1 ✔ (binding: planned) |
| Replace IDevID certificate | Chain / fingerprint | Reject | 1 (fingerprint ✔, chain planned) |
| Copy an old state file | NV counter | Reject rollback | 2 ✔ |
| Modify state JSON | HMAC | Reject | 2 ✔ |
| Replay old state + MAC | NV counter | Reject rollback | 2 ✔ |
| Set the OS clock back | UTC delta vs TPM delta; UTC floor | Flag manipulation; calendar uses the floor | 3 ✔ |
| Reboot to reset runtime | Persisted consumption + epoch handling | Runtime not reset | 3 ✔ |
| Shut down to stop the TPM clock | TPM does not measure powered-off time | Calendar expiry needs trusted time | 3 ✔ (limitation documented) |
| Repeated power cuts to trigger DA lockout | noDA counter and key | Licensing keeps working | 3 ✔ |
| Clear TPM / replace TPM | Lost key or NV, EK mismatch | Recovery / re-enrollment | 4 |
| Delete state files | Missing state with enrollment | Fail closed / recovery | 2 ✔ |
| Restore a disk snapshot | NV counter ahead | Detect rollback | 2 ✔ |
| Power loss during write or after the NV increment | Two-slot reconciliation | Recover old or new committed state | 2 ✔ |
| Compromised application process | — | TPM-resident keys limit exposure; OS hardening still needed | — |
| Admin clears or redefines the NV index | NV provisioning checks | Tampering / re-enrollment | 4 |
| Manipulate TPM lifecycle | `clockSafe`, clock / lifecycle checks | Restricted / recovery mode | 3 ✔ |

## 10. Implementation in r2tpm

Code lives in the existing single-crate layout. The spec's suggested module split maps as follows:

| Spec module | r2tpm location |
|---|---|
| `license/{schema,signature,validation}` | `src/commands/license.rs`, `src/jsonval.rs` (RFC 8785) |
| `identity/{ek,idevid}` | `src/commands/{ek,idevid,identity}.rs` + `license.rs` fingerprints |
| `tpm/{clock,nv_counter}` | `src/tpm/command.rs` (`read_clock`, `nv_increment`) |
| `tpm/key_store`, `state/{schema,mac,storage,recovery,checkpoint}` | `src/commands/license_state.rs` (protocol, generic over `StateTpm` / `Store`), `src/commands/license.rs` (TPM backend, commands), `src/tpm/keys.rs` (`hmac`, `hmac_template`) |
| `enforcement/*` | `src/commands/license_enforce.rs` (`decide`: pure, unit-tested), `license_state::elapsed` (time rule), `license.rs` (`check`) |

TPM access stays behind the `Transport` trait, so the enforcement logic can be unit-tested with a simulated TPM.

### Commands (phase 1)

| Command | Purpose |
|---|---|
| `r2tpm license fingerprint` | Print this device's EK (RSA and ECC) and IDevID fingerprints, to send to the issuer. |
| `r2tpm license template [--product P] [--key-id K] [--ek-alg rsa2048\|ecc-p256] [--no-device]` | Skeleton license with every field, including `entitlements.data`, filled with this device's fingerprints. |
| `r2tpm license canonicalize FILE` | The exact bytes to sign. |
| `r2tpm license validate FILE --issuer-key KEY_ID=FILE… [--product P] [--time T] [--no-time-check] [--no-device-check]` | Run all phase-1 checks. Exit 0 if valid, 4 if invalid, 2 for usage errors. |
| `r2tpm license enroll FILE --issuer-key … [state flags] [--reenroll --force]` | Phase 2: validate, create the state key and NV counter, write state #1. |
| `r2tpm license status [state flags]` | Read-only: recovery, rollback and MAC checks, device check, consumed / remaining runtime. Exit 4 on rollback or tampering, 5 if not enrolled. |
| `r2tpm license checkpoint [state flags] [--epoch-policy continue\|rebase\|strict] [--allow-unsafe-clock]` | Phase 2: add the elapsed TPM time and commit the next state with one NV increment. Exit 9 if time cannot be trusted. |
| `r2tpm license check FILE --issuer-key … [state flags] [policy flags] [--checkpoint]` | Phase 3: one decision. Exit 0 allow, 8 expired, 9 restricted, 4 deny, 5 not enrolled. |

## 11. Test requirements

| Area | Cases | Status |
|---|---|---|
| License | valid; invalid signature; unknown issuer key; unsupported algorithm; wrong EK; wrong IDevID; invalid schema; tampered entitlement and data; reformatted (canonical) license still valid; expired / not yet valid; duplicate keys | done (swtpm), except wrong IDevID (swtpm has none) and invalid IDevID chain (planned) |
| State | valid HMAC; modified; missing; old replay; state ahead of NV; NV ahead of state; both slots valid; one corrupted; both corrupted; other NV index | done (unit + swtpm) |
| Time | normal elapsed; OS clock backwards / forwards; NTP correction (tolerance); TPM clock backwards; `clockSafe=false`; TPM reset / restart; power cut; long shutdown; discontinuity | done: unit (`decide`, `elapsed`, the floor). swtpm: orderly reboot (continue counts, strict exits 9), power cut (exit 9, then rebased), repeated power cuts without DA lockout, runtime expiry, calendar expiry, rollback via check. |
| Crash consistency | power loss before, during and after the slot write, before, during and after the NV increment, and before the commit marker. An older state must never be accepted because an update was interrupted. | done (unit: every boundary, then recovery and the next checkpoint) |

## 12. Known limitations

1. A local administrator may stop or patch the licensing process without extra OS protections (Secure Boot, code integrity, process isolation).
2. A TPM-protected key does not stop a compromised process from invoking permitted TPM operations.
3. An NV counter can be lost through TPM lifecycle or authorization events. Treat that as a security event.
4. The TPM clock does not count powered-off time.
5. The IDevID-to-EK relationship must come from trusted provisioning or attestation (LIC-ID-05).
6. The TPM clock and NV counter alone are not a complete remote-attestation mechanism.
7. Phase 1 trusts the issuer public key supplied on the command line. Its distribution (embedding, secure provisioning) is the integrator's responsibility.
8. r2tpm decides; the application must act on the exit code. Running the application without asking `check` is limitation 1.
9. The NV counter is created with owner and index write access (empty index password), so any local TPM user can increment it. That cannot extend a license; it only makes the state look rolled back (a denial of service, visible as a failure).
10. Time that is not counted: after a power cut, the interval between the TPM's last NV clock save and the cut. With `--epoch-policy rebase`, also the interval between the last checkpoint and any reset. Checkpoint often (at start, periodically, at shutdown) to keep it small.
11. Powered-off time is not counted by the TPM. Without trusted time, a device kept switched off with its OS clock set back can run past `valid_until` by at most its powered-off time.

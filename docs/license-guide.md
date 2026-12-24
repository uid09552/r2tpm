# License guide: from issuer key to running device

This guide walks through every step, with commands to copy: create the issuer key with OpenSSL, issue a license for one device, sign it, verify it, and enforce it on the device. The design and requirements are in [licensing.md](licensing.md).

There are two roles:

- The **issuer** (you, the licensing authority) holds the private key. Keep it on a protected machine, never on a device.
- The **device** runs r2tpm. It holds only the issuer's **public** key.

```text
issuer machine                                device (TPM 2.0)
--------------                                ----------------
1. issuer.key  (private, stays here)
   issuer.pub  ------------------------------> 6. installed read-only
                     <------------------------ 2. EK fingerprint
3. lic.json (fill in fingerprint + entitlements)
4. canonicalize + sign -> license.json
5. verify with openssl
   license.json -----------------------------> 7. validate
                                               8. enroll (once)
                                               9. check (every start + periodically)
```

Needs: OpenSSL 1.1.1 or later, and r2tpm on the issuer machine too. `canonicalize` and `template --no-device` need no TPM.

## 1. Issuer: create the signing key (once)

Licenses are signed with ES256 (ECDSA, curve P-256, SHA-256).

```sh
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out issuer.key
openssl pkey -in issuer.key -pubout -out issuer.pub
```

- `issuer.key` is the private key. Anyone who has it can issue licenses. Store it offline or in an HSM, back it up encrypted, and never commit it (the repository's `.gitignore` covers `/keys`, not arbitrary paths).
- `issuer.pub` is the public key. It goes to every device.

Optionally, wrap the public key in a self-signed certificate. `--issuer-key` accepts either form:

```sh
openssl req -new -x509 -key issuer.key -subj "/CN=license-issuer-2026" -days 1825 -out issuer.crt
```

Write down the public key's fingerprint. Devices and support staff can compare it to make sure they trust the right key:

```sh
openssl pkey -pubin -in issuer.pub -outform DER | openssl dgst -sha256
```

Choose a **key id**, for example `license-issuer-2026`. Each license names the key that signed it (`signature.key_id`), and devices map key ids to public keys. A year or a sequence number in the id makes key rotation easy (step 10).

## 2. Device: report the TPM identity

On the device, as a user with TPM access:

```sh
r2tpm license fingerprint
```

```text
kind  alg       source                  fingerprint
ek    rsa2048   derived (TCG template)  sha256:a5f9d7e9...d4c7
ek    ecc-p256  derived (TCG template)  sha256:78b17f85...dfd7
```

Send one EK fingerprint (RSA-2048 is the usual choice) to the issuer. If an IDevID certificate is listed, send its fingerprint too. A license can then bind it as well.

Shortcut: `r2tpm license template --product NAME -o lic.json` on the device writes a license skeleton with the fingerprints already filled in. Send that file to the issuer.

## 3. Issuer: write the license

Create a skeleton without a TPM, then fill in the device fingerprint:

```sh
r2tpm license template --no-device --product industrial-edge-runtime \
    --license-id LIC-2026-000123 --key-id license-issuer-2026 \
    --valid-days 365 --runtime-limit-seconds 31536000 -o lic.json
```

Edit `lic.json`:

| Field | Set it to |
|---|---|
| `device_binding.ek_fingerprint` | The fingerprint from step 2 (`sha256:` + 64 hex digits). |
| `device_binding.idevid_certificate_fingerprint` | The IDevID fingerprint, or `null`. |
| `valid_until` | End of the calendar period (RFC 3339 UTC, e.g. `2027-12-01T00:00:00Z`). |
| `entitlements.runtime_limit_seconds` | Powered runtime allowed, measured with the TPM clock. Remove it for no runtime limit. |
| `entitlements.features` | Feature names your application checks. |
| `entitlements.data` | Any JSON you want: customer, site, limits, options. It is signed together with the rest. |

Leave `signature.value` empty. Numbers must be integers (no `1.5`), and duplicate keys are rejected.

To fill in the fingerprint from a script:

```sh
EK=sha256:a5f9d7e9b1869f506e31ff440e619f1852fc31fdd65f252b12e4dc8362e7d4c7
sed -i "s|sha256:<64 hex digits[^\"]*>|$EK|" lic.json
```

## 4. Issuer: sign

The signature covers the canonical form (RFC 8785) of the whole license except the `signature` member. `canonicalize` prints exactly those bytes. Formatting therefore does not matter, but every value does.

```sh
r2tpm license canonicalize lic.json -o lic.payload
openssl dgst -sha256 -sign issuer.key -out lic.sig lic.payload
```

Put the signature (base64) into `signature.value`:

```sh
SIG=$(base64 -w0 lic.sig)                       # macOS: base64 -i lic.sig
jq --arg s "$SIG" '.signature.value = $s' lic.json > license.json
# without jq:
sed "s|\"value\": \"\"|\"value\": \"$SIG\"|" lic.json > license.json
```

OpenSSL writes a DER-encoded ECDSA signature. r2tpm accepts DER as well as raw `r||s` (64 bytes), so no conversion is needed.

## 5. Issuer: verify before shipping

Check the signature with OpenSSL alone, independently of r2tpm:

```sh
r2tpm license canonicalize license.json -o check.payload   # ignores signature.value
base64 -d <<<"$(jq -r .signature.value license.json)" > check.sig
#   without jq: grep -o '"value": "[^"]*"' license.json | cut -d'"' -f4
openssl dgst -sha256 -verify issuer.pub -signature check.sig check.payload
```

```text
Verified OK
```

Or with r2tpm on a machine that has a TPM (r2tpm verifies the signature with the TPM), skipping the device binding because that machine is not the licensed device:

```sh
r2tpm license validate license.json --issuer-key license-issuer-2026=issuer.pub --no-device-check
```

The validity window is still checked here. The device binding is checked on the device.

## 6. Device: install the issuer public key

Ship `issuer.pub` with your application or provision it securely. Make it writable only by the administrator: whoever can replace it can trust a different issuer.

```sh
# Linux
sudo install -D -m 0644 -o root -g root issuer.pub /etc/r2tpm/issuer.pub
```

```powershell
# Windows (elevated)
New-Item -ItemType Directory -Force "$env:ProgramData\r2tpm" | Out-Null
Copy-Item issuer.pub "$env:ProgramData\r2tpm\issuer.pub"
icacls "$env:ProgramData\r2tpm\issuer.pub" /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" "Users:R"
```

The examples below use `IK="--issuer-key license-issuer-2026=/etc/r2tpm/issuer.pub"`.

## 7. Device: validate

```sh
r2tpm license validate license.json $IK --product industrial-edge-runtime
```

```text
check           result  detail
schema          pass    v1, license LIC-2026-000123
signature       pass    ES256 by 'license-issuer-2026'
product         pass    industrial-edge-runtime
validity        pass    2026-12-24T11:18:00Z .. 2027-12-24T11:18:00Z ...
ek binding      pass    rsa2048 EK (derived (TCG template))
idevid binding  skip    license does not bind an IDevID

verdict:       VALID
```

`validate` is stateless: it says whether the license is genuine and meant for this TPM. To enforce runtime and protect against clock and rollback tricks, enroll the device.

## 8. Device: enroll (once, as administrator)

```sh
sudo r2tpm license enroll license.json $IK
```

This validates the license again. It then creates an HMAC state key inside the TPM (`0x81000180`) and an NV counter (`0x01800001`), and writes state #1 to `/var/lib/r2tpm` (Windows: `%ProgramData%\r2tpm`). If the owner hierarchy has a password, pass it with `--owner-auth-file FILE`. Every location can be changed with flags (see the configuration table in [licensing.md](licensing.md#configuration-flags)).

## 9. Device: enforce

Your application, or a wrapper around it, asks one question at start and then periodically:

```sh
r2tpm license check license.json $IK --product industrial-edge-runtime --checkpoint
```

| Exit | Decision | What the application should do |
|---|---|---|
| 0 | ALLOW | Run. Read the entitlements from `--json`. |
| 8 | EXPIRED | Stop: the runtime or the calendar period is used up. Ask for a renewal. |
| 9 | RESTRICTED | Time cannot be trusted right now (e.g. after a power cut). Diagnostics only, then retry later. |
| 4 | DENY | Stop: invalid, foreign or renewed license, or tampered or rolled-back state. |
| 5 | NOT ENROLLED | Run step 8. |
| 3 | — | No TPM found. |

For the application, use `--json`:

```sh
r2tpm license check license.json $IK --checkpoint --json -q
```

```json
{"decision":"ALLOW","allowed":true,"license_id":"LIC-2026-000123","consumed_ms":91,
 "remaining_ms":31535999909,"checkpoint_generation":2,"checks":[...],
 "entitlements":{"data":{...},"features":["feature-a","feature-b"],"runtime_limit_seconds":31536000}}
```

`entitlements` is `null` unless the decision is ALLOW.

Record runtime regularly, so that little is lost at a power cut. Every `--checkpoint` (or `r2tpm license checkpoint`) increments the NV counter once, so every few minutes is a good interval; once a second is too often for NV endurance.

```ini
# /etc/systemd/system/r2tpm-checkpoint.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/r2tpm license checkpoint

# /etc/systemd/system/r2tpm-checkpoint.timer
[Timer]
OnBootSec=1min
OnUnitActiveSec=10min
[Install]
WantedBy=timers.target
```

```powershell
# Windows: every 10 minutes as SYSTEM
schtasks /Create /TN r2tpm-checkpoint /SC MINUTE /MO 10 /RU SYSTEM `
  /TR "\"C:\Program Files\r2tpm\r2tpm.exe\" license checkpoint"
```

Also checkpoint at an orderly shutdown (an `ExecStop=` in your service). Then the reboot itself loses no time.

What `check` protects against, in short:

- **The OS clock is set back.** Calendar expiry uses a floor that only moves forward: the last observed UTC time plus the TPM time counted since.
- **A reboot.** The consumed runtime is stored, and an orderly reboot keeps the TPM clock running.
- **A restored backup or snapshot.** The NV counter is ahead of it, so check denies it.
- **An edited state file.** The TPM HMAC no longer matches.

The sequence diagram in [licensing.md](licensing.md#sequence-diagram-time-protection) shows each case.

## 10. Renewal, key rotation, moving to new hardware

**Renewal.** Issue a new license (steps 3–5) with a new `license_id`. On the device, `check` with the new file reports DENY (exit 4, "reenroll") because the state belongs to the old license. As administrator:

```sh
sudo r2tpm license enroll new-license.json $IK --reenroll --force
```

This starts a new state: consumed runtime starts at 0 for the new license.

**Key rotation.** Create a new key with a new id (step 1), for example `license-issuer-2027`. Ship both public keys, and devices accept licenses from either:

```sh
r2tpm license check license.json \
    --issuer-key license-issuer-2026=/etc/r2tpm/issuer-2026.pub \
    --issuer-key license-issuer-2027=/etc/r2tpm/issuer-2027.pub
```

Remove the old key from devices once no license signed with it is still in use.

**New hardware or a cleared TPM.** The EK changes, so the old license no longer validates (exit 4). Issue a license for the new fingerprint (step 2) and enroll again.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `signature does not match the license content` | The file changed after signing, or it was signed with another key. Re-run step 4 on the final file, then verify (step 5). |
| `unknown key_id '…' (trusted: …)` | No `--issuer-key` with the license's `signature.key_id`. Check the spelling. |
| `ek_fingerprint must be 'sha256:' + 64 lowercase hex digits` | The placeholder was not replaced, or the fingerprint was copied incompletely. |
| `license is bound to a different TPM (EK fingerprint does not match)` | The license is for another device or TPM. |
| `only integers are allowed in signed documents` | Use integers in `data`: for example `1500` (per mille) instead of `1.5`. |
| `rollback` / `tampered` (exit 4) | A state file was restored or edited. Investigate, then re-enroll as administrator. |
| `clockSafe is false` (exit 9) | The TPM lost power without an orderly shutdown. It clears by itself after a short powered time. Check again later, or pass `--allow-unsafe-clock` if your policy accepts it. |
| exit 3 | No TPM: check `/dev/tpmrm0` permissions (group `tss`), or Windows TBS. |

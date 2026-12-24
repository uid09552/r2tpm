# Command reference

Normative per-command contract. Global flags (`--json --plain -q -d --no-color --no-input --device`) apply to all commands — see [specification.md](specification.md). Exit codes: 0 ok · 1 I/O · 2 usage · 3 no device · 4 TPM error · 5 not found · 6 not implemented · 7 auth/confirm refused.
Conventions: `HANDLE`/`INDEX` = `0x`-prefixed hex. `FILE` accepts `-` for stdio. Passwords come only from `--auth-file FILE` (`-` = stdin, `/dev/fd/N` for a descriptor), never from a flag value or the environment. The no-echo prompt is not implemented yet. Status of each command: [features.md](features.md).

## info
`r2tpm info`
Shows manufacturer, vendor string, firmware version, spec revision, supported hash banks/algorithms, lockout state.
- Human: key/value lines. Plain: `key\tvalue`. JSON: `{"manufacturer","vendor","firmware","spec","algorithms":[],"banks":[],"lockout":{…}}`.
- TPM: GetCapability. Read-only.

## clock
`r2tpm clock`
TPM2_ReadClock plus the dictionary-attack lockout properties. Fields: `time_ms`/`time` (since power-on, resets each power cycle), `clock_ms`/`clock` (total running time, survives reboots), `reset_count`, `restart_count`, `clock_safe`, `lockout_counter`, `max_auth_fail`, `lockout_interval_s`, `lockout_recovery_s`. No authorisation. Read-only.

## lockout
- `lockout show` — `in_lockout`, `lockout_auth_set`, `failed_attempts`, `max_tries`, `interval_s`, `recovery_s`.
- `lockout reset [--lockout-auth-file F]` — DictionaryAttackLockReset; counter back to 0.
- `lockout set [--max-tries N] [--interval S] [--recovery S] [-f|--force] [--lockout-auth-file F]` — DictionaryAttackParameters; omitted values keep the current setting; at least one is required (exit 2), `--max-tries 0` is exit 2; confirmation like other state changes (exit 7 without `--force` and no TTY). `--recovery 0` = until power cycle, `4294967295` = until TPM Clear.

## license
Requirement and phases: [licensing.md](licensing.md).
- `license fingerprint` — table `kind alg source fingerprint` with this TPM's EKs (persistent, NV certificate, derived from TCG RSA-2048/ECC P-256 templates) and IDevID certificates. Fingerprint: `sha256:` + hex SHA-256 of the EK SubjectPublicKeyInfo DER (re-encoded canonically) or of the IDevID certificate DER.
- `license template [--product P] [--license-id ID] [--key-id K] [--valid-days N=365] [--runtime-limit-seconds N] [--ek-alg rsa2048|ecc-p256] [--no-device] [-o FILE]` — schema-v1 skeleton including `entitlements.data` (arbitrary signed JSON); `idevid_certificate_fingerprint` is `null` when the TPM has no IDevID certificate; `signature.value` empty.
- `license canonicalize FILE [-o FILE]` — RFC 8785 bytes of the license without `signature` (no trailing newline): what the issuer signs.
- `license enroll FILE --issuer-key ... [--state-dir DIR] [--nv-index 0x01800001] [--state-key 0x81000180] [--state-key-auth-file F] [--new-state-key-auth-file F] [--owner-auth-file F] [--reenroll [-f]] [--allow-unsafe-clock]` — license must pass every check (device binding included), else exit 4 with the check table. Creates/reuses the HMAC state key (keyed-hash, HMAC-SHA-256, TPM-generated secret), defines the NV counter (counter type, owner range), increments it once, writes state generation 1 to slot a. Already enrolled (counter or state present) → exit 2 unless `--reenroll` (confirmation, exit 7 without TTY/`--force`).
- `license status [state flags] [--no-device-check]` — read-only recovery: selects the slot whose `nv_counter` equals the TPM counter; exit 4 on rollback, MAC failure, missing state while the counter exists, or another TPM; exit 5 if neither state nor counter exist. Fields: `license_id generation slot nv_index nv_counter consumed_ms consumed limit_ms remaining_ms runtime_expired epoch_changes checkpoint_clock_ms checkpoint_utc clock_safe same_epoch uncounted_since_checkpoint_ms [notes]`.
- `license checkpoint [state flags] [--epoch-policy continue|rebase|strict] [--allow-unsafe-clock] [--no-device-check]` — adds TPM-clock time per the shared time rule (licensing.md, "The algorithm in short", step 4), writes the next state to the other slot, one NV increment, re-reads the counter. Exit 9 if time cannot be trusted (unsafe clock, strict epoch, clock went back without a reset). Fields as status plus `elapsed_counted_ms epoch_changed`.
- `license check FILE --issuer-key ... [state flags] [--product P] [--time RFC3339] [--epoch-policy continue|rebase|strict] [--allow-unsafe-clock] [--clock-tolerance 120] [--os-clock-policy warn|restrict] [--checkpoint]` — one decision. Rows: license checks, `state`, `tpm clock`, `epoch`, `runtime`, `os clock`, `calendar` (uses `max(OS UTC, last_observed_utc + counted TPM time)` unless `--time`), `checkpoint`. Then `decision consumed remaining entitlements` (entitlements only for ALLOW). `--json` → `{decision, allowed, license_id, consumed_ms, remaining_ms, checkpoint_generation, checks[], entitlements}`. Exit 0 ALLOW, 8 EXPIRED, 9 RESTRICTED, 4 DENY (invalid license, rollback, tampering, renewed license needing reenroll), 5 NOT ENROLLED. Guide: [license-guide.md](license-guide.md).
- `license validate FILE --issuer-key KEY_ID=FILE... [--product P] [--time RFC3339] [--no-time-check] [--no-device-check]` — checks `schema`, `signature` (ES256, raw r‖s or DER, base64/base64url; TPM-verified), `product`, `validity`, `ek binding`, `idevid binding`, `idevid chain` (warn: not verified yet). Output table + `verdict` + `entitlements` (canonical JSON, only when valid); `--json` → `{valid, license_id, product, checks[], entitlements}`. Exit 0 valid, 4 invalid, 2 usage. JSON rules: integers only (|n| ≤ 2^53), no duplicate keys, depth ≤ 32, ≤ 1 MiB.

## jwt
- `jwt sign --key HANDLE --cert FILE [-p, --payload FILE|-] [--expires-in S] [--auth-file F] [-o FILE|-]` — compact JWS, RS256 (rsa2048) or ES256 (ecc-p256, raw r‖s). Header `{alg,typ:"JWT",kid,"x5t#S256"}`; `kid` = lowercase hex SHA-256 of the certificate DER, `x5t#S256` the same in base64url. Exit 2 if the payload is not a JSON object, the key type is unsupported, or the certificate's public key differs from the key's, or `--expires-in` is given and `exp` already exists. Adds `iat` if absent.
- `jwt verify --cert FILE [-i FILE|-]` — checks structure, algorithm vs. certificate key, `kid`, signature (TPM TPM2_LoadExternal + VerifySignature, public key only), `exp`, `nbf`. Prints `valid`, `alg`, `kid`, `payload` (`--json` available); any failure exits 4. The certificate chain is not validated.

## serve
`r2tpm serve --key HANDLE --cert FILE --token-file FILE [--listen ADDR=127.0.0.1:8443] [--expires-in S=300] [--max-body N=65536] [--auth-file F]`
Single-threaded std-only HTTP/1.1 server. `GET /healthz`, `GET /certificate` are open; `POST /attest` (body: JSON object → `{"token"}`), `POST /verify` (body: token), `GET /clock` need `Authorization: Bearer <token-file content>` (≥16 chars, constant-time compare). Also serves a server-side rendered dark web page at `/` (login with the same token → HttpOnly SameSite=Strict in-memory session cookie, 30 min; forms for sign/verify; Origin/Referer must match Host; strict CSP; no JS). `--no-ui` disables it. The cookie never authorises API endpoints. No endpoint changes TPM state. No TLS: loopback or a TLS proxy. Fails at start if key and certificate do not match.

## random
`r2tpm random [-n, --bytes N=32] [-o, --output FILE]`
Hex to stdout by default; `-o FILE|-` writes raw bytes. N in 1..=1048576, else exit 2. JSON: `{"random":"<hex>"}`.
- TPM: GetRandom (looped). **Implemented.**

## docs
`r2tpm docs [TOPIC] [--man]` · `r2tpm docs --man-dir DIR` — explains commands, concepts and the printed tables (e.g. `docs slots`, `docs handles`; aliases such as `transient`, `persistent`, `range_start` resolve to `handles`). No topic = index; with `--json`/`--plain` the index is a table `topic kind summary`. `--man` prints a page as roff; `--man-dir` writes `r2tpm.1` and `r2tpm-<topic>.{1,7}` (commands are section 1, concepts section 7). Needs no TPM. Unknown topic → exit 2 with suggestions.

## slots
`r2tpm slots` — table of `type used available range_start` for transient, persistent and NV handle slots. Points to `key list --all` / `nv list` for the occupants.
- TPM: GetCapability(TPM_PT_HR_*). Read-only.

## pcr
- `pcr list [--bank sha256]` — all PCRs in a bank. Plain: `bank\tindex\tvalue`.
- `pcr read [--bank B] [--index 0,1,7]` — selected PCRs.
- `pcr extend --index N --digest HEX [--bank B] [-f|--force]` — extends; **changes measured-boot state until reboot**, prints the new value. Digest length must match the bank (exit 2). PCRs 0–15 ask for confirmation (exit 7 without a terminal unless `--force`).
- TPM: PCR_Read, PCR_Extend, GetCapability(pcrs).

## ek
- `ek list` — EKs found: `handle alg name certificate`. `name` is the TPM object name (nameAlg‖hash of the public area); handle is `-` for a certificate without a persistent key; certificate is the NV index of the matching certificate or `-`. Keys and certificates are matched by public key.
- `ek show [HANDLE]` — fields, public key (PEM) and certificate (PEM, if any). Without HANDLE shows the first entry (stderr notes when more exist). If no EK is persisted, the key comes from the EK certificate in NV. Output: human = fields + PEM blocks; `--plain` = PEM blocks only; `--json` = fields + `public_key_pem`, `certificate_pem`.
- `ek create [--alg rsa2048|ecc-p256] [--persist HANDLE] [--endorsement-auth-file F] [--owner-auth-file F]` — derives the EK from the TCG default template (identical to `tpm2_createek`). Without `--persist` it is created, printed and flushed; with it, stored at HANDLE (owner persistent range). ecc-p384 → exit 2.
- TPM: ReadPublic, CreatePrimary, EvictControl, FlushContext, NV_Read. Exit 5 if the handle/EK does not exist.

## idevid
- `idevid list` — IDevID/IAK keys and certificates provisioned by the manufacturer/owner (persistent handles + NV certs).
- `idevid show [HANDLE]` — public key (PEM) and certificate chain if present.
- Indexes/handles per TCG "TPM 2.0 Keys for Device Identity and Attestation" (to be verified, features.md). Exit 5 if none provisioned.
- TPM: ReadPublic, NV_ReadPublic, NV_Read.

## cert
- `cert list` — certificates in the TCG NV ranges: index, subject, issuer, not-before/after, key algorithm. Plain: `index\tsubject\tissuer\tnotafter`.
- `cert show INDEX [--format pem|der=pem] [-o FILE]` — print/save one certificate. Exit 5 if index missing or not a certificate.
- TPM: NV_ReadPublic, NV_Read (chunked). X.509 parsing is in-tree and minimal.

## nv
- `nv list` — index, size, attributes (decoded), written?
- `nv read INDEX [-o FILE] [--auth-file F]` — raw bytes; hex on a terminal and with `--plain`, `{"index","size","data"}` with `--json`. The whole index is returned (unwritten bytes are zero).
- `nv write INDEX -i FILE [--auth-file F]` — writes from offset 0; exit 2 if the data is larger than the index or the index is not ordinary. `--auth-file` is the index password (or the owner's, for owner-only indexes).
- `nv define INDEX --size N [-n|--dry-run] [--owner-auth-file F] [--index-auth-file F]` — creates an ordinary index (attributes: ownerread/write, authread/write) in 0x01000000–0x01bfffff, size 1–2048. `--dry-run` prints the plan without touching the TPM.
- `nv undefine INDEX [-f|--force] [--owner-auth-file F]` — **destructive**: TTY confirmation, else exit 7 unless `--force`; exit 5 if not defined.
- `nv counter define INDEX [-n|--dry-run] [--owner-auth-file F] [--index-auth-file F]` — 8-byte monotonic counter (type counter, ownerread/write, authread/write), owner range. `nv counter increment INDEX [--auth-file F]` — NV_Increment, prints `index`, `value` (JSON `{"index","value"}`); the first call initialises it. `nv counter read INDEX [--auth-file F]` — same output; exit 5 if never incremented, exit 2 if INDEX is not a counter. A counter cannot be lowered; a re-defined counter starts above all earlier values (TPM behaviour).
- TPM: NV_ReadPublic, NV_Read, NV_Increment, NV_Write, NV_DefineSpace, NV_UndefineSpace. Auth as needed.

## key
- `key list [-a|--all]` — persistent handles (0x81…); `--all` adds transient (0x80…). Columns: `handle kind alg name`.
- `key show HANDLE` — fields, usage flags and public key PEM. `--plain` = PEM only; `--json` adds `public_key_pem`.
- `key create --persist HANDLE [--alg rsa2048|ecc-p256|aes128|aes256] [--owner-auth-file F] [--key-auth-file F]` — creates the key under a storage parent (ECC P-256, owner hierarchy) and persists it at HANDLE (must be free and within 0x81000000–0x817fffff, else exit 2). RSA/ECC keys can sign (RSA also encrypt/decrypt); AES keys encrypt/decrypt. Prints `creating key...` on stderr, then the handle, algorithm and name.
- `key flush HANDLE` — release a transient handle (0x80…).
- `key delete HANDLE [-f|--force] [--owner-auth-file F]` — evict a persistent key; **destructive**: asks to type `yes` on a TTY; otherwise exit 7 unless `--force`.
- TPM: CreatePrimary, Create, Load, EvictControl, FlushContext, ReadPublic, GetCapability(handles).

## encrypt / decrypt
`r2tpm encrypt --key HANDLE [-i FILE=-] [-o FILE=-] [--auth-file F]` · `r2tpm decrypt …` (same flags)
Mode follows the key: **RSA** → OAEP with SHA-256 (empty label); input at most key-size − 66 bytes (190 for rsa2048), else exit 2 with the limit. **AES** → CFB; encrypt prepends a random 16-byte IV, decrypt expects it. ECC keys cannot encrypt (exit 2). The key must permit the operation (`decrypt` attribute; for AES encryption the `sign` attribute) and not be restricted. Interoperable: OpenSSL-OAEP ciphertext decrypts with `decrypt`.
- Binary output goes to stdout when `-o` is `-`/omitted. Input is held in memory.
- TPM: RSA_Encrypt, RSA_Decrypt, EncryptDecrypt2, GetRandom. Wrong password → exit 4 with a hint.

## sign / verify
- `sign --key HANDLE [-i FILE=-] [-o FILE=-] [--hash sha256] [--auth-file F] [--format tpm|der]` — the TPM hashes the input, then signs: RSASSA-PKCS1 for RSA keys, ECDSA for ECC keys. `--format tpm` = TPMT_SIGNATURE (default, what `verify` reads); `der` = RSA raw signature / ECDSA `SEQUENCE{r,s}`, directly usable with `openssl dgst -verify`.
- `verify --key HANDLE [-i FILE=-] --signature FILE [--hash sha256] [--format tpm|der]` — prints `valid` (exit 0) or `invalid` (exit 4).
- Key must have the `sign` attribute (else exit 2).
- TPM: Hash/HashSequence*, Sign, VerifySignature.

## hash
`r2tpm hash [-i FILE=-] [--alg sha256]` — hex digest of input computed by the TPM (sequence for large input). JSON: `{"alg","digest"}`.
- TPM: Hash / HashSequenceStart, SequenceUpdate, SequenceComplete (sequence used above 1 KiB).

## quote
`r2tpm quote --key HANDLE --pcr 0,1,7 [--nonce HEX] [--bank sha256] [--hash sha256] [--auth-file F] [--attest-out FILE] [--signature-out FILE]` — signed attestation of PCR values. Prints `pcrs, pcr_values, pcr_digest, nonce, clock_ms, reset_count, restart_count, firmware, signer_name, signature_alg, attest, signature` (`--json` for a stable object). `--attest-out` writes the raw signed data and `--signature-out` the TPMT_SIGNATURE, so `verify --key HANDLE -i FILE --signature FILE` checks it. Without `--nonce` a replay warning goes to stderr. Any key with the sign attribute works; clock and counters are obfuscated for unrestricted keys. Exit 5 if the bank or a PCR does not exist.
- TPM: Quote, PCR_Read, Hash.

## Not planned in v1
`clear`, lockout/hierarchy-auth management, policy authoring, restricted attestation keys, duplicate/import, remote TPM. Revisit via features.md.

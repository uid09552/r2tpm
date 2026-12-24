# Features

Status: `done` · `wip` · `planned`. Every command already exists in the CLI; unbuilt ones exit with code 6.
TPM facts marked **(verify)** must be checked against the TCG spec before implementing.

## Milestone 0 — skeleton (done)
- [x] Cargo project, clap CLI surface for all commands, error/exit-code model, output module
- [x] `Transport` trait, `/dev/tpmrm0` transport, marshalling, `execute()`
- [x] `random` (TPM2_GetRandom)

## Test status
Unit tests (37: mock + stateful `FakeTpm`, docs consistency): marshalling, command builders/parsers, DER/X.509, key↔certificate matching.
Integration: `make swtpm-test` runs 56 checks against swtpm in Docker (hash, key lifecycle, sign/verify, OpenSSL interop for ECDSA/RSASSA/OAEP, AES, passwords, PCR extend, NV lifecycle, quote, EK parity with tpm2-tools, docs/man generation, exit codes) — all pass.

## Milestone 1 — read-only inspection (done; read-only commands also exercised on swtpm)
| Command | Status | TPM commands | Notes / acceptance |
|---|---|---|---|
| `info` | done | GetCapability (TPM_PT_*, algorithms, commands) | manufacturer, vendor string, firmware, spec revision, supported algs/banks, lockout state |
| `pcr list/read` | done | PCR_Read, GetCapability(pcrs) | per bank; `--plain` = `bank\tindex\tvalue` |
| `key list` | done | GetCapability(handles) | persistent 0x81…, transient 0x80… with `--all` |
| `nv list` | done | GetCapability(handles NV), NV_ReadPublic | index, size, attributes decoded |
| `nv read` | done | NV_Read (chunked) | `-o -` for stdout; needs auth for owner/auth-protected |
| `cert list` | done | NV_ReadPublic + NV_Read | scan TCG ranges 0x01C00000–0x01C0FFFF for DER certs **(verify range)**; show index, subject, issuer, validity, key alg |
| `cert show` | done | NV_Read | PEM/DER out; needs minimal DER walker (no X.509 crate) |
| `ek list` | done | ReadPublic on 0x81010001/0x81010002 **(verify)**, NV certs 0x01C00002 (RSA) / 0x01C0000A (ECC P-256) **(verify)** | handle, alg, public key hash (SHA-256 of TPMT_PUBLIC), cert present y/n |
| `ek show` | done | ReadPublic, NV_Read | pubkey PEM + cert. With no persistent EK, shows the key from the NV certificate. Deriving the EK via CreatePrimary (TCG template) moves to `ek create` (M3) |
| `idevid list/show` | done | ReadPublic, NV_Read | IDevID/IAK handles & NV cert indexes per TCG "TPM 2.0 Keys for Device Identity and Attestation" **(verify values; do not hardcode from memory)** |

| `slots` | done | GetCapability (TPM_PT_HR_*) | used/available transient & persistent slots, NV index count |

**Discovery, not hardcoding:** `ek` scans persistent handles 0x81010000–0x8101FFFF and NV 0x01C00000–0x01C0FFFF; `idevid` scans 0x81020000–0x8102FFFF and NV 0x01C90000–0x01C9FFFF. Keys and certificates are matched by comparing public keys. EK cert indexes 0x01C00002 (RSA-2048) and 0x01C0000A (ECC P-256) are confirmed ([tss-esapi source](https://docs.rs/tss-esapi/7.5.1/src/tss_esapi/abstraction/ek.rs.html)); the persistent handle and IDevID ranges are **unverified** best-effort and need checking against the TCG specs.

**Limits:** NV indexes protected by policy or auth values are skipped (empty-password sessions only). Windows/TBS may block some commands.

## Milestone 2 — keys and crypto (done; verified against swtpm and OpenSSL)
| Command | Status | TPM commands | Notes |
|---|---|---|---|
| `key create` | done | CreatePrimary, Create, Load, EvictControl, FlushContext | rsa2048, ecc-p256, aes128, aes256 under an ECC P-256 storage parent in the owner hierarchy; `--persist HANDLE` is required (0x81000000–0x817FFFFF); `--owner-auth-file`, `--key-auth-file`. Transients are flushed on every path |
| `key show` | done | ReadPublic | public key PEM, usage flags (added; needed to hand public keys to other tools) |
| `key flush` / `key delete` | done | FlushContext / EvictControl | delete asks for confirmation; non-interactive needs `--force` (exit 7 otherwise) |
| `hash` | done | Hash, HashSequenceStart/Update/Complete | sha1/256/384/512; sequence for input over 1 KiB |
| `encrypt` / `decrypt` | done | RSA_Encrypt/RSA_Decrypt (OAEP-SHA256), EncryptDecrypt2 (AES-CFB) | AES output = 16-byte random IV ‖ ciphertext. Input is read fully into memory (no streaming yet) |
| `sign` / `verify` | done | Hash, Sign, VerifySignature | RSASSA / ECDSA by key type; `--format tpm` (TPMT_SIGNATURE) or `der` (RSA raw / ECDSA DER, OpenSSL-compatible). `verify` prints valid/invalid, exit 4 if invalid |
| auth handling | partial | password sessions | `--auth-file FILE` (`-` = stdin; `/dev/fd/N` for fd passing). **No-echo interactive prompt not implemented** (needs termios; no crate). Auth is sent as a plain password session — fine for a local TPM, not for remote ones |

Added beyond the plan: `--device tcp:HOST:PORT` (raw swtpm stream) so the tool can be tested against a software TPM; transparent retry on `TPM_RC_RETRY`/`TPM_RC_TESTING`.

## Milestone 3 — attestation and write operations (done; verified against swtpm)
| Command | Status | TPM commands | Notes |
|---|---|---|---|
| `quote` | done | Quote, PCR_Read, Hash | any signing key; `--pcr`, `--nonce`, `--bank`, `--hash`, `--attest-out`/`--signature-out` so `verify` can check it later. Checks the signed PCR digest against the values read. Clock/reset counters are obfuscated by the TPM for unrestricted keys (restricted attestation keys are not created yet) |
| `pcr extend` | done | PCR_Extend | confirmation for PCRs 0–15 (`--force` to skip), prints the new value; verified against an independent hash chain |
| `nv define/write/undefine` | done | NV_DefineSpace, NV_Write, NV_UndefineSpace | ordinary indexes in 0x01000000–0x01BFFFFF, size 1–2048, owner + index-password access; `--dry-run`; undefine needs confirmation/`--force`. `nv read` gained `--auth-file` |
| `ek create` | done | CreatePrimary (endorsement hierarchy) | rsa2048 and ecc-p256 from the TCG default template; output **byte-identical to `tpm2_createek`** on swtpm; `--persist`. ecc-p384 not supported (its authPolicy digest is unverified) |
| `info --json` capability dump | done | GetCapability | stable flat schema (see `r2tpm docs info`) |

Added: `r2tpm docs [TOPIC]` — built-in documentation (13 command pages, 5 concept pages incl. handles/transient/persistent/range_start, passwords, output tables, exit codes) and `docs --man-dir DIR` generating `r2tpm.1` plus a man page per topic. `make man`; `make install` installs them.

## Milestone 4 — attestation and licensing
| Command | Status | Notes |
|---|---|---|
| `clock` | done | TPM2_ReadClock + lockout properties |
| `nv counter define/increment/read` | done | TPMA_NV_COUNTER, NV_Increment |
| `lockout show/reset/set` | done | DictionaryAttackLockReset / Parameters |
| `jwt sign/verify`, `serve` | done | RS256/ES256 with TPM keys; std-only HTTP service + server-rendered web page |
| `license validate/fingerprint/template/canonicalize` | done (phase 1) | requirement: [licensing.md](licensing.md). ES256 issuer signature over RFC 8785 JSON, schema, validity window, EK/IDevID binding |
| `license enroll/status/checkpoint` | done (phase 2) | two HMAC-authenticated slots, NV counter as commit marker, rollback/tamper detection |
| `license check` | done (phase 3) | one decision with exit codes 0/8/9/4/5: runtime and calendar limits, TPM epoch rule (`continue`/`rebase`/`strict`), OS-clock comparison, UTC floor; step-by-step: [license-guide.md](license-guide.md) |
| license recovery modes | planned (phase 4) | see licensing.md §8 |

## Cross-cutting
| Item | Status |
|---|---|
| `--json` / `--plain` on every list/show command | done |
| Response-code decoding with hints | done (common codes) |
| swtpm integration test harness | done (`make swtpm-test`) |
| CLI contract tests (exit codes, stderr/stdout split) | planned |
| Man pages | done (generated in-tree, no crate) |
| Shell completions | later (needs `clap_complete` — dependency decision) |
| `--timeout` | planned |
| Policy sessions (PolicyPCR, PolicyAuthValue) | later |

## Open questions
1. Hand-roll SHA-2/HMAC for sessions, or allow one tiny crate? (architecture.md §2)
2. Minimum kernel / TPM firmware versions to support.

# Specification

Status: draft v0.1. This is the contract; code follows it.

## 1. Purpose
`r2tpm` is a small, single-binary command-line tool to inspect and use a TPM 2.0 on Linux: enumerate endorsement keys, device identity (IDevID/IAK) and certificates, create and use keys (encrypt/decrypt/sign), manage NV and PCRs, and produce attestation quotes. It replaces the day-to-day subset of `tpm2-tools` without linking `tpm2-tss`.

**Users:** platform/security engineers, provisioning and attestation pipelines (scripts, CI), people debugging a machine's TPM.
**Non-goals (v1):** macOS support, remote TPMs (the `tcp:` device exists for simulators/testing), TPM 1.2, remote TPM over TCP (except swtpm for tests), full-screen UI, policy-session authoring beyond PolicyPCR/PolicyAuthValue, acting as a TSS library.

## 2. Platform & transport
- **Linux** and **Windows** (x86_64; build with `make all`). macOS is out of scope.
- **Windows:** transport = TPM Base Services (`tbs.dll`, hand-written FFI, no crates). `--device` is rejected. Some commands may be blocked by TBS policy; run elevated. Same CLI and output contract as Linux.
- **Linux:** transport = character device. Default search order: `/dev/tpmrm0` (kernel resource manager) then `/dev/tpm0`. Override with `--device PATH` or `R2TPM_DEVICE`.
- Raw `/dev/tpm0` access means we must flush transient objects we create. Prefer `/dev/tpmrm0`.
- Needs read/write access to the device (usually group `tss`). On failure, say so and how to fix it.

## 3. Command-line grammar
`r2tpm [GLOBAL FLAGS] <noun> <verb> [ARGS]` — noun-verb, flags and subcommands order-independent (clap `global = true`).
Top-level nouns: `info slots docs random pcr ek idevid cert nv key encrypt decrypt sign verify hash quote`.
Per-command reference (synopsis, flags, output, errors): [commands.md](commands.md). Status: [features.md](features.md).

### Global flags
| Flag | Meaning |
|---|---|
| `--device PATH` (`R2TPM_DEVICE`) | TPM device node, or `tcp:HOST:PORT` for a simulator such as swtpm |
| `--json` | Pretty JSON on stdout. Schema is stable (§6) |
| `--plain` | One record per line, tab-separated, no wrapping, no headers |
| `-q, --quiet` | Suppress non-essential stderr messages |
| `-d, --debug` | Debug trace on stderr (command/response codes; **never** secrets) |
| `--no-color` | Disable colour (also `NO_COLOR`, `TERM=dumb`, non-TTY) |
| `--no-input` | Never prompt |
| `-h, --help`, `--version` | Standard |

Standard flag names used across commands: `-o/--output FILE`, `-i/--input FILE`, `-f/--force`, `-a/--all`, `-n/--dry-run` (where destructive). `-` means stdin/stdout.

## 4. Exit codes (stable)
| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | General / I/O error |
| 2 | Usage error (clap) |
| 3 | TPM device missing or inaccessible |
| 4 | TPM returned an error, or malformed response |
| 5 | Object not found (handle, NV index, certificate) |
| 6 | Reserved (formerly "not implemented"; every specified command now exists) |
| 7 | Authorization failed / confirmation refused (reserved) |
| 8 | License expired (`license check`: runtime or calendar period used up) |
| 9 | License restricted mode (`license check`: state or time cannot be trusted right now) |

## 5. Handles, indexes, formats
- Handles/NV indexes: hex with `0x` prefix (`0x81010001`). Reject anything else with a hint.
- Key algorithm names: `rsa2048`, `ecc-p256`, `ecc-p384`, `aes128`, `aes256`. Hash names: `sha1 sha256 sha384 sha512`.
- Binary files are raw TPM2B/DER unless the flag says otherwise. Certificates: PEM default, `--format der`.
- Hex is lowercase, no separators.

## 6. Output contract
- Primary result → **stdout**; messages, progress, warnings, errors → **stderr**.
- Human output is the default and may change between releases. `--plain` and `--json` are stable interfaces; only additive changes within a major version.
- JSON: one top-level object per invocation; list commands use `{"items":[…]}`. Binary values hex-encoded; handles as `"0x…"` strings. Errors in `--json` mode still go to stderr as text and use exit codes.
- Colour only on TTY stderr/stdout, honouring `NO_COLOR`, `TERM=dumb`, `--no-color`. No animation when stdout is not a TTY.
- State-changing commands print what changed (e.g. `persisted key at 0x81000001`).

## 7. Security rules
- **No secrets in flags or environment variables.** Auth values are read from `--auth-file FILE` (`-` = stdin; `/dev/fd/N` for descriptors). A no-echo TTY prompt is planned. Auth is sent in a password session (plain on the wire): use only with a local TPM or simulator.
- Destructive commands (`nv undefine`, `key delete`, `clear`) need a TTY confirmation or `--force`; severe ones (`clear`) require typing the target name or `--confirm=NAME`.
- Never log keys, auth values, or plaintext. `--debug` prints opcodes and response codes only.
- Transient handles created by a command are flushed on every exit path, including errors.
- No network access. No telemetry. Nothing is written except files named by the user.
- Output files are created `0600`.

## 8. Robustness
- Validate input before opening the device. `--help`/usage errors never touch hardware.
- Respond (print or begin work) within 100 ms; long operations (key creation) print a status line to stderr.
- Ctrl-C exits promptly; the process is crash-only — leftover transient handles are reclaimed by the resource manager.
- Command timeouts: default 30 s, `--timeout SECS`.

## 9. Compatibility
Subcommands, flags, env vars, exit codes and `--json/--plain` output are interfaces. Changes are additive; breaking changes get a deprecation warning for at least one minor release. No subcommand abbreviations or catch-all subcommands; aliases are explicit.

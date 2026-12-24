# rust2tpm

A small command-line tool for working with a **TPM 2.0**: list its endorsement keys, certificates and storage, create and use keys, sign, encrypt, and produce attestation quotes.

- **One dependency.** Only [`clap`](https://crates.io/crates/clap) at runtime. The TPM protocol is implemented in Rust. No `tpm2-tss`, no OpenSSL, no C libraries.
- **One binary.** Linux and Windows (x86_64).
- **Human first, script friendly.** Readable tables by default; `--json` and `--plain` for scripts; stable exit codes; data on stdout, messages on stderr.
- **Documented in the tool.** `r2tpm docs` explains every command and every printed table, and ships as man pages.

> **Status: early (0.1).** Everything below is implemented and tested against a software TPM ([swtpm](https://github.com/stefanberger/swtpm)). It has **not yet been tested on a physical TPM or on Windows/TBS**. Please try it and report what you find. See [Limitations](#limitations).

## Install

From source (Rust 1.85+):

```sh
git clone https://github.com/OWNER/rust2tpm && cd rust2tpm
make install              # binary -> ~/.local/bin, man pages -> ~/.local/share/man
# or just the binary:
cargo install --path .
```

Remove with `make uninstall`. Cross-build for Windows with `make windows` (needs `gcc-mingw-w64-x86-64`); `make help` lists all targets.

### Permissions

- **Linux:** needs read/write access to `/dev/tpmrm0` (the kernel resource manager), usually via the `tss` group: `sudo usermod -aG tss $USER`, then log in again.
- **Windows:** uses TPM Base Services. Run from an elevated prompt. Corporate App Control (Device Guard) policies may block unsigned executables; see `make sign` and `scripts/windows/`.

## Quick start

```sh
r2tpm info                  # who made the TPM, what it supports
r2tpm slots                 # how many key/NV slots are free
r2tpm ek list               # endorsement keys and manufacturer certificates
r2tpm cert list             # X.509 certificates stored in the TPM
r2tpm random -n 16          # 16 random bytes from the TPM

# create a key, sign with it, verify, and check the signature with OpenSSL
r2tpm key create --alg ecc-p256 --persist 0x81000001
echo hello > msg
r2tpm sign   --key 0x81000001 -i msg -o msg.sig
r2tpm verify --key 0x81000001 -i msg --signature msg.sig        # valid
r2tpm sign   --key 0x81000001 -i msg --format der -o msg.der
r2tpm key show 0x81000001 --plain > key.pem
openssl dgst -sha256 -verify key.pem -signature msg.der msg         # Verified OK

# attestation: quote PCRs with a fresh nonce from the verifier
r2tpm quote --key 0x81000001 --pcr 0,1,7 --nonce "$(openssl rand -hex 16)" \
  --attest-out q.att --signature-out q.sig
```

New to TPMs? Start with `r2tpm docs`.

## Commands

| Command | What it does |
|---|---|
| `info` | manufacturer, firmware, spec revision, PCR banks, algorithms, lockout state |
| `slots` | used and free transient / persistent / NV slots |
| `license` | offline device-bound licenses: issuer signature (ES256, RFC 8785), EK/IDevID binding, rollback-proof runtime state (TPM NV counter + HMAC), enforcement against clock and reboot tricks (`license check`). [Guide](docs/license-guide.md), [requirement](docs/licensing.md) |
| `jwt` | issue and verify TPM-signed JWTs (RS256/ES256, kid = certificate fingerprint) |
| `serve` | HTTP attestation service plus a dark server-rendered web page (`/attest`, `/verify`, `/clock`) |
| `clock` | TPM time, reset/restart counters, lockout counter (tamper and drift checks) |
| `random` | random bytes from the TPM |
| `pcr list/read/extend` | read and extend Platform Configuration Registers |
| `ek list/show/create` | endorsement keys and their certificates |
| `idevid list/show` | manufacturer device-identity keys (IDevID / IAK) |
| `cert list/show` | X.509 certificates in NV (PEM or DER) |
| `nv list/read/write/define/undefine` | non-volatile storage indexes |
| `key list/show/create/flush/delete` | RSA-2048, ECC P-256, AES-128/256 keys |
| `hash` | hash data with the TPM (SHA-1/256/384/512) |
| `encrypt` / `decrypt` | RSA-OAEP (SHA-256) or AES-CFB |
| `sign` / `verify` | RSASSA or ECDSA; TPM or DER signature format |
| `quote` | signed attestation of PCR values |
| `docs` | built-in documentation and man-page generator |

Every command has `--help`, a docs page (`r2tpm docs <command>`) and a man page (`man r2tpm-<command>`).

### Output and scripting

```sh
r2tpm key list                      # aligned table
r2tpm key list --plain | cut -f1    # tab-separated, no header (stable)
r2tpm key list --json | jq -r '.items[].handle'   # JSON (stable)
```

Exit codes: `0` ok, `1` I/O, `2` usage, `3` no TPM device, `4` TPM error (wrong password, invalid signature…), `5` not found, `7` confirmation refused, `8` license expired, `9` license restricted mode. Details: `r2tpm docs exit-codes`.

### Safety

- Passwords are read **only from files** (`--auth-file`, `--owner-auth-file`, …), never from flags or environment variables.
- Destructive commands (`key delete`, `nv undefine`, `pcr extend` on PCRs 0–15) ask for confirmation; without a terminal they refuse unless you pass `--force`.
- Transient objects created by a command are always flushed.
- No network access, no telemetry.
- **Try destructive commands on a simulator first**, not on your machine's real TPM.

## Using a simulator

`--device tcp:HOST:PORT` talks to a software TPM such as swtpm, so you can experiment safely:

```sh
docker build -t rust2tpm-swtpm scripts/swtpm
docker run -d --rm -p 127.0.0.1:2321:2321 rust2tpm-swtpm
r2tpm --device tcp:127.0.0.1:2321 info
```

## Development

```sh
cargo test                  # unit tests (no TPM needed)
make swtpm-test             # integration tests against swtpm in Docker (needs docker, openssl)
make lint                   # clippy (Linux + Windows targets) and rustfmt check
make man                    # generate man pages into man/
```

`make swtpm-test` runs 56 checks, including OpenSSL interoperability for ECDSA, RSASSA and OAEP, and EK parity with `tpm2-tools`.

Project layout and rules:

| File | Contents |
|---|---|
| [AGENTS.md](AGENTS.md) | entry point for contributors and coding agents; hard rules |
| [docs/specification.md](docs/specification.md) | CLI grammar, exit codes, output and security contract |
| [docs/commands.md](docs/commands.md) | per-command reference |
| [docs/architecture.md](docs/architecture.md) | layers, module map, dependency policy, how to add a command |
| [docs/features.md](docs/features.md) | roadmap and status |
| [docs/guideline.md](docs/guideline.md) | CLI design rules, adapted from [clig.dev](https://clig.dev) |

## Contributing

Contributions are welcome: bug reports (especially from real TPMs and from Windows), docs fixes, and features from [docs/features.md](docs/features.md).

Before opening a pull request:

1. Read [AGENTS.md](AGENTS.md) and [docs/guideline.md](docs/guideline.md).
2. **Keep the dependency count at one (`clap`).** A new crate needs a written justification in [docs/architecture.md](docs/architecture.md).
3. Update the docs topic in `src/docs.rs` and the spec/features docs together with behaviour; a test fails if a command has no docs topic.
4. Run `cargo test`, `make lint` and `make swtpm-test`.

When reporting a bug, include `r2tpm --version`, your OS, the TPM vendor (`r2tpm info`) and the command with `--debug` output (it shows command and response codes, never secrets).

## Limitations

- Not yet tested on physical TPMs or on Windows/TBS.
- No interactive no-echo password prompt yet; use `--auth-file`. Passwords are sent in a plain password session, so use them only with a local TPM or simulator.
- NV indexes and keys that require a policy session are not supported.
- `ek`/`idevid` discovery scans the standard persistent-handle and NV ranges; the IDevID ranges are best-effort and not yet verified against the TCG specification.
- `encrypt`, `decrypt` and `sign` read the whole input into memory.
- No ECC P-384 EK; no restricted attestation keys (quote clock and counters are obfuscated by the TPM for ordinary keys).
- Linux and Windows on x86_64 only.

## License

Licensed under the [Apache License 2.0](LICENSE). See also [NOTICE](NOTICE), [SECURITY.md](SECURITY.md) (including how to verify release signatures) and [CONTRIBUTING.md](CONTRIBUTING.md).

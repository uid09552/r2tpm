# AGENTS.md — rust2tpm

Minimal-dependency Rust CLI for TPM 2.0 (list EKs/certificates/IDevID, encrypt/decrypt, sign, NV, PCR, quote …).
Read this file first, then only the docs you need.

| Doc | Read it when |
|---|---|
| [docs/specification.md](docs/specification.md) | Deciding *what* the tool must do: CLI grammar, exit codes, output contracts, security rules. Source of truth for behaviour. |
| [docs/commands.md](docs/commands.md) | Exact synopsis, flags, output and errors of each command. |
| [docs/architecture.md](docs/architecture.md) | Deciding *where* code goes: layers, module map, dependency policy, how to add a command. |
| [docs/features.md](docs/features.md) | Picking work: per-command status (planned / in progress / done) and acceptance criteria. |
| [docs/guideline.md](docs/guideline.md) | Writing any user-facing behaviour: help, output, errors, flags. Adapted from clig.dev. |

## Hard rules
1. **One runtime dependency: `clap`.** No tokio, serde, anyhow, hex, tss-esapi, openssl. Adding a crate needs a written justification in docs/architecture.md ("Dependency policy") and user approval.
2. **No C libraries.** TPM protocol is implemented in pure Rust over `/dev/tpmrm0`.
3. **Follow docs/guideline.md.** stdout = data, stderr = messages, stable exit codes, `--json`/`--plain`, no prompts without a TTY, no secrets in flags or env.
4. **Spec first.** Change docs/specification.md (and features.md status) in the same change as behaviour.
5. **Docs are code.** Every command and every printed table column is documented in `src/docs.rs` (terminal `r2tpm docs` and man pages come from it). A test fails if a CLI command has no topic; update the topic with the change.
6. **Never run destructive TPM commands** (`clear`, `nv undefine`, `key create/delete`, `ek create --persist`) against a real TPM during development; use swtpm (`--device tcp:127.0.0.1:PORT`, see architecture.md → Testing).

## Commands
```
make all                        # linux + windows release builds (see Makefile)
make man                        # generate man/ pages;  make install installs binary + man pages
make sign PFX=signing.pfx       # Authenticode-sign the Windows exe; password via PFX_PASSWORD env, never committed
cargo build
cargo test                      # unit tests use a mock Transport, no hardware
make swtpm-test                 # integration tests against swtpm in Docker (needs docker, openssl)
cargo run -- random -n 16       # needs /dev/tpmrm0 (or --device)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Definition of done
Tests pass (mock transport + swtpm where relevant), clippy clean, `--help` text updated, docs/features.md status updated, behaviour matches guideline.md.

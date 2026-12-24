# Architecture

## 1. Decision: pure-Rust TPM stack, `clap` only
| Option | Verdict |
|---|---|
| `tss-esapi` crate | Rejected: links `libtss2-*` C libraries, heavy dependency tree, breaks "single binary". |
| Shell out to `tpm2-tools` | Rejected: defeats the purpose. |
| **Own marshalling over `/dev/tpmrm0`** | **Chosen.** A TPM command is `tag|size|code|handles|auth area|params`; the subset we need is small and well specified (TPM 2.0 Part 1–3). |

Cost accepted: we write and test the marshalling and crypto-adjacent glue ourselves. Mitigation: typed command layer, byte-exact unit tests against known vectors, swtpm integration tests.

## 2. Dependency policy
- Runtime: `clap` (features: `derive std help usage error-context suggestions env`). Nothing else.
- Anything not in the TPM itself and needed on the host side (SHA-2 for session HMACs, AES, RSA-OAEP *public* operations, X.509/DER parsing, PEM/base64) is **hand-written in-tree** only if small and test-vectored; otherwise the TPM does it (`Hash`, `HMAC`, `RSA_Encrypt` all run on the TPM) — prefer that.
- Dev-dependencies are allowed but keep to zero where possible.
- Adding a runtime crate requires: written reason here, check of its transitive tree (`cargo tree`), user approval.
- Open decision (needs user input): once we implement HMAC/policy sessions and X.509 parsing, is a tiny vetted crate (e.g. `sha2`) preferable to in-tree code?

## 3. Layers
```
main.rs            parse args, build Ctx, map Error -> stderr + exit code
  cli.rs           clap definitions ONLY (no logic)
  commands/        one module per noun; orchestrates tpm/ + formatting
  output.rs        stdout/stderr discipline, format selection, tables, key/value, hex
  docs.rs          built-in documentation: terminal pages + man-page (roff) generator, one source
  error.rs         Error enum, exit-code mapping, hints
  tpm/
    mod.rs         `Transport` trait (bytes in, bytes out)
    device.rs      Linux /dev/tpmrm0 transport (cfg(unix))
    tbs.rs         Windows TBS transport via tbs.dll FFI (cfg(windows))
    tcp.rs         raw TCP stream to a simulator (swtpm), `--device tcp:HOST:PORT`
    public.rs      TPMT_PUBLIC parsing, SubjectPublicKeyInfo
    keys.rs        key lifecycle, hash, sign/verify, RSA/AES crypto
    sig.rs         TPMT_SIGNATURE <-> DER
    marshal.rs     big-endian Reader/Writer, TPM2B helpers
    command.rs     typed commands: build -> transact -> parse
    types.rs       handles, algorithm names, response-code names
    (planned)  session.rs password / HMAC / policy sessions
    (planned)  cert.rs    NV certificate discovery, minimal DER length walker
    (planned)  sim.rs     swtpm socket transport (tests only, cfg(test) / feature)
```
Dependency direction: `main → commands → tpm`, `commands → output`. `tpm/` never prints and never depends on `cli`/`commands`.

## 4. Key conventions
- **`Transport` is the seam.** All TPM code takes `&mut dyn Transport`; unit tests use a scripted mock that returns canned response bytes.
- **Errors:** one `Error` enum; library code returns `Result`, never `unwrap()` on TPM/user data; `main` is the only place that prints errors and exits.
- **Response codes** are decoded to names (`TPM_RC_AUTH_FAIL`, …) with a plain-English hint where known.
- **Resource hygiene:** commands that load transient objects wrap them in a guard that flushes on drop.
- **No global state**; `Ctx` carries output config and device path.
- **Lazy device open** (`Ctx::transport`) so help/usage never touch hardware.

## 5. Adding a command
1. Add status + acceptance criteria in features.md; update specification.md if the contract changes.
2. Add clap types in `cli.rs` (flags per guideline.md; help text with an example).
3. Add typed TPM command(s) + unit tests with mock bytes in `tpm/command.rs`.
4. Add `commands/<noun>.rs` with `run(ctx, args)`; wire in `commands/mod.rs` (replaces the `nyi` stub).
5. Support human, `--plain`, `--json` output.
6. swtpm integration test (where applicable). Update features.md status.

## 6. Testing
- **Unit:** `cargo test` — marshalling round-trips, command builders/parsers against byte vectors, error mapping. No hardware needed.
- **Integration:** `make swtpm-test` (`scripts/swtpm-test.sh`) starts swtpm in Docker (`scripts/swtpm/Dockerfile`), points the binary at it with `--device tcp:…`, and asserts behaviour, exit codes and OpenSSL interoperability. Never test destructive commands on a real TPM.
- **CLI contract tests (planned):** assert exit codes, stdout/stderr split, `--json` shape, `--help` examples.

## 7. Release
`cargo build --release` → single static-ish binary (LTO, stripped, `panic=abort`). Targets: x86_64 and aarch64 Linux (musl optional). Distribute as a tarball; uninstall = delete the binary.

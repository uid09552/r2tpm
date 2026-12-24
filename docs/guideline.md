# CLI Guideline

Adapted from the *Command Line Interface Guidelines* (clig.dev — Prasad, Firshman, Tashian, Parish). This is the design bar for every user-facing behaviour in r2tpm. Rule IDs (e.g. **B1**) can be cited in reviews. Rust/clap notes are marked →.

## Philosophy
1. **Human-first**, machine-friendly second — but never machine-hostile (`--plain`, `--json`).
2. **Simple parts that work together:** stdin/stdout/stderr, exit codes, pipes, `-` for stdio.
3. **Consistent** with existing CLI conventions; break them only deliberately.
4. **Say just enough:** never silent for long, never a wall of noise.
5. **Discoverable:** examples in help, suggest next commands, suggest fixes.
6. **Conversational:** assume trial-and-error; make each error a nudge toward the right command.
7. **Robust** (and *feel* robust): validate early, no stack traces, idempotent where possible.
8. **Empathic:** the tool is on the user's side. Chaos is allowed only with intention.

## The Basics (non-negotiable)
- **B1** Use an argument-parsing library → **clap (derive)**. No hand-rolled parsing.
- **B2** Exit 0 on success, non-zero on failure; map failure modes to distinct codes (spec §4).
- **B3** Primary/machine-readable output → **stdout**.
- **B4** Messages, logs, errors, progress → **stderr**.

## Help
- **H1** `-h`/`--help` shows full help, ignoring other args; works on every subcommand. Never overload `-h`.
- **H2** Run with missing required args → concise help (description, 1–2 examples, key flags, "use --help"). → `arg_required_else_help = true`.
- **H3** Lead with **examples**; show real output if short. Most common flags/commands first.
- **H4** Provide a support path (issues URL) and link to web docs in top-level help.
- **H5** Typo → suggest ("did you mean `ek list`?") but **don't auto-run** the correction. → clap `suggestions`.
- **H6** If a command expects piped stdin and stdin is a TTY, print help/hint and exit instead of hanging.
- **H7** Format help for scanning (headings), without escape codes when piped.

## Documentation
- **D1** Web docs (searchable, linkable) and terminal docs (`--help`, later `help <topic>`/man page).
- **D2** Docs live in-repo, versioned with the code; update with every behaviour change.

## Output
- **O1** Human-readable by default; detect TTY with `std::io::IsTerminal`, per stream.
- **O2** `--json` → structured output; `--plain` → one record per line, tab-separated, no wrapping (so `grep`/`awk` work).
- **O3** On success print something brief; silence only with `-q`. Err on the side of less.
- **O4** If state changed, say what changed. Make current state easy to see (`info`, `key list`, `nv list`).
- **O5** Suggest the next command where it helps learning.
- **O6** Crossing the program boundary (reading files not named by the user, network) must be explicit. r2tpm: no network at all.
- **O7** Colour with intention; disable when stream is not a TTY, `NO_COLOR` non-empty, `TERM=dumb`, or `--no-color`. Check stdout and stderr separately.
- **O8** No animation when stdout is not a TTY (CI logs).
- **O9** Symbols/emoji only where they add clarity. Default to none in TPM data output.
- **O10** No developer-only output by default; put it behind `--debug`.
- **O11** Don't treat stderr as a log file: no `ERR`/`WARN` prefixes or timestamps except in `--debug`.
- **O12** Use a pager only if stdout is a TTY and output is long (`less -FIRX`); not needed in v1.

## Errors
- **E1** Catch expected errors and rewrite them for humans: what failed, why, what to do. e.g. `cannot open /dev/tpmrm0: permission denied — add yourself to the 'tss' group or pass --device`.
- **E2** High signal-to-noise: group repeated errors under one header.
- **E3** Put the most important information last (where the eye lands); red sparingly.
- **E4** Unexpected error → short message + how to report; details only with `--debug`. Never print Rust backtraces/`Debug` dumps by default (`panic = "abort"` + no `unwrap()` on external data).
- **E5** TPM response codes are decoded to names and hints, with the raw hex retained.
- **E6** Make bug reports easy: include version and a pre-filled issue link.

## Arguments & flags
- **A1** Prefer flags to positional args; at most one positional kind per command (`cert show INDEX` is the exception because it is the primary object).
- **A2** Every flag has a long form; short forms only for common flags.
- **A3** Use standard names: `-a/--all`, `-d/--debug`, `-f/--force`, `--json`, `-h/--help`, `-n/--dry-run`, `--no-input`, `-o/--output`, `-q/--quiet`, `--version`. Don't use `-v` for verbose.
- **A4** Sensible defaults: the default should be right for most users.
- **A5** Prompt for missing input **only on a TTY**; always provide a flag/arg alternative; never require a prompt.
- **A6** Confirm dangerous actions: mild → maybe; moderate (NV undefine, key delete) → confirm or `--force`; severe (TPM clear) → type the name or `--confirm=NAME`. Offer `--dry-run`.
- **A7** `-` means stdin/stdout for file args.
- **A8** Optional-value flags accept the word `none`, not an empty string.
- **A9** Flags, args, and subcommands are order-independent (clap `global = true`).
- **A10** **Never read secrets from flags or env vars.** Use `--auth-file`, `--auth-fd`, stdin, or a no-echo prompt.
- **A11** Validate input early (before touching hardware) with understandable errors; use clap value parsers for handles, algorithms, hex.

## Interactivity
- **I1** Prompts/interactive elements only when stdin is a TTY.
- **I2** `--no-input` disables all prompts; if input is needed, fail and name the flag to pass.
- **I3** Password prompts don't echo.
- **I4** Make it clear how to escape; Ctrl-C always works.

## Subcommands
- **S1** Noun-verb: `r2tpm ek list`, `nv read`. Same verbs mean the same thing everywhere (`list`, `show`, `create`, `delete`, `read`, `write`).
- **S2** Consistent flags, output format, and naming across subcommands.
- **S3** No ambiguous pairs (`update` vs `upgrade`).
- **S4** No catch-all subcommand; no implicit abbreviations. Aliases are explicit and permanent.

## Robustness
- **R1** Validate input; fail early; understandable messages.
- **R2** Responsive > fast: print something within 100 ms before slow work (key creation, large NV reads).
- **R3** Show progress for long operations; if hidden behind a progress indicator, print the logs on failure.
- **R4** Time out (`--timeout`, sensible default); never hang forever.
- **R5** Recoverable & idempotent: re-running after a transient failure picks up cleanly.
- **R6** **Crash-only:** no cleanup required after interruption; leftover state is reclaimed on next run (TPM resource manager flushes transients on close).
- **R7** Expect misuse: scripts, many parallel instances, odd environments.

## Future-proofing
- **F1** Interfaces (subcommands, flags, env vars, exit codes, `--json/--plain`) are promises. Keep changes additive.
- **F2** Warn in-program before breaking changes, with the migration path; stop warning once the user has migrated.
- **F3** Human output may change; scripts should use `--json`/`--plain`. Say so in docs.
- **F4** No time bombs: no dependency on external services at runtime.

## Signals
- **G1** Ctrl-C (SIGINT): say something immediately, exit fast; bound any cleanup with a timeout; a second Ctrl-C skips cleanup.
- **G2** Assume the previous run was killed without cleanup (R6).

## Configuration & environment
- **C1** Precedence: flags > environment > project config > user config > system config. v1 has flags + env only.
- **C2** Env var names: `R2TPM_*`, uppercase/digits/underscore. Single-line values.
- **C3** Honour general-purpose vars: `NO_COLOR`, `TERM`, `TMPDIR`, `PAGER`, `COLUMNS`/`LINES`, `HOME`. Don't hijack common names.
- **C4** If config files are added, follow XDG (`$XDG_CONFIG_HOME/r2tpm/`), and never silently modify config that isn't ours.
- **C5** **No secrets in environment variables** (they leak via `/proc`, logs, `docker inspect`, `systemctl show`).

## Naming
- **N1** Binary: lowercase, short, memorable, easy to type (`r2tpm`; shorter alias under discussion — features.md).

## Distribution
- **P1** Single binary, no runtime deps beyond libc; easy uninstall (delete the file) — state it in install docs.

## Analytics
- **T1** **No telemetry.** Don't phone home. (If ever considered: opt-in, explicit, documented.)

## Review checklist (copy into PRs)
- [ ] stdout holds only data; messages on stderr
- [ ] exit code correct and documented
- [ ] `--help` has an example; no-arg run shows concise help
- [ ] `--json` and `--plain` supported for list/show commands
- [ ] no prompt without TTY; `--no-input` honoured; destructive ops gated
- [ ] no secrets via flags/env; no secrets in `--debug`
- [ ] errors say what/why/what-to-do
- [ ] input validated before opening the device
- [ ] transient TPM handles flushed on all paths
- [ ] no new dependency (or justified in architecture.md)
- [ ] spec + features.md updated

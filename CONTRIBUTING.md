# Contributing

Read [AGENTS.md](AGENTS.md) and [docs/guideline.md](docs/guideline.md) first.

- Build and check: `make lint test`; integration tests: `make swtpm-test` (Docker).
- Never test destructive commands on a real TPM; use the swtpm simulator.
- New runtime dependencies need a justification in `docs/architecture.md`.
- Every CLI command needs a topic in `src/docs.rs` (a test enforces it).
- By contributing you agree your work is licensed under Apache-2.0.

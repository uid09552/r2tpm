# r2tpm build targets. `make help` lists them.
BIN        := r2tpm
LINUX_TGT  := x86_64-unknown-linux-gnu
WIN_TGT    := x86_64-pc-windows-gnu
DIST       := dist

# Code signing (Windows only). Override on the command line or in the environment.
SIGNTOOL     ?= signtool
PFX          ?= signing.pfx
TIMESTAMP_URL ?= http://timestamp.digicert.com
WIN_EXE      := target/$(WIN_TGT)/release/$(BIN).exe
# Under WSL signtool.exe needs a Windows-style path.
WIN_EXE_ARG  := $(shell command -v wslpath >/dev/null 2>&1 && wslpath -w $(WIN_EXE) || echo $(WIN_EXE))
VERSION    := $(shell sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -1)

.PHONY: keys man install uninstall sign swtpm-test help all build release linux windows test lint fmt dist clean

help:            ## Show this help
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

all: linux windows  ## Build release binaries for Linux and Windows

build:           ## Debug build for the host
	cargo build

release:         ## Optimised build for the host
	cargo build --release

linux:           ## Release build for Linux x86_64
	cargo build --release --target $(LINUX_TGT)

windows:         ## Release build for Windows x86_64 (needs mingw-w64: x86_64-w64-mingw32-gcc)
	@command -v x86_64-w64-mingw32-gcc >/dev/null || { echo "missing mingw-w64 (apt install gcc-mingw-w64-x86-64)"; exit 1; }
	@rustup target list --installed | grep -q $(WIN_TGT) || rustup target add $(WIN_TGT)
	cargo build --release --target $(WIN_TGT)

PREFIX ?= $(HOME)/.local

MANDIR := man

man: build       ## Generate man pages into man/ (from the built-in docs)
	target/debug/$(BIN) docs --man-dir $(MANDIR)

install: linux man  ## Install binary to $(PREFIX)/bin and man pages to $(PREFIX)/share/man
	install -d $(PREFIX)/bin $(PREFIX)/share/man/man1 $(PREFIX)/share/man/man7
	install -m 755 target/$(LINUX_TGT)/release/$(BIN) $(PREFIX)/bin/$(BIN)
	install -m 644 $(MANDIR)/*.1 $(PREFIX)/share/man/man1/
	install -m 644 $(MANDIR)/*.7 $(PREFIX)/share/man/man7/
	@echo "installed $(PREFIX)/bin/$(BIN) and man pages  (try: man r2tpm, r2tpm docs; remove with: make uninstall)"

uninstall:       ## Remove the installed binary and man pages
	rm -f $(PREFIX)/bin/$(BIN) $(PREFIX)/share/man/man1/r2tpm*.1 $(PREFIX)/share/man/man7/r2tpm-*.7

sign: windows    ## Authenticode-sign the Windows exe (needs signtool, PFX=signing.pfx, PFX_PASSWORD=...)
	@test -f "$(PFX)" || { echo "missing certificate: $(PFX) (set PFX=path/to/signing.pfx)"; exit 1; }
	@test -n "$$PFX_PASSWORD" || { echo "PFX_PASSWORD is not set (export it for this command only; do not commit it)"; exit 1; }
	@command -v "$(SIGNTOOL)" >/dev/null || { echo "signtool not found (install the Windows SDK; under WSL use SIGNTOOL=signtool.exe)"; exit 1; }
	@echo "signing $(WIN_EXE)"
	@"$(SIGNTOOL)" sign /fd SHA256 /td SHA256 /tr $(TIMESTAMP_URL) /f "$(PFX)" /p "$$PFX_PASSWORD" "$(WIN_EXE_ARG)"
	@"$(SIGNTOOL)" verify /pa "$(WIN_EXE_ARG)"

keys:            ## Generate release signing keys into keys/ (git-ignored; copy to GitHub secrets)
	scripts/gen-signing-keys.sh

test:            ## Run unit tests (host)
	cargo test

swtpm-test: build  ## Integration tests against swtpm in Docker (needs docker, openssl)
	scripts/swtpm-test.sh target/debug/$(BIN)

lint:            ## clippy (Linux + Windows targets) and format check
	cargo clippy --all-targets -- -D warnings
	cargo clippy --target $(WIN_TGT) -- -D warnings
	cargo fmt --check

fmt:             ## Format sources
	cargo fmt

dist: all        ## Package binaries into dist/
	mkdir -p $(DIST)
	tar -C target/$(LINUX_TGT)/release -czf $(DIST)/$(BIN)-$(VERSION)-linux-x86_64.tar.gz $(BIN)
	cd target/$(WIN_TGT)/release && python3 -m zipfile -c ../../../$(DIST)/$(BIN)-$(VERSION)-windows-x86_64.zip $(BIN).exe

clean:           ## Remove build output
	cargo clean
	rm -rf $(DIST)

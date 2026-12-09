GO ?= go
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
UNAME_S := $(shell uname -s)

.PHONY: build helpers touch passphrase test vet hooks run clean install uninstall notify

build:
	mkdir -p bin
	$(GO) build -mod=vendor -o bin/gatehouse ./cmd/gatehouse

test:
	$(GO) test -mod=vendor ./...

vet:
	$(GO) vet -mod=vendor ./...

hooks:
	./scripts/install-git-hooks.sh

touch:
	mkdir -p bin
	swiftc -O -framework Security -framework LocalAuthentication -o bin/gatehouse-touch cmd/gatehouse-touch/main.swift
	codesign --force --sign - bin/gatehouse-touch

passphrase:
	mkdir -p bin
	$(GO) build -mod=vendor -o bin/gatehouse-passphrase ./cmd/gatehouse-passphrase

# Local confirmation helpers. `make build` stays Go-only; run this after it.
helpers: touch passphrase

# Optional native approval popup (Rust + Rune). Requires a Rust toolchain; it is
# not part of `build`, `test`, `install`, or the Go release path.
notify:
	@command -v cargo >/dev/null || { echo "cargo not found: install Rust (https://rustup.rs) to build the optional notifier"; exit 1; }
	cd tools/gatehouse-notify && cargo build --release
	mkdir -p bin
	cp -f tools/gatehouse-notify/target/release/gatehouse-notify bin/gatehouse-notify
	@echo "Built bin/gatehouse-notify"

# Install the gatehouse binary and local proof helpers into $(BINDIR)
# (default: ~/.local/bin). macOS also installs the Swift Touch ID helper; Linux
# installs only the Go binaries.
install: build passphrase
ifeq ($(UNAME_S),Darwin)
install: touch
endif
	@mkdir -p "$(BINDIR)"
	install -m 0755 bin/gatehouse "$(BINDIR)/gatehouse"
	install -m 0755 bin/gatehouse-passphrase "$(BINDIR)/gatehouse-passphrase"
	@if [ -x bin/gatehouse-notify ]; then install -m 0755 bin/gatehouse-notify "$(BINDIR)/gatehouse-notify"; echo "Installed optional gatehouse-notify into $(BINDIR)"; fi
ifeq ($(UNAME_S),Darwin)
	install -m 0755 bin/gatehouse-touch "$(BINDIR)/gatehouse-touch"
endif
	@echo "Installed gatehouse binaries into $(BINDIR)"
	@echo "Add that directory to PATH if it is not already there:"
	@echo '  export PATH="$(BINDIR):$$PATH"'
	@echo "Next:"
	@echo "  gatehouse serve --open-if-unconfigured"
	@echo "  gatehouse service install"

# Remove the installed binaries. State, the launchd service, and Keychain keys
# are deliberately left untouched.
uninstall:
	rm -f "$(BINDIR)/gatehouse" "$(BINDIR)/gatehouse-passphrase" "$(BINDIR)/gatehouse-touch" "$(BINDIR)/gatehouse-notify"
	@echo "Removed gatehouse binaries from $(BINDIR); state, service, and Keychain keys are unchanged."

run:
	$(GO) run -mod=vendor ./cmd/gatehouse serve

clean:
	rm -rf bin

GO ?= go
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
UNAME_S := $(shell uname -s)

.PHONY: build helpers touch passphrase test vet run clean install uninstall

build:
	mkdir -p bin
	$(GO) build -mod=vendor -o bin/gatehouse ./cmd/gatehouse

test:
	$(GO) test -mod=vendor ./...

vet:
	$(GO) vet -mod=vendor ./...

touch:
	mkdir -p bin
	swiftc -O -framework Security -framework LocalAuthentication -o bin/gatehouse-touch cmd/gatehouse-touch/main.swift
	codesign --force --sign - bin/gatehouse-touch

passphrase:
	mkdir -p bin
	$(GO) build -mod=vendor -o bin/gatehouse-passphrase ./cmd/gatehouse-passphrase

# Local confirmation helpers. `make build` stays Go-only; run this after it.
helpers: touch passphrase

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
	rm -f "$(BINDIR)/gatehouse" "$(BINDIR)/gatehouse-passphrase" "$(BINDIR)/gatehouse-touch"
	@echo "Removed gatehouse binaries from $(BINDIR); state, service, and Keychain keys are unchanged."

run:
	$(GO) run -mod=vendor ./cmd/gatehouse serve

clean:
	rm -rf bin

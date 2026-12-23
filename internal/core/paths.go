package core

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/matglas/gatehouse/internal/passphrase"
)

// Home is the current user's home directory, resolved once at startup.
var Home = homeDir()

// Root is the state directory: GATEHOUSE_STATE or ~/.local/state/gatehouse.
var Root = envOr("GATEHOUSE_STATE", filepath.Join(Home, ".local", "state", "gatehouse"))

// Socket is the UI Unix socket: GATEHOUSE_SOCKET or <Root>/ui.sock.
var Socket = envOr("GATEHOUSE_SOCKET", filepath.Join(Root, "ui.sock"))

// Profile is the default nono profile: GATEHOUSE_PROFILE or "default".
var Profile = envOr("GATEHOUSE_PROFILE", "default")

// DefaultUser is the default actor name for decisions and admin actions: $USER
// if set, else "operator". Callers that honor GATEHOUSE_USER let it win over
// this value.
func DefaultUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "operator"
}

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "."
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Paths is the set of state locations under one root.
type Paths struct {
	Root        string
	Requests    string
	Runbooks    string
	Status      string
	Decisions   string
	Leases      string
	Outputs     string
	Drafts      string
	Tokens      string
	Denials     string
	AgentTokens string
	Secrets     string
	Vault       string
	Journal     string
	Passkey     string
	TouchKey    string
	Passphrase  string
	SetupCode   string
	// PassphraseSetupCode gates the loopback-only shared-passphrase /setup page;
	// it is distinct from SetupCode, which gates WebAuthn passkey registration.
	PassphraseSetupCode string
	Counter             string
	Socket              string
}

// DirsFor derives every path under root.
func DirsFor(root string) Paths {
	socket := os.Getenv("GATEHOUSE_SOCKET")
	if socket == "" {
		socket = filepath.Join(root, "ui.sock")
	}
	return Paths{
		Root:                root,
		Requests:            filepath.Join(root, "requests"),
		Runbooks:            filepath.Join(root, "runbooks"),
		Status:              filepath.Join(root, "status"),
		Decisions:           filepath.Join(root, "decisions"),
		Leases:              filepath.Join(root, "leases"),
		Outputs:             filepath.Join(root, "outputs"),
		Drafts:              filepath.Join(root, "profile-drafts"),
		Tokens:              filepath.Join(root, "tokens"),
		Denials:             filepath.Join(root, "denials"),
		AgentTokens:         filepath.Join(root, "agent-tokens"),
		Secrets:             filepath.Join(root, "secrets"),
		Vault:               filepath.Join(root, "vault.json"),
		Journal:             filepath.Join(root, "journal.jsonl"),
		Passkey:             filepath.Join(root, "passkey.json"),
		TouchKey:            filepath.Join(root, "touch.pub"),
		Passphrase:          passphrase.Path(root),
		SetupCode:           filepath.Join(root, "passkey.setup-code"),
		PassphraseSetupCode: filepath.Join(root, "passphrase.setup-code"),
		Counter:             filepath.Join(root, "counter"),
		Socket:              socket,
	}
}

// DefaultPaths returns the paths for the process-wide Root.
func DefaultPaths() Paths {
	return DirsFor(Root)
}

// Mkdirs creates every state directory with mode 0700.
func Mkdirs(p Paths) error {
	for _, d := range []string{
		p.Root,
		p.Requests,
		p.Runbooks,
		p.Status,
		p.Decisions,
		p.Leases,
		p.Outputs,
		p.Drafts,
		p.Tokens,
		p.AgentTokens,
		p.Denials,
		p.Secrets,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		// MkdirAll does not tighten an existing directory; do it explicitly.
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Ensure creates the default state directories.
func Ensure() error {
	return Mkdirs(DefaultPaths())
}

// Expand expands ~ and resolves a relative path against base. An empty base
// means the user's home directory, matching the TypeScript default.
func Expand(p, base string) string {
	if p == "~" {
		p = Home
	} else if strings.HasPrefix(p, "~/") {
		p = filepath.Join(Home, p[2:])
	}
	if base == "" {
		base = Home
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(base, p))
}

// HomeShort abbreviates a path under the home directory with "~".
func HomeShort(p string) string {
	if strings.HasPrefix(p, Home) {
		return "~" + p[len(Home):]
	}
	return p
}

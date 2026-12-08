// Package config persists the small set of serve settings a human may change
// from the loopback-only /config page: the HTTP listen address and the default
// nono profile.
//
// The on-disk file is a sparse overlay. An absent key falls back to the
// environment (HOST, PORT, GATEHOUSE_PROFILE) and then to the historical
// default, so a serve started without a config file behaves exactly as before.
// Precedence is deliberately config > environment > default: launchd always
// sets the plist environment, and an environment-wins order would silently undo
// every change made from the page on the next restart.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// FileName is the config file under the state root.
const FileName = "config.json"

const (
	defaultHost    = "127.0.0.1"
	defaultPort    = 4137
	defaultProfile = "default"
)

// File is the sparse on-disk overlay. A zero value for a field means the key is
// absent and the environment default applies. Port is a pointer so an explicit
// "port": 0 can be rejected instead of being read as unset; the page never
// persists 0 because an ephemeral port cannot be looked up again.
type File struct {
	Host    string `json:"host,omitempty"`
	Port    *int   `json:"port,omitempty"`
	Profile string `json:"profile,omitempty"`
	// Notify enables the optional native approval popup supervised by serve.
	// A pointer distinguishes "absent, fall back" from an explicit false.
	Notify *bool `json:"notify,omitempty"`
}

// NewFile builds an overlay with an explicit port.
func NewFile(host string, port int, profile string) File {
	return File{Host: host, Port: &port, Profile: profile}
}

// Source names where an effective value came from.
type Source string

const (
	SourceDefault Source = "default"
	SourceEnv     Source = "env"
	SourceConfig  Source = "config"
)

// Settings is the effective configuration for one serve process.
type Settings struct {
	// Hosts is the normalized listen list. Host is the same list as a
	// comma-separated string for display and logging.
	Hosts         []string
	Host          string
	Port          int
	Profile       string
	Notify        bool
	HostSource    Source
	PortSource    Source
	ProfileSource Source
	NotifySource  Source
}

// Env is the environment used for keys the config file does not set. Passing
// the values explicitly keeps resolution testable and keeps this package from
// reading the process environment on its own.
type Env struct {
	Host    string
	Port    string
	Profile string
	Notify  string
}

// EnvFromOS reads HOST, PORT, GATEHOUSE_PROFILE, and GATEHOUSE_NOTIFY.
func EnvFromOS() Env {
	return Env{
		Host:    os.Getenv("HOST"),
		Port:    os.Getenv("PORT"),
		Profile: os.Getenv("GATEHOUSE_PROFILE"),
		Notify:  os.Getenv("GATEHOUSE_NOTIFY"),
	}
}

// Path returns root/config.json.
func Path(root string) string {
	return filepath.Join(root, FileName)
}

// Validate checks a value that may be written to disk. Empty fields are
// allowed because they mean "fall back".
func (f File) Validate() error {
	if f.Host != "" {
		if _, err := NormalizeHosts(f.Host); err != nil {
			return err
		}
	}
	if f.Port != nil {
		if err := ValidatePort(*f.Port); err != nil {
			return err
		}
	}
	if f.Profile != "" {
		if err := ValidateProfileName(f.Profile); err != nil {
			return err
		}
	}
	return nil
}

// Normalize returns the file with a canonical host list and trimmed values.
func (f File) Normalize() File {
	if hosts, err := NormalizeHosts(f.Host); err == nil {
		f.Host = strings.Join(hosts, ",")
	} else {
		f.Host = strings.Join(SplitHosts(f.Host), ",")
	}
	f.Profile = strings.TrimSpace(f.Profile)
	return f
}

// Read loads the overlay. A missing file yields an empty File and false.
func Read(root string) (File, bool, error) {
	raw, err := os.ReadFile(Path(root))
	if errors.Is(err, os.ErrNotExist) {
		return File{}, false, nil
	}
	if err != nil {
		return File{}, false, fmt.Errorf("config: read %s: %w", Path(root), err)
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return File{}, false, fmt.Errorf("config: parse %s: %w", Path(root), err)
	}
	f = f.Normalize()
	if err := f.Validate(); err != nil {
		return File{}, false, fmt.Errorf("config: %s: %w", Path(root), err)
	}
	return f, true, nil
}

// Write saves the overlay atomically with mode 0600. An empty File is written
// as {} rather than removed; absent keys still fall back to the environment.
func Write(root string, f File) error {
	f = f.Normalize()
	if err := f.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}
	raw = append(raw, '\n')

	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("config: create state directory: %w", err)
	}
	// MkdirAll does not tighten an existing directory.
	if err := os.Chmod(root, 0o700); err != nil {
		return fmt.Errorf("config: tighten state directory: %w", err)
	}
	return writeFileAtomic(Path(root), raw, 0o600)
}

// Resolve computes the effective settings. It fails on an unreadable,
// malformed, or invalid file rather than silently changing exposure.
func Resolve(root string, env Env) (Settings, File, error) {
	f, _, err := Read(root)
	if err != nil {
		return Settings{}, File{}, err
	}

	s := Settings{}
	rawHost, hostSource := defaultHost, SourceDefault
	switch {
	case f.Host != "":
		rawHost, hostSource = f.Host, SourceConfig
	case NormalizeHost(env.Host) != "":
		rawHost, hostSource = env.Host, SourceEnv
	}
	hosts, err := NormalizeHosts(rawHost)
	if err != nil {
		return Settings{}, File{}, err
	}
	s.Hosts, s.Host, s.HostSource = hosts, strings.Join(hosts, ","), hostSource

	switch {
	case f.Port != nil:
		s.Port, s.PortSource = *f.Port, SourceConfig
	case strings.TrimSpace(env.Port) != "":
		port, err := strconv.Atoi(strings.TrimSpace(env.Port))
		if err != nil || port < 0 || port > 65535 {
			return Settings{}, File{}, fmt.Errorf("invalid PORT %q", env.Port)
		}
		s.Port, s.PortSource = port, SourceEnv
	default:
		s.Port, s.PortSource = defaultPort, SourceDefault
	}

	switch {
	case f.Profile != "":
		s.Profile, s.ProfileSource = f.Profile, SourceConfig
	case strings.TrimSpace(env.Profile) != "":
		s.Profile, s.ProfileSource = strings.TrimSpace(env.Profile), SourceEnv
	default:
		s.Profile, s.ProfileSource = defaultProfile, SourceDefault
	}

	switch {
	case f.Notify != nil:
		s.Notify, s.NotifySource = *f.Notify, SourceConfig
	case strings.TrimSpace(env.Notify) != "":
		notify, err := parseBool(env.Notify)
		if err != nil {
			return Settings{}, File{}, fmt.Errorf("invalid GATEHOUSE_NOTIFY %q", env.Notify)
		}
		s.Notify, s.NotifySource = notify, SourceEnv
	default:
		s.Notify, s.NotifySource = false, SourceDefault
	}

	if err := ValidateProfileName(s.Profile); err != nil {
		return Settings{}, File{}, err
	}
	return s, f, nil
}

// parseBool accepts the small truthy/falsey vocabulary used by serve's
// environment switches.
func parseBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("expected 1/true/yes/on or 0/false/no/off")
	}
}

// NormalizeHost trims whitespace and the brackets some environment files use
// for IPv6 literals.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return h
}

// ValidateHost accepts an IP literal, localhost, or a wildcard address. A bare
// hostname other than localhost is refused: it would depend on resolver state
// and is easy to confuse with the wildcard.
func ValidateHost(host string) error {
	h := NormalizeHost(host)
	if h == "" {
		return errors.New("host must not be empty")
	}
	if strings.EqualFold(h, "localhost") {
		return nil
	}
	if net.ParseIP(h) == nil {
		return fmt.Errorf("host %q must be an IP address or localhost", host)
	}
	return nil
}

// IsLoopback reports whether host binds only the local machine. It is
// deliberately stricter than "the kernel accepted the bind": a wildcard address
// is not loopback.
func IsLoopback(host string) bool {
	h := strings.ToLower(NormalizeHost(host))
	if h == "" || h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// AllLoopback reports whether every host is loopback-only. An empty list is not
// loopback.
func AllLoopback(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	for _, host := range hosts {
		if !IsLoopback(host) {
			return false
		}
	}
	return true
}

// SplitHosts splits a comma- or whitespace-separated host list without
// validating it. It is used to turn a display string back into entries.
func SplitHosts(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if host := NormalizeHost(part); host != "" {
			out = append(out, host)
		}
	}
	return out
}

// NormalizeHosts parses, validates, and deduplicates a host list. A wildcard
// must be listed alone: a wildcard bind already covers the other addresses on
// its family, and asking the kernel to bind both would fail.
func NormalizeHosts(raw string) ([]string, error) {
	parts := SplitHosts(raw)
	if len(parts) == 0 {
		return nil, errors.New("host must not be empty")
	}
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	wildcard := ""
	for _, part := range parts {
		if err := ValidateHost(part); err != nil {
			return nil, err
		}
		host := NormalizeHost(part)
		switch host {
		case "0.0.0.0", "::":
			if wildcard != "" && wildcard != host {
				return nil, errors.New("list one wildcard or specific hosts, not both")
			}
			wildcard = host
		}
		key := strings.ToLower(host)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, host)
	}
	if wildcard != "" && len(out) > 1 {
		return nil, fmt.Errorf("wildcard %s already covers every address; list it alone", wildcard)
	}
	return out, nil
}

// ValidatePort checks a port that may be persisted. 0 is refused: an ephemeral
// port cannot be looked up again by `gatehouse open` or the service.
func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d must be between 1 and 65535", port)
	}
	return nil
}

// ValidateProfileName enforces a conservative file-name shape. The name is used
// directly as a nono profile argument and as a file name under the nono profile
// directory, so path separators and leading dots are refused.
func ValidateProfileName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("profile must not be empty")
	}
	if len(name) > 128 {
		return fmt.Errorf("profile %q is longer than 128 characters", name)
	}
	if strings.HasPrefix(name, ".") {
		return fmt.Errorf("profile %q must not start with a dot", name)
	}
	for _, r := range name {
		ok := r == '.' || r == '_' || r == '-' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return fmt.Errorf("profile %q may contain only letters, digits, '.', '_', and '-'", name)
		}
	}
	return nil
}

// ProfileDir is where nono installs profile files.
func ProfileDir(home string) string {
	return filepath.Join(home, ".config", "nono", "profiles")
}

// Profiles lists installed profile names under dir, sorted and deduplicated.
// An unreadable directory yields nil: the page then offers only the current
// profile and explains why.
func Profiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		for _, ext := range []string{".json", ".yaml", ".yml"} {
			if !strings.HasSuffix(name, ext) {
				continue
			}
			base := strings.TrimSuffix(name, ext)
			if ValidateProfileName(base) != nil || seen[base] {
				continue
			}
			seen[base] = true
			out = append(out, base)
			break
		}
	}
	sort.Strings(out)
	return out
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("config: create temp file: %w", err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()

	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("config: chmod temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("config: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("config: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("config: close temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("config: rename temp file: %w", err)
	}
	cleanup = false

	// Persist the directory entry; a failure here does not invalidate the
	// file, so it is best effort.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

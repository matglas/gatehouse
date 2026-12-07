// Package openui builds gatehouse UI URLs and opens them in the platform's
// default browser. The opener is injectable so tests never launch a browser.
package openui

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strconv"

	"github.com/matglas/gatehouse/internal/passphrase"
)

// DefaultPort mirrors the serve default when PORT is unset.
const DefaultPort = 4137

// URL returns the loopback UI base URL for port.
func URL(port int) string {
	return fmt.Sprintf("http://localhost:%d", port)
}

// SetupURL returns the loopback first-run setup URL for port.
func SetupURL(port int) string {
	return URL(port) + "/setup"
}

// PortFromAddr extracts the actual TCP port from a listener address. The host
// is deliberately ignored: the browser URL always uses localhost, even when
// the UI is bound to a wildcard or mesh address.
func PortFromAddr(addr string) (int, error) {
	_, raw, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("openui: parse listener address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("openui: invalid port %q in listener address %q", raw, addr)
	}
	return port, nil
}

// SetupURLForAddr returns the setup URL for a bound listener address.
func SetupURLForAddr(addr string) (string, error) {
	port, err := PortFromAddr(addr)
	if err != nil {
		return "", err
	}
	return SetupURL(port), nil
}

// Runner runs an opener command without a shell. Tests substitute a fake.
type Runner func(name string, args ...string) error

// Exec runs name with args via exec.Command. No shell is involved.
func Exec(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

// Command returns the platform opener argv for rawURL.
func Command(goos, rawURL string) (string, []string, error) {
	switch goos {
	case "darwin":
		return "/usr/bin/open", []string{rawURL}, nil
	case "linux":
		return "xdg-open", []string{rawURL}, nil
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", rawURL}, nil
	default:
		return "", nil, fmt.Errorf("openui: opening a browser is unsupported on %s", goos)
	}
}

// Open opens rawURL with the current platform's opener.
func Open(rawURL string, run Runner) error {
	return OpenFor(runtime.GOOS, rawURL, run)
}

// OpenFor opens rawURL with the opener selected for goos.
func OpenFor(goos, rawURL string, run Runner) error {
	name, args, err := Command(goos, rawURL)
	if err != nil {
		return err
	}
	if run == nil {
		return errors.New("openui: no opener configured")
	}
	return run(name, args...)
}

// ShouldOpen reports whether first-run setup should open a browser. Dev mode
// never opens the setup page, and a valid shared passphrase suppresses it. A
// missing or invalid passphrase record leaves setup needed.
func ShouldOpen(dev bool, passphrasePath string) bool {
	if dev {
		return false
	}
	_, err := passphrase.ReadFile(passphrasePath)
	return err != nil
}

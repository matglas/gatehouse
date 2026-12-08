// Package notifier supervises the optional native approval popup as a child of
// serve. Keeping it a child means it inherits serve's environment: when serve
// runs outside nono (the normal deployment), so does the popup, and clicking a
// card can hand the request URL to the browser.
//
// The child is read-only. It polls /inbox/notify and never approves or
// executes anything; every decision still happens in the UI with its normal
// proof ceremony.
package notifier

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures one notifier supervisor.
type Config struct {
	// Bin is an explicit gatehouse-notify path. Empty discovers
	// GATEHOUSE_NOTIFY_BIN, then the directory of the running gatehouse
	// binary, then PATH.
	Bin string
	// URL returns the base URL of the running UI, e.g. http://localhost:4137.
	// Empty means the UI is not ready yet; Run waits and retries.
	URL func() string
	// Logf receives lifecycle lines. Nil falls back to the standard logger.
	Logf func(format string, args ...any)
}

// Notifier runs gatehouse-notify while enabled and stops it otherwise.
type Notifier struct {
	cfg Config

	enabled atomic.Bool
	wake    chan struct{}

	mu      sync.Mutex
	running bool
	pid     int
	lastErr string
}

// New builds a notifier supervisor. It does not start the child until
// SetEnabled(true).
func New(cfg Config) *Notifier {
	return &Notifier{cfg: cfg, wake: make(chan struct{}, 1)}
}

// Name implements the supervisor component interface.
func (n *Notifier) Name() string { return "notifier" }

func (n *Notifier) logf(format string, args ...any) {
	if n.cfg.Logf != nil {
		n.cfg.Logf(format, args...)
		return
	}
	fmt.Fprintf(os.Stderr, "gatehouse: "+format+"\n", args...)
}

// Enabled reports whether the human asked for the popup.
func (n *Notifier) Enabled() bool { return n.enabled.Load() }

// Running reports whether the child process is currently up.
func (n *Notifier) Running() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.running
}

// Available reports whether a usable gatehouse-notify binary can be found.
func (n *Notifier) Available() bool {
	_, err := n.binary()
	return err == nil
}

// Detail is a short human-readable status for the loopback config page.
func (n *Notifier) Detail() string {
	bin, err := n.binary()
	if err != nil {
		if n.Enabled() {
			return "enabled, but not installed · " + err.Error()
		}
		return "not installed · " + err.Error()
	}
	n.mu.Lock()
	running, pid, lastErr := n.running, n.pid, n.lastErr
	n.mu.Unlock()
	switch {
	case !n.Enabled():
		return "off · " + bin
	case running:
		return fmt.Sprintf("running · pid %d · %s", pid, bin)
	case lastErr != "":
		return "enabled, not running · " + lastErr
	default:
		return "enabled, waiting for the UI · " + bin
	}
}

// SetEnabled starts or stops the popup. Enabling fails when no binary is
// installed; disabling only asks the run loop to stop the child.
func (n *Notifier) SetEnabled(enabled bool) error {
	if enabled {
		if _, err := n.binary(); err != nil {
			n.setLastErr(err.Error())
			return err
		}
	}
	if n.enabled.Swap(enabled) != enabled {
		if enabled {
			n.logf("notifier: enabled")
		} else {
			n.logf("notifier: disabled")
		}
	}
	n.poke()
	return nil
}

// Shutdown asks the child to stop. Run owns the process and handles the actual
// termination when the supervisor cancels its context.
func (n *Notifier) Shutdown(context.Context) error {
	n.enabled.Store(false)
	n.poke()
	return nil
}

// Run keeps the popup alive while enabled. Returning an error asks the
// supervisor to restart with backoff.
func (n *Notifier) Run(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		if !n.Enabled() {
			n.setRunning(false, 0)
			select {
			case <-ctx.Done():
				return nil
			case <-n.wake:
				continue
			}
		}

		url := n.url()
		if url == "" {
			// The UI has not bound yet. Try again shortly; a disable still
			// wakes this loop immediately.
			select {
			case <-ctx.Done():
				return nil
			case <-n.wake:
			case <-time.After(250 * time.Millisecond):
			}
			continue
		}

		bin, err := n.binary()
		if err != nil {
			n.setLastErr(err.Error())
			return err
		}
		if err := n.runChild(ctx, bin, url); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			n.setLastErr(err.Error())
			return err
		}
		// runChild returns nil when disabled or when the UI URL changed; the
		// outer loop decides whether to wait or start a fresh child.
	}
}

func (n *Notifier) runChild(ctx context.Context, bin, url string) error {
	cmd := exec.Command(bin, "--url", url, "--notify-existing")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	n.setRunning(true, cmd.Process.Pid)
	n.setLastErr("")
	n.logf("notifier: started %s (pid %d) → %s", bin, cmd.Process.Pid, url)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			terminate(cmd.Process, done)
			n.setRunning(false, 0)
			return nil
		case <-n.wake:
			if !n.Enabled() || n.url() != url {
				terminate(cmd.Process, done)
				n.setRunning(false, 0)
				return nil
			}
		case <-ticker.C:
			if !n.Enabled() || n.url() != url {
				terminate(cmd.Process, done)
				n.setRunning(false, 0)
				return nil
			}
		case err := <-done:
			n.setRunning(false, 0)
			if ctx.Err() != nil {
				return nil
			}
			if !n.Enabled() || n.url() != url {
				return nil
			}
			if err == nil {
				return errors.New("exited")
			}
			return fmt.Errorf("exited: %w", err)
		}
	}
}

// terminate asks nicely, then kills after two seconds. The child has no state
// to flush, but a SIGTERM lets Rune tear down its window and GPU device.
func terminate(proc *os.Process, done <-chan error) {
	if proc == nil {
		return
	}
	if runtime.GOOS == "windows" {
		_ = proc.Kill()
	} else {
		_ = proc.Signal(os.Interrupt)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = proc.Kill()
		<-done
	}
}

func (n *Notifier) url() string {
	if n.cfg.URL == nil {
		return ""
	}
	return n.cfg.URL()
}

func (n *Notifier) setRunning(running bool, pid int) {
	n.mu.Lock()
	n.running, n.pid = running, pid
	n.mu.Unlock()
}

func (n *Notifier) setLastErr(message string) {
	n.mu.Lock()
	n.lastErr = message
	n.mu.Unlock()
}

func (n *Notifier) poke() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

// binary resolves the notifier executable. An explicit Bin wins, then
// GATEHOUSE_NOTIFY_BIN, then the directory of the running gatehouse binary,
// then PATH.
func (n *Notifier) binary() (string, error) {
	names := []string{"gatehouse-notify"}
	if runtime.GOOS == "windows" {
		names = []string{"gatehouse-notify.exe", "gatehouse-notify"}
	}

	if n.cfg.Bin != "" {
		if executable(n.cfg.Bin) {
			return n.cfg.Bin, nil
		}
		return "", fmt.Errorf("%s is not executable", n.cfg.Bin)
	}
	if raw := os.Getenv("GATEHOUSE_NOTIFY_BIN"); raw != "" {
		if executable(raw) {
			return raw, nil
		}
		return "", fmt.Errorf("GATEHOUSE_NOTIFY_BIN %s is not executable", raw)
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			if executable(candidate) {
				return candidate, nil
			}
		}
	}
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil && executable(path) {
			return path, nil
		}
	}
	return "", errors.New("gatehouse-notify not found next to gatehouse or on PATH; build it with `make notify`")
}

func executable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return runtime.GOOS == "windows" || info.Mode().Perm()&0o111 != 0
}

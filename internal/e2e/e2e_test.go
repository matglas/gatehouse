// Package e2e drives the real gatehouse binary: one supervised `serve`
// process, the Unix-socket RPC used by the CLI, and the HTTP UI. The tests are
// deliberately binary-level; they never import internal packages to simulate a
// component. Each test gets its own state directory and ephemeral port.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	binPath  string
	repoRoot string
	examples string
)

func TestMain(m *testing.M) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		fmt.Fprintln(os.Stderr, "e2e: cannot locate the test file")
		os.Exit(1)
	}
	repoRoot = filepath.Dir(filepath.Dir(filepath.Dir(file)))
	examples = filepath.Join(repoRoot, "examples")

	dir, err := os.MkdirTemp("", "gatehouse-e2e-bin-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: temp dir: %v\n", err)
		os.Exit(1)
	}
	binPath = filepath.Join(dir, "gatehouse")

	build := exec.Command("go", "build", "-mod=vendor", "-o", binPath, "./cmd/gatehouse")
	build.Dir = repoRoot
	build.Env = os.Environ()
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: building ./cmd/gatehouse failed: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}

	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

/* ── a supervised serve process ────────────────────────── */

// nonoShim makes the sandbox a pass-through. It drops wrapper arguments up to
// the first "--", then execs the command the executor wanted to run. This keeps
// the suite runnable when the tests themselves are already inside nono (no
// nested sandbox) without changing what the executor does.
const nonoShim = `#!/bin/sh
while [ "$#" -gt 0 ]; do
	if [ "$1" = "--" ]; then
		shift
		break
	fi
	shift
done
exec "$@"
`

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type serveProc struct {
	t      *testing.T
	cmd    *exec.Cmd
	env    []string
	state  string
	socket string
	base   string
	stderr *lockedBuffer
	lines  chan string

	stopOnce sync.Once
}

func sanitizeName(name string) string {
	return regexp.MustCompile(`[^A-Za-z0-9_.-]+`).ReplaceAllString(name, "-")
}

// childEnv builds the environment shared by `gatehouse serve` and every CLI
// invocation. It removes inherited state/token hints so parallel tests cannot
// mix stores, and prepends the nono shim to PATH.
func childEnv(state, socket, shimDir, session string) []string {
	drop := map[string]bool{
		"GATEHOUSE_STATE":     true,
		"GATEHOUSE_SOCKET":    true,
		"GATEHOUSE_TOKEN":     true,
		"GATEHOUSE_DEV":       true,
		"GATEHOUSE_SESSION":   true,
		"GATEHOUSE_AGENT":     true,
		"OPENCODE_SESSION_ID": true,
		"PORT":                true,
		"HOST":                true,
		"GATEHOUSE_POLL_MS":   true,
		"HERDR_PANE_ID":       true,
		"HERDR_WORKSPACE_ID":  true,
	}
	out := make([]string, 0, len(os.Environ())+8)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if drop[key] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out,
		"GATEHOUSE_STATE="+state,
		"GATEHOUSE_SOCKET="+socket,
		"GATEHOUSE_POLL_MS=50",
		"OPENCODE_SESSION_ID="+session,
		"PORT=0",
		"HOST=127.0.0.1",
		"PATH="+shimDir+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	return out
}

func startServe(t *testing.T) *serveProc {
	return startServeMode(t, true)
}

// startServeMode starts the binary with its own temp state and ephemeral port.
// Decision-submitting tests must use the dev mode default; production mode is
// covered by refusal tests that never approve.
func startServeMode(t *testing.T, dev bool) *serveProc {
	t.Helper()

	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	socket := filepath.Join(dir, "ui.sock")
	shimDir := filepath.Join(dir, "shim")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatalf("create shim dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shimDir, "nono"), []byte(nonoShim), 0o755); err != nil {
		t.Fatalf("write nono shim: %v", err)
	}

	env := childEnv(state, socket, shimDir, "e2e-"+sanitizeName(t.Name()))

	args := []string{"serve"}
	if dev {
		args = append(args, "--dev")
	}
	cmd := exec.Command(binPath, args...)
	cmd.Dir = repoRoot
	cmd.Env = env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("serve stdout pipe: %v", err)
	}
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gatehouse serve: %v", err)
	}

	sp := &serveProc{
		t:      t,
		cmd:    cmd,
		env:    env,
		state:  state,
		socket: socket,
		stderr: stderr,
		lines:  make(chan string, 64),
	}
	t.Cleanup(sp.stop)

	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			sp.lines <- scanner.Text()
		}
		close(sp.lines)
	}()

	addr := sp.awaitContains("gatehouse → http://127.0.0.1:", 20*time.Second)
	port := portFromStartup(addr)
	if port == "" {
		t.Fatalf("serve startup line did not advertise a 127.0.0.1 port: %q", addr)
	}
	sp.base = "http://127.0.0.1:" + port

	sp.awaitContains("socket → ", 5*time.Second)
	sp.awaitContains("executor → running", 5*time.Second)

	// Keep draining so a chatty process can never block on its stdout pipe.
	go func() {
		for range sp.lines {
		}
	}()

	return sp
}

var portRe = regexp.MustCompile(`http://127\.0\.0\.1:(\d+)`)

func portFromStartup(line string) string {
	m := portRe.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return m[1]
}

func (s *serveProc) awaitContains(needle string, d time.Duration) string {
	s.t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case line, ok := <-s.lines:
			if !ok {
				s.t.Fatalf("serve exited before logging %q (cannot bind 127.0.0.1?)\nstderr:\n%s", needle, s.stderr.String())
			}
			s.t.Logf("serve: %s", line)
			if strings.Contains(line, needle) {
				return line
			}
		case <-timer.C:
			s.t.Fatalf("serve did not log %q within %s (cannot bind 127.0.0.1?)\nstderr:\n%s", needle, d, s.stderr.String())
		}
	}
}

func (s *serveProc) stop() {
	s.stopOnce.Do(func() {
		if s.cmd.Process == nil {
			return
		}
		_ = s.cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- s.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = s.cmd.Process.Kill()
			<-done
		}
	})
}

/* ── HTTP helpers ──────────────────────────────────────── */

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func getPage(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read GET %s: %v", u, err)
	}
	return resp.StatusCode, string(body)
}

func postForm(t *testing.T, c *http.Client, u string, form url.Values) (int, string) {
	t.Helper()
	resp, err := c.Post(u, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("POST %s: %v", u, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("Location")
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfFor(t *testing.T, c *http.Client, base, id string) string {
	t.Helper()
	code, body := getPage(t, c, base+"/r/"+url.PathEscape(id))
	if code != http.StatusOK {
		t.Fatalf("GET /r/%s = %d, want 200\n%s", id, code, body)
	}
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no CSRF token in /r/%s", id)
	}
	return m[1]
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	n := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			n++
		}
	}
	return n
}

/* ── CLI helpers ───────────────────────────────────────── */

func runCLI(t *testing.T, sp *serveProc, timeout time.Duration, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Dir = repoRoot
	cmd.Env = sp.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("gatehouse %s timed out after %s\nstdout:\n%s\nstderr:\n%s",
			strings.Join(args, " "), timeout, stdout.String(), stderr.String())
	}
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("gatehouse %s failed to run: %v\nstderr:\n%s", strings.Join(args, " "), err, stderr.String())
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func fileRequest(t *testing.T, sp *serveProc, doc string, extra ...string) string {
	t.Helper()
	args := append([]string{"request", doc}, extra...)
	stdout, stderr, code := runCLI(t, sp, 30*time.Second, args...)
	if code != 0 {
		t.Fatalf("gatehouse request exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	id := strings.TrimSpace(strings.SplitN(stdout, "\n", 2)[0])
	if id == "" {
		t.Fatalf("gatehouse request printed no id\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	return id
}

type cliResult struct {
	stdout string
	stderr string
	code   int
}

type cliRun struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	stderr *lockedBuffer
	id     string
	result chan cliResult
}

// startRequestWait starts `gatehouse request <doc> --wait`, reads the id it
// prints immediately, and leaves the process running in the background.
func startRequestWait(t *testing.T, sp *serveProc, doc string) *cliRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)

	cmd := exec.CommandContext(ctx, binPath, "request", doc, "--wait")
	cmd.Dir = repoRoot
	cmd.Env = sp.env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("request stdout pipe: %v", err)
	}
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start gatehouse request --wait: %v", err)
	}

	run := &cliRun{cmd: cmd, cancel: cancel, stderr: stderr, result: make(chan cliResult, 1)}
	t.Cleanup(cancel)

	reader := bufio.NewReader(stdout)
	type firstLine struct {
		line string
		err  error
	}
	first := make(chan firstLine, 1)
	go func() {
		line, err := reader.ReadString('\n')
		first <- firstLine{line: line, err: err}
	}()

	select {
	case got := <-first:
		run.id = strings.TrimSpace(got.line)
		if run.id == "" {
			cancel()
			t.Fatalf("request --wait printed no id (err %v)\nstderr:\n%s", got.err, stderr.String())
		}
	case <-time.After(20 * time.Second):
		cancel()
		t.Fatalf("request --wait did not print an id within 20s\nstderr:\n%s", stderr.String())
	}

	go func() {
		rest, _ := io.ReadAll(reader)
		err := cmd.Wait()
		code := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		run.result <- cliResult{stdout: run.id + "\n" + string(rest), stderr: stderr.String(), code: code}
	}()

	return run
}

func (r *cliRun) await(t *testing.T, d time.Duration) cliResult {
	t.Helper()
	select {
	case res := <-r.result:
		return res
	case <-time.After(d):
		r.cancel()
		t.Fatalf("request --wait for %s did not finish within %s\nstderr:\n%s", r.id, d, r.stderr.String())
		return cliResult{}
	}
}

// statusValue runs `gatehouse status <id> --json` and decodes the public
// status. The command's exit code tracks the state, so the caller checks it.
func statusValue(t *testing.T, sp *serveProc, id string) (map[string]any, int) {
	t.Helper()
	stdout, stderr, code := runCLI(t, sp, 20*time.Second, "status", id, "--json")
	var value map[string]any
	if err := json.Unmarshal([]byte(stdout), &value); err != nil {
		t.Fatalf("status --json for %s was not JSON (exit %d): %v\nstdout:\n%s\nstderr:\n%s",
			id, code, err, stdout, stderr)
	}
	return value, code
}

func stateOf(t *testing.T, value map[string]any) string {
	t.Helper()
	state, _ := value["state"].(string)
	if state == "" {
		t.Fatalf("status JSON has no state: %v", value)
	}
	return state
}

/* ── tests ─────────────────────────────────────────────── */

func TestServeStarts(t *testing.T) {
	sp := startServe(t)
	c := newHTTPClient()

	code, body := getPage(t, c, sp.base+"/")
	if code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200\n%s", code, body)
	}
	if !strings.Contains(body, "DEV MODE — human-presence proof disabled") {
		t.Fatalf("dev banner missing from inbox:\n%s", body)
	}

	info, err := os.Stat(sp.socket)
	if err != nil {
		t.Fatalf("socket %s is missing: %v", sp.socket, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a Unix socket (mode %v)", sp.socket, info.Mode())
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("socket mode = %o, want 600", got)
	}
}

func TestSandboxedRequestEndToEnd(t *testing.T) {
	sp := startServe(t)
	c := newHTTPClient()

	run := startRequestWait(t, sp, filepath.Join(examples, "smoke.yaml"))
	id := run.id

	token := csrfFor(t, c, sp.base, id)
	code, location := postForm(t, c, sp.base+"/r/"+url.PathEscape(id)+"/decision", url.Values{
		"verb":          {"approve-scoped"},
		"csrf":          {token},
		"local_confirm": {"on"},
	})
	if code != http.StatusSeeOther {
		t.Fatalf("approve POST = %d, want 303 (Location %q)", code, location)
	}

	result := run.await(t, 30*time.Second)
	if result.code != 0 {
		t.Fatalf("gatehouse request --wait exited %d, want 0\nstdout:\n%s\nstderr:\n%s",
			result.code, result.stdout, result.stderr)
	}

	value, statusCode := statusValue(t, sp, id)
	if state := stateOf(t, value); state != "succeeded" {
		t.Fatalf("status state = %q, want succeeded\n%v", state, value)
	}
	if statusCode != 0 {
		t.Fatalf("status --json exited %d for succeeded, want 0", statusCode)
	}
	steps, _ := value["steps"].([]any)
	if len(steps) == 0 {
		t.Fatalf("status JSON has no steps: %v", value)
	}
	step, _ := steps[0].(map[string]any)
	if stepState, _ := step["state"].(string); stepState != "ok" {
		t.Fatalf("step 0 state = %q, want ok\n%v", stepState, value)
	}

	output, err := os.ReadFile(filepath.Join(sp.state, "outputs", id, "00.log"))
	if err != nil {
		t.Fatalf("read step output: %v", err)
	}
	if !strings.Contains(string(output), "gatehouse-ok") {
		t.Fatalf("step output does not contain the marker:\n%s", output)
	}
}

func TestDecisionCSRF(t *testing.T) {
	sp := startServe(t)
	c := newHTTPClient()

	id := fileRequest(t, sp, filepath.Join(examples, "smoke.yaml"))
	endpoint := sp.base + "/r/" + url.PathEscape(id) + "/decision"

	code, _ := postForm(t, c, endpoint, url.Values{"verb": {"approve-scoped"}})
	if code != http.StatusForbidden {
		t.Fatalf("decision without CSRF = %d, want 403", code)
	}
	code, _ = postForm(t, c, endpoint, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {"not-the-real-token"},
	})
	if code != http.StatusForbidden {
		t.Fatalf("decision with a bad CSRF = %d, want 403", code)
	}
	if n := countFiles(t, filepath.Join(sp.state, "decisions")); n != 0 {
		t.Fatalf("refused CSRF requests created %d decision file(s)", n)
	}

	value, _ := statusValue(t, sp, id)
	if state := stateOf(t, value); state != "needs_you" {
		t.Fatalf("state after refused CSRF = %q, want needs_you", state)
	}
}

func TestConfigFileOverridesEnvListenAddress(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	socket := filepath.Join(dir, "ui.sock")
	shimDir := filepath.Join(dir, "shim")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatalf("create shim dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shimDir, "nono"), []byte(nonoShim), 0o755); err != nil {
		t.Fatalf("write nono shim: %v", err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatalf("create state dir: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	configPath := filepath.Join(state, "config.json")
	body := fmt.Sprintf(`{"host":"127.0.0.1","port":%d,"profile":"e2e-config-profile"}`+"\n", port)
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(binPath, "serve", "--dev")
	cmd.Dir = repoRoot
	cmd.Env = childEnv(state, socket, shimDir, "e2e-config-file")
	stdout := &lockedBuffer{}
	stderr := &lockedBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start serve: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process == nil {
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})

	want := fmt.Sprintf("gatehouse → http://127.0.0.1:%d", port)
	waitUntil(t, 20*time.Second, func() bool {
		return strings.Contains(stdout.String(), want)
	}, stderr.String)
	// Config wins over the PORT=0/HOST=127.0.0.1 environment, and the startup
	// line names the config file as the profile source.
	wantLog := "profile e2e-config-profile (config)"
	waitUntil(t, 5*time.Second, func() bool {
		return strings.Contains(stderr.String(), wantLog)
	}, stderr.String)

	if raw, err := os.ReadFile(configPath); err != nil || !strings.Contains(string(raw), `"port"`) {
		t.Fatalf("startup rewrote the config file: %v\n%s", err, raw)
	}
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool, detail func() string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s\nstderr:\n%s", d, detail())
}

func TestDevRefusesNonLoopbackHost(t *testing.T) {
	dir := t.TempDir()
	env := childEnv(filepath.Join(dir, "state"), filepath.Join(dir, "ui.sock"), dir, "e2e-dev-host")
	for i, entry := range env {
		if strings.HasPrefix(entry, "HOST=") {
			env[i] = "HOST=203.0.113.9"
		}
	}
	cmd := exec.Command(binPath, "serve", "--dev")
	cmd.Dir = repoRoot
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("serve --dev accepted a non-loopback HOST\n%s", out)
	}
	if !strings.Contains(string(out), "non-loopback HOST") {
		t.Fatalf("serve --dev refusal did not explain the host:\n%s", out)
	}
}

func TestAdminDropCommand(t *testing.T) {
	sp := startServe(t)
	id := fileRequest(t, sp, filepath.Join(examples, "smoke-host.yaml"))
	sp.stop()

	stdout, stderr, code := runCLI(t, sp, 20*time.Second, "admin", "drop", id)
	if code != 0 {
		t.Fatalf("admin drop plan exited %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "no changes") {
		t.Fatalf("admin dry run output = %s", stdout)
	}
	if _, err := os.Stat(filepath.Join(sp.state, "requests", id+".json")); err != nil {
		t.Fatalf("dry run removed the request: %v", err)
	}

	stdout, stderr, code = runCLI(t, sp, 20*time.Second, "admin", "drop", id, "--yes")
	if code != 0 {
		t.Fatalf("admin drop exited %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(sp.state, "requests", id+".json")); !os.IsNotExist(err) {
		t.Fatalf("request still exists after drop: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sp.state, "journal.jsonl")); err != nil {
		t.Fatalf("journal missing after drop: %v", err)
	}
	stdout, stderr, code = runCLI(t, sp, 20*time.Second, "journal", "verify")
	if code != 0 {
		t.Fatalf("journal verify exited %d after drop\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
}

func TestProductionDangerousApprovalFailsClosed(t *testing.T) {
	sp := startServeMode(t, false)
	c := newHTTPClient()

	id := fileRequest(t, sp, filepath.Join(examples, "smoke-host.yaml"))
	token := csrfFor(t, c, sp.base, id)
	form := url.Values{
		"verb":          {"approve-scoped"},
		"csrf":          {token},
		"local_confirm": {"on"},
	}.Encode()

	post := func(host string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, sp.base+"/r/"+url.PathEscape(id)+"/confirm", strings.NewReader(form))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if host != "" {
			req.Host = host
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST confirm: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// The IP origin cannot run WebAuthn; the user is pointed at localhost.
	if code, body := post(""); code != http.StatusOK || !strings.Contains(body, "Open this on localhost") {
		t.Fatalf("non-localhost confirm status=%d body=%s", code, body)
	}
	// localhost is correct, but production has no bypass without a local
	// Touch ID key or passkey; the primary setup instruction is touch enroll.
	port := strings.TrimPrefix(sp.base, "http://127.0.0.1:")
	if code, body := post("localhost:" + port); code != http.StatusOK || !strings.Contains(body, "gatehouse-touch&#39; enroll") {
		t.Fatalf("unproven localhost confirm status=%d body=%s", code, body)
	}
	if n := countFiles(t, filepath.Join(sp.state, "decisions")); n != 0 {
		t.Fatalf("production refusal wrote %d decision file(s)", n)
	}
	value, _ := statusValue(t, sp, id)
	if state := stateOf(t, value); state != "needs_you" {
		t.Fatalf("production refusal state = %q, want needs_you", state)
	}
}

func TestHostModeNeedsLocalConfirmation(t *testing.T) {
	sp := startServe(t)
	c := newHTTPClient()

	id := fileRequest(t, sp, filepath.Join(examples, "smoke-host.yaml"))
	endpoint := sp.base + "/r/" + url.PathEscape(id) + "/decision"
	token := csrfFor(t, c, sp.base, id)

	code, location := postForm(t, c, endpoint, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {token},
	})
	if code != http.StatusSeeOther {
		t.Fatalf("host approval without confirmation = %d, want 303 (Location %q)", code, location)
	}
	if !flashRefused(location) {
		t.Fatalf("host approval without confirmation was not refused: Location %q", location)
	}

	value, _ := statusValue(t, sp, id)
	if state := stateOf(t, value); state != "needs_you" {
		t.Fatalf("host state after refusal = %q, want needs_you", state)
	}

	code, location = postForm(t, c, endpoint, url.Values{
		"verb":          {"approve-scoped"},
		"csrf":          {token},
		"local_confirm": {"on"},
	})
	if code != http.StatusSeeOther {
		t.Fatalf("host approval with confirmation = %d, want 303 (Location %q)", code, location)
	}
	if flashRefused(location) {
		t.Fatalf("host approval with confirmation was refused: Location %q", location)
	}

	stdout, stderr, code := runCLI(t, sp, 40*time.Second, "wait", id, "--timeout", "30")
	if code != 0 {
		t.Fatalf("gatehouse wait exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	value, _ = statusValue(t, sp, id)
	if state := stateOf(t, value); state != "succeeded" {
		t.Fatalf("host state after confirmation = %q, want succeeded\n%v", state, value)
	}
	output, err := os.ReadFile(filepath.Join(sp.state, "outputs", id, "00.log"))
	if err != nil {
		t.Fatalf("read host step output: %v", err)
	}
	if !strings.Contains(string(output), "host-ok") {
		t.Fatalf("host step output does not contain the marker:\n%s", output)
	}
}

func TestCheckpointPausesAndResumes(t *testing.T) {
	sp := startServe(t)
	c := newHTTPClient()

	run := startRequestWait(t, sp, filepath.Join(examples, "smoke-checkpoint.yaml"))
	id := run.id
	token := csrfFor(t, c, sp.base, id)
	endpoint := sp.base + "/r/" + url.PathEscape(id) + "/decision"

	code, location := postForm(t, c, endpoint, url.Values{
		"verb":          {"approve-scoped"},
		"csrf":          {token},
		"local_confirm": {"on"},
	})
	if code != http.StatusSeeOther {
		t.Fatalf("checkpoint approval = %d, want 303 (Location %q)", code, location)
	}

	result := run.await(t, 30*time.Second)
	if result.code != 14 {
		t.Fatalf("request --wait at a checkpoint exited %d, want 14\nstdout:\n%s\nstderr:\n%s",
			result.code, result.stdout, result.stderr)
	}
	value, _ := statusValue(t, sp, id)
	if state := stateOf(t, value); state != "paused" {
		t.Fatalf("state after checkpoint = %q, want paused\n%v", state, value)
	}

	code, location = postForm(t, c, endpoint, url.Values{
		"verb":          {"resume"},
		"csrf":          {token},
		"local_confirm": {"on"},
	})
	if code != http.StatusSeeOther {
		t.Fatalf("resume POST = %d, want 303 (Location %q)", code, location)
	}

	stdout, stderr, code := runCLI(t, sp, 40*time.Second, "wait", id, "--timeout", "30")
	if code != 0 {
		t.Fatalf("gatehouse wait after resume exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	value, _ = statusValue(t, sp, id)
	if state := stateOf(t, value); state != "succeeded" {
		t.Fatalf("state after resume = %q, want succeeded\n%v", state, value)
	}
}

// flashRefused reports whether a redirect's flash query announces a refusal.
func flashRefused(location string) bool {
	parsed, err := url.Parse(location)
	if err != nil {
		return false
	}
	return strings.Contains(parsed.Query().Get("flash"), "refused")
}

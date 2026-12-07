package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/matglas/gatehouse/internal/core"
)

type recorder struct {
	mu    sync.Mutex
	calls []map[string]any
}

func (r *recorder) add(msg map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, msg)
}

// snapshot returns recorded calls with the given op.
func (r *recorder) snapshot(op string) []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []map[string]any
	for _, c := range r.calls {
		if c["op"] == op {
			out = append(out, c)
		}
	}
	return out
}

func (r *recorder) ops() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.calls))
	for _, c := range r.calls {
		op, _ := c["op"].(string)
		out = append(out, op)
	}
	return out
}

type fakeUI struct {
	socket string
	root   string
	rec    *recorder
}

// setupUI starts a fake Unix-socket UI in a short temporary directory and points
// the core paths at it. Tests must not run in parallel because core.Root and a
// few env vars are process-wide.
func setupUI(t *testing.T, handler func(map[string]any) (map[string]any, bool)) *fakeUI {
	t.Helper()
	dir, err := os.MkdirTemp("", "gh-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	oldRoot := core.Root
	core.Root = dir
	t.Cleanup(func() { core.Root = oldRoot })
	t.Setenv("GATEHOUSE_SOCKET", "")
	t.Setenv("GATEHOUSE_TOKEN", "")
	t.Setenv("OPENCODE_SESSION_ID", "ses-test")
	t.Setenv("HERDR_PANE_ID", "")
	t.Setenv("HERDR_WORKSPACE_ID", "")
	t.Setenv("GATEHOUSE_SESSION", "")

	socket := filepath.Join(dir, "ui.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	rec := &recorder{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var msg map[string]any
				if err := json.Unmarshal(line, &msg); err != nil {
					return
				}
				rec.add(msg)
				reply, ok := handler(msg)
				if !ok {
					return
				}
				b, _ := json.Marshal(reply)
				_, _ = c.Write(append(b, '\n'))
			}(conn)
		}
	}()

	return &fakeUI{socket: socket, root: dir, rec: rec}
}

// setupNoUI points the core paths at an empty state directory with no socket.
func setupNoUI(t *testing.T) *fakeUI {
	t.Helper()
	dir, err := os.MkdirTemp("", "gh-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	oldRoot := core.Root
	core.Root = dir
	t.Cleanup(func() { core.Root = oldRoot })
	t.Setenv("GATEHOUSE_SOCKET", "")
	t.Setenv("GATEHOUSE_TOKEN", "")
	t.Setenv("OPENCODE_SESSION_ID", "ses-test")
	return &fakeUI{socket: filepath.Join(dir, "ui.sock"), root: dir, rec: &recorder{}}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := Run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func simpleHandler(replies map[string]map[string]any) func(map[string]any) (map[string]any, bool) {
	return func(msg map[string]any) (map[string]any, bool) {
		op, _ := msg["op"].(string)
		reply, ok := replies[op]
		if !ok {
			return map[string]any{"ok": false, "error": "unexpected " + op, "code": 30}, true
		}
		return reply, true
	}
}

func TestUsageAndDispatch(t *testing.T) {
	setupNoUI(t)

	code, out, _ := runCLI(t)
	if code != 0 {
		t.Fatalf("no args: code = %d, want 0", code)
	}
	if !strings.Contains(out, "gatehouse — ask a human, once") {
		t.Fatalf("usage missing: %q", out)
	}

	for _, arg := range []string{"help", "--help", "-h"} {
		code, out, _ := runCLI(t, arg)
		if code != 0 || !strings.Contains(out, "Exit codes:") {
			t.Fatalf("%s: code = %d, out = %q", arg, code, out)
		}
	}

	code, _, errOut := runCLI(t, "nope")
	if code != core.ExitInvalid {
		t.Fatalf("unknown command: code = %d, want %d", code, core.ExitInvalid)
	}
	if !strings.Contains(errOut, "gatehouse: unknown command nope") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestMissingIDErrors(t *testing.T) {
	setupNoUI(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"status"}, "status needs a request id"},
		{[]string{"wait"}, "wait needs a request id"},
		{[]string{"reply"}, "reply needs a request id"},
		{[]string{"cancel"}, "cancel needs a request id"},
		{[]string{"wrap", "--"}, "wrap needs a command after --"},
	}
	for _, tc := range cases {
		code, _, errOut := runCLI(t, tc.args...)
		if code != core.ExitInvalid {
			t.Errorf("%v: code = %d, want %d", tc.args, code, core.ExitInvalid)
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: stderr = %q, want %q", tc.args, errOut, tc.want)
		}
	}
}

func TestUIUnavailable(t *testing.T) {
	setupNoUI(t)
	code, _, errOut := runCLI(t, "status", "GH-1001")
	if code != core.ExitUnavailable {
		t.Fatalf("code = %d, want %d; stderr = %q", code, core.ExitUnavailable, errOut)
	}
	if !strings.Contains(errOut, "gatehouse UI is not running (no socket at ") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestWhoamiNoSocket(t *testing.T) {
	ui := setupNoUI(t)
	capFile := filepath.Join(ui.root, "cap.txt")
	if err := os.WriteFile(capFile, []byte("capability"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEHOUSE_AGENT", "custom-agent")
	t.Setenv("HERDR_PANE_ID", "pane-1")
	t.Setenv("HERDR_WORKSPACE_ID", "ws-1")
	t.Setenv("OPENCODE_SESSION_ID", "ses-1")
	t.Setenv("HOSTNAME", "host-1")
	t.Setenv("NONO_CAP_FILE", capFile)

	code, out, errOut := runCLI(t, "whoami")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("whoami output is not JSON: %v\n%s", err, out)
	}
	if got["agent"] != "custom-agent" || got["pane"] != "pane-1" ||
		got["workspace"] != "ws-1" || got["session"] != "ses-1" ||
		got["host"] != "host-1" {
		t.Fatalf("unexpected provenance: %v", got)
	}
	if got["capSha"] != core.Sha256Bytes([]byte("capability")) {
		t.Fatalf("capSha = %v", got["capSha"])
	}
	if _, ok := got["uid"]; !ok {
		t.Fatalf("uid missing from %v", got)
	}
	cwd, _ := os.Getwd()
	if got["cwd"] != cwd {
		t.Fatalf("cwd = %v, want %v", got["cwd"], cwd)
	}
}

func TestTokenCacheHelloAndMode(t *testing.T) {
	token := strings.Repeat("a", 32)
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":  {"ok": true, "token": token},
		"status": {"ok": true, "id": "GH-1001", "state": "needs_you"},
	}))
	t.Setenv("OPENCODE_SESSION_ID", "ses/one x")

	code, out, errOut := runCLI(t, "status", "GH-1001")
	if code != core.ExitPending {
		t.Fatalf("code = %d, want %d; stderr = %q", code, core.ExitPending, errOut)
	}
	if out != "GH-1001 needs_you\n" {
		t.Fatalf("stdout = %q", out)
	}

	file := filepath.Join(ui.root, "agent-tokens", "ses_one_x.token")
	st, err := os.Stat(file)
	if err != nil {
		t.Fatalf("token cache: %v", err)
	}
	if got := st.Mode().Perm(); got != 0o600 {
		t.Fatalf("token mode = %04o, want 0600", got)
	}
	b, _ := os.ReadFile(file)
	if string(b) != token {
		t.Fatalf("token = %q, want %q", b, token)
	}

	statuses := ui.rec.snapshot("status")
	if len(statuses) != 1 || statuses[0]["token"] != token {
		t.Fatalf("status call = %v", statuses)
	}
	if hellos := ui.rec.snapshot("hello"); len(hellos) != 1 || hellos[0]["session"] != "ses/one x" {
		t.Fatalf("hello call = %v", hellos)
	}
}

func TestTokenEnvOverrideSkipsHello(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"status": {"ok": true, "id": "GH-1001", "state": "succeeded"},
	}))
	t.Setenv("GATEHOUSE_TOKEN", "env-token")

	code, _, errOut := runCLI(t, "status", "GH-1001")
	if code != core.ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	for _, op := range ui.rec.ops() {
		if op == "hello" {
			t.Fatalf("hello must not be called when GATEHOUSE_TOKEN is set: %v", ui.rec.ops())
		}
	}
	statuses := ui.rec.snapshot("status")
	if len(statuses) != 1 || statuses[0]["token"] != "env-token" {
		t.Fatalf("status = %v", statuses)
	}
	if _, err := os.Stat(filepath.Join(ui.root, "agent-tokens")); !os.IsNotExist(err) {
		t.Fatalf("token cache directory should not be created: %v", err)
	}
}

func TestStatusExitCodesAndOutput(t *testing.T) {
	cases := []struct {
		state    string
		wantCode int
	}{
		{"succeeded", core.ExitOK},
		{"denied", core.ExitDenied},
		{"expired", core.ExitExpired},
		{"needs_info", core.ExitNeedsInfo},
		{"drifted", core.ExitDrifted},
		{"failed", core.ExitFailed},
		{"indeterminate", core.ExitIndeterminate},
		{"cancelled", core.ExitPending},
		{"needs_you", core.ExitPending},
		{"approved", core.ExitPending},
		{"running", core.ExitPending},
		{"paused", core.ExitPending},
	}
	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			setupUI(t, simpleHandler(map[string]map[string]any{
				"status": {"ok": true, "id": "GH-1001", "state": tc.state},
			}))
			code, out, errOut := runCLI(t, "status", "GH-1001")
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d; stderr = %q", code, tc.wantCode, errOut)
			}
			want := "GH-1001 " + tc.state + "\n"
			if out != want {
				t.Fatalf("stdout = %q, want %q", out, want)
			}
		})
	}
}

func TestStatusHumanFields(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"status": {
			"ok": true, "id": "GH-1001", "state": "drifted",
			"drift": "HEAD moved", "error": "step failed", "note": "please fix",
		},
	}))
	code, out, errOut := runCLI(t, "status", "GH-1001")
	if code != core.ExitDrifted {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	want := "GH-1001 drifted\ndrift: HEAD moved\nerror: step failed\nnote from human: please fix\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestStatusJSON(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"status": {
			"ok": true, "id": "GH-1001", "state": "needs_info", "note": "more context",
			"steps": []map[string]any{{"index": 0, "state": "pending"}},
		},
	}))
	code, out, errOut := runCLI(t, "status", "GH-1001", "--json")
	if code != core.ExitNeedsInfo {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("status --json is not JSON: %v\n%s", err, out)
	}
	if got["id"] != "GH-1001" || got["state"] != "needs_info" || got["note"] != "more context" {
		t.Fatalf("unexpected JSON: %v", got)
	}
	if !strings.Contains(out, "\n  \"id\": \"GH-1001\"") {
		t.Fatalf("output is not indented: %q", out)
	}
}

func TestStatusPrintsStepTail(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"status": {
			"ok": true, "id": "GH-1001", "state": "succeeded",
			"steps": []map[string]any{
				{"index": 0, "state": "ok", "exit": 0, "tail": "hello\nworld"},
				{"index": 1, "state": "pending"},
			},
		},
	}))
	code, out, errOut := runCLI(t, "status", "GH-1001")
	if code != core.ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	want := "GH-1001 succeeded\nstep 1 ok · exit 0\n  hello\n  world\nstep 2 pending\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestStatusWithheldOutput(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"status": {"ok": true, "id": "GH-1001", "state": "failed",
			"steps": []map[string]any{
				{"index": 0, "state": "failed", "exit": 1, "retrieveRequested": true},
			}},
	}))
	code, out, errOut := runCLI(t, "status", "GH-1001")
	if code != core.ExitFailed {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	want := "GH-1001 failed\nstep 1 failed · exit 1\n  output withheld · the human can approve agent retrieval in the UI\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestStatusServerError(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"status": {"ok": false, "error": "not yours", "code": core.ExitNotPermitted},
	}))
	code, _, errOut := runCLI(t, "status", "GH-1001")
	if code != core.ExitNotPermitted {
		t.Fatalf("code = %d, want %d", code, core.ExitNotPermitted)
	}
	if !strings.Contains(errOut, "gatehouse: not yours") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestWaitTerminalAndTimeout(t *testing.T) {
	t.Run("terminal", func(t *testing.T) {
		setupUI(t, simpleHandler(map[string]map[string]any{
			"status": {"ok": true, "id": "GH-1001", "state": "succeeded"},
		}))
		code, out, errOut := runCLI(t, "wait", "GH-1001", "--timeout", "30")
		if code != core.ExitOK {
			t.Fatalf("code = %d, stderr = %q", code, errOut)
		}
		if out != "GH-1001 succeeded\n" {
			t.Fatalf("stdout = %q", out)
		}
	})

	t.Run("needs-info", func(t *testing.T) {
		setupUI(t, simpleHandler(map[string]map[string]any{
			"status": {"ok": true, "id": "GH-1001", "state": "needs_info"},
		}))
		code, _, _ := runCLI(t, "wait", "GH-1001")
		if code != core.ExitNeedsInfo {
			t.Fatalf("code = %d, want %d", code, core.ExitNeedsInfo)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		setupUI(t, simpleHandler(map[string]map[string]any{
			"status": {"ok": true, "id": "GH-1001", "state": "needs_you"},
		}))
		code, out, errOut := runCLI(t, "wait", "GH-1001", "--timeout", "0")
		if code != core.ExitPending {
			t.Fatalf("code = %d, stderr = %q", code, errOut)
		}
		want := "GH-1001 needs_you\nstill needs_you; not waiting longer\n"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
	})
}

func TestWaitOutputReturnsApprovedTail(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"output.await": {
			"ok": true, "id": "GH-1001", "state": "succeeded",
			"steps": []map[string]any{
				{"index": 0, "state": "ok", "exit": 0, "retrieveApproved": true, "tail": "hello"},
			},
		},
	}))
	code, out, errOut := runCLI(t, "wait", "GH-1001", "--timeout", "30", "--output")
	if code != core.ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	want := "GH-1001 succeeded\nstep 1 ok · exit 0\n  hello\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestWaitOutputTimeoutKeepsExitCode(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"output.await": {
			"ok": true, "id": "GH-1001", "state": "succeeded", "outputWaitUntil": 1,
			"steps": []map[string]any{
				{"index": 0, "state": "ok", "exit": 0, "retrieveRequested": true, "retrieveEligible": true},
			},
		},
	}))
	code, out, errOut := runCLI(t, "wait", "GH-1001", "--timeout", "30", "--output")
	if code != core.ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	want := "GH-1001 succeeded\nstep 1 ok · exit 0\n  output withheld · the human can approve agent retrieval in the UI\n" +
		"output withheld · no retrieval approval within 60s\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func writeRunbook(t *testing.T, dir string) (string, string) {
	t.Helper()
	doc := `{"gatehouse":1,"summary":"echo","mode":"sandboxed","steps":[{"name":"echo","run":["/bin/echo","hi"]}]}`
	file := filepath.Join(dir, "runbook.json")
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return file, doc
}

func TestRequestFromFile(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":   {"ok": true, "token": "tok-1"},
		"request": {"ok": true, "id": "GH-1001", "token": "tok-requested"},
	}))
	file, doc := writeRunbook(t, ui.root)

	code, out, errOut := runCLI(t, "request", file, "--mode-reason", "needs writes")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if out != "GH-1001\n" {
		t.Fatalf("stdout = %q", out)
	}
	calls := ui.rec.snapshot("request")
	if len(calls) != 1 {
		t.Fatalf("request calls = %v", calls)
	}
	call := calls[0]
	if call["doc"] != doc {
		t.Fatalf("doc = %q", call["doc"])
	}
	if call["source"] != "explicit" || call["modeReason"] != "needs writes" {
		t.Fatalf("request call = %v", call)
	}
	prov, ok := call["provenance"].(map[string]any)
	if !ok || prov["session"] != "ses-test" || prov["agent"] == "" {
		t.Fatalf("provenance = %v", call["provenance"])
	}
	if _, ok := call["trigger"]; ok {
		t.Fatalf("explicit request must not send a trigger: %v", call)
	}
	if call["session"] != "ses-test" {
		t.Fatalf("session = %v", call["session"])
	}

	cached, err := os.ReadFile(filepath.Join(ui.root, "agent-tokens", "ses-test.token"))
	if err != nil {
		t.Fatalf("request token cache: %v", err)
	}
	if string(cached) != "tok-requested" {
		t.Fatalf("cached token = %q, want tok-requested", cached)
	}
}

func TestRequestServerErrorCode(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":   {"ok": true, "token": "tok-1"},
		"request": {"ok": false, "error": "slow down", "code": core.ExitRateLimited},
	}))
	file, _ := writeRunbook(t, ui.root)

	code, out, errOut := runCLI(t, "request", file)
	if code != core.ExitRateLimited {
		t.Fatalf("code = %d, want %d", code, core.ExitRateLimited)
	}
	if out != "" {
		t.Fatalf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "gatehouse: slow down") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestRequestFromStdin(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":   {"ok": true, "token": "tok-1"},
		"request": {"ok": true, "id": "GH-1002"},
	}))
	_, doc := writeRunbook(t, ui.root)

	old := stdin
	stdin = strings.NewReader(doc)
	t.Cleanup(func() { stdin = old })

	code, out, errOut := runCLI(t, "request", "--file", "-")
	if code != 0 || out != "GH-1002\n" {
		t.Fatalf("code = %d, out = %q, stderr = %q", code, out, errOut)
	}
	calls := ui.rec.snapshot("request")
	if len(calls) != 1 || calls[0]["doc"] != doc {
		t.Fatalf("request calls = %v", calls)
	}
}

func TestRequestDenialTrigger(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":      {"ok": true, "token": "tok-1"},
		"denial.get": {"ok": true, "denial": map[string]any{"label": "filesystem", "rule": "fs.read", "detail": "blocked"}},
		"request":    {"ok": true, "id": "GH-1003"},
	}))
	file, _ := writeRunbook(t, ui.root)

	code, out, errOut := runCLI(t, "request", file, "--denial", "DN-7")
	if code != 0 || out != "GH-1003\n" {
		t.Fatalf("code = %d, out = %q, stderr = %q", code, out, errOut)
	}
	gets := ui.rec.snapshot("denial.get")
	if len(gets) != 1 || gets[0]["id"] != "DN-7" || gets[0]["token"] != "tok-1" {
		t.Fatalf("denial.get = %v", gets)
	}
	calls := ui.rec.snapshot("request")
	if len(calls) != 1 {
		t.Fatalf("request calls = %v", calls)
	}
	if calls[0]["source"] != "denial" {
		t.Fatalf("source = %v", calls[0]["source"])
	}
	trigger, _ := calls[0]["trigger"].(map[string]any)
	if trigger["kind"] != "denial" || trigger["rule"] != "fs.read" || trigger["label"] != "filesystem" {
		t.Fatalf("trigger = %v", trigger)
	}
}

func TestRequestMissingDenial(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":      {"ok": true, "token": "tok-1"},
		"denial.get": {"ok": false, "error": "not found", "code": 30},
	}))
	file, _ := writeRunbook(t, ui.root)

	code, _, errOut := runCLI(t, "request", file, "--denial", "DN-404")
	if code != core.ExitInvalid {
		t.Fatalf("code = %d, want %d", code, core.ExitInvalid)
	}
	if !strings.Contains(errOut, "gatehouse: no such denial") {
		t.Fatalf("stderr = %q", errOut)
	}
	if calls := ui.rec.snapshot("request"); len(calls) != 0 {
		t.Fatalf("request must not be sent: %v", calls)
	}
}

func TestRequestWaitUsesReturnedToken(t *testing.T) {
	setupUI(t, func(msg map[string]any) (map[string]any, bool) {
		switch msg["op"] {
		case "hello":
			return map[string]any{"ok": true, "token": "tok-hello"}, true
		case "request":
			return map[string]any{"ok": true, "id": "GH-1004", "token": "tok-request"}, true
		case "status":
			if msg["token"] != "tok-request" {
				return map[string]any{"ok": false, "error": "wrong token", "code": 30}, true
			}
			return map[string]any{"ok": true, "id": "GH-1004", "state": "succeeded"}, true
		}
		return map[string]any{"ok": false, "error": "unexpected"}, true
	})
	// Re-use a runbook written under the default state root's parent.
	file := filepath.Join(t.TempDir(), "runbook.json")
	if err := os.WriteFile(file, []byte(`{"gatehouse":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI(t, "request", file, "--wait")
	if code != core.ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if out != "GH-1004\nGH-1004 succeeded\n" {
		t.Fatalf("stdout = %q", out)
	}
}

func TestRequestWaitOutputUsesOutputAwait(t *testing.T) {
	setupUI(t, func(msg map[string]any) (map[string]any, bool) {
		switch msg["op"] {
		case "hello":
			return map[string]any{"ok": true, "token": "tok-hello"}, true
		case "request":
			return map[string]any{"ok": true, "id": "GH-1006", "token": "tok-request"}, true
		case "output.await":
			if msg["token"] != "tok-request" {
				return map[string]any{"ok": false, "error": "wrong token", "code": 30}, true
			}
			return map[string]any{"ok": true, "id": "GH-1006", "state": "succeeded"}, true
		}
		return map[string]any{"ok": false, "error": "unexpected"}, true
	})
	file := filepath.Join(t.TempDir(), "runbook.json")
	if err := os.WriteFile(file, []byte(`{"gatehouse":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "request", file, "--wait", "--output")
	if code != core.ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if out != "GH-1006\nGH-1006 succeeded\n" {
		t.Fatalf("stdout = %q", out)
	}
}

func TestRequestOutputNeedsWait(t *testing.T) {
	setupUI(t, simpleHandler(map[string]map[string]any{
		"hello": {"ok": true, "token": "tok-1"},
	}))
	file := filepath.Join(t.TempDir(), "runbook.json")
	if err := os.WriteFile(file, []byte(`{"gatehouse":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(t, "request", file, "--output")
	if code != core.ExitInvalid || !strings.Contains(errOut, "--output requires --wait") {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
}

func TestReplyText(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":   {"ok": true, "token": "tok-1"},
		"message": {"ok": true},
	}))
	code, out, errOut := runCLI(t, "reply", "GH-1001", "--text", "here you go")
	if code != 0 || out != "sent\n" {
		t.Fatalf("code = %d, out = %q, stderr = %q", code, out, errOut)
	}
	calls := ui.rec.snapshot("message")
	if len(calls) != 1 || calls[0]["id"] != "GH-1001" || calls[0]["text"] != "here you go" {
		t.Fatalf("message calls = %v", calls)
	}
}

func TestReplyRevisionFromFile(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":    {"ok": true, "token": "tok-1"},
		"revision": {"ok": true, "id": "GH-1005"},
	}))
	file, doc := writeRunbook(t, ui.root)

	code, out, errOut := runCLI(t, "reply", "GH-1001", file)
	if code != 0 || out != "GH-1005\n" {
		t.Fatalf("code = %d, out = %q, stderr = %q", code, out, errOut)
	}
	calls := ui.rec.snapshot("revision")
	if len(calls) != 1 || calls[0]["id"] != "GH-1001" || calls[0]["doc"] != doc {
		t.Fatalf("revision calls = %v", calls)
	}
	prov, _ := calls[0]["provenance"].(map[string]any)
	if prov["session"] != "ses-test" {
		t.Fatalf("provenance = %v", calls[0]["provenance"])
	}
}

func TestCancel(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"hello":  {"ok": true, "token": "tok-1"},
		"cancel": {"ok": true},
	}))
	code, out, errOut := runCLI(t, "cancel", "GH-1001")
	if code != 0 || out != "cancelled\n" {
		t.Fatalf("code = %d, out = %q, stderr = %q", code, out, errOut)
	}
	calls := ui.rec.snapshot("cancel")
	if len(calls) != 1 || calls[0]["id"] != "GH-1001" {
		t.Fatalf("cancel calls = %v", calls)
	}
}

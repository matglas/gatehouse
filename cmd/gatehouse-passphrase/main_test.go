package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/matglas/gatehouse/internal/passphrase"
)

const cliPassword = "correct horse battery staple"

func writeRecord(t *testing.T, root, secret string) {
	t.Helper()
	raw, err := passphrase.Encode(secret, 1000)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	if err := os.WriteFile(passphrase.Path(root), raw, 0o600); err != nil {
		t.Fatalf("write record: %v", err)
	}
}

func withPrompt(t *testing.T, fn func(string) (string, error)) {
	t.Helper()
	old := promptSecret
	promptSecret = fn
	t.Cleanup(func() { promptSecret = old })
}

func queuedPrompt(values ...string) func(string) (string, error) {
	var mu sync.Mutex
	i := 0
	return func(string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if i >= len(values) {
			return "", errors.New("unexpected passphrase prompt")
		}
		v := values[i]
		i++
		return v, nil
	}
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestStatus(t *testing.T) {
	t.Run("not enrolled", func(t *testing.T) {
		state := t.TempDir()
		code, stdout, stderr := runCLI("status", "--state", state)
		if code != exitOK {
			t.Fatalf("exit = %d, stderr = %s", code, stderr)
		}
		if !strings.Contains(stdout, "not enrolled") {
			t.Errorf("stdout = %q, want not enrolled", stdout)
		}
	})

	t.Run("enrolled", func(t *testing.T) {
		state := t.TempDir()
		writeRecord(t, state, cliPassword)
		code, stdout, stderr := runCLI("status", "--state", state)
		if code != exitOK {
			t.Fatalf("exit = %d, stderr = %s", code, stderr)
		}
		for _, want := range []string{"enrolled and valid", "pbkdf2-sha256", "1000"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout = %q, want %q", stdout, want)
			}
		}
	})

	t.Run("invalid", func(t *testing.T) {
		state := t.TempDir()
		if err := os.WriteFile(passphrase.Path(state), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runCLI("status", "--state", state)
		if code == exitOK {
			t.Fatal("invalid record exited 0")
		}
		if !strings.Contains(stderr, "invalid") {
			t.Errorf("stderr = %q, want invalid", stderr)
		}
	})

	t.Run("state from environment", func(t *testing.T) {
		state := t.TempDir()
		writeRecord(t, state, cliPassword)
		t.Setenv("GATEHOUSE_STATE", state)
		code, stdout, stderr := runCLI("status")
		if code != exitOK {
			t.Fatalf("exit = %d, stderr = %s", code, stderr)
		}
		if !strings.Contains(stdout, "enrolled and valid") {
			t.Errorf("stdout = %q, want enrolled", stdout)
		}
	})
}

func TestSetRefusesNonTerminal(t *testing.T) {
	withPrompt(t, func(string) (string, error) { return "", errNotTerminal })
	state := t.TempDir()
	code, _, stderr := runCLI("set", "--state", state)
	if code == exitOK {
		t.Fatal("set without a terminal exited 0")
	}
	if !strings.Contains(stderr, "not a terminal") {
		t.Errorf("stderr = %q, want terminal refusal", stderr)
	}
	if _, err := os.Stat(passphrase.Path(state)); !os.IsNotExist(err) {
		t.Errorf("passphrase file exists after refusal: %v", err)
	}
}

func TestSetWithInjectedPrompts(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	withPrompt(t, queuedPrompt(cliPassword, cliPassword))
	code, stdout, stderr := runCLI("set", "--state", state)
	if code != exitOK {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, passphrase.Path(state)) {
		t.Errorf("stdout = %q, want path %q", stdout, passphrase.Path(state))
	}
	fi, err := os.Stat(passphrase.Path(state))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 600", got)
	}
	if ok, err := passphrase.VerifyFile(passphrase.Path(state), cliPassword); err != nil || !ok {
		t.Fatalf("VerifyFile = %v, %v", ok, err)
	}

	// Without --rotate the command must fail before prompting.
	withPrompt(t, func(string) (string, error) {
		return "", errors.New("should not prompt for an existing passphrase")
	})
	code, _, stderr = runCLI("set", "--state", state)
	if code == exitOK {
		t.Fatal("overwrite without --rotate exited 0")
	}
	if !strings.Contains(stderr, "already enrolled") {
		t.Errorf("stderr = %q, want already enrolled", stderr)
	}

	replacement := "another correct horse battery"
	withPrompt(t, queuedPrompt(replacement, replacement))
	code, _, stderr = runCLI("set", "--state", state, "--rotate")
	if code != exitOK {
		t.Fatalf("rotate exit = %d, stderr = %s", code, stderr)
	}
	if ok, _ := passphrase.VerifyFile(passphrase.Path(state), replacement); !ok {
		t.Fatal("rotated passphrase does not verify")
	}
	if ok, _ := passphrase.VerifyFile(passphrase.Path(state), cliPassword); ok {
		t.Fatal("old passphrase still verifies after rotation")
	}
}

func TestSetRejectsBadEntries(t *testing.T) {
	t.Run("mismatch", func(t *testing.T) {
		state := t.TempDir()
		withPrompt(t, queuedPrompt(cliPassword, "different correct horse battery"))
		code, _, stderr := runCLI("set", "--state", state)
		if code == exitOK {
			t.Fatal("mismatched passphrases exited 0")
		}
		if !strings.Contains(stderr, "do not match") {
			t.Errorf("stderr = %q", stderr)
		}
	})
	t.Run("too short", func(t *testing.T) {
		state := t.TempDir()
		withPrompt(t, queuedPrompt("short", "short"))
		code, _, stderr := runCLI("set", "--state", state)
		if code == exitOK {
			t.Fatal("short passphrase exited 0")
		}
		if !strings.Contains(stderr, "at least 16") {
			t.Errorf("stderr = %q", stderr)
		}
	})
}

func testContextJSON() string {
	return `{
		"token": "tok-123",
		"id": "GH-1001",
		"verb": "approve-scoped",
		"note": "reviewed by hand",
		"fromStep": 1,
		"summary": "Install the build",
		"mode": "host",
		"runbookSha": "runbook-sha",
		"invocationSha": "invocation-sha",
		"expiresAt": 1796500000000,
		"payload": "{}",
		"steps": [{"name": "Build", "argv": ["go", "build", "./..."], "cwd": "/tmp/project"}],
		"risk": {"network": false, "creds": false, "shell": false, "writeOutside": false, "checkpoints": 0}
	}`
}

func TestConfirmSuccess(t *testing.T) {
	state := t.TempDir()
	writeRecord(t, state, cliPassword)

	var got proofRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/touch/context":
			if r.Method != http.MethodGet {
				t.Errorf("context method = %s", r.Method)
			}
			if token := r.URL.Query().Get("token"); token != "tok-123" {
				t.Errorf("context token = %q", token)
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, testContextJSON())
		case "/passphrase/proof":
			if r.Method != http.MethodPost {
				t.Errorf("proof method = %s", r.Method)
			}
			if ct := r.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("content type = %q", ct)
			}
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Errorf("decode proof: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true,"redirect":"/r/GH-1001"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	withPrompt(t, queuedPrompt(cliPassword))
	code, stdout, stderr := runCLI("confirm", "--token", "tok-123", "--server", server.URL, "--state", state)
	if code != exitOK {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	for _, want := range []string{
		"GH-1001", "approve-scoped", "host", "Install the build", "reviewed by hand",
		"runbook-sha", "invocation-sha", "From step: 1", "Build", `"go" "build" "./..."`,
		"/tmp/project", "Expires:", "Approved. Redirect:", server.URL + "/r/GH-1001",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	if got.Token != "tok-123" || got.Passphrase != cliPassword {
		t.Errorf("proof = %+v", got)
	}
	combined := stdout + stderr
	if strings.Contains(combined, cliPassword) {
		t.Error("passphrase appeared in command output")
	}
}

func TestConfirmServerErrors(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		wantCode   int
		wantOutput string
	}{
		{"bad passphrase", http.StatusUnauthorized, exitError, "passphrase rejected"},
		{"rate limited", http.StatusTooManyRequests, exitRateLimited, "rate limited"},
		{"expired", http.StatusGone, exitExpired, "expired or already used"},
		{"not found", http.StatusNotFound, exitExpired, "not found or already used"},
		{"unavailable", http.StatusServiceUnavailable, exitUnavailable, "server unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			writeRecord(t, state, cliPassword)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/touch/context":
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, testContextJSON())
				case "/passphrase/proof":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					fmt.Fprint(w, `{"ok":false,"error":"remote detail"}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			withPrompt(t, queuedPrompt("a wrong but long enough passphrase"))
			code, _, stderr := runCLI("confirm", "--token", "tok-123", "--server", server.URL, "--state", state)
			if code != tc.wantCode {
				t.Errorf("exit = %d, want %d (stderr %s)", code, tc.wantCode, stderr)
			}
			if !strings.Contains(stderr, tc.wantOutput) {
				t.Errorf("stderr = %q, want %q", stderr, tc.wantOutput)
			}
		})
	}
}

func TestConfirmRefusals(t *testing.T) {
	t.Run("missing token", func(t *testing.T) {
		code, _, stderr := runCLI("confirm", "--state", t.TempDir())
		if code == exitOK {
			t.Fatal("missing token exited 0")
		}
		if !strings.Contains(stderr, "--token is required") {
			t.Errorf("stderr = %q", stderr)
		}
	})

	t.Run("not enrolled", func(t *testing.T) {
		code, _, stderr := runCLI("confirm", "--token", "tok", "--server", "http://127.0.0.1:4137", "--state", t.TempDir())
		if code == exitOK {
			t.Fatal("confirm without enrollment exited 0")
		}
		if !strings.Contains(stderr, "no passphrase enrolled") {
			t.Errorf("stderr = %q", stderr)
		}
	})

	t.Run("non-loopback server", func(t *testing.T) {
		state := t.TempDir()
		writeRecord(t, state, cliPassword)
		withPrompt(t, func(string) (string, error) {
			return "", errors.New("should not prompt for a non-loopback server")
		})
		code, _, stderr := runCLI("confirm", "--token", "tok", "--server", "http://example.com:4137", "--state", state)
		if code == exitOK {
			t.Fatal("non-loopback server exited 0")
		}
		if !strings.Contains(stderr, "loopback") {
			t.Errorf("stderr = %q", stderr)
		}
	})

	t.Run("server unavailable", func(t *testing.T) {
		state := t.TempDir()
		writeRecord(t, state, cliPassword)

		server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		url := server.URL
		server.Close()

		withPrompt(t, queuedPrompt(cliPassword))
		code, _, stderr := runCLI("confirm", "--token", "tok", "--server", url, "--state", state)
		if code != exitUnavailable {
			t.Errorf("exit = %d, want %d (stderr %s)", code, exitUnavailable, stderr)
		}
		if !strings.Contains(stderr, "server unavailable") {
			t.Errorf("stderr = %q", stderr)
		}
	})
}

func TestHelp(t *testing.T) {
	code, stdout, stderr := runCLI("help")
	if code != exitOK {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "gatehouse-passphrase") || !strings.Contains(stdout, "confirm") {
		t.Errorf("help output = %q", stdout)
	}
}

func TestReadSecretLine(t *testing.T) {
	reader := strings.NewReader("first secret\nsecond secret\n")
	first, err := readSecretLine(reader)
	if err != nil || first != "first secret" {
		t.Fatalf("first = %q, %v", first, err)
	}
	second, err := readSecretLine(reader)
	if err != nil || second != "second secret" {
		t.Fatalf("second = %q, %v", second, err)
	}

	noNewline := strings.NewReader("tail")
	got, err := readSecretLine(noNewline)
	if err != nil || got != "tail" {
		t.Fatalf("EOF line = %q, %v", got, err)
	}

	tooLong := strings.NewReader(strings.Repeat("a", maxSecretBytes+1))
	if _, err := readSecretLine(tooLong); !errors.Is(err, errInputTooLong) {
		t.Fatalf("too long err = %v, want errInputTooLong", err)
	}
}

func TestValidateLoopbackServer(t *testing.T) {
	valid := []string{
		"http://localhost:4137",
		"http://127.0.0.1:4137",
		"http://[::1]:4137",
		"https://localhost/prefix",
	}
	for _, raw := range valid {
		if err := validateLoopbackServer(raw); err != nil {
			t.Errorf("validateLoopbackServer(%q) = %v, want nil", raw, err)
		}
	}
	invalid := []string{
		"http://example.com:4137",
		"http://10.0.0.1:4137",
		"ftp://localhost",
		"http://user:pass@localhost:4137",
		"not a url",
	}
	for _, raw := range invalid {
		if err := validateLoopbackServer(raw); err == nil {
			t.Errorf("validateLoopbackServer(%q) = nil, want error", raw)
		}
	}
}

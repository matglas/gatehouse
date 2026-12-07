// Command gatehouse-passphrase enrolls and uses a local passphrase as a second
// dangerous-approval proof alongside Touch ID. It never accepts a passphrase
// through argv, environment variables, or logs: set and confirm read it from an
// interactive terminal with echo disabled.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/passphrase"
)

const usage = `gatehouse-passphrase — local passphrase proof for dangerous approvals

Usage:
  gatehouse-passphrase set [--state PATH] [--rotate]
      Read a new passphrase twice from the terminal (echo disabled) and write
      passphrase.json in the state directory. Refuses to replace an existing
      passphrase unless --rotate is given.

  gatehouse-passphrase status [--state PATH]
      Show whether a passphrase is enrolled and whether the record is valid.

  gatehouse-passphrase confirm --token TOKEN [--server URL] [--state PATH]
      Fetch the approval context for TOKEN, show it for review, read the
      passphrase from the terminal, and submit the proof. --server defaults to
      http://localhost:4137 and must be a loopback address.

  gatehouse-passphrase help
      Show this help.

The state directory defaults to GATEHOUSE_STATE, or
~/.local/state/gatehouse when unset.

The passphrase is never printed, passed in argv, or taken from stdin when stdin
is not a terminal. Use the interactive terminal that is running this command.`

const (
	exitOK          = 0
	exitError       = 1
	exitExpired     = 11
	exitRateLimited = 31
	exitUnavailable = 33

	requestTimeout = 10 * time.Second
	maxBodyBytes   = 1 << 20
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, usage)
		return exitOK
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, usage)
		return exitOK
	case "set":
		return cmdSet(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "confirm":
		return cmdConfirm(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gatehouse-passphrase: unknown command %q\n\n", args[0])
		fmt.Fprintln(stderr, usage)
		return exitError
	}
}

func cmdSet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage) }
	state := fs.String("state", "", "state directory (default: GATEHOUSE_STATE or ~/.local/state/gatehouse)")
	rotate := fs.Bool("rotate", false, "replace an existing passphrase")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "gatehouse-passphrase: set takes no positional arguments (got %q)\n", fs.Args())
		return exitError
	}

	path := passphrase.Path(resolveState(*state))
	if !*rotate {
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintf(stderr, "gatehouse-passphrase: passphrase already enrolled at %s; use --rotate to replace it\n", path)
			return exitError
		} else if !os.IsNotExist(err) {
			fmt.Fprintf(stderr, "gatehouse-passphrase: cannot inspect %s: %v\n", path, err)
			return exitError
		}
	}

	first, err := promptSecret("New passphrase (min 16 characters): ")
	if err != nil {
		return reportPromptError(stderr, err)
	}
	second, err := promptSecret("Repeat passphrase: ")
	if err != nil {
		return reportPromptError(stderr, err)
	}
	if first != second {
		fmt.Fprintln(stderr, "gatehouse-passphrase: passphrases do not match")
		return exitError
	}
	if err := passphrase.ValidatePassword(first); err != nil {
		fmt.Fprintf(stderr, "gatehouse-passphrase: %v\n", err)
		return exitError
	}
	if err := passphrase.SetFile(path, first, *rotate); err != nil {
		if errors.Is(err, passphrase.ErrExists) {
			fmt.Fprintf(stderr, "gatehouse-passphrase: passphrase already enrolled at %s; use --rotate to replace it\n", path)
		} else {
			fmt.Fprintf(stderr, "gatehouse-passphrase: %v\n", err)
		}
		return exitError
	}

	fmt.Fprintf(stdout, "passphrase enrolled: %s\n", path)
	return exitOK
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage) }
	state := fs.String("state", "", "state directory (default: GATEHOUSE_STATE or ~/.local/state/gatehouse)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "gatehouse-passphrase: status takes no positional arguments (got %q)\n", fs.Args())
		return exitError
	}

	path := passphrase.Path(resolveState(*state))
	rec, err := passphrase.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(stdout, "passphrase not enrolled (%s)\n", path)
			return exitOK
		}
		fmt.Fprintf(stderr, "passphrase record is invalid (%s): %v\n", path, err)
		return exitError
	}

	fmt.Fprintf(stdout, "passphrase enrolled and valid (%s)\n", path)
	created := "unknown"
	if rec.CreatedAt > 0 {
		created = time.UnixMilli(rec.CreatedAt).UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(stdout, "  algorithm:  %s\n", rec.Alg)
	fmt.Fprintf(stdout, "  iterations: %d\n", rec.Iterations)
	fmt.Fprintf(stdout, "  created:    %s\n", created)

	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() != 0o600 {
		fmt.Fprintf(stderr, "warning: %s mode is %o; expected 600\n", path, fi.Mode().Perm())
	}
	return exitOK
}

func cmdConfirm(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("confirm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage) }
	token := fs.String("token", "", "approval token from the gatehouse UI")
	server := fs.String("server", "http://localhost:4137", "gatehouse UI base URL (loopback only)")
	state := fs.String("state", "", "state directory (default: GATEHOUSE_STATE or ~/.local/state/gatehouse)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "gatehouse-passphrase: confirm takes no positional arguments (got %q)\n", fs.Args())
		return exitError
	}
	if strings.TrimSpace(*token) == "" {
		fmt.Fprintln(stderr, "gatehouse-passphrase: --token is required")
		return exitError
	}
	if err := validateLoopbackServer(*server); err != nil {
		fmt.Fprintf(stderr, "gatehouse-passphrase: %v\n", err)
		return exitError
	}

	path := passphrase.Path(resolveState(*state))
	if _, err := passphrase.ReadFile(path); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(stderr, "gatehouse-passphrase: no passphrase enrolled at %s; run 'gatehouse-passphrase set' first\n", path)
		} else {
			fmt.Fprintf(stderr, "gatehouse-passphrase: passphrase record is invalid at %s: %v\n", path, err)
		}
		return exitError
	}

	client := newHTTPClient()
	ctx, err := fetchContext(client, *server, *token)
	if err != nil {
		var remote *remoteError
		if errors.As(err, &remote) {
			return reportStatus(stderr, remote.Status, remote.Message)
		}
		fmt.Fprintf(stderr, "gatehouse-passphrase: server unavailable at %s: %v\n", *server, err)
		return exitUnavailable
	}
	printContext(stdout, ctx)

	secret, err := promptSecret("Passphrase: ")
	if err != nil {
		return reportPromptError(stderr, err)
	}

	res, status, err := postProof(client, *server, *token, secret)
	if err != nil {
		fmt.Fprintf(stderr, "gatehouse-passphrase: server unavailable at %s: %v\n", *server, err)
		return exitUnavailable
	}
	if status < 200 || status >= 300 {
		return reportStatus(stderr, status, res.Error)
	}
	if res == nil || !res.OK {
		msg := "server did not accept the proof"
		if res != nil && res.Error != "" {
			msg = res.Error
		}
		fmt.Fprintf(stderr, "gatehouse-passphrase: approval failed: %s\n", msg)
		return exitError
	}

	redirect := res.Redirect
	if redirect == "" {
		fmt.Fprintln(stdout, "Approved.")
		return exitOK
	}
	if strings.HasPrefix(redirect, "/") {
		redirect = strings.TrimRight(*server, "/") + redirect
	}
	fmt.Fprintf(stdout, "Approved. Redirect: %s\n", redirect)
	return exitOK
}

func reportPromptError(stderr io.Writer, err error) int {
	switch {
	case errors.Is(err, errNotTerminal):
		fmt.Fprintln(stderr, "gatehouse-passphrase: stdin is not a terminal; run this command in an interactive terminal (the passphrase is never read from a pipe, argv, or the environment)")
	case errors.Is(err, errInputTooLong):
		fmt.Fprintln(stderr, "gatehouse-passphrase: passphrase input is too long")
	default:
		fmt.Fprintf(stderr, "gatehouse-passphrase: read passphrase: %v\n", err)
	}
	return exitError
}

func reportStatus(stderr io.Writer, status int, remoteMessage string) int {
	message := remoteMessage
	code := exitError
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		message = "passphrase rejected"
	case http.StatusNotFound:
		message = "token not found or already used"
		code = exitExpired
	case http.StatusRequestTimeout, http.StatusGone:
		message = "token expired or already used"
		code = exitExpired
	case http.StatusTooManyRequests:
		message = "rate limited: too many passphrase attempts; wait and try again"
		code = exitRateLimited
	case http.StatusServiceUnavailable, http.StatusBadGateway:
		message = "server unavailable"
		code = exitUnavailable
	}
	if message == "" {
		message = fmt.Sprintf("server returned HTTP %d", status)
	}
	fmt.Fprintf(stderr, "gatehouse-passphrase: %s\n", message)
	return code
}

type stepView struct {
	Name string   `json:"name"`
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd,omitempty"`
}

type contextView struct {
	Token         string     `json:"token"`
	ID            string     `json:"id"`
	Verb          string     `json:"verb"`
	Note          string     `json:"note"`
	FromStep      int        `json:"fromStep"`
	Summary       string     `json:"summary"`
	Mode          string     `json:"mode"`
	RunbookSha    string     `json:"runbookSha"`
	InvocationSha string     `json:"invocationSha"`
	ExpiresAt     int64      `json:"expiresAt"`
	Payload       string     `json:"payload"`
	Steps         []stepView `json:"steps"`
}

type proofRequest struct {
	Token      string `json:"token"`
	Passphrase string `json:"passphrase"`
}

type proofResponse struct {
	OK       bool   `json:"ok"`
	Redirect string `json:"redirect"`
	Error    string `json:"error"`
}

type remoteError struct {
	Status  int
	Message string
}

func (e *remoteError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("server returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("server returned HTTP %d: %s", e.Status, e.Message)
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: requestTimeout,
		// A local proof must never travel through an HTTP proxy.
		Transport: &http.Transport{Proxy: nil},
	}
}

func fetchContext(client *http.Client, server, token string) (*contextView, error) {
	endpoint := strings.TrimRight(server, "/") + "/touch/context?token=" + url.QueryEscape(token)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build context request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read context response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &remoteError{Status: resp.StatusCode, Message: errorMessage(raw)}
	}

	var ctx contextView
	if err := json.Unmarshal(raw, &ctx); err != nil {
		return nil, fmt.Errorf("decode context response: %w", err)
	}
	if ctx.ID == "" {
		return nil, errors.New("context response is missing the request id")
	}
	return &ctx, nil
}

func postProof(client *http.Client, server, token, secret string) (*proofResponse, int, error) {
	body, err := json.Marshal(proofRequest{Token: token, Passphrase: secret})
	if err != nil {
		return nil, 0, fmt.Errorf("encode proof request: %w", err)
	}
	endpoint := strings.TrimRight(server, "/") + "/passphrase/proof"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("build proof request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read proof response: %w", err)
	}

	var out proofResponse
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil && resp.StatusCode/100 == 2 {
			return nil, resp.StatusCode, fmt.Errorf("decode proof response: %w", err)
		}
	}
	if out.Error == "" {
		out.Error = errorMessage(raw)
	}
	return &out, resp.StatusCode, nil
}

func printContext(w io.Writer, c *contextView) {
	fmt.Fprintf(w, "Request:  %s\n", c.ID)
	fmt.Fprintf(w, "Verb:     %s\n", c.Verb)
	fmt.Fprintf(w, "Mode:     %s\n", c.Mode)
	fmt.Fprintf(w, "Summary:  %s\n", c.Summary)
	if c.Note != "" {
		fmt.Fprintf(w, "Note:     %s\n", c.Note)
	}
	fmt.Fprintf(w, "From step: %d\n", c.FromStep)
	fmt.Fprintf(w, "Runbook SHA:    %s\n", c.RunbookSha)
	fmt.Fprintf(w, "Invocation SHA: %s\n", c.InvocationSha)
	fmt.Fprintf(w, "Expires:  %s\n", formatExpiry(c.ExpiresAt))
	if len(c.Steps) > 0 {
		fmt.Fprintln(w, "Steps:")
		for i, s := range c.Steps {
			fmt.Fprintf(w, "  %d. %s\n", i+1, s.Name)
			if s.Cwd != "" {
				fmt.Fprintf(w, "     cwd:  %s\n", s.Cwd)
			}
			fmt.Fprintf(w, "     argv: %s\n", quoteArgv(s.Argv))
		}
	}
	fmt.Fprintln(w)
}

func formatExpiry(ms int64) string {
	if ms <= 0 {
		return "unknown"
	}
	return fmt.Sprintf("%s (%d)", time.UnixMilli(ms).Format(time.RFC3339), ms)
}

func quoteArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		parts[i] = strconv.Quote(arg)
	}
	return strings.Join(parts, " ")
}

func errorMessage(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &body); err == nil && body.Error != "" {
		return body.Error
	}
	text := string(trimmed)
	if len(text) > 200 {
		text = text[:200] + "..."
	}
	return text
}

func validateLoopbackServer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid --server %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("--server must use http or https, got %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("--server must not include credentials")
	}
	if u.Host == "" {
		return fmt.Errorf("invalid --server %q: missing host", raw)
	}
	host := u.Hostname()
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("--server must be a loopback address (localhost, 127.0.0.1, or ::1); refusing %q", raw)
}

func resolveState(flagValue string) string {
	if flagValue == "" {
		flagValue = os.Getenv("GATEHOUSE_STATE")
	}
	if flagValue == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			home = os.Getenv("HOME")
		}
		if home == "" {
			home = "."
		}
		return filepath.Join(home, ".local", "state", "gatehouse")
	}
	return expandHome(flagValue)
}

func expandHome(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

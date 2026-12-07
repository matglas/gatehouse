// Package cli implements the gatehouse command-line commands that talk to a
// running UI over its Unix socket. It is a faithful port of src/cli.ts.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/client"
	"github.com/matglas/gatehouse/internal/core"
)

// stdin is the CLI's standard input. It is a variable so tests can supply a
// pipe without replacing the process's real stdin.
var stdin io.Reader = os.Stdin

const defaultWaitSeconds = 300

const usage = `gatehouse — ask a human, once

  gatehouse request [runbook.yaml] [--file -] [--denial GH-…] [--wait [--output]]
      File a frozen runbook. Prints the request id. Reads stdin when piped.
      --wait blocks up to 900s; --output also waits for retrieval approval.
  gatehouse status <id> [--json]
      Your request's state and the human's note. No audit access.
  gatehouse wait <id> [--timeout 300] [--output]
      Block until a decision or terminal outcome. --output also waits up to
      60s for the human to approve agent retrieval of the step output.
  gatehouse reply <id> --text "…"
      Add an agent message to the thread.
  gatehouse reply <id> <runbook.yaml>
      Submit a revision after needs-info. Prints the new id.
  gatehouse cancel <id>
      Withdraw your own request.
  gatehouse whoami
      Print the provenance this CLI will stamp.
  gatehouse wrap -- <command…>
      Run a command, tee its output, and capture a nono denial if one happens.

Exit codes: 0 ok · 10 denied · 11 expired · 12 needs info · 13 drifted
            14 pending · 20 failed · 21 indeterminate · 30 invalid
            31 rate limited · 32 not permitted · 33 UI unavailable`

// cliError carries an explicit exit code, mirroring fail(msg, code).
type cliError struct {
	code int
	msg  string
}

func (e *cliError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &cliError{code: code, msg: fmt.Sprintf(format, args...)}
}

// Run implements one CLI invocation. args is os.Args[1:]: the command followed
// by its arguments. It returns the process exit code; errors are written to
// stderr as "gatehouse: <message>".
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	code, err := run(ctx, args, stdout, stderr)
	if err == nil {
		return code
	}

	code = core.ExitInvalid
	var ce *cliError
	if errors.As(err, &ce) {
		code = ce.code
	} else if isUnavailable(err) {
		code = core.ExitUnavailable
	}
	fmt.Fprintf(stderr, "gatehouse: %s\n", err)
	return code
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		fmt.Fprintln(stdout, usage)
		return 0, nil
	}

	cmd := args[0]
	argv := args[1:]

	switch cmd {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, usage)
		return 0, nil
	case "whoami":
		if err := writeJSON(stdout, provenance()); err != nil {
			return 0, err
		}
		return 0, nil
	case "wrap":
		return runWrap(ctx, argv, stdout, stderr)
	}

	paths := core.DefaultPaths()
	c := client.New(paths.Socket)
	session := provenance().Session
	token := tokenFor(ctx, c, session)

	switch cmd {
	case "request":
		return runRequest(ctx, c, session, token, argv, stdout)
	case "status":
		return runStatus(ctx, c, token, argv, stdout)
	case "wait":
		return runWait(ctx, c, token, argv, stdout)
	case "reply":
		return runReply(ctx, c, token, argv, stdout)
	case "cancel":
		return runCancel(ctx, c, token, argv, stdout)
	default:
		return 0, fail(core.ExitInvalid, "unknown command %s", cmd)
	}
}

/* ── provenance ────────────────────────────────────────── */

func provenance() core.Provenance {
	agent := "agent"
	if v, ok := os.LookupEnv("GATEHOUSE_AGENT"); ok {
		agent = v
	} else if os.Getenv("OPENCODE_SESSION_ID") != "" {
		agent = "opencode"
	}

	session := ""
	if v, ok := os.LookupEnv("OPENCODE_SESSION_ID"); ok {
		session = v
	} else if v, ok := os.LookupEnv("GATEHOUSE_SESSION"); ok {
		session = v
	} else {
		session = fmt.Sprintf("pid-%d", os.Getpid())
	}

	host := "localhost"
	if v, ok := os.LookupEnv("HOSTNAME"); ok {
		host = v
	}

	cwd, _ := os.Getwd()

	capSha := "unattested"
	if cap := os.Getenv("NONO_CAP_FILE"); cap != "" {
		if b, err := os.ReadFile(cap); err == nil {
			capSha = core.Sha256Bytes(b)
		} else {
			capSha = "unreadable"
		}
	}

	pane := "no-herdr"
	if v, ok := os.LookupEnv("HERDR_PANE_ID"); ok {
		pane = v
	}
	workspace := "no-herdr"
	if v, ok := os.LookupEnv("HERDR_WORKSPACE_ID"); ok {
		workspace = v
	}

	return core.Provenance{
		Agent:     agent,
		Pane:      pane,
		Workspace: workspace,
		Session:   session,
		Host:      host,
		Cwd:       cwd,
		CapSha:    capSha,
		UID:       os.Getuid(),
	}
}

/* ── tokens ────────────────────────────────────────────── */

var tokenUnsafe = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

func tokenFile(session string) string {
	name := tokenUnsafe.ReplaceAllString(session, "_") + ".token"
	return filepath.Join(core.DefaultPaths().AgentTokens, name)
}

// tokenFor returns GATEHOUSE_TOKEN when set, otherwise the cached token for the
// session, otherwise a token from the hello RPC. Cache failures are silent,
// matching the TypeScript CLI.
func tokenFor(ctx context.Context, c *client.Client, session string) string {
	if tok := os.Getenv("GATEHOUSE_TOKEN"); tok != "" {
		return tok
	}

	file := tokenFile(session)
	if b, err := os.ReadFile(file); err == nil {
		if tok := strings.TrimSpace(string(b)); tok != "" {
			return tok
		}
	}

	reply, err := c.Call(ctx, map[string]any{"op": "hello", "session": session}, client.DefaultTimeout)
	if err != nil {
		return ""
	}
	tok, _ := reply["token"].(string)
	if tok != "" {
		_ = writeTokenFile(session, tok)
	}
	return tok
}

func writeTokenFile(session, token string) error {
	dir := core.DefaultPaths().AgentTokens
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// MkdirAll does not tighten an existing directory.
	_ = os.Chmod(dir, 0o700)

	file := tokenFile(session)
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		return err
	}
	// WriteFile only applies the mode on create; tighten an existing cache.
	return os.Chmod(file, 0o600)
}

/* ── request ───────────────────────────────────────────── */

func runRequest(ctx context.Context, c *client.Client, session, token string, argv []string, stdout io.Writer) (int, error) {
	if has(argv, "--output") && !has(argv, "--wait") {
		return 0, fail(core.ExitInvalid, "--output requires --wait")
	}
	prov := provenance()
	source := "explicit"
	var trigger map[string]any

	if denialID, ok := arg(argv, "--denial"); ok && denialID != "" {
		msg := map[string]any{"op": "denial.get", "id": denialID}
		putToken(msg, token)
		d, err := c.Call(ctx, msg, client.DefaultTimeout)
		if err != nil {
			return 0, err
		}
		record, _ := d["denial"].(map[string]any)
		if !isOK(d) || record == nil {
			return 0, fail(core.ExitInvalid, "no such denial")
		}
		source = "denial"
		trigger = map[string]any{"kind": "denial"}
		for k, v := range record {
			trigger[k] = v
		}
	}

	doc, err := readDoc(argv, 0)
	if err != nil {
		return 0, err
	}

	msg := map[string]any{
		"op":         "request",
		"doc":        doc,
		"provenance": prov,
		"source":     source,
		"session":    session,
	}
	if trigger != nil {
		msg["trigger"] = trigger
	}
	if reason, ok := arg(argv, "--mode-reason"); ok {
		msg["modeReason"] = reason
	}
	putToken(msg, token)

	res, err := c.Call(ctx, msg, client.DefaultTimeout)
	if err != nil {
		return 0, err
	}
	if !isOK(res) {
		return 0, replyFailure(res, "rejected")
	}
	if tok, ok := res["token"].(string); ok && tok != "" {
		_ = writeTokenFile(session, tok)
	}
	id := replyText(res, "id")
	fmt.Fprintf(stdout, "%s\n", id)

	if has(argv, "--wait") {
		waitToken := token
		if tok, ok := res["token"].(string); ok {
			waitToken = tok
		}
		return waitFor(ctx, c, id, waitToken, 900, stdout, has(argv, "--output"))
	}
	return 0, nil
}

/* ── status / wait ─────────────────────────────────────── */

func runStatus(ctx context.Context, c *client.Client, token string, argv []string, stdout io.Writer) (int, error) {
	pos := positional(argv, nil)
	if len(pos) == 0 {
		return 0, fail(core.ExitInvalid, "status needs a request id")
	}
	id := pos[0]

	s, err := callStatus(ctx, c, id, token)
	if err != nil {
		return 0, err
	}
	if !isOK(s) {
		return 0, replyFailure(s, "not found")
	}
	printStatus(stdout, s, has(argv, "--json"))
	return core.ExitForState(core.State(replyText(s, "state"))), nil
}

func runWait(ctx context.Context, c *client.Client, token string, argv []string, stdout io.Writer) (int, error) {
	pos := positional(argv, map[string]bool{"--timeout": true})
	if len(pos) == 0 {
		return 0, fail(core.ExitInvalid, "wait needs a request id")
	}
	id := pos[0]

	seconds := float64(defaultWaitSeconds)
	if raw, ok := arg(argv, "--timeout"); ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			seconds = 0 // JavaScript Number("") === 0
		} else if v, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) {
			seconds = v
		}
	}
	return waitFor(ctx, c, id, token, seconds, stdout, has(argv, "--output"))
}

// waitFor polls status every two seconds until a decision or terminal outcome.
// With output true it asks over output.await, and once the request is terminal
// it waits out the human's retrieval-approval window (at most 60s) for every
// still-eligible step before printing the final status.
func waitFor(ctx context.Context, c *client.Client, id, token string, timeoutS float64, stdout io.Writer, output bool) (int, error) {
	timeout := time.Duration(timeoutS * float64(time.Second))
	deadline := time.Now().Add(timeout)

	for {
		s, err := callStatusOp(ctx, c, id, token, output)
		if err != nil {
			return 0, err
		}
		if !isOK(s) {
			return 0, replyFailure(s, "status unavailable")
		}

		state := core.State(replyText(s, "state"))
		if core.Terminal(state) || state == core.StateNeedsInfo ||
			state == core.StateDrifted || state == core.StatePaused {
			if output && core.Terminal(state) {
				var timedOut bool
				s, timedOut, err = waitForOutput(ctx, c, id, token, s)
				if err != nil {
					return 0, err
				}
				printStatus(stdout, s, false)
				if timedOut {
					fmt.Fprintln(stdout, "output withheld · no retrieval approval within 60s")
				}
				return core.ExitForState(state), nil
			}
			printStatus(stdout, s, false)
			return core.ExitForState(state), nil
		}
		if !time.Now().Before(deadline) {
			printStatus(stdout, s, false)
			fmt.Fprintf(stdout, "still %s; not waiting longer\n", state)
			return core.ExitPending, nil
		}
		if err := sleepCtx(ctx, 2*time.Second); err != nil {
			return 0, err
		}
	}
}

// waitForOutput polls until no step is still eligible for retrieval approval
// or the server's window closes. A plain status poll keeps the window's
// presence alive without ever arming a new one.
func waitForOutput(ctx context.Context, c *client.Client, id, token string, s map[string]any) (map[string]any, bool, error) {
	if !hasRetrieveEligible(s) {
		return s, false, nil
	}
	deadline := time.Now().Add(time.Second)
	if until := int64Field(s["outputWaitUntil"]); until > 0 {
		deadline = time.UnixMilli(until)
	}
	for hasRetrieveEligible(s) {
		if !time.Now().Before(deadline) {
			return s, true, nil
		}
		pause := 2 * time.Second
		if remaining := time.Until(deadline); remaining < pause {
			pause = remaining
		}
		if pause > 0 {
			if err := sleepCtx(ctx, pause); err != nil {
				return s, false, err
			}
		}
		next, err := callStatusOp(ctx, c, id, token, false)
		if err != nil {
			return s, false, err
		}
		if !isOK(next) {
			return s, false, replyFailure(next, "status unavailable")
		}
		s = next
	}
	return s, false, nil
}

func hasRetrieveEligible(s map[string]any) bool {
	steps, ok := s["steps"].([]any)
	if !ok {
		return false
	}
	for _, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if eligible, _ := st["retrieveEligible"].(bool); eligible {
			return true
		}
	}
	return false
}

func int64Field(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	}
	return 0
}

func callStatus(ctx context.Context, c *client.Client, id, token string) (map[string]any, error) {
	return callStatusOp(ctx, c, id, token, false)
}

func callStatusOp(ctx context.Context, c *client.Client, id, token string, output bool) (map[string]any, error) {
	op := "status"
	if output {
		op = "output.await"
	}
	msg := map[string]any{"op": op, "id": id}
	putToken(msg, token)
	return c.Call(ctx, msg, client.DefaultTimeout)
}

func printStatus(w io.Writer, s map[string]any, asJSON bool) {
	if asJSON {
		_ = writeJSON(w, s)
		return
	}
	fmt.Fprintf(w, "%s %s\n", replyText(s, "id"), replyText(s, "state"))
	if drift := valueText(s["drift"]); drift != "" {
		fmt.Fprintf(w, "drift: %s\n", drift)
	}
	if text := valueText(s["error"]); text != "" {
		fmt.Fprintf(w, "error: %s\n", text)
	}
	if note := valueText(s["note"]); note != "" {
		fmt.Fprintf(w, "note from human: %s\n", note)
	}
	printSteps(w, s)
}

// printSteps renders the per-step state and the retained output tail, so an
// approved request's output comes back over the socket instead of requiring
// a filesystem grant on the state directory.
func printSteps(w io.Writer, s map[string]any) {
	steps, ok := s["steps"].([]any)
	if !ok {
		return
	}
	for _, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		index := 1
		switch v := st["index"].(type) {
		case float64:
			index = int(v) + 1
		case int:
			index = v + 1
		}
		fmt.Fprintf(w, "step %d %s", index, replyText(st, "state"))
		if exit, exists := st["exit"]; exists && exit != nil {
			fmt.Fprintf(w, " · exit %s", valueText(exit))
		}
		fmt.Fprintln(w)
		tail := replyText(st, "tail")
		if tail == "" && st["retrieveApproved"] != true &&
			(replyText(st, "state") == string(core.StepFailed) || st["retrieveRequested"] == true) {
			fmt.Fprintln(w, "  output withheld · the human can approve agent retrieval in the UI")
		}
		if tail != "" {
			for _, line := range strings.Split(strings.TrimRight(tail, "\n"), "\n") {
				fmt.Fprintf(w, "  %s\n", line)
			}
		}
	}
}

/* ── reply / cancel ────────────────────────────────────── */

func runReply(ctx context.Context, c *client.Client, token string, argv []string, stdout io.Writer) (int, error) {
	pos := positional(argv, map[string]bool{"--text": true})
	if len(pos) == 0 {
		return 0, fail(core.ExitInvalid, "reply needs a request id")
	}
	id := pos[0]

	if text, ok := arg(argv, "--text"); ok && text != "" {
		msg := map[string]any{"op": "message", "id": id, "text": text}
		putToken(msg, token)
		res, err := c.Call(ctx, msg, client.DefaultTimeout)
		if err != nil {
			return 0, err
		}
		if !isOK(res) {
			return 0, replyFailure(res, "reply rejected")
		}
		fmt.Fprintln(stdout, "sent")
		return 0, nil
	}

	// In `reply <id> <runbook>`, the id is the first positional and the runbook
	// is the next one.
	doc, err := readDoc(argv, 1)
	if err != nil {
		return 0, err
	}
	msg := map[string]any{
		"op":         "revision",
		"id":         id,
		"doc":        doc,
		"provenance": provenance(),
	}
	putToken(msg, token)
	res, err := c.Call(ctx, msg, client.DefaultTimeout)
	if err != nil {
		return 0, err
	}
	if !isOK(res) {
		return 0, replyFailure(res, "revision rejected")
	}
	fmt.Fprintf(stdout, "%s\n", replyText(res, "id"))
	return 0, nil
}

func runCancel(ctx context.Context, c *client.Client, token string, argv []string, stdout io.Writer) (int, error) {
	pos := positional(argv, nil)
	if len(pos) == 0 {
		return 0, fail(core.ExitInvalid, "cancel needs a request id")
	}
	msg := map[string]any{"op": "cancel", "id": pos[0]}
	putToken(msg, token)
	res, err := c.Call(ctx, msg, client.DefaultTimeout)
	if err != nil {
		return 0, err
	}
	if !isOK(res) {
		return 0, replyFailure(res, "cancel rejected")
	}
	fmt.Fprintln(stdout, "cancelled")
	return 0, nil
}

/* ── input parsing ─────────────────────────────────────── */

const noRunbook = "no runbook: pass a file, `--file -`, or pipe one on stdin"

// readDoc reads the runbook document from --file, the positional at index, or
// stdin. index selects which positional is the document (0 for request, 1 for
// reply, where the id comes first).
func readDoc(argv []string, index int) (string, error) {
	file, haveFile := arg(argv, "--file")
	if !haveFile {
		pos := positional(argv, map[string]bool{
			"--file":        true,
			"--mode-reason": true,
			"--denial":      true,
			"--text":        true,
			"--timeout":     true,
		})
		if index < len(pos) {
			file, haveFile = pos[index], true
		}
	}

	if haveFile && file != "" && file != "-" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if (haveFile && file == "-") || !stdinIsTTY() {
		b, err := io.ReadAll(stdin)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return "", fail(core.ExitInvalid, noRunbook)
}

func stdinIsTTY() bool {
	f, ok := stdin.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

// arg returns the value following name. The second result reports whether the
// flag appeared at all.
func arg(argv []string, name string) (string, bool) {
	for i, a := range argv {
		if a != name {
			continue
		}
		if i+1 < len(argv) {
			return argv[i+1], true
		}
		return "", true
	}
	return "", false
}

func has(argv []string, name string) bool {
	for _, a := range argv {
		if a == name {
			return true
		}
	}
	return false
}

// positional returns arguments that are not flags or flag values. Parsing stops
// at "--".
func positional(argv []string, skip map[string]bool) []string {
	var out []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			break
		}
		if skip[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

/* ── reply helpers ─────────────────────────────────────── */

func isOK(reply map[string]any) bool {
	ok, _ := reply["ok"].(bool)
	return ok
}

func putToken(msg map[string]any, token string) {
	if token != "" {
		msg["token"] = token
	}
}

func replyText(reply map[string]any, key string) string {
	if s, ok := reply[key].(string); ok {
		return s
	}
	return ""
}

func replyFailure(reply map[string]any, fallback string) error {
	msg := replyText(reply, "error")
	if msg == "" {
		msg = fallback
	}
	return &cliError{code: replyCode(reply), msg: msg}
}

func replyCode(reply map[string]any) int {
	switch v := reply["code"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return core.ExitInvalid
}

func valueText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isUnavailable(err error) bool {
	msg := err.Error()
	for _, needle := range []string{
		"not running",
		"not reachable",
		"ENOENT",
		"ECONNREFUSED",
		"connection refused",
		"no such file",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

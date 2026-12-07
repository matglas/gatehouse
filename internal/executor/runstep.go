package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

const (
	// outputCap is the hard cap for each captured stream (head).
	outputCap = 256 * 1024
	// tailCap is the rolling window kept for status.
	tailCap = 4096
)

// stepOutcome is the captured result of one process.
type stepOutcome struct {
	exit int
	ms   int64

	stdout string
	stderr string

	stdoutTail string
	stderrTail string

	stdoutBytes int64
	stderrBytes int64

	stdoutTruncated bool
	stderrTruncated bool

	timedOut bool
}

// capture keeps the first outputCap bytes plus a rolling tailCap window while
// draining the rest. It is written by exactly one copy goroutine per stream.
type capture struct {
	head  bytes.Buffer
	tail  []byte
	bytes int64
}

func (c *capture) Write(p []byte) (int, error) {
	c.bytes += int64(len(p))
	if c.head.Len() < outputCap {
		room := outputCap - c.head.Len()
		take := len(p)
		if take > room {
			take = room
		}
		_, _ = c.head.Write(p[:take])
	}
	c.tail = append(c.tail, p...)
	if len(c.tail) > tailCap {
		c.tail = append(c.tail[:0], c.tail[len(c.tail)-tailCap:]...)
	}
	return len(p), nil
}

func (c *capture) text() string     { return c.head.String() }
func (c *capture) tailText() string { return string(c.tail) }
func (c *capture) truncated() bool  { return c.bytes > outputCap }

// runStep spawns argv as a separate process group, captures capped output, and
// kills the whole group on timeout or context cancellation.
func runStep(ctx context.Context, argv []string, cwd string, env map[string]string, timeoutS int) stepOutcome {
	started := time.Now()
	if len(argv) == 0 {
		return stepOutcome{exit: 127, stderr: "could not launch: empty command"}
	}

	out := &capture{}
	errOut := &capture{}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = cwd
	cmd.Env = mergeEnv(env)
	cmd.Stdin = nil
	cmd.Stdout = out
	cmd.Stderr = errOut
	configureProcess(cmd)

	if err := cmd.Start(); err != nil {
		return stepOutcome{
			exit:   127,
			ms:     time.Since(started).Milliseconds(),
			stderr: "could not launch: " + err.Error(),
		}
	}

	timeout := time.Duration(timeoutS) * time.Second
	if timeout <= 0 {
		timeout = time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	timedOut := false
	canceled := false
	var waitErr error

	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		// If the process finished at the same instant, prefer its real result.
		select {
		case waitErr = <-waitCh:
		default:
			timedOut = true
			killTree(cmd)
			waitErr = <-waitCh
		}
	case <-ctx.Done():
		select {
		case waitErr = <-waitCh:
		default:
			canceled = true
			killTree(cmd)
			waitErr = <-waitCh
		}
	}

	exit := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exit = exitErr.ExitCode()
		} else {
			exit = 127
		}
	}
	if timedOut || canceled {
		exit = 124
	}

	return stepOutcome{
		exit:            exit,
		ms:              time.Since(started).Milliseconds(),
		stdout:          out.text(),
		stderr:          errOut.text(),
		stdoutTail:      out.tailText(),
		stderrTail:      errOut.tailText(),
		stdoutBytes:     out.bytes,
		stderrBytes:     errOut.bytes,
		stdoutTruncated: out.truncated(),
		stderrTruncated: errOut.truncated(),
		timedOut:        timedOut,
	}
}

func mergeEnv(extra map[string]string) []string {
	merged := make(map[string]string)
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			merged[key] = value
		}
	}
	for key, value := range extra {
		merged[key] = value
	}

	keys := make([]string, 0, len(merged))
	for key := range merged {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+merged[key])
	}
	return env
}

// writeOutput writes outputs/<id>/NN.log with the same header format as the
// TypeScript executor.
func writeOutput(store *core.Store, id string, index int, o stepOutcome) string {
	dir := filepath.Join(store.Paths().Outputs, id)
	_ = os.MkdirAll(dir, 0o700)
	file := filepath.Join(dir, fmt.Sprintf("%02d.log", index))

	describe := func(n int64, truncated bool) string {
		s := strconv.FormatInt(n, 10) + " bytes"
		if truncated {
			s += fmt.Sprintf(" (truncated to the first %d bytes)", outputCap)
		}
		return s
	}
	timeoutNote := ""
	if o.timedOut {
		timeoutNote = " (timeout)"
	}
	content := strings.Join([]string{
		fmt.Sprintf("# gatehouse step %d", index),
		fmt.Sprintf("# exit %d in %dms%s", o.exit, o.ms, timeoutNote),
		"# stdout " + describe(o.stdoutBytes, o.stdoutTruncated),
		"# stderr " + describe(o.stderrBytes, o.stderrTruncated),
		"## stdout",
		o.stdout,
		"## stderr",
		o.stderr,
	}, "\n")

	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		_, _ = f.WriteString(content)
		_ = f.Close()
	}
	return file
}

// outcomeTail returns the last tailCap bytes of the combined output, using the
// true tails when either stream was truncated.
func outcomeTail(o stepOutcome) string {
	if !o.stdoutTruncated && !o.stderrTruncated {
		combined := o.stdout
		if o.stderr != "" {
			combined += "\n" + o.stderr
		}
		return tailText(combined)
	}
	var combined string
	if len(o.stderrTail) >= tailCap {
		combined = o.stderrTail
	} else {
		combined = o.stdoutTail
		if o.stderrBytes > 0 {
			combined += "\n"
		}
		combined += o.stderrTail
	}
	return tailText(combined)
}

func tailText(s string) string {
	if len(s) > tailCap {
		return s[len(s)-tailCap:]
	}
	return s
}

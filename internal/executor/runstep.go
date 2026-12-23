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
	"sync"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

const (
	// outputCap is the hard cap for each captured stream (head).
	outputCap = 256 * 1024
	// tailCap is the rolling window kept for status.
	tailCap = 4096
	// liveEvery is how often the running step's rolling tail is handed to the
	// executor so the human page can follow it. The agent still sees nothing
	// until retrieval is approved.
	liveEvery = 750 * time.Millisecond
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
	started  bool
}

// capture keeps the first outputCap bytes plus a rolling tailCap window while
// draining the rest. It is written by one copy goroutine per stream and read by
// the live-output ticker while the process is still running, so every access to
// the mutable fields is behind mu.
type capture struct {
	mu    sync.Mutex
	head  bytes.Buffer
	tail  []byte
	bytes int64
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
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

type streamSnap struct {
	tail      string
	bytes     int64
	truncated bool
}

func (c *capture) snapshot() streamSnap {
	c.mu.Lock()
	defer c.mu.Unlock()
	return streamSnap{
		tail:      string(c.tail),
		bytes:     c.bytes,
		truncated: c.bytes > outputCap,
	}
}

func (c *capture) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.head.String()
}

func (c *capture) tailText() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.tail)
}

func (c *capture) truncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes > outputCap
}

func (c *capture) count() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

// wipe zeroes the retained head and tail bytes in place. Used after a
// secret-bearing step so transient output is released promptly.
func (c *capture) wipe() {
	c.mu.Lock()
	defer c.mu.Unlock()
	head := c.head.Bytes()
	for i := range head {
		head[i] = 0
	}
	c.head.Reset()
	for i := range c.tail {
		c.tail[i] = 0
	}
	c.tail = nil
	c.bytes = 0
}

// runStep spawns argv as a separate process group, captures capped output, and
// kills the whole group on timeout or context cancellation. When live is not
// nil it receives the combined rolling tail roughly every liveEvery while the
// process runs.
func runStep(ctx context.Context, argv []string, cwd string, env map[string]string, timeoutS int, live func(string)) stepOutcome {
	return runStepWithDelivery(ctx, argv, cwd, env, timeoutS, live, nil, false)
}

// runStepWithDelivery is runStep plus just-in-time secret delivery. A stdin
// secret is written through the child's stdin; fd secrets are piped to the
// declared descriptor (fd >= 3) via ExtraFiles. No secret is ever in argv,
// environment, or files. When discardOutput is set, captured output is wiped
// in memory after the process ends and no output strings/bytes are returned.
func runStepWithDelivery(ctx context.Context, argv []string, cwd string, env map[string]string, timeoutS int, live func(string), delivery *stepDelivery, discardOutput bool) stepOutcome {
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

	var fdWriters map[int]*os.File
	var closeAfterStart []*os.File
	if delivery != nil {
		if delivery.StdinSet {
			// bytes.Reader reads the locked buffer; the executor zeroes it only
			// after Wait completes, so the copy goroutine is finished.
			cmd.Stdin = bytes.NewReader(delivery.Stdin)
		}
		if len(delivery.FDs) > 0 {
			maxFD := 0
			for fd := range delivery.FDs {
				if fd > maxFD {
					maxFD = fd
				}
			}
			files := make([]*os.File, maxFD-2)
			fdWriters = make(map[int]*os.File, len(delivery.FDs))
			for i := range files {
				f, err := os.Open(os.DevNull)
				if err != nil {
					closeExtraFiles(files, fdWriters, nil)
					return stepOutcome{exit: 127, stderr: "could not launch: " + err.Error()}
				}
				files[i] = f
			}
			for fd := range delivery.FDs {
				r, w, err := os.Pipe()
				if err != nil {
					closeExtraFiles(files, fdWriters, nil)
					return stepOutcome{exit: 127, stderr: "could not launch: " + err.Error()}
				}
				// Replace the /dev/null placeholder in this slot.
				if old := files[fd-3]; old != nil {
					_ = old.Close()
				}
				files[fd-3] = r
				fdWriters[fd] = w
			}
			cmd.ExtraFiles = files
			for _, f := range files {
				if f != nil {
					closeAfterStart = append(closeAfterStart, f)
				}
			}
		}
	}

	if err := cmd.Start(); err != nil {
		closeExtraFiles(nil, fdWriters, closeAfterStart)
		return stepOutcome{
			exit:   127,
			ms:     time.Since(started).Milliseconds(),
			stderr: "could not launch: " + err.Error(),
		}
	}

	// The child holds its own copies now; close the parent's read ends and
	// placeholder descriptors so writers get EPIPE when the child exits.
	for _, f := range closeAfterStart {
		_ = f.Close()
	}
	var writerWG sync.WaitGroup
	for fd, w := range fdWriters {
		data := delivery.FDs[fd]
		writerWG.Add(1)
		go func(w *os.File, data []byte) {
			defer writerWG.Done()
			_, _ = w.Write(data)
			_ = w.Close()
		}(w, data)
	}

	timeout := time.Duration(timeoutS) * time.Second
	if timeout <= 0 {
		timeout = time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	var liveCh <-chan time.Time
	if live != nil {
		ticker := time.NewTicker(liveEvery)
		defer ticker.Stop()
		liveCh = ticker.C
	}

	timedOut := false
	canceled := false
	var waitErr error

waitLoop:
	for {
		select {
		case waitErr = <-waitCh:
			break waitLoop
		case <-liveCh:
			live(liveTail(out, errOut))
		case <-timer.C:
			// If the process finished at the same instant, prefer its real result.
			select {
			case waitErr = <-waitCh:
			default:
				timedOut = true
				killTree(cmd)
				waitErr = <-waitCh
			}
			break waitLoop
		case <-ctx.Done():
			select {
			case waitErr = <-waitCh:
			default:
				canceled = true
				killTree(cmd)
				waitErr = <-waitCh
			}
			break waitLoop
		}
	}

	// Ensure all fd writers have finished before returning, so locked secret
	// buffers are not still referenced by a writer when the caller zeroes them.
	// A writer could still be blocked if a surviving descendant inherited the
	// read end; an immediate deadline releases it without leaking the buffer.
	if len(fdWriters) > 0 {
		for _, w := range fdWriters {
			_ = w.SetWriteDeadline(time.Now())
		}
	}
	writerWG.Wait()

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

	if discardOutput {
		// Secret-bearing step: keep no output-derived data at all.
		out.wipe()
		errOut.wipe()
		return stepOutcome{
			exit:     exit,
			ms:       time.Since(started).Milliseconds(),
			timedOut: timedOut,
			started:  true,
		}
	}

	return stepOutcome{
		exit:            exit,
		ms:              time.Since(started).Milliseconds(),
		stdout:          out.text(),
		stderr:          errOut.text(),
		stdoutTail:      out.tailText(),
		stderrTail:      errOut.tailText(),
		stdoutBytes:     out.count(),
		stderrBytes:     errOut.count(),
		stdoutTruncated: out.truncated(),
		stderrTruncated: errOut.truncated(),
		timedOut:        timedOut,
		started:         true,
	}
}

func closeExtraFiles(files []*os.File, writers map[int]*os.File, extra []*os.File) {
	seen := make(map[*os.File]bool)
	closeOne := func(f *os.File) {
		if f == nil || seen[f] {
			return
		}
		seen[f] = true
		_ = f.Close()
	}
	for _, f := range files {
		closeOne(f)
	}
	for _, w := range writers {
		closeOne(w)
	}
	for _, f := range extra {
		closeOne(f)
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
	// Mark step processes so `gatehouse service restart` refuses to kickstart
	// the job that is executing them, even when serve was not started by
	// launchd. See service.InsideJob.
	merged["GATEHOUSE_STEP"] = "1"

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
	return combineTail(
		streamSnap{tail: o.stdoutTail, bytes: o.stdoutBytes, truncated: o.stdoutTruncated},
		streamSnap{tail: o.stderrTail, bytes: o.stderrBytes, truncated: o.stderrTruncated},
	)
}

// liveTail is the current combined rolling tail while a process is still
// running. It is deliberately the same shape as the final tail.
func liveTail(stdout, stderr *capture) string {
	return combineTail(stdout.snapshot(), stderr.snapshot())
}

func combineTail(stdout, stderr streamSnap) string {
	if !stdout.truncated && !stderr.truncated {
		combined := stdout.tail
		if stderr.tail != "" {
			combined += "\n" + stderr.tail
		}
		return tailText(combined)
	}
	var combined string
	if len(stderr.tail) >= tailCap {
		combined = stderr.tail
	} else {
		combined = stdout.tail
		if stderr.bytes > 0 {
			combined += "\n"
		}
		combined += stderr.tail
	}
	return tailText(combined)
}

func tailText(s string) string {
	if len(s) > tailCap {
		return s[len(s)-tailCap:]
	}
	return s
}

package cli

import (
	"context"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"github.com/matglas/gatehouse/internal/client"
	"github.com/matglas/gatehouse/internal/core"
)

const (
	wrapEvidenceCap   = 16 * 1024
	denialEvidenceCap = 4 * 1024
)

var (
	nonoPrefix = regexp.MustCompile(`(?i)nono:`)
	denialWord = regexp.MustCompile(`(?i)(den(y|ied)|not permitted|blocked|rule)`)
	ruleName   = regexp.MustCompile(`(?i)rule\s+([\w./-]+)`)
)

// runWrap runs a child command, tees its output, and posts a denial record when
// its output contains a nono denial line. It exits with the child's status.
func runWrap(ctx context.Context, argv []string, stdout, stderr io.Writer) (int, error) {
	args := argv
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return 0, fail(core.ExitInvalid, "wrap needs a command after --")
	}

	prov := provenance()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = prov.Cwd
	cmd.Stdin = stdin

	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}

	var (
		mu       sync.Mutex
		evidence []byte
		wg       sync.WaitGroup
	)
	pump := func(r io.Reader, sink io.Writer) {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, readErr := r.Read(buf)
			if n > 0 {
				_, _ = sink.Write(buf[:n])
				mu.Lock()
				evidence = append(evidence, buf[:n]...)
				if len(evidence) > wrapEvidenceCap {
					evidence = append([]byte(nil), evidence[len(evidence)-wrapEvidenceCap:]...)
				}
				mu.Unlock()
			}
			if readErr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go pump(outPipe, stdout)
	go pump(errPipe, stderr)
	wg.Wait()

	waitErr := cmd.Wait()
	code, err := exitStatus(waitErr)
	if err != nil {
		return 0, err
	}

	mu.Lock()
	ev := append([]byte(nil), evidence...)
	mu.Unlock()

	if line := denialLine(ev); line != "" {
		c := client.New(core.DefaultPaths().Socket)
		token := tokenFor(ctx, c, prov.Session)
		rule := "unattested"
		if m := ruleName.FindStringSubmatch(line); m != nil {
			rule = m[1]
		}
		if len(ev) > denialEvidenceCap {
			ev = ev[len(ev)-denialEvidenceCap:]
		}
		msg := map[string]any{
			"op":         "denial",
			"provenance": prov,
			"denial": map[string]any{
				"rule":     rule,
				"detail":   strings.TrimSpace(line),
				"evidence": string(ev),
				"command":  strings.Join(args, " "),
				"exit":     code,
			},
		}
		putToken(msg, token)
		if denial, callErr := c.Call(ctx, msg, client.DefaultTimeout); callErr == nil && isOK(denial) {
			id := replyText(denial, "id")
			io.WriteString(stderr, "\ngatehouse: nono denial captured as "+id+
				". File a remediation runbook with:\n  gatehouse request --denial "+id+" runbook.yaml\n")
		}
	}
	return code, nil
}

func denialLine(evidence []byte) string {
	for _, line := range strings.Split(string(evidence), "\n") {
		if nonoPrefix.MatchString(line) && denialWord.MatchString(line) {
			return line
		}
	}
	return ""
}

func exitStatus(waitErr error) (int, error) {
	if waitErr == nil {
		return 0, nil
	}
	ee, ok := waitErr.(*exec.ExitError)
	if !ok {
		return 0, waitErr
	}
	code := ee.ExitCode()
	if code >= 0 {
		return code, nil
	}
	// Match a shell's 128+signal convention when the child was killed.
	if status, ok := ee.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal()), nil
	}
	return 1, nil
}

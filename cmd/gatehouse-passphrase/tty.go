package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
)

const maxSecretBytes = 8192

var (
	errNotTerminal  = errors.New("stdin is not a terminal")
	errInputTooLong = errors.New("passphrase input is too long")

	// promptSecret is injectable so tests can exercise the command paths
	// without a terminal. Production always uses promptSecretTTY.
	promptSecret = promptSecretTTY
)

// promptSecretTTY reads one line from the interactive terminal with echo
// disabled. It refuses anything that is not a terminal, including a pipe or
// /dev/null. The prompt is written to stderr; the secret goes nowhere else.
func promptSecretTTY(prompt string) (string, error) {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return "", errNotTerminal
	}

	fmt.Fprint(os.Stderr, prompt)
	restore, err := disableEcho()
	if err != nil {
		fmt.Fprintln(os.Stderr)
		return "", errNotTerminal
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case <-sigs:
			// Do not leave the user's terminal with echo disabled.
			restore()
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(sigs)
		close(done)
	}()

	line, readErr := readSecretLine(os.Stdin)
	restore()
	fmt.Fprintln(os.Stderr)
	if readErr != nil {
		return "", readErr
	}
	return line, nil
}

func disableEcho() (func(), error) {
	if err := runStty("-echo"); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = runStty("echo")
		})
	}, nil
}

func runStty(mode string) error {
	cmd := exec.Command("stty", mode)
	cmd.Stdin = os.Stdin
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run()
}

// readSecretLine reads one LF-terminated line without buffering ahead, so a
// caller can prompt twice on the same terminal without losing input.
func readSecretLine(r io.Reader) (string, error) {
	var line []byte
	var one [1]byte
	for {
		n, err := r.Read(one[:])
		if n > 0 {
			switch one[0] {
			case '\n':
				return string(line), nil
			case '\r':
				// Terminal line discipline normally sends LF; ignore CR.
			default:
				if len(line) >= maxSecretBytes {
					return "", errInputTooLong
				}
				line = append(line, one[0])
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return string(line), nil
			}
			return "", err
		}
	}
}

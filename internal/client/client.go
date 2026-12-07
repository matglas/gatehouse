// Package client is the thin newline-delimited JSON client used by the CLI to
// talk to the gatehouse UI over its Unix socket.
//
// The wire protocol is one JSON object per line in each direction, one request
// per connection: write a single line, read a single line, close.
package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"syscall"
	"time"
)

// DefaultTimeout is the CLI's default socket timeout.
const DefaultTimeout = 10 * time.Second

// errNoAnswer is returned when the UI accepts the connection but does not send
// a complete reply line before the timeout.
var errNoAnswer = errors.New("gatehouse UI did not answer")

// Client talks to one gatehouse UI socket.
type Client struct {
	Socket string
}

// New returns a client for the given Unix socket path.
func New(socket string) *Client {
	return &Client{Socket: socket}
}

// Call sends one request object and returns the decoded one-line reply.
//
// A missing socket produces the same message as the TypeScript CLI:
// "gatehouse UI is not running (no socket at …)". A timeout produces
// "gatehouse UI did not answer". One request is sent per connection.
func (c *Client) Call(ctx context.Context, msg map[string]any, timeout time.Duration) (map[string]any, error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if c.Socket == "" {
		return nil, c.notRunning()
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(callCtx, "unix", c.Socket)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOENT),
			errors.Is(err, syscall.ECONNREFUSED):
			return nil, c.notRunning()
		case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EACCES),
			errors.Is(err, syscall.EPERM):
			return nil, fmt.Errorf(
				"gatehouse UI is not reachable (socket %s: %w); the agent profile needs the unix_socket grant",
				c.Socket, err,
			)
		case errors.Is(err, context.DeadlineExceeded):
			return nil, errNoAnswer
		}
		return nil, err
	}
	defer conn.Close()

	// Make both the write and the read honor the same deadline, and close the
	// connection when the caller cancels before that deadline.
	if deadline, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-callCtx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	enc := json.NewEncoder(conn)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(msg); err != nil {
		if callCtx.Err() != nil {
			return nil, timeoutOrCancel(ctx)
		}
		return nil, err
	}

	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		if callCtx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, timeoutOrCancel(ctx)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errNoAnswer
		}
		return nil, err
	}

	var reply map[string]any
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, fmt.Errorf("gatehouse UI sent an invalid reply: %w", err)
	}
	if reply == nil {
		return nil, errors.New("gatehouse UI sent an empty reply")
	}
	return reply, nil
}

func (c *Client) notRunning() error {
	return fmt.Errorf("gatehouse UI is not running (no socket at %s)", c.Socket)
}

// timeoutOrCancel distinguishes caller cancellation from a timeout.
func timeoutOrCancel(parent context.Context) error {
	if errors.Is(parent.Err(), context.Canceled) {
		return context.Canceled
	}
	return errNoAnswer
}

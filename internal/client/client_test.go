package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeServer serves one JSON line per connection from a Unix socket.
func fakeServer(t *testing.T, handler func(map[string]any) (map[string]any, bool)) string {
	t.Helper()
	// Keep the temporary directory short: Unix socket paths are length-limited.
	dir, err := os.MkdirTemp("", "gh-client-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	socket := filepath.Join(dir, "ui.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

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
				reply, ok := handler(msg)
				if !ok {
					return
				}
				b, _ := json.Marshal(reply)
				_, _ = c.Write(append(b, '\n'))
			}(conn)
		}
	}()
	return socket
}

func TestCallRoundTrip(t *testing.T) {
	socket := fakeServer(t, func(msg map[string]any) (map[string]any, bool) {
		return map[string]any{"ok": true, "echo": msg["x"]}, true
	})

	c := New(socket)
	reply, err := c.Call(context.Background(), map[string]any{"op": "echo", "x": "hello"}, time.Second)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if reply["echo"] != "hello" {
		t.Fatalf("echo = %v, want hello", reply["echo"])
	}
}

func TestCallMissingSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "gh-client-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	socket := filepath.Join(dir, "nope.sock")
	_, err = New(socket).Call(context.Background(), map[string]any{"op": "hello"}, time.Second)
	if err == nil {
		t.Fatal("expected an error for a missing socket")
	}
	want := "gatehouse UI is not running (no socket at " + socket + ")"
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

func TestCallTimeout(t *testing.T) {
	socket := fakeServer(t, func(map[string]any) (map[string]any, bool) {
		time.Sleep(500 * time.Millisecond)
		return map[string]any{"ok": true}, true
	})

	_, err := New(socket).Call(context.Background(), map[string]any{"op": "hello"}, 50*time.Millisecond)
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if !errors.Is(err, errNoAnswer) {
		t.Fatalf("error = %v, want %v", err, errNoAnswer)
	}
}

func TestCallOneConnectionPerRequest(t *testing.T) {
	dir, err := os.MkdirTemp("", "gh-client-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "ui.sock")

	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepts := make(chan struct{}, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts <- struct{}{}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadBytes('\n')
					if err != nil {
						return
					}
					var msg map[string]any
					_ = json.Unmarshal(line, &msg)
					b, _ := json.Marshal(map[string]any{"ok": true, "op": msg["op"]})
					_, _ = c.Write(append(b, '\n'))
					return
				}
			}(conn)
		}
	}()

	c := New(socket)
	for i := 0; i < 2; i++ {
		if _, err := c.Call(context.Background(), map[string]any{"op": "ping"}, time.Second); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if len(accepts) < 2 {
		t.Fatalf("accepted %d connections, want one per request", len(accepts))
	}
}

func TestCallEmptySocket(t *testing.T) {
	_, err := New("").Call(context.Background(), map[string]any{"op": "hello"}, time.Second)
	if err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("error = %v, want a not-running error", err)
	}
}

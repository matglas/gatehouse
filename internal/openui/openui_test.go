package openui

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/matglas/gatehouse/internal/passphrase"
)

func TestURLs(t *testing.T) {
	if got, want := URL(4137), "http://localhost:4137"; got != want {
		t.Fatalf("URL = %q, want %q", got, want)
	}
	if got, want := SetupURL(4137), "http://localhost:4137/setup"; got != want {
		t.Fatalf("SetupURL = %q, want %q", got, want)
	}
}

func TestPortFromAddr(t *testing.T) {
	for _, tc := range []struct {
		addr string
		port int
	}{
		{"127.0.0.1:4137", 4137},
		{"0.0.0.0:54321", 54321},
		{"[::]:4137", 4137},
		{"[fe80::1%lo0]:8080", 8080},
		{":9000", 9000},
	} {
		got, err := PortFromAddr(tc.addr)
		if err != nil || got != tc.port {
			t.Fatalf("PortFromAddr(%q) = %d, %v; want %d", tc.addr, got, err, tc.port)
		}
	}

	for _, addr := range []string{"", "localhost", "127.0.0.1:notaport", "127.0.0.1:0", "127.0.0.1:70000"} {
		if port, err := PortFromAddr(addr); err == nil {
			t.Fatalf("PortFromAddr(%q) = %d, want error", addr, port)
		}
	}
}

func TestSetupURLForAddrIgnoresNonLoopbackHost(t *testing.T) {
	got, err := SetupURLForAddr("100.64.1.2:4199")
	if err != nil {
		t.Fatalf("SetupURLForAddr: %v", err)
	}
	if want := "http://localhost:4199/setup"; got != want {
		t.Fatalf("SetupURLForAddr = %q, want %q", got, want)
	}
}

func TestCommand(t *testing.T) {
	const target = "http://localhost:4137/setup?x=1"
	for _, tc := range []struct {
		goos string
		name string
		args []string
	}{
		{"darwin", "/usr/bin/open", []string{target}},
		{"linux", "xdg-open", []string{target}},
		{"windows", "rundll32", []string{"url.dll,FileProtocolHandler", target}},
	} {
		name, args, err := Command(tc.goos, target)
		if err != nil {
			t.Fatalf("Command(%q): %v", tc.goos, err)
		}
		if name != tc.name || !reflect.DeepEqual(args, tc.args) {
			t.Fatalf("Command(%q) = %q %v, want %q %v", tc.goos, name, args, tc.name, tc.args)
		}
	}

	if _, _, err := Command("plan9", target); err == nil {
		t.Fatal("Command(plan9) succeeded, want unsupported error")
	}
}

func TestOpenForInjectsRunner(t *testing.T) {
	const target = "http://localhost:4137/setup"
	var gotName string
	var gotArgs []string
	err := OpenFor("linux", target, func(name string, args ...string) error {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return nil
	})
	if err != nil {
		t.Fatalf("OpenFor: %v", err)
	}
	if gotName != "xdg-open" || !reflect.DeepEqual(gotArgs, []string{target}) {
		t.Fatalf("runner got %q %v", gotName, gotArgs)
	}

	wantErr := errors.New("boom")
	if err := OpenFor("darwin", target, func(string, ...string) error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("OpenFor runner error = %v, want %v", err, wantErr)
	}
	if err := OpenFor("darwin", target, nil); err == nil {
		t.Fatal("OpenFor(nil runner) succeeded")
	}
	if err := OpenFor("plan9", target, func(string, ...string) error { return nil }); err == nil {
		t.Fatal("OpenFor(plan9) succeeded")
	}
}

func TestShouldOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passphrase.json")

	if ShouldOpen(true, path) {
		t.Fatal("ShouldOpen in dev mode, want false")
	}
	if !ShouldOpen(false, path) {
		t.Fatal("ShouldOpen with missing passphrase, want true")
	}

	raw, err := passphrase.Encode("correct horse battery staple", 1000)
	if err != nil {
		t.Fatalf("encode passphrase: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write passphrase: %v", err)
	}
	if ShouldOpen(false, path) {
		t.Fatal("ShouldOpen with a valid passphrase, want false")
	}

	if err := os.WriteFile(path, []byte(`{"v":1`), 0o600); err != nil {
		t.Fatalf("corrupt passphrase: %v", err)
	}
	if !ShouldOpen(false, path) {
		t.Fatal("ShouldOpen with an invalid passphrase, want true")
	}
}

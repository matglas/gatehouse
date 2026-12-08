package config

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func portPtr(n int) *int { return &n }

func TestResolveDefaults(t *testing.T) {
	root := t.TempDir()
	s, f, err := Resolve(root, Env{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "127.0.0.1" || s.Port != 4137 || s.Profile != "default" {
		t.Fatalf("defaults = %+v", s)
	}
	if s.HostSource != SourceDefault || s.PortSource != SourceDefault || s.ProfileSource != SourceDefault {
		t.Fatalf("sources = %+v", s)
	}
	if f != (File{}) {
		t.Fatalf("missing file resolved to %+v", f)
	}
}

func TestResolveEnv(t *testing.T) {
	root := t.TempDir()
	s, _, err := Resolve(root, Env{Host: "localhost", Port: "4199", Profile: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "localhost" || s.Port != 4199 || s.Profile != "work" {
		t.Fatalf("env settings = %+v", s)
	}
	if s.HostSource != SourceEnv || s.PortSource != SourceEnv || s.ProfileSource != SourceEnv {
		t.Fatalf("sources = %+v", s)
	}
}

func TestNormalizeHosts(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
	}{
		{"127.0.0.1,192.168.192.101", []string{"127.0.0.1", "192.168.192.101"}},
		{" 127.0.0.1, 192.168.192.101 ", []string{"127.0.0.1", "192.168.192.101"}},
		{"127.0.0.1 192.168.192.101", []string{"127.0.0.1", "192.168.192.101"}},
		{"127.0.0.1,127.0.0.1", []string{"127.0.0.1"}},
		{"localhost,127.0.0.1", []string{"localhost", "127.0.0.1"}},
	}
	for _, tc := range cases {
		got, err := NormalizeHosts(tc.raw)
		if err != nil {
			t.Fatalf("NormalizeHosts(%q): %v", tc.raw, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("NormalizeHosts(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}

	for _, raw := range []string{"", " ", "0.0.0.0,127.0.0.1", "0.0.0.0,::", "example.com"} {
		if _, err := NormalizeHosts(raw); err == nil {
			t.Errorf("NormalizeHosts(%q) accepted", raw)
		}
	}
}

func TestResolveMultiHost(t *testing.T) {
	root := t.TempDir()
	got, _, err := Resolve(root, Env{Host: "127.0.0.1,192.168.192.101"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hosts) != 2 || got.Hosts[0] != "127.0.0.1" || got.Hosts[1] != "192.168.192.101" {
		t.Fatalf("hosts = %v", got.Hosts)
	}
	if got.Host != "127.0.0.1,192.168.192.101" {
		t.Fatalf("host display = %q", got.Host)
	}
	if got.HostSource != SourceEnv {
		t.Fatalf("source = %s", got.HostSource)
	}

	if err := Write(root, NewFile("127.0.0.1,192.168.192.101", 4137, "default")); err != nil {
		t.Fatal(err)
	}
	fromFile, _, err := Resolve(root, Env{Host: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fromFile.Hosts) != 2 || fromFile.HostSource != SourceConfig {
		t.Fatalf("file hosts = %v (%s)", fromFile.Hosts, fromFile.HostSource)
	}
}

func TestAllLoopback(t *testing.T) {
	if !AllLoopback([]string{"127.0.0.1", "::1", "localhost"}) {
		t.Fatal("loopback list rejected")
	}
	for _, hosts := range [][]string{
		{"127.0.0.1", "192.168.192.101"},
		{"0.0.0.0"},
		{"::"},
		{},
	} {
		if AllLoopback(hosts) {
			t.Errorf("AllLoopback(%v) = true", hosts)
		}
	}
}

func TestResolveConfigWinsOverEnv(t *testing.T) {
	root := t.TempDir()
	if err := Write(root, NewFile("::1", 4242, "strict")); err != nil {
		t.Fatal(err)
	}
	s, _, err := Resolve(root, Env{Host: "0.0.0.0", Port: "4137", Profile: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "::1" || s.Port != 4242 || s.Profile != "strict" {
		t.Fatalf("config did not win: %+v", s)
	}
	if s.HostSource != SourceConfig || s.PortSource != SourceConfig || s.ProfileSource != SourceConfig {
		t.Fatalf("sources = %+v", s)
	}
}

func TestResolveSparseOverlay(t *testing.T) {
	root := t.TempDir()
	if err := Write(root, File{Port: portPtr(4444)}); err != nil {
		t.Fatal(err)
	}
	s, _, err := Resolve(root, Env{Host: "192.0.2.5", Port: "4137", Profile: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "192.0.2.5" || s.HostSource != SourceEnv {
		t.Fatalf("host = %q (%s)", s.Host, s.HostSource)
	}
	if s.Port != 4444 || s.PortSource != SourceConfig {
		t.Fatalf("port = %d (%s)", s.Port, s.PortSource)
	}
	if s.Profile != "work" || s.ProfileSource != SourceEnv {
		t.Fatalf("profile = %q (%s)", s.Profile, s.ProfileSource)
	}
}

func TestResolveEphemeralEnvPort(t *testing.T) {
	s, _, err := Resolve(t.TempDir(), Env{Port: "0"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Port != 0 {
		t.Fatalf("port = %d", s.Port)
	}
}

func TestResolveRejectsBadEnvPort(t *testing.T) {
	_, _, err := Resolve(t.TempDir(), Env{Port: "nope"})
	if err == nil || !strings.Contains(err.Error(), "invalid PORT") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveNotify(t *testing.T) {
	root := t.TempDir()
	s, _, err := Resolve(root, Env{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Notify || s.NotifySource != SourceDefault {
		t.Fatalf("default notify = %t (%s)", s.Notify, s.NotifySource)
	}

	s, _, err = Resolve(root, Env{Notify: "yes"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Notify || s.NotifySource != SourceEnv {
		t.Fatalf("env notify = %t (%s)", s.Notify, s.NotifySource)
	}

	off := false
	if err := Write(root, File{Notify: &off}); err != nil {
		t.Fatal(err)
	}
	s, _, err = Resolve(root, Env{Notify: "true"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Notify || s.NotifySource != SourceConfig {
		t.Fatalf("config notify = %t (%s), want explicit off", s.Notify, s.NotifySource)
	}

	if _, _, err := Resolve(t.TempDir(), Env{Notify: "maybe"}); err == nil || !strings.Contains(err.Error(), "GATEHOUSE_NOTIFY") {
		t.Fatalf("invalid env notify err = %v", err)
	}
}

func TestReadRejectsInvalidFile(t *testing.T) {
	cases := map[string]string{
		"malformed":    "{",
		"bad host":     `{"host": "example.com"}`,
		"zero port":    `{"port": 0}`,
		"too big port": `{"port": 70000}`,
		"bad profile":  `{"profile": "../evil"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(Path(root), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Read(root); err == nil {
				t.Fatal("invalid config was accepted")
			}
		})
	}
}

func TestWriteModeAndRoundTrip(t *testing.T) {
	root := t.TempDir()
	want := NewFile("127.0.0.1", 5000, "work")
	if err := Write(root, want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(Path(root))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %o", perm)
	}
	got, exists, err := Read(root)
	if err != nil || !exists {
		t.Fatalf("read: %v exists=%t", err, exists)
	}
	if got.Host != want.Host || got.Profile != want.Profile || got.Port == nil || *got.Port != *want.Port {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}

	// An empty overlay is valid and keeps meaning "fall back".
	if err := Write(root, File{}); err != nil {
		t.Fatal(err)
	}
	empty, _, err := Read(root)
	if err != nil || empty != (File{}) {
		t.Fatalf("empty overlay = %+v, %v", empty, err)
	}
}

func TestWriteTightensRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Write(root, NewFile("127.0.0.1", 4137, "default")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("root mode = %o", perm)
	}
}

func TestValidateHost(t *testing.T) {
	valid := []string{"127.0.0.1", "::1", "[::1]", "0.0.0.0", "::", "localhost", "192.0.2.20", "ff02::1"}
	for _, host := range valid {
		if err := ValidateHost(host); err != nil {
			t.Errorf("%q rejected: %v", host, err)
		}
	}
	for _, host := range []string{"", "example.com", "localhost:", "1.2.3.4.5", "::g"} {
		if err := ValidateHost(host); err == nil {
			t.Errorf("%q accepted", host)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost", ""} {
		if !IsLoopback(host) {
			t.Errorf("%q should be loopback", host)
		}
	}
	for _, host := range []string{"0.0.0.0", "::", "192.0.2.20"} {
		if IsLoopback(host) {
			t.Errorf("%q should not be loopback", host)
		}
	}
}

func TestValidateProfileName(t *testing.T) {
	for _, name := range []string{"default", "work-2026", "a.b_c", "nolabs-ai/opencode", "a/b-c_d.e"} {
		if err := ValidateProfileName(name); err != nil {
			t.Errorf("%q rejected: %v", name, err)
		}
	}
	for _, name := range []string{
		"", ".", "..", "../evil", "a/b/../c", "/abs", "a/", "a//b", "a b", "a\\b",
		"a/.hidden", ".hidden/name", strings.Repeat("a", 129),
	} {
		if err := ValidateProfileName(name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestProfiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"work.json",
		"work.yaml",
		"default.yml",
		"not-a-profile.txt",
		".hidden.json",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "nested.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	got := Profiles(dir)
	want := []string{"default", "work"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("profiles = %v, want %v", got, want)
	}

	if got := Profiles(filepath.Join(dir, "missing")); got != nil {
		t.Fatalf("missing directory = %v", got)
	}
}

func TestAvailableProfilesUsesNonoCLI(t *testing.T) {
	binDir := t.TempDir()
	payload := `[{"name":"default","source":"built-in","description":"Default"},` +
		`{"name":"nolabs-ai/opencode","source":"pack","description":"OpenCode"},` +
		`{"name":"broken/profile","source":"pack","error":"parse error"},` +
		`{"name":"../evil","source":"user"}]`
	script := "#!/bin/sh\nprintf '%s' '" + payload + "'\n"
	if err := os.WriteFile(filepath.Join(binDir, "nono"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	profiles, err := AvailableProfiles(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("AvailableProfiles: %v", err)
	}
	var names []string
	for _, p := range profiles {
		names = append(names, p.Name)
		if p.Name == "broken/profile" || p.Name == "../evil" {
			t.Fatalf("unusable profile %q was listed", p.Name)
		}
	}
	want := []string{"default", "nolabs-ai/opencode"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("profiles = %v, want %v", names, want)
	}
	if profiles[0].Source != "built-in" {
		t.Fatalf("default source = %q", profiles[0].Source)
	}
}

func TestAvailableProfilesFallsBackWithoutNono(t *testing.T) {
	profileDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(profileDir, "work.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())

	profiles, err := AvailableProfiles(context.Background(), profileDir)
	if err == nil {
		t.Fatal("expected a fallback error when nono is missing")
	}
	var names []string
	for _, p := range profiles {
		names = append(names, p.Name)
	}
	want := []string{"default", "work"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("fallback profiles = %v, want %v", names, want)
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		" 127.0.0.1 ": "127.0.0.1",
		"[::1]":       "::1",
		"localhost":   "localhost",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

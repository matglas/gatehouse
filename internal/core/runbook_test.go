package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustParseNormalize(t *testing.T, text, base, profile string) *Normalized {
	t.Helper()
	doc, err := ParseDoc(text)
	if err != nil {
		t.Fatalf("ParseDoc: %v", err)
	}
	norm, err := Normalize(doc, base, profile)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return norm
}

func mustInvalid(t *testing.T, text, base, profile string) error {
	t.Helper()
	doc, err := ParseDoc(text)
	if err != nil {
		return err
	}
	if _, err := Normalize(doc, base, profile); err != nil {
		if !IsInvalid(err) {
			t.Fatalf("expected *Invalid, got %T: %v", err, err)
		}
		return err
	}
	t.Fatal("expected normalization to fail")
	return nil
}

func jsonDoc(t *testing.T, over map[string]any) string {
	t.Helper()
	base := map[string]any{
		"gatehouse": 1,
		"summary":   "say hello",
		"rationale": "test",
		"mode":      "host",
		"steps": []any{
			map[string]any{"name": "hello", "run": []any{"/bin/echo", "hello"}, "timeout": "10s"},
		},
	}
	for k, v := range over {
		base[k] = v
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

const yamlDoc = `gatehouse: 1
summary: demo run
rationale: because
mode: sandboxed
profile: testprofile
cwd: /tmp
ttl: 2h
preconditions:
  inputs: ["/tmp/in.txt"]
steps:
  - name: read
    run: ["/bin/cat", "/tmp/in.txt"]
    timeout: 30s
    grant:
      read: ["/tmp"]
      write: ["/tmp/out", "~/secret"]
      network: ["api.example.com"]
      sockets: ["/tmp/s.sock"]
  - name: shell
    run: "echo hi"
    shell: true
    checkpoint: true
    timeout: 5m
`

func TestParseAndNormalizeYAML(t *testing.T) {
	// The fixture expands "~" into the argv that InvocationHash hashes, so pin
	// Home to a fixed path. Leaking the real user home made the golden hashes
	// host-dependent: they matched on macOS and failed on Linux CI.
	oldHome := Home
	Home = "/home/testuser"
	defer func() { Home = oldHome }()

	norm := mustParseNormalize(t, yamlDoc, "/tmp", "test")

	if norm.Summary != "demo run" || norm.Rationale != "because" {
		t.Fatalf("summary/rationale = %q/%q", norm.Summary, norm.Rationale)
	}
	if norm.Mode != ModeSandboxed || norm.Profile != "testprofile" || norm.Cwd != "/tmp" {
		t.Fatalf("mode/profile/cwd = %s/%s/%s", norm.Mode, norm.Profile, norm.Cwd)
	}
	if norm.TTLMinutes != 120 {
		t.Fatalf("ttl = %d, want 120", norm.TTLMinutes)
	}
	if len(norm.Steps) != 2 {
		t.Fatalf("steps = %d, want 2", len(norm.Steps))
	}

	first := norm.Steps[0]
	if first.TimeoutS != 30 {
		t.Errorf("timeout = %d, want 30", first.TimeoutS)
	}
	if got, want := first.Grant.Write[1], filepath.Join(Home, "secret"); got != want {
		t.Errorf("~ expansion = %s, want %s", got, want)
	}
	if first.Grant.Read[0] != "/tmp" || first.Grant.Network[0] != "api.example.com" || first.Grant.Sockets[0] != "/tmp/s.sock" {
		t.Errorf("grants not expanded: %+v", first.Grant)
	}

	second := norm.Steps[1]
	if !second.Shell || !second.Checkpoint {
		t.Errorf("shell/checkpoint = %v/%v, want true/true", second.Shell, second.Checkpoint)
	}
	if strings.Join(second.Argv, "\x00") != strings.Join([]string{"/bin/sh", "-c", "echo hi"}, "\x00") {
		t.Errorf("shell argv = %v", second.Argv)
	}
	if second.TimeoutS != 300 {
		t.Errorf("timeout = %d, want 300", second.TimeoutS)
	}

	if len(norm.Inputs) != 1 || norm.Inputs[0] != "/tmp/in.txt" {
		t.Errorf("inputs = %v", norm.Inputs)
	}

	summary := Summarize(norm.Steps, "/tmp")
	if !summary.Risk.Shell || !summary.Risk.Network || !summary.Risk.WriteOutside || summary.Risk.Checkpoints != 1 {
		t.Errorf("risk = %+v", summary.Risk)
	}
	if len(summary.Union.FSWrite) != 2 || len(summary.Union.Domains) != 1 {
		t.Errorf("union = %+v", summary.Union)
	}

	// Pinned hashes for this exact document with Home = /home/testuser. They are
	// host-independent because the test pins Home above; the earlier values were
	// generated with a real macOS home and never matched Linux CI.
	const wantRB = "bcc469970de3baf2526727aba2b4c589e9b3c13f3d5e3ec2289f30c48ec0bdf8"
	const wantInv = "0f5c15c0114c95554c41cebbd7e6a247f2a672cf6b95944076018ec958f358a0"
	const wantInvFull = "054094c2188b8a711a02b80ebbbe7888065d034e706acb1ee9ed2086d4ca673d"
	doc, _ := ParseDoc(yamlDoc)
	if got := RunbookHash(doc); got != wantRB {
		t.Errorf("runbook hash = %s, want %s", got, wantRB)
	}
	if got := InvocationHash("GH-1001", norm.Steps, norm.Mode, norm.Profile, true); got != wantInv {
		t.Errorf("invocation hash = %s, want %s", got, wantInv)
	}
	if got := InvocationHash("GH-1001", norm.Steps, norm.Mode, norm.Profile, false); got != wantInvFull {
		t.Errorf("full invocation hash = %s, want %s", got, wantInvFull)
	}
}

func TestNormalizeJSONDefaults(t *testing.T) {
	norm := mustParseNormalize(t, jsonDoc(t, nil), "/tmp", "fallback")
	if norm.Profile != "fallback" {
		t.Errorf("profile = %q, want fallback", norm.Profile)
	}
	if norm.TTLMinutes != 15 {
		t.Errorf("ttl = %d, want 15", norm.TTLMinutes)
	}
	if norm.Steps[0].TimeoutS != 10 {
		t.Errorf("timeout = %d, want 10", norm.Steps[0].TimeoutS)
	}
	if norm.Steps[0].Cwd != "/tmp" {
		t.Errorf("step cwd = %q, want /tmp", norm.Steps[0].Cwd)
	}
}

func TestNormalizeRejectsShellStringWithoutFlag(t *testing.T) {
	err := mustInvalid(t, jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{"name": "x", "run": "echo hi"}},
	}), "/tmp", "p")
	if !strings.Contains(err.Error(), "requires `shell: true`") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestNormalizeRejectsBadPaths(t *testing.T) {
	rel := jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{
			"name": "x", "run": []any{"/bin/true"},
			"grant": map[string]any{"read": []any{"secrets"}},
		}},
	})
	mustInvalid(t, rel, "/tmp", "p")

	wild := jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{
			"name": "x", "run": []any{"/bin/true"},
			"grant": map[string]any{"write": []any{"/tmp/*"}},
		}},
	})
	err := mustInvalid(t, wild, "/tmp", "p")
	if !strings.Contains(err.Error(), "wildcards") {
		t.Errorf("unexpected error: %v", err)
	}

	relCwd := jsonDoc(t, map[string]any{"cwd": "relative/dir"})
	mustInvalid(t, relCwd, "/tmp", "p")
}

func TestShellInvocationRisk(t *testing.T) {
	norm := mustParseNormalize(t, jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{"name": "x", "run": []any{"/bin/sh", "-c", "echo hi"}}},
	}), "/tmp", "p")
	if norm.Steps[0].Shell {
		t.Fatal("shell flag should stay false for an explicit /bin/sh argv")
	}
	if !Summarize(norm.Steps, "/tmp").Risk.Shell {
		t.Fatal("risk.shell should be true for /bin/sh -c")
	}
}

func TestTimeoutsAndTTL(t *testing.T) {
	valid := []struct {
		in   any
		want int
	}{
		{"10s", 10},
		{"5m", 300},
		{"1h", 3600},
		{2.4, 2},
		{nil, 300},
	}
	for _, c := range valid {
		got, err := ParseSeconds(c.in, 300)
		if err != nil || got != c.want {
			t.Errorf("ParseSeconds(%v) = %d, %v; want %d", c.in, got, err, c.want)
		}
	}
	for _, bad := range []any{"10", "1.5m", "-1s", "10x"} {
		if _, err := ParseSeconds(bad, 300); err == nil {
			t.Errorf("ParseSeconds(%v) should fail", bad)
		}
	}

	mustInvalid(t, jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{"name": "x", "run": []any{"/bin/true"}, "timeout": 0}},
	}), "/tmp", "p")
	mustInvalid(t, jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{"name": "x", "run": []any{"/bin/true"}, "timeout": 1801}},
	}), "/tmp", "p")

	if norm := mustParseNormalize(t, jsonDoc(t, map[string]any{"ttl": "30s"}), "/tmp", "p"); norm.TTLMinutes != 1 {
		t.Errorf("ttl 30s = %d, want 1", norm.TTLMinutes)
	}
	if norm := mustParseNormalize(t, jsonDoc(t, map[string]any{"ttl": 9999}), "/tmp", "p"); norm.TTLMinutes != 1440 {
		t.Errorf("ttl 9999 = %d, want 1440", norm.TTLMinutes)
	}
	if norm := mustParseNormalize(t, jsonDoc(t, map[string]any{"ttl": 0}), "/tmp", "p"); norm.TTLMinutes != 1 {
		t.Errorf("ttl 0 = %d, want 1", norm.TTLMinutes)
	}
}

func TestNormalizeLimits(t *testing.T) {
	steps := make([]any, 0, 21)
	for i := 0; i < 21; i++ {
		steps = append(steps, map[string]any{"name": "s", "run": []any{"/bin/true"}})
	}
	mustInvalid(t, jsonDoc(t, map[string]any{"steps": steps}), "/tmp", "p")

	mustInvalid(t, jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{"name": "x", "run": []any{"/bin/echo", "a\x00b"}}},
	}), "/tmp", "p")

	mustInvalid(t, jsonDoc(t, map[string]any{"summary": strings.Repeat("x", 201)}), "/tmp", "p")
	mustInvalid(t, jsonDoc(t, map[string]any{"mode": "docker"}), "/tmp", "p")
}

func TestRenderAndExecutionName(t *testing.T) {
	norm := mustParseNormalize(t, jsonDoc(t, map[string]any{
		"mode": "sandboxed",
		"steps": []any{map[string]any{
			"name": "x", "run": []any{"/bin/echo", "hi"},
			"grant": map[string]any{
				"read": []any{"/a"}, "read_files": []any{"/rf"},
				"allow_files": []any{"/af"},
				"write":       []any{"/b"}, "write_files": []any{"/wf"},
				"sockets": []any{"/s"}, "network": []any{"example.com"},
			},
		}},
	}), "/tmp", "p")

	got := RenderStep(norm.Steps[0], ModeSandboxed, "prof", true, "name0")
	want := []string{
		"nono", "run", "--profile", "prof",
		"--read", "/a", "--read-file", "/rf", "--allow-file", "/af",
		"--write", "/b", "--write-file", "/wf",
		"--allow-unix-socket", "/s", "--allow-domain", "example.com",
		"--name", "name0", "--", "/bin/echo", "hi",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("RenderStep = %v, want %v", got, want)
	}

	host := RenderStep(norm.Steps[0], ModeHost, "prof", true, "name0")
	if strings.Join(host, "|") != "/bin/echo|hi" {
		t.Fatalf("host RenderStep = %v", host)
	}

	narrowedOff := RenderStep(norm.Steps[0], ModeSandboxed, "prof", false, "name0")
	if strings.Join(narrowedOff, "|") != "nono|run|--profile|prof|--name|name0|--|/bin/echo|hi" {
		t.Fatalf("non-narrowed RenderStep = %v", narrowedOff)
	}

	summary := Summarize(norm.Steps, "/tmp")
	wantRead := map[string]bool{"/a": true, "/rf": true, "/af": true}
	for _, p := range summary.Union.FSRead {
		delete(wantRead, p)
	}
	if len(wantRead) != 0 {
		t.Fatalf("FSRead = %v, missing %v", summary.Union.FSRead, wantRead)
	}
	wantWrite := map[string]bool{"/b": true, "/wf": true, "/af": true}
	for _, p := range summary.Union.FSWrite {
		delete(wantWrite, p)
	}
	if len(wantWrite) != 0 {
		t.Fatalf("FSWrite = %v, missing %v", summary.Union.FSWrite, wantWrite)
	}
	if !summary.Risk.WriteOutside {
		t.Fatal("a file write outside the cwd must set WriteOutside")
	}

	if got := ExecutionName("GH-42", 3); got != "gatehouse-GH-42-3" {
		t.Fatalf("ExecutionName = %s", got)
	}
}

func TestNormalizeRejectsFileAndDirectoryGrantMixups(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "go.sum")
	if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := func(grant map[string]any) string {
		return jsonDoc(t, map[string]any{
			"cwd": dir,
			"steps": []any{map[string]any{
				"name": "x", "run": []any{"/bin/echo", "hi"}, "grant": grant,
			}},
		})
	}
	parseOK := func(text string) RunbookDoc {
		t.Helper()
		d, err := ParseDoc(text)
		if err != nil {
			t.Fatalf("ParseDoc: %v", err)
		}
		return d
	}

	for _, tc := range []struct {
		name  string
		grant map[string]any
		hint  string
	}{
		{"file on read", map[string]any{"read": []any{file}}, "grant.read_files"},
		{"file on write", map[string]any{"write": []any{file}}, "grant.write_files"},
		{"dir on read_files", map[string]any{"read_files": []any{dir}}, "grant.read"},
		{"dir on write_files", map[string]any{"write_files": []any{dir}}, "grant.write"},
		{"dir on allow_files", map[string]any{"allow_files": []any{dir}}, "grant.read and grant.write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := mustInvalid(t, doc(tc.grant), dir, "p")
			if !strings.Contains(err.Error(), tc.hint) {
				t.Fatalf("error = %v, want a hint about %s", err, tc.hint)
			}
		})
	}

	if _, err := Normalize(parseOK(doc(map[string]any{"read_files": []any{file}})), dir, "p"); err != nil {
		t.Fatalf("file on read_files: %v", err)
	}
	if _, err := Normalize(parseOK(doc(map[string]any{"read": []any{dir}})), dir, "p"); err != nil {
		t.Fatalf("dir on read: %v", err)
	}
}

func TestRetrieveOutputFlag(t *testing.T) {
	asked := mustParseNormalize(t, jsonDoc(t, map[string]any{
		"steps": []any{map[string]any{
			"name": "x", "run": []any{"/bin/echo", "hi"}, "retrieve_output": true,
		}},
	}), "/tmp", "p")
	if !asked.Steps[0].RetrieveOutput {
		t.Fatal("retrieve_output was not parsed")
	}
	plain := mustParseNormalize(t, jsonDoc(t, nil), "/tmp", "p")
	if plain.Steps[0].RetrieveOutput {
		t.Fatal("retrieval must default to off")
	}
}

func TestParseDocRejectsNonObject(t *testing.T) {
	for _, text := range []string{"[]", `"hi"`, "null", "42"} {
		if _, err := ParseDoc(text); err == nil {
			t.Errorf("ParseDoc(%q) should fail", text)
		}
	}
}

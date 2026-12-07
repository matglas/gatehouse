package core

import (
	"strings"
	"testing"
)

func TestCanonicalStable(t *testing.T) {
	got := Canonical(map[string]any{
		"b": 1.0,
		"a": []any{2.0, map[string]any{"d": 3.0, "c": 4.0}},
	})
	want := `{"a":[2,{"c":4,"d":3}],"b":1}`
	if got != want {
		t.Fatalf("Canonical = %s, want %s", got, want)
	}

	if h := Sha256("x"); len(h) != 64 {
		t.Fatalf("Sha256 length = %d, want 64", len(h))
	}
	if h := ShortSha("x"); len(h) != 16 {
		t.Fatalf("ShortSha length = %d, want 16", len(h))
	}
	if ShortSha("x") != Sha256("x")[:16] {
		t.Fatal("ShortSha is not the prefix of Sha256")
	}
}

func TestCanonicalNumberFormatting(t *testing.T) {
	cases := []struct {
		in   float64
		want string
	}{
		{1, "1"},
		{1.5, "1.5"},
		{-0.0, "0"},
		{1e21, "1e+21"},
		{1e-7, "1e-7"},
		{1e-6, "0.000001"},
		{123456789012345680000, "123456789012345680000"},
	}
	for _, c := range cases {
		if got := Canonical(c.in); got != c.want {
			t.Errorf("Canonical(%v) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestCanonicalEscaping(t *testing.T) {
	got := Canonical("a\"b\\c\n<&>")
	want := `"a\"b\\c\n<&>"`
	if got != want {
		t.Fatalf("Canonical string = %s, want %s", got, want)
	}
	if !strings.Contains(got, "<&>") {
		t.Fatal("canonical JSON must not HTML-escape")
	}
}

// Expected values were produced by the TypeScript reference implementation.
func TestInvocationHashMatchesTypeScript(t *testing.T) {
	text := `{"gatehouse":1,"summary":"say hello","rationale":"test","mode":"host","steps":[{"name":"hello","run":["/bin/echo","hello"],"timeout":"10s"}]}`
	doc, err := ParseDoc(text)
	if err != nil {
		t.Fatal(err)
	}
	norm, err := Normalize(doc, "/tmp", "test")
	if err != nil {
		t.Fatal(err)
	}

	const hostHash = "8941a1cbcd07c87fbdcaa82f01eda24c98fdd466221e620b7107eb9e35e498dd"
	const sandboxHash = "b5788b3fbf9ca6e4234b53e202ba5f7b11890dc11c39487de9cd5a7181b73a6c"
	const docHash = "9655f814e5eeeefe90c73f55e77aa6eb8b9c239914ca82bd7fbf86955b080ed4"

	if got := InvocationHash("GH-1001", norm.Steps, ModeHost, "test", true); got != hostHash {
		t.Errorf("host invocation hash = %s, want %s", got, hostHash)
	}
	if got := InvocationHash("GH-1001", norm.Steps, ModeSandboxed, "test", true); got != sandboxHash {
		t.Errorf("sandboxed invocation hash = %s, want %s", got, sandboxHash)
	}
	if got := RunbookHash(doc); got != docHash {
		t.Errorf("runbook hash = %s, want %s", got, docHash)
	}
}

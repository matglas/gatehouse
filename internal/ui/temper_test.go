package ui

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestTemperUnarmedOnFreshServer(t *testing.T) {
	ts := newTestServer(t)

	status, html, _ := ts.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("GET / = %d", status)
	}
	if !strings.Contains(html, `class="temper idle"`) {
		t.Fatal("fresh inbox missing idle temper status")
	}
	if !strings.Contains(html, `temper <b>unarmed</b>`) {
		t.Fatal("fresh inbox missing unarmed label")
	}
	if !strings.Contains(html, `href="/audit"`) {
		t.Fatal("temper status does not link to /audit")
	}
}

func TestTemperResistantAfterDecision(t *testing.T) {
	ts := newTestServer(t)
	ts.create(t, "ses-temper", nil)

	status, html, _ := ts.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("GET / = %d", status)
	}
	if !strings.Contains(html, `class="temper ok"`) {
		t.Fatal("inbox missing ok temper status after a decision")
	}
	if !strings.Contains(html, `temper <b>resistant</b>`) {
		t.Fatal("inbox missing resistant label after a decision")
	}
	if !regexp.MustCompile(`class="temper-seq mono">#\d+<`).MatchString(html) {
		t.Fatal("inbox missing the chained head seq")
	}
}

func TestTemperCacheInvalidatesAfterTamper(t *testing.T) {
	ts := newTestServer(t)
	ts.create(t, "ses-temper-cache", nil)

	// Warm the cached verification while the journal is intact.
	status, html, _ := ts.get(t, "/")
	if status != http.StatusOK || !strings.Contains(html, `class="temper ok"`) {
		t.Fatalf("warm inbox missing ok temper status (status %d)", status)
	}

	// Appending a valid line exercises the incremental verifier.
	ts.create(t, "ses-temper-cache-2", nil)
	status, html, _ = ts.get(t, "/")
	if status != http.StatusOK || !strings.Contains(html, `class="temper ok"`) {
		t.Fatalf("incrementally verified inbox missing ok temper status (status %d)", status)
	}

	path := ts.store.Paths().Journal
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	if err := os.WriteFile(path, append(raw, raw...), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	status, html, _ = ts.get(t, "/")
	if status != http.StatusOK || !strings.Contains(html, `class="temper bad"`) {
		t.Fatalf("tampered inbox kept a stale temper status (status %d)", status)
	}
	status, html, _ = ts.get(t, "/audit")
	if status != http.StatusOK || !strings.Contains(html, "verification failed") {
		t.Fatalf("tampered audit kept a stale verification report (status %d)", status)
	}
}

func TestTemperBrokenOnTamper(t *testing.T) {
	ts := newTestServer(t)
	ts.create(t, "ses-temper-tamper", nil)

	path := ts.store.Paths().Journal
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("journal has no entries to duplicate")
	}
	// Repeat a valid entry: the duplicate seq makes the chain fail verification
	// without depending on timing or on how many entries Create wrote.
	tampered := string(raw)
	if !strings.HasSuffix(tampered, "\n") {
		tampered += "\n"
	}
	tampered += lines[0] + "\n"
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	status, html, _ := ts.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("GET / = %d", status)
	}
	if !strings.Contains(html, `class="temper bad"`) {
		t.Fatal("tampered inbox missing bad temper status")
	}
	if !strings.Contains(html, `temper <b>broken</b>`) {
		t.Fatal("tampered inbox missing broken label")
	}
}

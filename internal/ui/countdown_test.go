package ui

import (
	"bytes"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var countdownExpiresPattern = regexp.MustCompile(`data-expires="(\d+)"`)

func TestTouchPageRendersProofCountdown(t *testing.T) {
	ts := newProdTestServer(t)
	installTouchKey(t, ts)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-countdown", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	_, page := startTouchConfirm(t, ts, created.ID, csrfFrom(t, detail))

	for _, want := range []string{
		`id="gh-countdown"`,
		`id="gh-countdown-ring"`,
		`id="gh-countdown-digits">5:00<`,
		`id="gh-countdown-note"`,
		`id="gh-countdown-rail"`,
		`data-proof-form`,
		`data-proof-approve`,
		`src="/countdown.js"`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("touch page missing %q:\n%s", want, page)
		}
	}

	m := countdownExpiresPattern.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("touch page has no countdown deadline:\n%s", page)
	}
	deadline, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		t.Fatalf("parse countdown deadline %q: %v", m[1], err)
	}
	if deadline <= time.Now().UnixMilli() {
		t.Fatalf("countdown deadline %d is not in the future", deadline)
	}
}

func TestWebAuthnConfirmPageRendersProofCountdown(t *testing.T) {
	ts := newProdTestServer(t)
	installTestPasskey(t, ts)
	created := ts.create(t, "ses-countdown-webauthn", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	res, page := ts.postFormHost(t, "/r/"+created.ID+"/confirm", ts.host, url.Values{
		"verb":   {"approve-scoped"},
		"csrf":   {csrfFrom(t, detail)},
		"method": {"webauthn"},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("webauthn confirm status = %d\n%s", res.StatusCode, page)
	}
	if !strings.Contains(page, `id="gh-countdown"`) || !strings.Contains(page, `src="/countdown.js"`) {
		t.Fatalf("webauthn confirm page has no countdown:\n%s", page)
	}
	if !strings.Contains(page, `data-proof-approve`) {
		t.Fatalf("webauthn confirm retry is not a proof control:\n%s", page)
	}
	if strings.Contains(page, "five minutes") {
		t.Fatalf("webauthn confirm page still states a static expiry:\n%s", page)
	}
}

func TestCountdownJSServed(t *testing.T) {
	ts := newTestServer(t)
	status, body, header := ts.get(t, "/countdown.js")
	if status != http.StatusOK {
		t.Fatalf("GET /countdown.js = %d", status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("countdown.js Content-Type = %q", ct)
	}
	for _, want := range []string{"gh-countdown", "data-proof-approve", "data-proof-form"} {
		if !strings.Contains(body, want) {
			t.Fatalf("countdown.js missing %q", want)
		}
	}
}

func TestProofTimerTemplate(t *testing.T) {
	var hidden bytes.Buffer
	if err := templates.ExecuteTemplate(&hidden, "proof_timer", pageData{}); err != nil {
		t.Fatalf("render hidden proof timer: %v", err)
	}
	if strings.TrimSpace(hidden.String()) != "" {
		t.Fatalf("proof timer rendered without a deadline: %q", hidden.String())
	}

	deadline := time.Now().Add(time.Minute).UnixMilli()
	var shown bytes.Buffer
	if err := templates.ExecuteTemplate(&shown, "proof_timer", pageData{ProofExpiresAt: deadline, ProofTotalMs: 300000}); err != nil {
		t.Fatalf("render proof timer: %v", err)
	}
	page := shown.String()
	for _, want := range []string{
		`id="gh-countdown"`,
		`data-expires="` + strconv.FormatInt(deadline, 10) + `"`,
		`data-total="300000"`,
		`id="gh-countdown-digits"`,
		`id="gh-countdown-note"`,
		`id="gh-countdown-rail"`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("proof timer missing %q:\n%s", want, page)
		}
	}
}

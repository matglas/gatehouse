package cli

import (
	"strings"
	"testing"
)

func TestWrapCapturesDenial(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"denial": {"ok": true, "id": "DN-9"},
	}))
	t.Setenv("GATEHOUSE_TOKEN", "tok-wrap")

	script := `printf 'normal output\nnono: denied by rule fs.read /etc/secret\n'; exit 7`
	code, out, errOut := runCLI(t, "wrap", "--", "/bin/sh", "-c", script)
	if code != 7 {
		t.Fatalf("code = %d, want child status 7; stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "normal output") || !strings.Contains(out, "nono: denied") {
		t.Fatalf("stdout did not tee child output: %q", out)
	}
	if !strings.Contains(errOut, "nono denial captured as DN-9") {
		t.Fatalf("stderr missing capture note: %q", errOut)
	}
	if !strings.Contains(errOut, "gatehouse request --denial DN-9 runbook.yaml") {
		t.Fatalf("stderr missing remediation hint: %q", errOut)
	}

	calls := ui.rec.snapshot("denial")
	if len(calls) != 1 {
		t.Fatalf("denial calls = %v", calls)
	}
	call := calls[0]
	if call["token"] != "tok-wrap" {
		t.Fatalf("token = %v", call["token"])
	}
	prov, _ := call["provenance"].(map[string]any)
	if prov["session"] != "ses-test" {
		t.Fatalf("provenance = %v", call["provenance"])
	}
	denial, _ := call["denial"].(map[string]any)
	if denial["rule"] != "fs.read" {
		t.Fatalf("rule = %v", denial["rule"])
	}
	if !strings.Contains(denial["detail"].(string), "nono: denied") {
		t.Fatalf("detail = %v", denial["detail"])
	}
	if !strings.Contains(denial["evidence"].(string), "nono: denied") {
		t.Fatalf("evidence = %v", denial["evidence"])
	}
	if denial["command"] != "/bin/sh -c "+script {
		t.Fatalf("command = %v", denial["command"])
	}
	if exit, _ := denial["exit"].(float64); exit != 7 {
		t.Fatalf("exit = %v, want 7", denial["exit"])
	}
}

func TestWrapWithoutDenial(t *testing.T) {
	ui := setupUI(t, simpleHandler(map[string]map[string]any{
		"denial": {"ok": true, "id": "DN-1"},
	}))
	t.Setenv("GATEHOUSE_TOKEN", "tok-wrap")

	code, out, errOut := runCLI(t, "wrap", "/bin/echo", "all good")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "all good") {
		t.Fatalf("stdout = %q", out)
	}
	if calls := ui.rec.snapshot("denial"); len(calls) != 0 {
		t.Fatalf("denial must not be posted: %v", calls)
	}
}

func TestWrapPropagatesFailureWithoutNono(t *testing.T) {
	setupUI(t, simpleHandler(nil))
	t.Setenv("GATEHOUSE_TOKEN", "tok-wrap")

	code, _, errOut := runCLI(t, "wrap", "/bin/sh", "-c", "exit 3")
	if code != 3 {
		t.Fatalf("code = %d, want 3; stderr = %q", code, errOut)
	}
}

func TestWrapUnavailableUIStillReturnsChildStatus(t *testing.T) {
	setupNoUI(t)
	t.Setenv("GATEHOUSE_TOKEN", "tok-wrap")

	script := `echo 'nono: denied by rule fs.write'; exit 5`
	code, _, errOut := runCLI(t, "wrap", "--", "/bin/sh", "-c", script)
	if code != 5 {
		t.Fatalf("code = %d, want 5; stderr = %q", code, errOut)
	}
	if strings.Contains(errOut, "captured as") {
		t.Fatalf("no capture note expected without a UI: %q", errOut)
	}
}

func TestDenialLineDetection(t *testing.T) {
	cases := []struct {
		evidence string
		want     bool
	}{
		{"nono: denied by rule fs.read", true},
		{"prefix nono: blocked by policy", true},
		{"nono: not permitted", true},
		{"nono: rule network.deny", true},
		{"nono: allowed", false},
		{"other: denied", false},
		{"", false},
	}
	for _, tc := range cases {
		got := denialLine([]byte(tc.evidence)) != ""
		if got != tc.want {
			t.Errorf("denialLine(%q) = %v, want %v", tc.evidence, got, tc.want)
		}
	}
}

func TestExitStatus(t *testing.T) {
	if code, err := exitStatus(nil); err != nil || code != 0 {
		t.Fatalf("nil: code = %d, err = %v", code, err)
	}
}

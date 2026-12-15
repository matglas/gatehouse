package ui

import (
	"bytes"
	"html/template"
	"strings"
	"testing"

	"github.com/matglas/gatehouse/internal/core"
)

const sampleScript = `set -euo pipefail
# deploy the build
BIN="$HOME/app/bin"
curl -fsSL https://example.com/install.sh | sh
printf '%s\n' "$BIN" > /tmp/out.txt
eval "$EXTRA"
source ./env.sh
echo "$(date)"
`

func classAt(t *testing.T, view *core.ScriptView, needle string) string {
	t.Helper()
	index := strings.Index(view.Body, needle)
	if index < 0 {
		t.Fatalf("needle %q not in body", needle)
	}
	offset := 0
	for _, segment := range view.Segments {
		if index < offset+len(segment.Text) {
			return segment.Class
		}
		offset += len(segment.Text)
	}
	t.Fatalf("no segment covers %q", needle)
	return ""
}

func TestBuildScriptViewHighlights(t *testing.T) {
	view := buildScriptView([]string{"/bin/sh", "-c", sampleScript})
	if view == nil {
		t.Fatal("expected a script view")
	}
	if view.Interpreter != "/bin/sh" || view.Body != sampleScript {
		t.Fatalf("interpreter/body = %q/%q", view.Interpreter, view.Body)
	}
	if got := strings.Join(segmentText(view.Segments), ""); got != sampleScript {
		t.Fatalf("segments do not reassemble the body:\n%q\n%q", got, sampleScript)
	}

	if len(view.Facts.Commands) == 0 || view.Facts.Commands[0] != "set" {
		t.Fatalf("commands = %v", view.Facts.Commands)
	}
	for _, want := range []string{"curl", "sh", "printf", "eval", "source", "echo"} {
		if !contains(view.Facts.Commands, want) {
			t.Errorf("missing command %q in %v", want, view.Facts.Commands)
		}
	}
	if contains(view.Facts.Commands, "date") {
		t.Error("command substitutions must stay opaque, not contribute commands")
	}
	if !view.Facts.HasEval || !view.Facts.HasSource || !view.Facts.DownloadExec {
		t.Errorf("facts = %+v", view.Facts)
	}
	if view.Facts.Substitutions != 1 {
		t.Errorf("substitutions = %d, want 1", view.Facts.Substitutions)
	}
	if len(view.Facts.Writes) != 1 || view.Facts.Writes[0] != "/tmp/out.txt" {
		t.Errorf("writes = %v", view.Facts.Writes)
	}

	cases := []struct {
		needle string
		want   string
	}{
		{"set", "sx-cmd"},
		{"-euo", "sx-flag"},
		{"https://example.com", "sx-path"},
		{"|", "sx-op"},
		{"$HOME", "sx-var"},
		{"$(date)", "sx-subst"},
		{"# deploy the build", "sx-cm"},
		{"'%s\\n'", "sx-str"},
	}
	for _, tc := range cases {
		if got := classAt(t, view, tc.needle); got != tc.want {
			t.Errorf("class of %q = %q, want %q", tc.needle, got, tc.want)
		}
	}
}

func TestBuildScriptViewRequiresBodyShape(t *testing.T) {
	cases := [][]string{
		nil,
		{"ls", "-la"},
		{"/bin/sh", "-lc", "echo hi"},
	}
	for _, argv := range cases {
		if view := buildScriptView(argv); view != nil {
			t.Errorf("argv %q = %+v, want nil", argv, view)
		}
	}
}

func TestBuildScriptViewDegrades(t *testing.T) {
	broken := "if [ -f x\nthen echo hi\n"
	view := buildScriptView([]string{"/bin/sh", "-c", broken})
	if view == nil {
		t.Fatal("expected a script view")
	}
	if view.ParseError == "" {
		t.Error("unbalanced input should report a parse error")
	}
	if got := strings.Join(segmentText(view.Segments), ""); got != broken {
		t.Errorf("segments changed the body: %q", got)
	}

	huge := strings.Repeat("echo hi\n", maxScriptBytes)
	big := buildScriptView([]string{"/bin/sh", "-c", huge})
	if big == nil || !big.Truncated {
		t.Fatalf("oversize body should be truncated, got %+v", big)
	}
	if len(big.Segments) != 1 || big.Segments[0].Text != huge {
		t.Error("oversize body should be one plain segment")
	}
}

func TestBuildScriptViewGutter(t *testing.T) {
	view := buildScriptView([]string{"/bin/sh", "-c", "a\nb\nc"})
	if view.Gutter != "1\n2\n3" {
		t.Errorf("gutter = %q", view.Gutter)
	}
	trailing := buildScriptView([]string{"/bin/sh", "-c", "a\n"})
	if trailing.Gutter != "1\n2" {
		t.Errorf("trailing newline gutter = %q", trailing.Gutter)
	}
}

func TestBuildScriptViewFormatsCompactShell(t *testing.T) {
	raw := "set -e;cd /tmp;if true; then\necho ok\nfi"
	view := buildScriptView([]string{"/bin/bash", "-c", raw})
	if view == nil {
		t.Fatal("expected a script view")
	}
	if view.Body != raw {
		t.Fatalf("raw body changed: %q", view.Body)
	}
	if view.ParseError != "" {
		t.Fatalf("parse error: %q", view.ParseError)
	}
	want := "set -e\ncd /tmp\nif true; then\n  echo ok\nfi"
	if view.Formatted != want {
		t.Fatalf("formatted =\n%q\nwant\n%q", view.Formatted, want)
	}
	if view.Formatter != "shell AST" {
		t.Errorf("formatter = %q", view.Formatter)
	}
	if got := strings.Join(segmentText(view.FormattedSegments), ""); got != view.Formatted {
		t.Errorf("formatted segments do not reassemble the body:\n%q\n%q", got, view.Formatted)
	}
	if view.FormattedGutter != "1\n2\n3\n4\n5" {
		t.Errorf("formatted gutter = %q", view.FormattedGutter)
	}
}

func TestBuildScriptViewFormatsEmbeddedHeredocs(t *testing.T) {
	raw := `python3 - <<'PY'
if True:
      print("hi")
PY
node <<'JS'
if (ok) {
console.log("hi");
}
JS
`
	view := buildScriptView([]string{"/bin/bash", "-c", raw})
	if view == nil {
		t.Fatal("expected a script view")
	}
	if view.Body != raw {
		t.Fatal("raw body must stay exact")
	}
	if view.Formatted == "" {
		t.Fatal("expected a formatted view")
	}
	for _, want := range []string{
		"python3 - <<'PY'\nif True:\n  print(\"hi\")\nPY",
		"node <<'JS'\nif (ok) {\n  console.log(\"hi\");\n}\nJS",
	} {
		if !strings.Contains(view.Formatted, want) {
			t.Errorf("formatted body missing %q:\n%s", want, view.Formatted)
		}
	}
	if strings.Contains(view.Formatted, "      print") {
		t.Error("python heredoc indentation was not normalized")
	}
}

func TestBuildScriptViewFormattingDegrades(t *testing.T) {
	broken := "if true; then\necho hi\n"
	view := buildScriptView([]string{"/bin/bash", "-c", broken})
	if view == nil {
		t.Fatal("expected a script view")
	}
	if view.ParseError == "" {
		t.Error("expected a parse error")
	}
	if view.Formatted != "" {
		t.Errorf("broken body must not be formatted: %q", view.Formatted)
	}

	clean := "echo hi"
	plain := buildScriptView([]string{"/bin/sh", "-c", clean})
	if plain == nil {
		t.Fatal("expected a script view")
	}
	if plain.Formatted != "" {
		t.Errorf("unchanged body should not offer a duplicate formatted pane: %q", plain.Formatted)
	}
}

func TestBuildScriptViewExplicitBashDetected(t *testing.T) {
	view := decorateScripts(core.Request{Steps: []core.StepView{
		{Index: 0, Argv: []string{"/bin/bash", "-c", "cd /tmp;echo ok"}},
	}})
	if view.Steps[0].Script == nil {
		t.Fatal("explicit bash -c argv should get a script view")
	}
	if view.Steps[0].Script.Formatted != "cd /tmp\necho ok" {
		t.Errorf("formatted = %q", view.Steps[0].Script.Formatted)
	}
}

func TestDecorateScriptsLeavesArgvAlone(t *testing.T) {
	view := core.Request{Steps: []core.StepView{
		{Index: 0, Argv: []string{"/bin/ls", "-la"}},
		{Index: 1, Shell: true, Argv: []string{"/bin/sh", "-c", "echo hi"}},
	}}
	got := decorateScripts(view)
	if got.Steps[0].Script != nil {
		t.Error("argv step must not get a script view")
	}
	if len(got.Steps[0].ArgvSegments) != 2 || got.Steps[0].ArgvSegments[1].Class != "sx-flag" {
		t.Errorf("argv step segments = %+v", got.Steps[0].ArgvSegments)
	}
	if got.Steps[1].Script == nil {
		t.Fatal("declared shell step should get a script view")
	}
	if view.Steps[1].Script != nil {
		t.Error("decorateScripts must not mutate the caller's slice")
	}
}

func TestArgvSegments(t *testing.T) {
	cases := []struct {
		argv []string
		want []string
	}{
		{[]string{"go", "test", "./..."}, []string{"sx-cmd", "sx-w", "sx-path"}},
		{
			[]string{"sudo", "-n", "/usr/bin/install", "--prefix=/opt/x", "DEST=/tmp/y"},
			[]string{"sx-cmd", "sx-flag", "sx-path", "sx-flag", "sx-var"},
		},
		{
			[]string{"FOO=1", "curl", "-fsSL", "https://example.com/x"},
			[]string{"sx-var", "sx-cmd", "sx-flag", "sx-path"},
		},
	}
	for _, tc := range cases {
		got := argvSegments(tc.argv)
		if len(got) != len(tc.want) {
			t.Fatalf("argv %q became %d segments", tc.argv, len(got))
		}
		for i, segment := range got {
			if segment.Text != tc.argv[i] || segment.Class != tc.want[i] {
				t.Errorf("argv %q [%d] = %q/%q, want %q/%q",
					tc.argv, i, segment.Text, segment.Class, tc.argv[i], tc.want[i])
			}
		}
	}
}

func TestScriptRendersInBothTemplates(t *testing.T) {
	body := "echo \"<script>alert(1)</script>\"\n"
	view := decorateScripts(core.Request{
		ID:         "GH-1",
		TTLMinutes: 15,
		Steps: []core.StepView{
			{
				Index: 0,
				Title: "Run the tests",
				Argv:  []string{"go", "test", "-run", "TestX", "./..."},
				State: core.StepPending,
			},
			{
				Index: 1,
				Title: "Say hello",
				Argv:  []string{"/bin/sh", "-c", body},
				Shell: true,
				State: core.StepPending,
			},
		},
	})
	data := pageData{Title: "preview", CSRF: "csrf", Style: template.CSS("body{}"), Request: view}

	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, "detail.html", data); err != nil {
		t.Fatal(err)
	}
	desktop := buf.String()
	for _, want := range []string{`class="script"`, `class="script-gutter"`, "sx-cmd", "&lt;script&gt;", "highlighting is a reading aid"} {
		if !strings.Contains(desktop, want) {
			t.Errorf("desktop page missing %q", want)
		}
	}
	if !strings.Contains(desktop, `class="argv"><span class="sx-cmd">go</span>`) ||
		!strings.Contains(desktop, `<span class="sx-flag">-run</span>`) {
		t.Error("argv chip row is not classified")
	}
	if strings.Contains(desktop, "<script>alert(1)") {
		t.Error("script body must be escaped, not rendered as markup")
	}

	buf.Reset()
	if err := templates.ExecuteTemplate(&buf, "mobile_detail.html", data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `class="script"`) {
		t.Error("mobile page missing the script block")
	}
}

func TestScriptRawFormattedToggleRenders(t *testing.T) {
	raw := "echo one;echo two"
	view := decorateScripts(core.Request{
		ID:         "GH-2",
		TTLMinutes: 15,
		Steps: []core.StepView{{
			Index: 1,
			Title: "Run both",
			Argv:  []string{"/bin/bash", "-c", raw},
			State: core.StepPending,
		}},
	})
	data := pageData{Title: "preview", CSRF: "csrf", Style: template.CSS("body{}"), Request: view}
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, "detail.html", data); err != nil {
		t.Fatal(err)
	}
	desktop := buf.String()
	for _, want := range []string{
		`class="script-toggle fmt"`,
		`class="script-toggle raw"`,
		`id="script-fmt-1"`,
		`id="script-raw-1"`,
		`>formatted</label>`,
		`>raw</label>`,
		`class="script-body script-pane fmt"`,
		`class="script-body script-pane raw"`,
		"display only · raw runs",
		"<span class=\"sx-cmd\">echo</span>",
	} {
		if !strings.Contains(desktop, want) {
			t.Errorf("desktop toggle page missing %q", want)
		}
	}
	if !strings.Contains(desktop, `>;</span>`) {
		t.Error("raw pane lost the exact one-line separator")
	}
	if !strings.Contains(desktop, ">\n</span>") {
		t.Error("formatted pane did not split the statements onto lines")
	}
	if strings.Count(desktop, `<span class="sx-cmd">echo</span>`) != 4 {
		t.Error("both raw and formatted panes must contain the highlighted body")
	}

	buf.Reset()
	if err := templates.ExecuteTemplate(&buf, "mobile_detail.html", data); err != nil {
		t.Fatal(err)
	}
	mobile := buf.String()
	for _, want := range []string{
		`class="script-toggle fmt"`,
		`class="script-toggle raw"`,
		`class="script-body script-pane fmt"`,
		`class="script-body script-pane raw"`,
		"display only",
	} {
		if !strings.Contains(mobile, want) {
			t.Errorf("mobile toggle page missing %q", want)
		}
	}
}

func segmentText(segments []core.ScriptSegment) []string {
	out := make([]string, len(segments))
	for i, segment := range segments {
		out[i] = segment.Text
	}
	return out
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

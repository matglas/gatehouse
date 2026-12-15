package ui

import (
	"path"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/matglas/gatehouse/internal/core"
)

// maxScriptBytes bounds how much shell text the highlighter will parse. A
// larger body is shown exactly, unhighlighted: reviewing a request must never
// fail or stall because a script is big.
const maxScriptBytes = 128 << 10

type scriptClass uint8

const (
	classPlain scriptClass = iota
	classWord
	classFlag
	classPath
	classStr
	classVar
	classArith
	classSubst
	classOp
	classCmd
	classComment
)

var scriptClassNames = [...]string{"", "sx-w", "sx-flag", "sx-path", "sx-str", "sx-var", "sx-arith", "sx-subst", "sx-op", "sx-cmd", "sx-cm"}

// The priority table decides nested highlighting. A command name displaces the
// generic word around it, a parameter displaces the string that contains it,
// and a substitution stays opaque instead of leaking its inner commands.
var scriptClassPrio = [...]uint8{0, 1, 2, 2, 3, 5, 5, 6, 7, 8, 4}

// isShellBodyArgv reports whether argv is the [shell, "-c", body] shape. It
// covers both a declared `shell: true` string (normalized to /bin/sh -c) and
// an explicit `bash -c` argv step.
func isShellBodyArgv(argv []string) bool {
	if len(argv) < 3 || argv[1] != "-c" {
		return false
	}
	_, ok := shellLanguage(argv[0])
	return ok
}

// buildScriptView renders a shell body. It returns nil when the argv is not
// the [shell, "-c", body] shape, so the template falls back to the argv chips.
func buildScriptView(argv []string) *core.ScriptView {
	if !isShellBodyArgv(argv) {
		return nil
	}
	body := argv[2]
	view := &core.ScriptView{
		Interpreter: argv[0],
		Body:        body,
		Gutter:      scriptGutter(body),
	}
	if len(body) > maxScriptBytes {
		view.Truncated = true
		view.Segments = []core.ScriptSegment{{Text: body}}
		return view
	}

	lang, _ := shellLanguage(argv[0])
	file, err := parseShell(body, lang)
	if err != nil {
		// Keep the partial tree: the human still sees what did parse, and the
		// fact strip says the highlighting stopped early.
		view.ParseError = firstLine(err.Error())
	}
	view.Segments, view.Facts = highlightShell(body, file)

	// The formatted view is only offered when the whole body parsed cleanly;
	// a partial parse must not be repainted into something that looks complete.
	if err == nil {
		formatted, ok := formatShellBody(body, argv[0], file)
		// A trailing newline the printer trims is not a readability change.
		if ok && formatted != body && formatted != strings.TrimSuffix(body, "\n") {
			view.Formatted = formatted
			view.Formatter = "shell AST"
			view.FormattedGutter = scriptGutter(formatted)
			ffile, ferr := parseShell(formatted, lang)
			if ferr == nil && ffile != nil {
				view.FormattedSegments, _ = highlightShell(formatted, ffile)
			} else {
				view.FormattedSegments = []core.ScriptSegment{{Text: formatted}}
			}
		}
	}
	return view
}

func highlightShell(body string, file *syntax.File) ([]core.ScriptSegment, core.ScriptFacts) {
	builder := &scriptBuilder{
		body: body,
		cls:  make([]scriptClass, len(body)),
		prio: make([]uint8, len(body)),
	}
	if file != nil {
		syntax.Walk(file, builder.walk)
	}
	return builder.segments(), builder.facts
}

type scriptBuilder struct {
	body  string
	cls   []scriptClass
	prio  []uint8
	facts core.ScriptFacts
}

func (b *scriptBuilder) span(start, end uint, class scriptClass) {
	from, to := int(start), int(end)
	if from < 0 || to > len(b.body) || from >= to {
		return
	}
	prio := scriptClassPrio[class]
	for i := from; i < to; i++ {
		if prio > b.prio[i] {
			b.cls[i] = class
			b.prio[i] = prio
		}
	}
}

func (b *scriptBuilder) walk(node syntax.Node) bool {
	switch n := node.(type) {
	case *syntax.Comment:
		b.span(n.Pos().Offset(), n.End().Offset(), classComment)
		return false
	case *syntax.CmdSubst:
		b.facts.Substitutions++
		b.span(n.Pos().Offset(), n.End().Offset(), classSubst)
		return false
	case *syntax.ProcSubst:
		b.facts.Substitutions++
		b.span(n.Pos().Offset(), n.End().Offset(), classSubst)
		return false
	case *syntax.ArithmExp:
		b.span(n.Pos().Offset(), n.End().Offset(), classArith)
		return false
	case *syntax.ParamExp:
		b.span(n.Pos().Offset(), n.End().Offset(), classVar)
		return false
	case *syntax.SglQuoted:
		b.span(n.Pos().Offset(), n.End().Offset(), classStr)
		return false
	case *syntax.DblQuoted:
		b.span(n.Pos().Offset(), n.End().Offset(), classStr)
		return true
	case *syntax.BinaryCmd:
		width := uint(2)
		if n.Op == syntax.Pipe {
			width = 1
		}
		b.span(n.OpPos.Offset(), n.OpPos.Offset()+width, classOp)
		if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
			b.pipe(n)
		}
		return true
	case *syntax.Redirect:
		b.redirect(n)
		return true
	case *syntax.CallExpr:
		b.call(n)
		return true
	case *syntax.Assign:
		if n.Name != nil {
			b.span(n.Name.Pos().Offset(), n.Name.End().Offset(), classVar)
		}
		return true
	case *syntax.Lit:
		b.span(n.Pos().Offset(), n.End().Offset(), classForWord(n.Value))
		return false
	}
	return true
}

func (b *scriptBuilder) call(n *syntax.CallExpr) {
	if len(n.Args) == 0 {
		return
	}
	if first := n.Args[0].Lit(); first != "" {
		b.facts.Commands = addUnique(b.facts.Commands, first, 12)
		switch path.Base(first) {
		case "eval":
			b.facts.HasEval = true
		case "source", ".":
			b.facts.HasSource = true
		}
		// Only a literal command name is painted as the command; an expansion
		// in command position stays a variable/substitution the human can see.
		b.span(n.Args[0].Pos().Offset(), n.Args[0].End().Offset(), classCmd)
	}
	for _, arg := range n.Args[1:] {
		if text := arg.Lit(); text != "" {
			if class := classForWord(text); class != classWord {
				b.span(arg.Pos().Offset(), arg.End().Offset(), class)
			}
		}
	}
}

func (b *scriptBuilder) redirect(n *syntax.Redirect) {
	if width := redirectOpWidth(n.Op); width > 0 {
		b.span(n.OpPos.Offset(), n.OpPos.Offset()+uint(width), classOp)
	}
	switch n.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll:
		if n.Word != nil {
			b.span(n.Word.Pos().Offset(), n.Word.End().Offset(), classPath)
			if target := n.Word.Lit(); target != "" {
				b.facts.Writes = addUnique(b.facts.Writes, target, 8)
			}
		}
	}
	// A here-document body is data, not shell: keep it one string span.
	if n.Hdoc != nil {
		b.span(n.Hdoc.Pos().Offset(), n.Hdoc.End().Offset(), classStr)
	}
}

func (b *scriptBuilder) pipe(n *syntax.BinaryCmd) {
	if isDownloader(stmtName(n.X)) && isShell(stmtName(n.Y)) {
		b.facts.DownloadExec = true
	}
}

// argvSegments classifies an argv list for the chip row. Unlike a shell body,
// argv words are literal: there is no grammar, so a path is always a path and
// $HOME is never expanded. The classes match the script palette.
func argvSegments(argv []string) []core.ScriptSegment {
	program := 0
	for program < len(argv) && isEnvAssign(argv[program]) {
		program++
	}
	out := make([]core.ScriptSegment, len(argv))
	for i, word := range argv {
		class := "sx-w"
		switch {
		case i < program:
			class = "sx-var"
		case i == program:
			class = "sx-cmd"
		case isEnvAssign(word):
			class = "sx-var"
		case len(word) > 1 && strings.HasPrefix(word, "-"):
			class = "sx-flag"
		case strings.HasPrefix(word, "~") || strings.Contains(word, "/"):
			class = "sx-path"
		}
		out[i] = core.ScriptSegment{Text: word, Class: class}
	}
	return out
}

// isEnvAssign reports whether word is a leading NAME=value assignment rather
// than a flag or a path.
func isEnvAssign(word string) bool {
	name, _, ok := strings.Cut(word, "=")
	if !ok || name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		case i > 0 && c >= '0' && c <= '9':
		default:
			return false
		}
	}
	return true
}

func (b *scriptBuilder) segments() []core.ScriptSegment {
	if len(b.body) == 0 {
		return nil
	}
	out := make([]core.ScriptSegment, 0, 16)
	start, current := 0, b.cls[0]
	for i := 1; i < len(b.cls); i++ {
		if b.cls[i] != current {
			out = append(out, core.ScriptSegment{Text: b.body[start:i], Class: scriptClassNames[current]})
			start, current = i, b.cls[i]
		}
	}
	out = append(out, core.ScriptSegment{Text: b.body[start:], Class: scriptClassNames[current]})
	return out
}

func classForWord(value string) scriptClass {
	switch {
	case len(value) > 1 && strings.HasPrefix(value, "-"):
		return classFlag
	case strings.HasPrefix(value, "~") || strings.Contains(value, "/"):
		return classPath
	default:
		return classWord
	}
}

func redirectOpWidth(op syntax.RedirOperator) int {
	switch op {
	case syntax.RdrOut, syntax.RdrIn:
		return 1
	case syntax.AppOut, syntax.RdrInOut, syntax.DplIn, syntax.DplOut, syntax.ClbOut, syntax.Hdoc, syntax.RdrAll:
		return 2
	case syntax.DashHdoc, syntax.WordHdoc, syntax.AppAll:
		return 3
	}
	return 0
}

// stmtName resolves the command at the head of a pipeline stage, looking
// through wrappers such as sudo or env so `curl … | sudo sh` is still a
// download-and-run.
func stmtName(stmt *syntax.Stmt) string {
	for stmt != nil {
		switch cmd := stmt.Cmd.(type) {
		case *syntax.CallExpr:
			return callName(cmd)
		case *syntax.BinaryCmd:
			stmt = cmd.X
		default:
			return ""
		}
	}
	return ""
}

func callName(call *syntax.CallExpr) string {
	if len(call.Args) == 0 {
		return ""
	}
	name := path.Base(call.Args[0].Lit())
	if name == "" {
		return ""
	}
	switch name {
	case "sudo", "doas", "env", "command", "exec", "nohup", "time":
		for _, arg := range call.Args[1:] {
			lit := arg.Lit()
			if lit == "" || strings.HasPrefix(lit, "-") || strings.Contains(lit, "=") {
				continue
			}
			return path.Base(lit)
		}
	}
	return name
}

func isDownloader(name string) bool { return name == "curl" || name == "wget" }

func isShell(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		return true
	}
	return false
}

func addUnique(list []string, value string, limit int) []string {
	if value == "" || len(list) >= limit {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

func scriptGutter(body string) string {
	lines := strings.Count(body, "\n") + 1
	var b strings.Builder
	for i := 1; i <= lines; i++ {
		if i > 1 {
			b.WriteByte('\n')
		}
		b.WriteString(strconv.Itoa(i))
	}
	return b.String()
}

func firstLine(text string) string {
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		return text[:i]
	}
	return text
}

package ui

import (
	"bytes"
	"path"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// shellLanguage maps a shell interpreter to the mvdan syntax dialect used for
// highlighting and formatting. The formatter is presentation-only: it parses
// the frozen body, prints it back with canonical spacing/indentation, and never
// feeds the result back into execution or hashing.
func shellLanguage(interpreter string) (syntax.LangVariant, bool) {
	switch path.Base(interpreter) {
	case "sh", "dash", "ash", "posix":
		return syntax.LangPOSIX, true
	case "bash", "zsh":
		return syntax.LangBash, true
	case "ksh", "mksh":
		return syntax.LangMirBSDKorn, true
	default:
		return 0, false
	}
}

func parseShell(body string, lang syntax.LangVariant) (*syntax.File, error) {
	parser := syntax.NewParser(syntax.Variant(lang), syntax.KeepComments(true))
	return parser.Parse(strings.NewReader(body), "runbook.sh")
}

// formatShellBody formats a shell script through the AST printer (the same
// engine behind shfmt). Embedded python/node heredocs are formatted separately
// so their bodies are readable too. It returns false when the body cannot be
// parsed or the formatter is unavailable for the interpreter.
func formatShellBody(body, interpreter string, file *syntax.File) (string, bool) {
	lang, ok := shellLanguage(interpreter)
	if !ok || file == nil {
		return "", false
	}
	var buf bytes.Buffer
	printer := syntax.NewPrinter(syntax.Indent(2), syntax.SwitchCaseIndent(true))
	if err := printer.Print(&buf, file); err != nil {
		return "", false
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	out = formatEmbeddedHeredocs(out, lang)
	return out, true
}

type heredocHunk struct {
	start, end int
	lang       string
}

// formatEmbeddedHeredocs formats the body of python/node here-documents inside
// a shell body. Only the documented <<EOF / <<'EOF' / <<"EOF" forms are
// touched; <<- (tab-stripping) is left alone because removing tabs would
// change the data.
func formatEmbeddedHeredocs(src string, lang syntax.LangVariant) string {
	file, err := parseShell(src, lang)
	if err != nil || file == nil {
		return src
	}
	var hunks []heredocHunk
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}
		codeLang := embeddedCodeLang(callName(call))
		if codeLang == "" {
			return true
		}
		for _, redir := range stmt.Redirs {
			if redir.Hdoc == nil || redir.Op == syntax.DashHdoc {
				continue
			}
			delim := heredocDelimiter(redir.Word)
			if delim == "" {
				continue
			}
			start := int(redir.Hdoc.Pos().Offset())
			if start < 0 || start > len(src) {
				continue
			}
			end, ok := heredocBodyEnd(src, start, delim)
			if !ok || end <= start {
				continue
			}
			hunks = append(hunks, heredocHunk{start: start, end: end, lang: codeLang})
		}
		return true
	})
	if len(hunks) == 0 {
		return src
	}
	sort.Slice(hunks, func(i, j int) bool { return hunks[i].start > hunks[j].start })
	for _, h := range hunks {
		raw := src[h.start:h.end]
		formatted := normalizeIndent(raw, h.lang)
		if formatted != raw {
			src = src[:h.start] + formatted + src[h.end:]
		}
	}
	return src
}

func embeddedCodeLang(command string) string {
	name := path.Base(command)
	switch {
	case name == "python" || name == "python2" || name == "python3" || strings.HasPrefix(name, "python3."):
		return "python"
	case name == "node" || name == "nodejs":
		return "js"
	default:
		return ""
	}
}

func heredocDelimiter(word *syntax.Word) string {
	if word == nil {
		return ""
	}
	var out strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			out.WriteString(p.Value)
		case *syntax.SglQuoted:
			out.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				if lit, ok := inner.(*syntax.Lit); ok {
					out.WriteString(lit.Value)
				}
			}
		}
	}
	return out.String()
}

func heredocBodyEnd(src string, start int, delim string) (int, bool) {
	for pos := start; pos <= len(src); {
		rel := strings.IndexByte(src[pos:], '\n')
		lineEnd, next := len(src), len(src)
		if rel >= 0 {
			lineEnd = pos + rel
			next = lineEnd + 1
		}
		if src[pos:lineEnd] == delim {
			return pos, true
		}
		if rel < 0 {
			break
		}
		pos = next
	}
	return 0, false
}

// normalizeIndent is a conservative indentation-only formatter for embedded
// Python/JavaScript. It preserves every non-whitespace token and line break,
// dedents the common margin, and maps distinct indentation columns to a 2-space
// ladder. Lines that start inside multiline strings/template literals/block
// comments keep their leading whitespace so literal data is not misrepresented.
func normalizeIndent(src, lang string) string {
	if src == "" {
		return src
	}
	if lang == "js" {
		return normalizeJSIndent(src)
	}
	lines := strings.Split(src, "\n")
	protected := protectedLines(src, lang)
	widths := make([]int, 0, len(lines))
	widthSet := make(map[int]bool)
	for i, line := range lines {
		if protected[i] {
			continue
		}
		line = strings.TrimRight(line, " \t\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		w := indentColumns(line)
		if !widthSet[w] {
			widthSet[w] = true
			widths = append(widths, w)
		}
	}
	sort.Ints(widths)
	rank := make(map[int]int, len(widths))
	for i, w := range widths {
		rank[w] = i
	}
	for i, line := range lines {
		if protected[i] {
			continue
		}
		line = strings.TrimRight(line, " \t\r")
		if strings.TrimSpace(line) == "" {
			lines[i] = ""
			continue
		}
		r := rank[indentColumns(line)]
		lines[i] = strings.Repeat(" ", r*2) + strings.TrimLeft(line, " \t")
	}
	return strings.Join(lines, "\n")
}

// normalizeJSIndent reindents JavaScript/Node code by brace depth. It keeps
// every line's non-whitespace content and line breaks, and leaves lines that
// begin inside template literals or block comments untouched.
func normalizeJSIndent(src string) string {
	lines := strings.Split(src, "\n")
	protected := protectedLines(src, "js")
	var blockComment, template bool
	depth := 0
	for i, line := range lines {
		trimmed := strings.TrimRight(line, " \t\r")
		if protected[i] {
			// Keep literal/comment lines as written, but still advance state so
			// later lines indent correctly.
			blockComment, template = scanJSLine(trimmed, blockComment, template, nil)
			continue
		}
		if strings.TrimSpace(trimmed) == "" {
			lines[i] = ""
			continue
		}
		content := strings.TrimLeft(trimmed, " \t")
		leadClose := 0
		for leadClose < len(content) && content[leadClose] == '}' {
			leadClose++
		}
		indent := depth - leadClose
		if indent < 0 {
			indent = 0
		}
		adjust := 0
		blockComment, template = scanJSLine(content, blockComment, template, &adjust)
		depth += adjust
		if depth < 0 {
			depth = 0
		}
		lines[i] = strings.Repeat(" ", indent*2) + content
	}
	return strings.Join(lines, "\n")
}

// scanJSLine advances JS lexical state across one line and adds the net brace
// delta to delta when it is non-nil.
func scanJSLine(line string, blockComment, template bool, delta *int) (bool, bool) {
	for j := 0; j < len(line); j++ {
		c := line[j]
		if blockComment {
			if c == '*' && j+1 < len(line) && line[j+1] == '/' {
				blockComment = false
				j++
			}
			continue
		}
		if template {
			if c == '\\' {
				j++
				continue
			}
			if c == '`' {
				template = false
			}
			continue
		}
		if c == '/' && j+1 < len(line) {
			switch line[j+1] {
			case '/':
				return blockComment, template
			case '*':
				blockComment = true
				j++
				continue
			}
		}
		if c == '`' {
			template = true
			continue
		}
		if c == '\'' || c == '"' {
			j = skipQuoted(line, j, c)
			continue
		}
		if delta != nil {
			switch c {
			case '{':
				(*delta)++
			case '}':
				(*delta)--
			}
		}
	}
	return blockComment, template
}

func indentColumns(line string) int {
	col := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			col++
		case '\t':
			col = (col/4 + 1) * 4
		default:
			return col
		}
	}
	return col
}

// protectedLines reports, for each line, whether the line starts inside a
// multiline Python string or a JavaScript template literal/block comment.
func protectedLines(src, lang string) []bool {
	lines := strings.Split(src, "\n")
	out := make([]bool, len(lines))
	switch lang {
	case "python":
		var triple byte
		for i, line := range lines {
			out[i] = triple != 0
			for j := 0; j < len(line); j++ {
				c := line[j]
				if triple != 0 {
					if c == '\\' {
						j++
						continue
					}
					if c == triple && j+2 < len(line) && line[j+1] == triple && line[j+2] == triple {
						triple = 0
						j += 2
					}
					continue
				}
				if c == '#' {
					break
				}
				if c == '\'' || c == '"' {
					if j+2 < len(line) && line[j+1] == c && line[j+2] == c {
						triple = c
						j += 2
						continue
					}
					j = skipQuoted(line, j, c)
				}
			}
		}
	case "js":
		var blockComment, template bool
		for i, line := range lines {
			out[i] = blockComment || template
			for j := 0; j < len(line); j++ {
				c := line[j]
				if blockComment {
					if c == '*' && j+1 < len(line) && line[j+1] == '/' {
						blockComment = false
						j++
					}
					continue
				}
				if template {
					if c == '\\' {
						j++
						continue
					}
					if c == '`' {
						template = false
					}
					continue
				}
				if c == '/' && j+1 < len(line) {
					switch line[j+1] {
					case '/':
						j = len(line)
						continue
					case '*':
						blockComment = true
						j++
						continue
					}
				}
				if c == '`' {
					template = true
					continue
				}
				if c == '\'' || c == '"' {
					j = skipQuoted(line, j, c)
				}
			}
		}
	}
	return out
}

func skipQuoted(line string, start int, quote byte) int {
	for j := start + 1; j < len(line); j++ {
		if line[j] == '\\' {
			j++
			continue
		}
		if line[j] == quote {
			return j
		}
	}
	return len(line)
}

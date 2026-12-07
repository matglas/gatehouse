package core

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// RunbookDoc is the parsed runbook document. It stays generic so unknown
// fields survive and hashing sees exactly what the author wrote.
type RunbookDoc = map[string]any

// GitDeclared is the optional git expectation declared in a runbook.
type GitDeclared struct {
	Branch *string
	Head   *string
	Dirty  *bool
}

// Normalized is the validated, expanded runbook.
type Normalized struct {
	Summary    string
	Rationale  string
	Mode       ExecMode
	ModeReason string
	Profile    string
	Cwd        string
	TTLMinutes int
	Steps      []StepSpec
	Inputs     []string
	Git        *GitDeclared
}

var (
	durationRE = regexp.MustCompile(`^(\d+)(s|m|h)$`)
	shellRE    = regexp.MustCompile(`(^|/)(sh|bash|zsh|dash|ksh|fish)$`)
	credRE     = regexp.MustCompile(`(?i)(^|/)(\.aws|\.ssh|\.kube|\.config/gh|\.terraform\.d|\.docker|\.gnupg)(/|$)|credential|\.netrc|id_rsa`)
)

// ParseDoc parses JSON first, then YAML, and requires an object.
func ParseDoc(text string) (RunbookDoc, error) {
	var v any
	if err := json.Unmarshal([]byte(text), &v); err == nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, invalidf("document must be an object")
		}
		return m, nil
	}
	var y any
	if err := yaml.Unmarshal([]byte(text), &y); err != nil {
		return nil, invalidf("could not parse as JSON or YAML: %v", err)
	}
	y = normalizeYAML(y)
	m, ok := y.(map[string]any)
	if !ok {
		return nil, invalidf("document must be an object")
	}
	return m, nil
}

// normalizeYAML converts yaml.v3's interface maps into JSON-compatible maps.
func normalizeYAML(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeYAML(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[toStringKey(k)] = normalizeYAML(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeYAML(val)
		}
		return out
	default:
		return v
	}
}

func toStringKey(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// Normalize validates and expands a parsed runbook.
func Normalize(doc RunbookDoc, baseCwd, defaultProfile string) (*Normalized, error) {
	gh, _ := numberValue(doc["gatehouse"])
	if gh != 1 {
		return nil, invalidf("missing or unsupported `gatehouse: 1`")
	}
	summary, ok := doc["summary"].(string)
	if !ok || summary == "" {
		return nil, invalidf("`summary` is required")
	}
	if utf16Len(summary) > 200 {
		return nil, invalidf("`summary` must be ≤ 200 characters")
	}
	rationale := ""
	if r, ok := doc["rationale"].(string); ok {
		rationale = r
	}
	if utf16Len(rationale) > 4000 {
		return nil, invalidf("`rationale` must be ≤ 4000 characters")
	}

	modeText, _ := doc["mode"].(string)
	mode := ExecMode(modeText)
	if mode != ModeSandboxed && mode != ModeHost {
		return nil, invalidf("`mode` must be `sandboxed` or `host`")
	}

	stepsVal, ok := doc["steps"]
	if !ok {
		return nil, invalidf("`steps` must be a non-empty list")
	}
	stepItems, ok := asSlice(stepsVal)
	if !ok || len(stepItems) == 0 {
		return nil, invalidf("`steps` must be a non-empty list")
	}
	if len(stepItems) > 20 {
		return nil, invalidf("at most 20 steps")
	}

	cwd := baseCwd
	if raw, exists := doc["cwd"]; exists && truthy(raw) {
		s, ok := raw.(string)
		if !ok {
			return nil, invalidf("cwd must be a string")
		}
		p, err := pathArg(s, "cwd")
		if err != nil {
			return nil, err
		}
		cwd = Expand(p, baseCwd)
	}

	profile := defaultProfile
	if raw, exists := doc["profile"]; exists && raw != nil {
		s, ok := raw.(string)
		if !ok {
			return nil, invalidf("`profile` must be a string")
		}
		profile = s
	}

	steps := make([]StepSpec, 0, len(stepItems))
	for i, item := range stepItems {
		m, _ := item.(map[string]any)
		if m == nil {
			return nil, invalidf("step %d: `name` is required", i+1)
		}
		name, ok := m["name"].(string)
		if !ok || name == "" {
			return nil, invalidf("step %d: `name` is required", i+1)
		}

		var argv []string
		switch run := m["run"].(type) {
		case string:
			if !truthy(m["shell"]) {
				return nil, invalidf("step %d: a string `run` requires `shell: true`", i+1)
			}
			argv = []string{"/bin/sh", "-c", run}
		default:
			if _, ok := asSlice(m["run"]); !ok {
				return nil, invalidf("step %d: `run` must be an argv list", i+1)
			}
			var err error
			argv, err = stringList(m["run"])
			if err != nil {
				return nil, err
			}
		}
		if len(argv) == 0 {
			return nil, invalidf("step %d: empty command", i+1)
		}
		for _, a := range argv {
			if strings.ContainsRune(a, '\x00') {
				return nil, invalidf("step %d: NUL in argument", i+1)
			}
		}

		var grantMap map[string]any
		if v, exists := m["grant"]; exists && v != nil {
			grantMap, _ = v.(map[string]any)
		}
		read, err := expandPaths(grantMap["read"], "grant.read", cwd)
		if err != nil {
			return nil, err
		}
		readFiles, err := expandPaths(grantMap["read_files"], "grant.read_files", cwd)
		if err != nil {
			return nil, err
		}
		allowFiles, err := expandPaths(grantMap["allow_files"], "grant.allow_files", cwd)
		if err != nil {
			return nil, err
		}
		write, err := expandPaths(grantMap["write"], "grant.write", cwd)
		if err != nil {
			return nil, err
		}
		writeFiles, err := expandPaths(grantMap["write_files"], "grant.write_files", cwd)
		if err != nil {
			return nil, err
		}
		if err := requireDirGrants(read, "grant.read", "grant.read_files"); err != nil {
			return nil, err
		}
		if err := requireDirGrants(write, "grant.write", "grant.write_files"); err != nil {
			return nil, err
		}
		if err := requireFileGrants(readFiles, "grant.read_files", "grant.read"); err != nil {
			return nil, err
		}
		if err := requireFileGrants(writeFiles, "grant.write_files", "grant.write"); err != nil {
			return nil, err
		}
		if err := requireFileGrants(allowFiles, "grant.allow_files", "grant.read and grant.write"); err != nil {
			return nil, err
		}
		network, err := stringList(grantMap["network"])
		if err != nil {
			return nil, err
		}
		sockets, err := expandPaths(grantMap["sockets"], "grant.sockets", cwd)
		if err != nil {
			return nil, err
		}

		timeout, err := ParseSeconds(m["timeout"], 300)
		if err != nil {
			return nil, err
		}
		if timeout < 1 || timeout > 1800 {
			return nil, invalidf("step %d: timeout must be 1s..1800s", i+1)
		}

		env, err := parseEnv(m["env"])
		if err != nil {
			return nil, invalidf("step %d: %v", i+1, err)
		}

		stepCwd := cwd
		if raw, exists := m["cwd"]; exists && truthy(raw) {
			s, ok := raw.(string)
			if !ok {
				return nil, invalidf("step.cwd must be a string")
			}
			p, err := pathArg(s, "step.cwd")
			if err != nil {
				return nil, err
			}
			stepCwd = Expand(p, cwd)
		}

		inputs, err := expandPaths(m["inputs"], "step.inputs", cwd)
		if err != nil {
			return nil, err
		}

		steps = append(steps, StepSpec{
			Index:          i,
			Name:           name,
			Argv:           argv,
			Shell:          truthy(m["shell"]),
			Cwd:            stepCwd,
			TimeoutS:       timeout,
			Env:            env,
			Grant:          GrantSpec{Read: read, ReadFiles: readFiles, AllowFiles: allowFiles, Write: write, WriteFiles: writeFiles, Network: network, Sockets: sockets},
			Checkpoint:     truthy(m["checkpoint"]),
			RetrieveOutput: truthy(m["retrieve_output"]),
			Expect:         parseExpect(m["expect"]),
			Inputs:         inputs,
		})
	}

	var declaredInputs []string
	var git *GitDeclared
	if pre, ok := doc["preconditions"].(map[string]any); ok {
		dec, err := expandPaths(pre["inputs"], "preconditions.inputs", cwd)
		if err != nil {
			return nil, err
		}
		declaredInputs = dec
		if g, ok := pre["git"].(map[string]any); ok {
			git = &GitDeclared{}
			if s, ok := g["branch"].(string); ok {
				git.Branch = &s
			}
			if s, ok := g["head"].(string); ok {
				git.Head = &s
			}
			if b, ok := g["dirty"].(bool); ok {
				git.Dirty = &b
			}
		}
	}

	inputs := make([]string, 0)
	seen := make(map[string]bool)
	addInput := func(p string) {
		if !seen[p] {
			seen[p] = true
			inputs = append(inputs, p)
		}
	}
	for _, p := range declaredInputs {
		addInput(p)
	}
	for _, s := range steps {
		for _, p := range s.Inputs {
			addInput(p)
		}
	}

	ttl, err := parseMinutes(doc["ttl"])
	if err != nil {
		return nil, err
	}
	ttl = math.Max(1, math.Min(1440, ttl))

	return &Normalized{
		Summary:    summary,
		Rationale:  rationale,
		Mode:       mode,
		Profile:    profile,
		Cwd:        cwd,
		TTLMinutes: int(math.Round(ttl)),
		Steps:      steps,
		Inputs:     inputs,
		Git:        git,
	}, nil
}

// ParseSeconds parses a number of seconds or a duration string such as 30s,
// 5m, or 1h. Missing values return def.
func ParseSeconds(v any, def int) (int, error) {
	if v == nil {
		return def, nil
	}
	if f, ok := numberValue(v); ok {
		return int(math.Round(f)), nil
	}
	s, ok := v.(string)
	if !ok {
		return 0, invalidf("timeout must be seconds or a duration string")
	}
	m := durationRE.FindStringSubmatch(s)
	if m == nil {
		return 0, invalidf("bad duration %q (use 30s, 5m, 1h)", v)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, invalidf("bad duration %q", v)
	}
	switch m[2] {
	case "s":
		return n, nil
	case "m":
		return n * 60, nil
	default:
		return n * 3600, nil
	}
}

func parseMinutes(v any) (float64, error) {
	if v == nil {
		return 15, nil
	}
	if f, ok := numberValue(v); ok {
		return f, nil
	}
	s, ok := v.(string)
	if !ok {
		return 0, invalidf("ttl must be a number of minutes or a duration")
	}
	sec, err := ParseSeconds(s, 15)
	if err != nil {
		return 0, err
	}
	return math.Max(1, math.Round(float64(sec)/60)), nil
}

/* ── summarize ─────────────────────────────────────────── */

// Summarize computes the union of grants and the risk flags.
func Summarize(steps []StepSpec, cwd string) Summary {
	all := make([]string, 0)
	fsRead := make([]string, 0)
	fsWrite := make([]string, 0)
	sockets := make([]string, 0)
	domains := make([]string, 0)
	creds := make([]string, 0)

	fsRead = dedupe(concatStepGrants(steps, func(s StepSpec) []string {
		return concatLists(s.Grant.Read, s.Grant.ReadFiles, s.Grant.AllowFiles)
	}))
	fsWrite = dedupe(concatStepGrants(steps, func(s StepSpec) []string {
		return concatLists(s.Grant.Write, s.Grant.WriteFiles, s.Grant.AllowFiles)
	}))
	sockets = dedupe(concatStepGrants(steps, func(s StepSpec) []string { return s.Grant.Sockets }))
	domains = dedupe(concatStepGrants(steps, func(s StepSpec) []string { return s.Grant.Network }))
	all = append(all, fsRead...)
	all = append(all, fsWrite...)
	all = append(all, sockets...)
	for _, p := range all {
		if credRE.MatchString(p) {
			creds = append(creds, p)
		}
	}
	creds = dedupe(creds)

	network := len(domains) > 0
	shell := false
	for _, s := range steps {
		if s.Shell || isShellInvocation(s.Argv) {
			shell = true
			break
		}
	}
	writeOutside := false
	for _, p := range fsWrite {
		if !strings.HasPrefix(p, cwd+"/") && p != cwd {
			writeOutside = true
			break
		}
	}
	checkpoints := 0
	for _, s := range steps {
		if s.Checkpoint {
			checkpoints++
		}
	}

	return Summary{
		Union: Union{
			FSRead:  fsRead,
			FSWrite: fsWrite,
			Sockets: sockets,
			Domains: domains,
			Creds:   creds,
		},
		Risk: Risk{
			Network:      network,
			Creds:        len(creds) > 0,
			Shell:        shell,
			WriteOutside: writeOutside,
			Checkpoints:  checkpoints,
		},
	}
}

// requireDirGrants rejects an existing non-directory passed to a directory
// grant. nono would otherwise refuse it only when the approved step runs, so a
// runbook could be approved and then fail on its first step.
func requireDirGrants(paths []string, what, hint string) error {
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		return invalidf("%s is a directory grant, but %s is not a directory; use %s for a single file", what, p, hint)
	}
	return nil
}

// requireFileGrants is the mirror of requireDirGrants for the *_files keys.
func requireFileGrants(paths []string, what, hint string) error {
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || !info.IsDir() {
			continue
		}
		return invalidf("%s is a file grant, but %s is a directory; use %s for a directory", what, p, hint)
	}
	return nil
}

func concatStepGrants(steps []StepSpec, pick func(StepSpec) []string) []string {
	out := make([]string, 0)
	for _, s := range steps {
		out = append(out, pick(s)...)
	}
	return out
}

// concatLists copies its inputs into one slice. The grant lists are frozen
// parts of a StepSpec, so never append into them directly.
func concatLists(parts ...[]string) []string {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]string, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func dedupe(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func isShellInvocation(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	if !shellRE.MatchString(argv[0]) {
		return false
	}
	for _, a := range argv {
		if a == "-c" {
			return true
		}
	}
	return false
}

/* ── render and hashing ────────────────────────────────── */

// RenderStep returns the exact argv a step turns into. This is what the
// decision hash binds.
func RenderStep(step StepSpec, mode ExecMode, profile string, narrowed bool, name string) []string {
	if mode == ModeHost {
		return append([]string{}, step.Argv...)
	}
	out := []string{"nono", "run", "--profile", profile}
	if narrowed {
		for _, p := range step.Grant.Read {
			out = append(out, "--read", p)
		}
		for _, p := range step.Grant.ReadFiles {
			out = append(out, "--read-file", p)
		}
		for _, p := range step.Grant.AllowFiles {
			out = append(out, "--allow-file", p)
		}
		for _, p := range step.Grant.Write {
			out = append(out, "--write", p)
		}
		for _, p := range step.Grant.WriteFiles {
			out = append(out, "--write-file", p)
		}
		for _, s := range step.Grant.Sockets {
			out = append(out, "--allow-unix-socket", s)
		}
		for _, d := range step.Grant.Network {
			out = append(out, "--allow-domain", d)
		}
	}
	if name != "" {
		out = append(out, "--name", name)
	}
	out = append(out, "--")
	out = append(out, step.Argv...)
	return out
}

// ExecutionName is the deterministic nono session name.
func ExecutionName(requestID string, stepIndex int) string {
	return "gatehouse-" + requestID + "-" + strconv.Itoa(stepIndex)
}

// InvocationHash binds the rendered argv, mode, profile, and narrowing.
func InvocationHash(requestID string, steps []StepSpec, mode ExecMode, profile string, narrowed bool) string {
	rendered := make([]any, 0, len(steps))
	for _, s := range steps {
		argv := RenderStep(s, mode, profile, narrowed, ExecutionName(requestID, s.Index))
		parts := make([]any, 0, len(argv))
		for _, a := range argv {
			parts = append(parts, a)
		}
		rendered = append(rendered, parts)
	}
	return Sha256(Canonical(map[string]any{
		"mode":     string(mode),
		"profile":  profile,
		"narrowed": narrowed,
		"steps":    rendered,
	}))
}

// RunbookHash hashes the canonical parsed document.
func RunbookHash(doc RunbookDoc) string {
	return Sha256(Canonical(doc))
}

/* ── small helpers ─────────────────────────────────────── */

func pathArg(p, what string) (string, error) {
	if strings.ContainsAny(p, "*?") {
		return "", invalidf("%s must not contain wildcards: %s", what, p)
	}
	if !(strings.HasPrefix(p, "/") || p == "~" || strings.HasPrefix(p, "~/")) {
		return "", invalidf("%s must be absolute or ~-prefixed: %s", what, p)
	}
	return p, nil
}

func expandPaths(v any, what, base string) ([]string, error) {
	list, err := stringList(v)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(list))
	for _, p := range list {
		pp, err := pathArg(p, what)
		if err != nil {
			return nil, err
		}
		out = append(out, Expand(pp, base))
	}
	return out, nil
}

func stringList(v any) ([]string, error) {
	if v == nil {
		return []string{}, nil
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return nil, invalidf("expected a list of strings")
	}
	out := make([]string, 0, rv.Len())
	for i := 0; i < rv.Len(); i++ {
		s, ok := rv.Index(i).Interface().(string)
		if !ok {
			return nil, invalidf("expected a list of strings")
		}
		out = append(out, s)
	}
	return out, nil
}

func asSlice(v any) ([]any, bool) {
	if v == nil {
		return nil, false
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := 0; i < rv.Len(); i++ {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

func parseEnv(v any) (map[string]string, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, invalidf("env must be an object of strings")
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		s, ok := val.(string)
		if !ok {
			return nil, invalidf("env values must be strings")
		}
		out[k] = s
	}
	return out, nil
}

func parseExpect(v any) Expect {
	exp := Expect{}
	m, ok := v.(map[string]any)
	if !ok {
		return exp
	}
	if n, ok := numberValue(m["exit"]); ok {
		i := int(math.Round(n))
		exp.Exit = &i
	}
	if s, ok := m["stdout_contains"].(string); ok {
		exp.StdoutContains = &s
	}
	return exp
}

func numberValue(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0 && !math.IsNaN(x)
	case float32:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	}
	return true
}

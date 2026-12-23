package core

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// InputType is the declared type of one runbook input.
type InputType string

const (
	InputString   InputType = "string"
	InputBool     InputType = "bool"
	InputInt      InputType = "int"
	InputPassword InputType = "password"
)

const (
	maxRunbookInputs  = 32
	maxInputLabel     = 200
	maxInputDesc      = 2000
	maxInputValueRune = 4096
	// MinPasswordChannelFD is the lowest declared file descriptor a secret can
	// be delivered on. 0, 1, and 2 are stdio and never secret channels.
	MinPasswordChannelFD = 3
	// MaxPasswordChannelFD bounds the descriptor number gatehouse will arrange.
	MaxPasswordChannelFD = 32
)

var (
	inputNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	secretIDRE  = regexp.MustCompile(`^sec-[0-9a-f]{24}$`)
)

// InputSpec is one declared typed input. Password inputs carry only a label and
// optional purpose; they never carry a default, constraints, a value, or a
// pending-entry identifier.
type InputSpec struct {
	Name        string    `json:"name"`
	Type        InputType `json:"type"`
	Label       string    `json:"label,omitempty"`
	Description string    `json:"description,omitempty"`
	Default     *string   `json:"default,omitempty"`
	Min         *int64    `json:"min,omitempty"`
	Max         *int64    `json:"max,omitempty"`
	MinLength   *int      `json:"minLength,omitempty"`
	MaxLength   *int      `json:"maxLength,omitempty"`
	Pattern     string    `json:"pattern,omitempty"`
	Choices     []string  `json:"choices,omitempty"`
}

// InputRef is a typed binding from an argv position to a declared input. It is
// not shell or text interpolation: the whole argv element is the binding.
type InputRef struct {
	Index int    `json:"index"`
	Input string `json:"input"`
}

// SecretBinding declares that a password input is delivered to a step over
// stdin or a file descriptor. It carries only the input name and channel, never
// a secret value or a pending-entry identifier.
type SecretBinding struct {
	Input string `json:"input"`
	Stdin bool   `json:"stdin,omitempty"`
	FD    int    `json:"fd,omitempty"`
}

// ChannelText renders the declared channel for review.
func (b SecretBinding) ChannelText() string {
	if b.Stdin {
		return "stdin"
	}
	return "fd:" + strconv.Itoa(b.FD)
}

// InputPlaceholder is the review-only token shown before a human supplies a
// non-password value. It is never executed as a value: approval requires every
// required input to be materialized.
func InputPlaceholder(name string) string { return "{{input:" + name + "}}" }

func validSecretID(id string) bool { return secretIDRE.MatchString(id) }

// ParseInputSpecs parses and validates the top-level `inputs` declaration.
func ParseInputSpecs(v any) ([]InputSpec, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, invalidf("`inputs` must be an object")
	}
	if len(m) > maxRunbookInputs {
		return nil, invalidf("at most %d inputs", maxRunbookInputs)
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	// deterministic error order independent of map iteration
	sortStrings(names)
	specs := make([]InputSpec, 0, len(m))
	for _, name := range names {
		if !inputNameRE.MatchString(name) {
			return nil, invalidf("input name %q must match %s", name, inputNameRE.String())
		}
		raw, ok := m[name].(map[string]any)
		if !ok {
			return nil, invalidf("input %q must be an object", name)
		}
		spec, err := parseInputSpec(name, raw)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

func parseInputSpec(name string, raw map[string]any) (InputSpec, error) {
	typ, _ := raw["type"].(string)
	inputType := InputType(typ)
	switch inputType {
	case InputString, InputBool, InputInt, InputPassword:
	default:
		return InputSpec{}, invalidf("input %q: type must be string, bool, int, or password", name)
	}
	allowed := map[string]bool{"type": true, "label": true, "description": true}
	if inputType != InputPassword {
		allowed["default"] = true
		allowed["min"] = true
		allowed["max"] = true
		allowed["min_length"] = true
		allowed["max_length"] = true
		allowed["pattern"] = true
		allowed["choices"] = true
	}
	for key := range raw {
		if !allowed[key] {
			return InputSpec{}, invalidf("input %q: unsupported field %q for type %s", name, key, inputType)
		}
	}
	spec := InputSpec{Name: name, Type: inputType}
	if v, exists := raw["label"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return InputSpec{}, invalidf("input %q: label must be a string", name)
		}
		if utf8.RuneCountInString(s) > maxInputLabel {
			return InputSpec{}, invalidf("input %q: label is too long", name)
		}
		spec.Label = s
	}
	if spec.Label == "" {
		spec.Label = name
	}
	if v, exists := raw["description"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return InputSpec{}, invalidf("input %q: description must be a string", name)
		}
		if utf8.RuneCountInString(s) > maxInputDesc {
			return InputSpec{}, invalidf("input %q: description is too long", name)
		}
		spec.Description = s
	}

	if inputType == InputPassword {
		return spec, nil
	}

	// Constraints are only accepted where they are meaningful.
	var (
		minV, maxV     *int64
		minLen, maxLen *int
		pattern        string
		choices        []string
	)
	if v, exists := raw["min"]; exists && v != nil {
		if inputType != InputInt {
			return InputSpec{}, invalidf("input %q: min is only valid for int", name)
		}
		n, ok := integerValue(v)
		if !ok {
			return InputSpec{}, invalidf("input %q: min must be an integer", name)
		}
		minV = &n
	}
	if v, exists := raw["max"]; exists && v != nil {
		if inputType != InputInt {
			return InputSpec{}, invalidf("input %q: max is only valid for int", name)
		}
		n, ok := integerValue(v)
		if !ok {
			return InputSpec{}, invalidf("input %q: max must be an integer", name)
		}
		maxV = &n
	}
	if minV != nil && maxV != nil && *minV > *maxV {
		return InputSpec{}, invalidf("input %q: min must be <= max", name)
	}
	if v, exists := raw["min_length"]; exists && v != nil {
		if inputType != InputString {
			return InputSpec{}, invalidf("input %q: min_length is only valid for string", name)
		}
		n, ok := integerValue(v)
		if !ok || n < 0 || n > maxInputValueRune {
			return InputSpec{}, invalidf("input %q: min_length must be a non-negative integer", name)
		}
		i := int(n)
		minLen = &i
	}
	if v, exists := raw["max_length"]; exists && v != nil {
		if inputType != InputString {
			return InputSpec{}, invalidf("input %q: max_length is only valid for string", name)
		}
		n, ok := integerValue(v)
		if !ok || n < 0 || n > maxInputValueRune {
			return InputSpec{}, invalidf("input %q: max_length must be a non-negative integer", name)
		}
		i := int(n)
		maxLen = &i
	}
	if minLen != nil && maxLen != nil && *minLen > *maxLen {
		return InputSpec{}, invalidf("input %q: min_length must be <= max_length", name)
	}
	if v, exists := raw["pattern"]; exists && v != nil {
		if inputType != InputString {
			return InputSpec{}, invalidf("input %q: pattern is only valid for string", name)
		}
		s, ok := v.(string)
		if !ok {
			return InputSpec{}, invalidf("input %q: pattern must be a string", name)
		}
		if _, err := regexp.Compile(s); err != nil {
			return InputSpec{}, invalidf("input %q: pattern is not a valid regular expression", name)
		}
		pattern = s
	}
	if v, exists := raw["choices"]; exists && v != nil {
		if inputType != InputString {
			return InputSpec{}, invalidf("input %q: choices is only valid for string", name)
		}
		list, ok := asSlice(v)
		if !ok {
			return InputSpec{}, invalidf("input %q: choices must be a list of strings", name)
		}
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				return InputSpec{}, invalidf("input %q: choices must be a list of strings", name)
			}
			choices = append(choices, s)
		}
		if len(choices) > 64 {
			return InputSpec{}, invalidf("input %q: too many choices", name)
		}
	}
	spec.Min, spec.Max = minV, maxV
	spec.MinLength, spec.MaxLength = minLen, maxLen
	spec.Pattern = pattern
	spec.Choices = choices

	if v, exists := raw["default"]; exists && v != nil {
		var def string
		switch inputType {
		case InputString:
			s, ok := v.(string)
			if !ok {
				return InputSpec{}, invalidf("input %q: default must be a string", name)
			}
			def = s
		case InputBool:
			switch x := v.(type) {
			case bool:
				def = strconv.FormatBool(x)
			case string:
				if x == "true" || x == "false" {
					def = x
				} else {
					return InputSpec{}, invalidf("input %q: default must be true or false", name)
				}
			default:
				return InputSpec{}, invalidf("input %q: default must be a boolean", name)
			}
		case InputInt:
			n, ok := integerValue(v)
			if !ok {
				return InputSpec{}, invalidf("input %q: default must be an integer", name)
			}
			def = strconv.FormatInt(n, 10)
		}
		canonical, err := validateInputValue(&spec, def)
		if err != nil {
			return InputSpec{}, err
		}
		spec.Default = &canonical
	}
	return spec, nil
}

func integerValue(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < math.MinInt64 || x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case float32:
		return integerValue(float64(x))
	case uint:
		if uint64(x) > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	}
	return 0, false
}

func sortStrings(list []string) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j] < list[j-1]; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

// validateInputValue checks one non-password value against its declared
// constraints and returns its canonical string form. Errors never include the
// supplied value.
func validateInputValue(spec *InputSpec, value string) (string, error) {
	if strings.ContainsRune(value, '\x00') {
		return "", invalidf("input %q: value must not contain NUL", spec.Name)
	}
	if utf8.RuneCountInString(value) > maxInputValueRune {
		return "", invalidf("input %q: value is too long", spec.Name)
	}
	switch spec.Type {
	case InputString:
		n := utf8.RuneCountInString(value)
		if spec.MinLength != nil && n < *spec.MinLength {
			return "", invalidf("input %q: must be at least %d characters", spec.Name, *spec.MinLength)
		}
		if spec.MaxLength != nil && n > *spec.MaxLength {
			return "", invalidf("input %q: must be at most %d characters", spec.Name, *spec.MaxLength)
		}
		if len(spec.Choices) > 0 {
			ok := false
			for _, c := range spec.Choices {
				if value == c {
					ok = true
					break
				}
			}
			if !ok {
				return "", invalidf("input %q: must be one of the declared choices", spec.Name)
			}
		}
		if spec.Pattern != "" {
			re, err := regexp.Compile(spec.Pattern)
			if err != nil || !re.MatchString(value) {
				return "", invalidf("input %q: must match the declared pattern", spec.Name)
			}
		}
		return value, nil
	case InputBool:
		if value != "true" && value != "false" {
			return "", invalidf("input %q: must be true or false", spec.Name)
		}
		return value, nil
	case InputInt:
		if value == "" || strings.TrimSpace(value) != value {
			return "", invalidf("input %q: must be an integer", spec.Name)
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return "", invalidf("input %q: must be an integer", spec.Name)
		}
		if spec.Min != nil && n < *spec.Min {
			return "", invalidf("input %q: must be at least %d", spec.Name, *spec.Min)
		}
		if spec.Max != nil && n > *spec.Max {
			return "", invalidf("input %q: must be at most %d", spec.Name, *spec.Max)
		}
		return strconv.FormatInt(n, 10), nil
	}
	return "", invalidf("input %q: cannot carry a value", spec.Name)
}

// ValidateInputValues checks supplied human values against declarations and
// fills in defaults. It returns canonical values for every non-password input
// that has a supplied value or default, plus the names of required non-password
// inputs still missing. Errors never echo a supplied value.
func ValidateInputValues(specs []InputSpec, supplied map[string]string) (map[string]string, []string, error) {
	byName := make(map[string]*InputSpec, len(specs))
	for i := range specs {
		byName[specs[i].Name] = &specs[i]
	}
	for name := range supplied {
		spec, ok := byName[name]
		if !ok {
			return nil, nil, invalidf("input %q is not declared", name)
		}
		if spec.Type == InputPassword {
			return nil, nil, invalidf("password input %q cannot carry a value", name)
		}
	}
	values := make(map[string]string, len(specs))
	missing := make([]string, 0)
	for i := range specs {
		spec := &specs[i]
		if spec.Type == InputPassword {
			continue
		}
		raw, provided := supplied[spec.Name]
		if !provided {
			if spec.Default != nil {
				values[spec.Name] = *spec.Default
				continue
			}
			missing = append(missing, spec.Name)
			continue
		}
		canonical, err := validateInputValue(spec, raw)
		if err != nil {
			return nil, nil, err
		}
		values[spec.Name] = canonical
	}
	return values, missing, nil
}

// ValidateSecretBindings checks that every password input is matched to one
// distinct, well-formed pending entry id and no non-password input has a
// binding. It does not touch the vault.
func ValidateSecretBindings(specs []InputSpec, bindings map[string]string) error {
	return validateSecretBindings(specs, bindings, true)
}

func ValidatePartialSecretBindings(specs []InputSpec, bindings map[string]string) error {
	return validateSecretBindings(specs, bindings, false)
}

func validateSecretBindings(specs []InputSpec, bindings map[string]string, requireAll bool) error {
	byName := make(map[string]*InputSpec, len(specs))
	for i := range specs {
		byName[specs[i].Name] = &specs[i]
	}
	seenIDs := make(map[string]string)
	for name, id := range bindings {
		spec, ok := byName[name]
		if !ok {
			return invalidf("secret binding for undeclared input %q", name)
		}
		if spec.Type != InputPassword {
			return invalidf("input %q is not a password input", name)
		}
		if !validSecretID(id) {
			return invalidf("password input %q must bind a pending secret", name)
		}
		if other, dup := seenIDs[id]; dup {
			return invalidf("password inputs %q and %q cannot share the same secret", other, name)
		}
		seenIDs[id] = name
	}
	if !requireAll {
		return nil
	}
	names := make([]string, 0, len(specs))
	for _, spec := range specs {
		if spec.Type == InputPassword {
			names = append(names, spec.Name)
		}
	}
	sortStrings(names)
	for _, name := range names {
		if bindings[name] == "" {
			return invalidf("password input %q needs a pending secret", name)
		}
	}
	return nil
}

// MaterializeSteps copies steps and replaces typed input references with the
// canonical value for that input. Missing non-password values stay as review
// placeholders; secret inputs never appear here.
func MaterializeSteps(steps []StepSpec, values map[string]string) []StepSpec {
	out := make([]StepSpec, len(steps))
	for i := range steps {
		step := steps[i]
		if len(step.ArgRefs) > 0 {
			argv := append([]string(nil), step.Argv...)
			for _, ref := range step.ArgRefs {
				if ref.Index < 0 || ref.Index >= len(argv) {
					continue
				}
				if v, ok := values[ref.Input]; ok {
					argv[ref.Index] = v
				} else {
					argv[ref.Index] = InputPlaceholder(ref.Input)
				}
			}
			step.Argv = argv
		}
		if len(step.EnvRefs) > 0 {
			env := make(map[string]string, len(step.Env))
			for k, v := range step.Env {
				env[k] = v
			}
			for key, name := range step.EnvRefs {
				if v, ok := values[name]; ok {
					env[key] = v
				} else {
					env[key] = InputPlaceholder(name)
				}
			}
			step.Env = env
		}
		if len(step.ArgRefs) > 0 || len(step.EnvRefs) > 0 {
			// Keep the original steps immutable.
			step.ArgRefs = append([]InputRef(nil), step.ArgRefs...)
			if step.EnvRefs != nil {
				refs := make(map[string]string, len(step.EnvRefs))
				for k, v := range step.EnvRefs {
					refs[k] = v
				}
				step.EnvRefs = refs
			}
		}
		out[i] = step
	}
	return out
}

// unresolvedInputs reports any non-password input still referenced without a
// value in materialized steps. This is a defense-in-depth check before approval.
func unresolvedInputs(specs []InputSpec, values map[string]string) []string {
	missing := make([]string, 0)
	for _, spec := range specs {
		if spec.Type == InputPassword {
			continue
		}
		if _, ok := values[spec.Name]; !ok {
			missing = append(missing, spec.Name)
		}
	}
	return missing
}

// parseArgTemplate parses one argv item or env value: either a literal string
// or a typed {"input": name} binding. Password inputs cannot be referenced here.
func parseArgTemplate(v any, what string, specs map[string]InputSpec) (literal string, inputName string, err error) {
	switch x := v.(type) {
	case string:
		return x, "", nil
	case map[string]any:
		if len(x) != 1 {
			return "", "", invalidf("%s: input reference must have exactly one key `input`", what)
		}
		raw, ok := x["input"]
		if !ok {
			return "", "", invalidf("%s: input reference must have exactly one key `input`", what)
		}
		name, ok := raw.(string)
		if !ok || name == "" {
			return "", "", invalidf("%s: input reference requires a name", what)
		}
		spec, declared := specs[name]
		if !declared {
			return "", "", invalidf("%s: input %q is not declared", what, name)
		}
		if spec.Type == InputPassword {
			return "", "", invalidf("%s: password input %q cannot be bound into argv or environment", what, name)
		}
		return InputPlaceholder(name), name, nil
	default:
		return "", "", invalidf("%s: expected a string or input reference", what)
	}
}

// parseSecretBindings parses a step's `secrets` list.
func parseSecretBindings(v any, specs map[string]InputSpec) ([]SecretBinding, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := asSlice(v)
	if !ok {
		return nil, invalidf("step.secrets must be a list")
	}
	if len(list) > 32 {
		return nil, invalidf("at most 32 secret bindings per step")
	}
	out := make([]SecretBinding, 0, len(list))
	seen := make(map[string]bool)
	seenStdin := false
	seenFD := make(map[int]bool)
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, invalidf("step.secrets[%d] must be an object", i)
		}
		for key := range m {
			if key != "input" && key != "channel" && key != "fd" {
				return nil, invalidf("step.secrets[%d]: unsupported field %q", i, key)
			}
		}
		name, ok := m["input"].(string)
		if !ok || name == "" {
			return nil, invalidf("step.secrets[%d]: input is required", i)
		}
		spec, declared := specs[name]
		if !declared {
			return nil, invalidf("step.secrets[%d]: input %q is not declared", i, name)
		}
		if spec.Type != InputPassword {
			return nil, invalidf("step.secrets[%d]: input %q is not a password input", i, name)
		}
		if seen[name] {
			return nil, invalidf("step.secrets[%d]: password input %q bound twice in one step", i, name)
		}
		seen[name] = true

		binding := SecretBinding{Input: name}
		channelRaw, hasChannel := m["channel"]
		fdRaw, hasFD := m["fd"]
		if hasChannel {
			channel, ok := channelRaw.(string)
			if !ok {
				return nil, invalidf("step.secrets[%d]: channel must be `stdin` or `fd`", i)
			}
			switch channel {
			case "stdin":
				if hasFD {
					return nil, invalidf("step.secrets[%d]: stdin does not take an fd", i)
				}
				binding.Stdin = true
			case "fd":
				if !hasFD {
					return nil, invalidf("step.secrets[%d]: channel fd requires an fd number", i)
				}
			default:
				return nil, invalidf("step.secrets[%d]: channel must be `stdin` or `fd`", i)
			}
		} else if !hasFD {
			// Default to stdin when no channel is given.
			binding.Stdin = true
		}
		if hasFD {
			n, ok := integerValue(fdRaw)
			if !ok || n < MinPasswordChannelFD || n > MaxPasswordChannelFD {
				return nil, invalidf("step.secrets[%d]: fd must be %d..%d", i, MinPasswordChannelFD, MaxPasswordChannelFD)
			}
			if hasChannel && binding.Stdin {
				return nil, invalidf("step.secrets[%d]: stdin does not take an fd", i)
			}
			binding.Stdin = false
			binding.FD = int(n)
		}
		if !binding.Stdin && binding.FD == 0 {
			return nil, invalidf("step.secrets[%d]: a delivery channel is required", i)
		}
		if binding.Stdin {
			if seenStdin {
				return nil, invalidf("step.secrets[%d]: only one secret can use stdin in a step", i)
			}
			seenStdin = true
		} else {
			if seenFD[binding.FD] {
				return nil, invalidf("step.secrets[%d]: only one secret can use fd %d in a step", i, binding.FD)
			}
			seenFD[binding.FD] = true
		}
		out = append(out, binding)
	}
	return out, nil
}

// InputsForDisplay returns the human labels and descriptions for declared
// inputs. Values are held separately.
func InputsForDisplay(specs []InputSpec) []InputSpec {
	out := make([]InputSpec, len(specs))
	for i, s := range specs {
		out[i] = s
		if s.Default != nil {
			def := *s.Default
			out[i].Default = &def
		}
		if s.Min != nil {
			v := *s.Min
			out[i].Min = &v
		}
		if s.Max != nil {
			v := *s.Max
			out[i].Max = &v
		}
		if s.MinLength != nil {
			v := *s.MinLength
			out[i].MinLength = &v
		}
		if s.MaxLength != nil {
			v := *s.MaxLength
			out[i].MaxLength = &v
		}
		out[i].Choices = append([]string(nil), s.Choices...)
	}
	return out
}

// DescribeInputConstraint renders a short non-secret constraint hint for UI.
func DescribeInputConstraint(spec InputSpec) string {
	switch spec.Type {
	case InputInt:
		if spec.Min != nil && spec.Max != nil {
			return fmt.Sprintf("integer %d..%d", *spec.Min, *spec.Max)
		}
		if spec.Min != nil {
			return fmt.Sprintf("integer >= %d", *spec.Min)
		}
		if spec.Max != nil {
			return fmt.Sprintf("integer <= %d", *spec.Max)
		}
		return "integer"
	case InputBool:
		return "true or false"
	case InputString:
		if spec.MinLength != nil && spec.MaxLength != nil {
			return fmt.Sprintf("string, %d..%d characters", *spec.MinLength, *spec.MaxLength)
		}
		if spec.MinLength != nil {
			return fmt.Sprintf("string, at least %d characters", *spec.MinLength)
		}
		if spec.MaxLength != nil {
			return fmt.Sprintf("string, at most %d characters", *spec.MaxLength)
		}
		if len(spec.Choices) > 0 {
			return "one of the declared choices"
		}
		return "string"
	case InputPassword:
		return "one-use secret · delivered only over stdin or a descriptor"
	}
	return string(spec.Type)
}

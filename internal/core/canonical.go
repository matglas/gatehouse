package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Canonical renders deterministic JSON: object keys sorted, no whitespace.
// It matches the TypeScript canonical() implementation, including JSON number
// formatting and UTF-16 key ordering.
func Canonical(v any) string {
	var b strings.Builder
	writeCanonical(&b, v)
	return b.String()
}

func writeCanonical(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
		return
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return
	case string:
		writeJSONString(b, x)
		return
	case json.Number:
		if f, err := x.Float64(); err == nil {
			b.WriteString(formatNumber(f))
		} else {
			writeJSONString(b, x.String())
		}
		return
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			b.WriteString("null")
			return
		}
		rv = rv.Elem()
	}
	switch rv.Kind() {
	case reflect.Bool:
		if rv.Bool() {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case reflect.String:
		writeJSONString(b, rv.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		b.WriteString(formatNumber(float64(rv.Int())))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		b.WriteString(formatNumber(float64(rv.Uint())))
	case reflect.Float32, reflect.Float64:
		b.WriteString(formatNumber(rv.Float()))
	case reflect.Slice, reflect.Array:
		b.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonical(b, rv.Index(i).Interface())
		}
		b.WriteByte(']')
	case reflect.Map:
		type pair struct {
			key string
			val any
		}
		pairs := make([]pair, 0, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			k := iter.Key()
			if k.Kind() != reflect.String {
				// JSON objects only have string keys; coerce like YAML parsing does.
				pairs = append(pairs, pair{key: fmt.Sprint(k.Interface()), val: iter.Value().Interface()})
				continue
			}
			pairs = append(pairs, pair{key: k.String(), val: iter.Value().Interface()})
		}
		sort.SliceStable(pairs, func(i, j int) bool { return utf16Less(pairs[i].key, pairs[j].key) })
		b.WriteByte('{')
		for i, p := range pairs {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSONString(b, p.key)
			b.WriteByte(':')
			writeCanonical(b, p.val)
		}
		b.WriteByte('}')
	case reflect.Struct:
		// Fall back through encoding/json so structs with tags canonicalize too.
		raw, err := marshalJSON(v)
		if err != nil {
			b.WriteString("null")
			return
		}
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			b.WriteString("null")
			return
		}
		writeCanonical(b, decoded)
	default:
		raw, err := marshalJSON(v)
		if err != nil {
			b.WriteString("null")
			return
		}
		b.WriteString(string(bytes.TrimSpace(raw)))
	}
}

// formatNumber mirrors JavaScript's JSON.stringify number formatting.
func formatNumber(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "null"
	}
	if f == 0 {
		return "0"
	}
	abs := math.Abs(f)
	if abs >= 1e21 || abs < 1e-6 {
		s := strconv.FormatFloat(f, 'e', -1, 64)
		mant, exp, ok := strings.Cut(s, "e")
		if !ok {
			return s
		}
		sign := "+"
		if strings.HasPrefix(exp, "-") {
			sign = "-"
			exp = exp[1:]
		} else if strings.HasPrefix(exp, "+") {
			exp = exp[1:]
		}
		exp = strings.TrimLeft(exp, "0")
		if exp == "" {
			exp = "0"
		}
		return mant + "e" + sign + exp
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func writeJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// utf16Less compares strings as JavaScript's default sort does: by UTF-16 code
// units, not UTF-8 bytes.
func utf16Less(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	if len(ua) != len(ub) {
		return len(ua) < len(ub)
	}
	return a < b
}

// utf16Len is JavaScript's string length (UTF-16 code units).
func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

// Sha256 hashes a string and returns lowercase hex.
func Sha256(s string) string {
	return Sha256Bytes([]byte(s))
}

// Sha256Bytes hashes bytes and returns lowercase hex.
func Sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ShortSha returns the first 16 hex characters of sha256(s).
func ShortSha(s string) string {
	h := Sha256(s)
	if len(h) < 16 {
		return h
	}
	return h[:16]
}

// Nonce returns 16 random bytes as 32 lowercase hex characters.
func Nonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// crypto/rand should not fail; a deterministic fallback would be unsafe.
		panic("core: cannot read random bytes: " + err.Error())
	}
	return hex.EncodeToString(buf[:])
}

/* ── JSON helpers ──────────────────────────────────────── */

// marshalJSON encodes without HTML escaping and without a trailing newline.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// marshalJSONIndent encodes two-space-indented JSON plus a trailing newline,
// matching JSON.stringify(value, null, 2) + "\n".
func marshalJSONIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

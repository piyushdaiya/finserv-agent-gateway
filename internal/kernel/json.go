// Package kernel implements the offline, use-case-neutral governance core.
// It exposes no network, database or downstream adapter execution surface.
package kernel

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxJSON = 1 << 20
const maxDepth = 48

type Object = map[string]any

type Code string

func (c Code) Error() string { return string(c) }

const invalid Code = "INVALID_REQUEST"

// Decode rejects malformed UTF-8, non-scalar Unicode escapes, duplicate object
// keys, overly deep JSON, fractional/exponent numbers and trailing values.
// All numbers in this security-authoritative profile are signed int64.
func Decode(r io.Reader) (any, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxJSON+1))
	if err != nil {
		return nil, invalid
	}
	if len(b) > MaxJSON {
		return nil, Code("REQUEST_BODY_TOO_LARGE")
	}
	if !utf8.Valid(b) || !validUnicodeEscapes(b) {
		return nil, invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := tokenValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid
	}
	return v, nil
}

func validUnicodeEscapes(b []byte) bool {
	in := false
	for i := 0; i < len(b); i++ {
		if b[i] == '"' {
			in = !in
			continue
		}
		if !in || b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}
		if i+4 >= len(b) {
			return false
		}
		n, e := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
		if e != nil {
			return false
		}
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n >= 0xd800 && n <= 0xdbff {
			if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
				return false
			}
			m, e := strconv.ParseUint(string(b[i+3:i+7]), 16, 16)
			if e != nil || m < 0xdc00 || m > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !in
}

func tokenValue(d *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, invalid
	}
	t, e := d.Token()
	if e != nil {
		return nil, invalid
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			m := Object{}
			for d.More() {
				kt, e := d.Token()
				k, ok := kt.(string)
				if e != nil || !ok {
					return nil, invalid
				}
				if _, exists := m[k]; exists {
					return nil, Code("DUPLICATE_JSON_KEY")
				}
				v, e := tokenValue(d, depth+1)
				if e != nil {
					return nil, e
				}
				m[k] = v
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, invalid
			}
			return m, nil
		case '[':
			a := []any{}
			for d.More() {
				v, e := tokenValue(d, depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, invalid
			}
			return a, nil
		}
	case json.Number:
		n, e := strconv.ParseInt(string(x), 10, 64)
		if e != nil {
			return nil, invalid
		}
		return n, nil
	case nil, bool, string:
		return x, nil
	}
	return nil, invalid
}

func canonicalString(b *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		return invalid
	}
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
			if r < 32 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return nil
}

func canonicalValue(b *strings.Builder, v any, depth int) error {
	if depth > maxDepth || b.Len() > MaxJSON {
		return invalid
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case string:
		return canonicalString(b, x)
	case []any:
		b.WriteByte('[')
		for i, val := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if e := canonicalValue(b, val, depth+1); e != nil {
				return e
			}
		}
		b.WriteByte(']')
	case Object:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if e := canonicalString(b, k); e != nil {
				return e
			}
			b.WriteByte(':')
			if e := canonicalValue(b, x[k], depth+1); e != nil {
				return e
			}
		}
		b.WriteByte('}')
	default:
		return invalid
	}
	return nil
}

func Canonical(v any) ([]byte, error) {
	var b strings.Builder
	if e := canonicalValue(&b, v, 0); e != nil {
		return nil, e
	}
	if b.Len() > MaxJSON {
		return nil, Code("REQUEST_BODY_TOO_LARGE")
	}
	return []byte(b.String()), nil
}

func Digest(v any) (string, error) {
	b, e := Canonical(v)
	if e != nil {
		return "", e
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// Commitment is domain-separated; callers supply an independently protected key.
// It must not be exported or retained alongside evidence.
func Commitment(key []byte, domain string, v any) (string, error) {
	if len(key) < 32 || domain == "" {
		return "", invalid
	}
	b, e := Canonical(Object{"domain": domain, "value": v})
	if e != nil {
		return "", e
	}
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(b)
	return hex.EncodeToString(m.Sum(nil)), nil
}

package kernel

import (
	"io"
	"io/fs"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Contracts reads only trusted, repository-owned contract bytes. The subset
// validator implements every validation keyword used by the pinned schemas;
// unknown keywords are rejected at load, rather than silently ignored.
type Contracts struct{ schemas map[string]Object }

func LoadContracts(fsys fs.FS) (*Contracts, error) {
	files, e := fs.Glob(fsys, "schemas/*.schema.json")
	if e != nil || len(files) != 22 {
		return nil, invalid
	}
	c := &Contracts{schemas: map[string]Object{}}
	for _, path := range files {
		f, e := fsys.Open(path)
		if e != nil {
			return nil, invalid
		}
		v, e := Decode(f)
		ce := f.Close()
		s, ok := v.(Object)
		if e != nil || ce != nil || !ok || !schemaVocabulary(s) {
			return nil, invalid
		}
		id := str(s, "$id")
		if id == "" || str(s, "$schema") != "https://json-schema.org/draft/2020-12/schema" || c.schemas[id] != nil {
			return nil, invalid
		}
		c.schemas[id] = s
	}
	return c, nil
}

func str(m Object, k string) string    { v, _ := m[k].(string); return v }
func obj(m Object, k string) Object    { v, _ := m[k].(Object); return v }
func arr(m Object, k string) []any     { v, _ := m[k].([]any); return v }
func integer(m Object, k string) int64 { v, _ := m[k].(int64); return v }
func flag(m Object, k string) bool     { v, _ := m[k].(bool); return v }
func has(a []any, v any) bool {
	for _, x := range a {
		if reflect.DeepEqual(x, v) {
			return true
		}
	}
	return false
}
func subset(a, b []any) bool {
	for _, v := range a {
		if !has(b, v) {
			return false
		}
	}
	return true
}

func schemaVocabulary(s Object) bool {
	for k, v := range s {
		switch k {
		case "$id", "$schema", "const", "enum", "type", "required", "maxProperties", "minItems", "maxItems", "minLength", "maxLength", "minimum", "maximum", "uniqueItems":
		case "pattern":
			p, ok := v.(string)
			if !ok {
				return false
			}
			if _, e := regexp.Compile(strings.ReplaceAll(p, "(?:", "(")); e != nil {
				return false
			}
		case "format":
			if v != "date-time" {
				return false
			}
		case "properties":
			m, ok := v.(Object)
			if !ok {
				return false
			}
			for _, child := range m {
				cs, ok := child.(Object)
				if !ok || !schemaVocabulary(cs) {
					return false
				}
			}
		case "oneOf":
			a, ok := v.([]any)
			if !ok {
				return false
			}
			for _, child := range a {
				cs, ok := child.(Object)
				if !ok || !schemaVocabulary(cs) {
					return false
				}
			}
		case "items", "propertyNames", "additionalProperties":
			if child, ok := v.(Object); ok && schemaVocabulary(child) {
				continue
			}
			if k == "additionalProperties" {
				if _, ok := v.(bool); ok {
					continue
				}
			}
			return false
		default:
			return false
		}
	}
	return true
}

func (c *Contracts) Decode(id string, r io.Reader) (Object, error) {
	v, e := Decode(r)
	if e != nil {
		return nil, e
	}
	m, ok := v.(Object)
	if !ok {
		return nil, invalid
	}
	if e = c.Validate(id, m); e != nil {
		return nil, e
	}
	return m, nil
}

func (c *Contracts) Validate(id string, v any) error {
	s, ok := c.schemas[id]
	if !ok {
		return invalid
	}
	return validate(s, v)
}

func isType(v any, t string) bool {
	switch t {
	case "object":
		_, ok := v.(Object)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "integer":
		_, ok := v.(int64)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	}
	return false
}

func limit(s Object, key string, n int64, minimum bool) bool {
	v, ok := s[key].(int64)
	return !ok || (minimum && n >= v) || (!minimum && n <= v)
}

func validate(s Object, v any) error {
	if c, ok := s["const"]; ok && !reflect.DeepEqual(c, v) {
		return invalid
	}
	if e, ok := s["enum"]; ok && !has(e.([]any), v) {
		return invalid
	}
	if t, ok := s["type"]; ok {
		match := false
		switch x := t.(type) {
		case string:
			match = isType(v, x)
		case []any:
			for _, n := range x {
				if name, ok := n.(string); ok && isType(v, name) {
					match = true
				}
			}
		}
		if !match {
			return invalid
		}
	}
	if variants, ok := s["oneOf"].([]any); ok {
		count := 0
		for _, variant := range variants {
			if validate(variant.(Object), v) == nil {
				count++
			}
		}
		if count != 1 {
			return invalid
		}
	}
	switch x := v.(type) {
	case Object:
		if !limit(s, "maxProperties", int64(len(x)), false) {
			return invalid
		}
		for _, key := range arr(s, "required") {
			if _, ok := x[key.(string)]; !ok {
				return invalid
			}
		}
		p := obj(s, "properties")
		for key, val := range x {
			if names := obj(s, "propertyNames"); names != nil {
				if e := validate(names, key); e != nil {
					return e
				}
			}
			if child, ok := p[key].(Object); ok {
				if e := validate(child, val); e != nil {
					return e
				}
				continue
			}
			switch additional := s["additionalProperties"].(type) {
			case bool:
				if !additional {
					return Code("UNKNOWN_JSON_FIELD")
				}
			case Object:
				if e := validate(additional, val); e != nil {
					return e
				}
			}
		}
	case []any:
		if !limit(s, "minItems", int64(len(x)), true) || !limit(s, "maxItems", int64(len(x)), false) {
			return invalid
		}
		seen := map[string]bool{}
		for _, item := range x {
			if child := obj(s, "items"); child != nil {
				if e := validate(child, item); e != nil {
					return e
				}
			}
			if flag(s, "uniqueItems") {
				b, e := Canonical(item)
				if e != nil || seen[string(b)] {
					return invalid
				}
				seen[string(b)] = true
			}
		}
	case string:
		n := int64(utf8.RuneCountInString(x))
		if !limit(s, "minLength", n, true) || !limit(s, "maxLength", n, false) {
			return invalid
		}
		if pattern, ok := s["pattern"].(string); ok {
			matched, e := regexp.MatchString(strings.ReplaceAll(pattern, "(?:", "("), x)
			if e != nil || !matched {
				return invalid
			}
		}
		if s["format"] == "date-time" {
			if !strings.Contains(x, "T") {
				return invalid
			}
			if _, e := time.Parse(time.RFC3339Nano, x); e != nil {
				return invalid
			}
		}
	case int64:
		if !limit(s, "minimum", x, true) || !limit(s, "maximum", x, false) {
			return invalid
		}
	}
	return nil
}

// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"unicode/utf8"
)

// decode rejects JSON repair, ambiguous keys, nulls and nonliteral integers
// before any semantic interpretation. Bounds apply to the submitted bytes.
func decode(in []byte, capBytes int) (any, error) {
	if len(in) == 0 || len(in) > capBytes || !utf8.Valid(in) || !scalarEscapes(in) {
		return nil, ErrInput
	}
	d := json.NewDecoder(bytes.NewReader(in))
	d.UseNumber()
	v, err := value(d, 0)
	if err != nil {
		return nil, ErrInput
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, ErrInput
	}
	return v, nil
}
func scalarEscapes(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '"' {
			continue
		}
		i++
		for ; i < len(b) && b[i] != '"'; i++ {
			if b[i] != '\\' {
				continue
			}
			i++
			if i >= len(b) {
				return false
			}
			if b[i] != 'u' {
				continue
			}
			n, ok := hex4(b, i+1)
			if !ok {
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
				n, ok = hex4(b, i+3)
				if !ok || n < 0xdc00 || n > 0xdfff {
					return false
				}
				i += 6
			}
		}
	}
	return true
}
func hex4(b []byte, at int) (int, bool) {
	if at+4 > len(b) {
		return 0, false
	}
	n := 0
	for _, c := range b[at : at+4] {
		n *= 16
		switch {
		case c >= '0' && c <= '9':
			n += int(c - '0')
		case c >= 'a' && c <= 'f':
			n += int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			n += int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return n, true
}
func value(d *json.Decoder, depth int) (any, error) {
	t, err := d.Token()
	if err != nil || t == nil {
		return nil, ErrInput
	}
	switch t := t.(type) {
	case json.Delim:
		if depth >= 8 {
			return nil, ErrInput
		}
		switch t {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, e := d.Token()
				s, ok := k.(string)
				if e != nil || !ok {
					return nil, ErrInput
				}
				if _, exists := m[s]; exists {
					return nil, ErrInput
				}
				v, e := value(d, depth+1)
				if e != nil {
					return nil, e
				}
				m[s] = v
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, ErrInput
			}
			return m, nil
		case '[':
			a := []any{}
			for d.More() {
				v, e := value(d, depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, ErrInput
			}
			return a, nil
		}
		return nil, ErrInput
	case json.Number:
		s := string(t)
		if len(s) == 0 || len(s) > 1 && s[0] == '0' {
			return nil, ErrInput
		}
		for _, c := range s {
			if c < '0' || c > '9' {
				return nil, ErrInput
			}
		}
		return t, nil
	case string, bool:
		return t, nil
	}
	return nil, ErrInput
}
func object(v any, keys ...string) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(keys) {
		return nil, false
	}
	for _, k := range keys {
		if _, ok = m[k]; !ok {
			return nil, false
		}
	}
	return m, true
}
func array(v any, min, max int) ([]any, bool) {
	a, ok := v.([]any)
	return a, ok && len(a) >= min && len(a) <= max
}
func text(v any) string { s, _ := v.(string); return s }
func integer(v any, min, max uint64) (uint64, bool) {
	s, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	n, e := strconv.ParseUint(string(s), 10, 64)
	return n, e == nil && n >= min && n <= max
}
func identifier(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '-') {
			continue
		}
		return false
	}
	return true
}
func sortObjects(a []any) {
	sort.Slice(a, func(i, j int) bool { return text(a[i].(map[string]any)["id"]) < text(a[j].(map[string]any)["id"]) })
}
func sortStrings(a []any) { sort.Slice(a, func(i, j int) bool { return text(a[i]) < text(a[j]) }) }

// Restricted JCS: all member names are fixed ASCII; numeric values are bounded
// integers. Keep valid Unicode bytes, including U+2028/U+2029 and HTML characters.
func canonical(v any) []byte { return appendValue(nil, v) }
func appendValue(b []byte, v any) []byte {
	switch v := v.(type) {
	case nil:
		return append(b, "null"...)
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b = append(b, '{')
		for i, k := range keys {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendString(b, k)
			b = append(b, ':')
			b = appendValue(b, v[k])
		}
		return append(b, '}')
	case []any:
		b = append(b, '[')
		for i, x := range v {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendValue(b, x)
		}
		return append(b, ']')
	case string:
		return appendString(b, v)
	case bool:
		if v {
			return append(b, "true"...)
		}
		return append(b, "false"...)
	case json.Number:
		return append(b, string(v)...)
	}
	panic("unvalidated canonical value")
}
func appendString(b []byte, s string) []byte {
	const h = "0123456789abcdef"
	b = append(b, '"')
	for _, c := range []byte(s) {
		switch c {
		case '"', '\\':
			b = append(b, '\\', c)
		case '\b':
			b = append(b, `\b`...)
		case '\t':
			b = append(b, `\t`...)
		case '\n':
			b = append(b, `\n`...)
		case '\f':
			b = append(b, `\f`...)
		case '\r':
			b = append(b, `\r`...)
		default:
			if c < 0x20 {
				b = append(b, '\\', 'u', '0', '0', h[c>>4], h[c&15])
			} else {
				b = append(b, c)
			}
		}
	}
	return append(b, '"')
}

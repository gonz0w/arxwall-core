// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vector struct {
	ID        string `json:"id"`
	Input     string `json:"input_json"`
	Canonical string `json:"canonical_hex"`
	Revision  string `json:"revision"`
}
type change struct{ Old, Next, Expected string }
type corpus struct {
	Valid, Invalid []vector
	ManualChanges  []change `json:"manual_changes"`
}

func goldens(t testing.TB) corpus {
	t.Helper()
	b, e := os.ReadFile("testdata/independent.json")
	if e != nil {
		t.Fatal(e)
	}
	var c corpus
	if e = json.Unmarshal(b, &c); e != nil {
		t.Fatal(e)
	}
	return c
}
func TestIndependentGoldens(t *testing.T) {
	for _, v := range goldens(t).Valid {
		t.Run(v.ID, func(t *testing.T) {
			in := []byte(v.Input)
			x, e := ParseCandidate(in)
			if e != nil {
				t.Fatal(e)
			}
			expected, e := hex.DecodeString(v.Canonical)
			if e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(x.Canonical(), expected) || x.Revision() != v.Revision {
				t.Fatal("independent canonical/hash mismatch")
			}
			in[0] = '!'
			out := x.Canonical()
			out[0] = '!'
			if !bytes.Equal(x.Canonical(), expected) || x.Revision() != v.Revision {
				t.Fatal("caller storage aliases immutable model")
			}
			again, e := ParseCandidate(expected)
			if e != nil || !bytes.Equal(again.Canonical(), expected) {
				t.Fatal("canonical round trip failed")
			}
		})
	}
	for _, v := range goldens(t).Invalid {
		t.Run(v.ID, func(t *testing.T) {
			if v.ID == "nonempty-translation-is-unsupported" {
				// Preserve the historical P-M01 literal. F-S01 now admits this
				// exact SNAT shape, while F-L01 must still refuse to omit it.
				c, e := ParseCandidate([]byte(v.Input))
				if e != nil {
					t.Fatal("reviewed source-NAT extension refused", e)
				}
				if p, e := CompileFilter(c, nil); e != ErrUnsupported || p != nil {
					t.Fatal("F-L01 silently ignored historical NAT intent", e)
				}
				return
			}
			if x, e := ParseCandidate([]byte(v.Input)); e == nil || x != nil {
				t.Fatal("independent invalid input accepted")
			}
		})
	}
}
func TestJSONAmbiguityAndByteBoundary(t *testing.T) {
	raw := goldens(t).Valid[0].Input
	cases := []string{raw + " {}", strings.Replace(raw, `"version":1`, `"version":1,"version":1`, 1), strings.Replace(raw, `"version":1`, `"Version":1`, 1), strings.Replace(raw, `"version":1`, `"version":1.0`, 1), strings.Replace(raw, `"version":1`, `"version":1e0`, 1), strings.Replace(raw, `"version":1`, `"version":-0`, 1), strings.Replace(raw, `"version":1`, `"version":null`, 1), strings.Replace(raw, `"version":1`, `"version":true`, 1), strings.Replace(raw, `"version":1`, `"version":18446744073709551616`, 1), strings.Replace(raw, `"version":1`, `"version":1,"unknown":[]`, 1), strings.Replace(raw, `"version":1`, `"version":1,"x":"\ud800"`, 1), strings.Replace(raw, `"version":1`, `"version":1,"x":"\udc00"`, 1), "[" + strings.Repeat("[", 8) + strings.Repeat("]", 8) + "]"}
	for i, s := range cases {
		if _, e := ParseCandidate([]byte(s)); e == nil {
			t.Fatalf("ambiguous input %d accepted", i)
		}
	}
	bad := append([]byte(raw), 0xff)
	if _, e := ParseCandidate(bad); e == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	exact := append([]byte(raw), bytes.Repeat([]byte(" "), 262144-len(raw))...)
	if _, e := ParseCandidate(exact); e != nil {
		t.Fatal("exact byte cap", e)
	}
	if _, e := ParseCandidate(append(exact, ' ')); e == nil {
		t.Fatal("cap+1 accepted")
	}
	if !scalarEscapes([]byte(`"\\ud800"`)) || !scalarEscapes([]byte(`"\ud83d\ude42"`)) {
		t.Fatal("valid escaped text rejected")
	}
}
func mutate(t testing.TB, raw string, fn func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if e := json.Unmarshal([]byte(raw), &m); e != nil {
		t.Fatal(e)
	}
	fn(m)
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func FuzzModel(f *testing.F) {
	for _, v := range goldens(f).Valid {
		f.Add([]byte(v.Input))
	}
	for _, v := range goldens(f).Invalid {
		f.Add([]byte(v.Input))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		x, e := ParseCandidate(b)
		if e != nil {
			if x != nil {
				t.Fatal("error with usable model")
			}
			return
		}
		out := x.Canonical()
		y, e := ParseCandidate(out)
		if e != nil || !bytes.Equal(out, y.Canonical()) || x.Revision() != y.Revision() {
			t.Fatal("round trip invariant")
		}
	})
}

func TestDecoderDepthAndScalarLexing(t *testing.T) {
	for _, n := range []int{8, 9} {
		_, e := decode([]byte(strings.Repeat("[", n)+"1"+strings.Repeat("]", n)), 128)
		if (e == nil) != (n == 8) {
			t.Fatal("container depth", n, e)
		}
	}
	for _, s := range []string{`{"x":{"a":1,"a":2}}`, `"\ud800x"`, `"\udc00"`, `"\ud800\u0041"`} {
		if _, e := decode([]byte(s), 128); e == nil {
			t.Fatal("ambiguous scalar/object accepted")
		}
	}
	for _, s := range []string{`"\\ud800"`, `"\ud83d\ude42"`} {
		if _, e := decode([]byte(s), 128); e != nil {
			t.Fatal("valid scalar sequence rejected", e)
		}
	}
}

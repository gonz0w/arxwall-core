// SPDX-License-Identifier: BSD-3-Clause
package policycompiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

type sourceVector struct {
	ID       string `json:"id"`
	Policy   string `json:"policy_json"`
	Facts    string `json:"facts_json"`
	Expected struct {
		Policy string `json:"candidate_canonical_utf8"`
		PF     string `json:"pf_utf8"`
		Review string `json:"canonical_utf8"`
	} `json:"expected"`
}
type frameVector struct {
	ID            string `json:"id"`
	RequestHeader string `json:"request_header_hex"`
	ReplyHeader   string `json:"reply_header_hex"`
	RequestHash   string `json:"request_sha256"`
	ReplyHash     string `json:"reply_sha256"`
}

func sources(t testing.TB) (map[string]sourceVector, []sourceVector) {
	t.Helper()
	b, err := os.ReadFile("../policy/testdata/publication-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct{ Accepted, Refused []sourceVector }
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	accepted := make(map[string]sourceVector)
	for _, v := range vectors.Accepted {
		accepted[v.ID] = v
	}
	if len(accepted) != 33 || len(vectors.Refused) != 64 {
		t.Fatal("missing independent sources")
	}
	return accepted, vectors.Refused
}

func fixtureFrame(magic string, parts ...string) []byte {
	b := []byte(magic)
	for _, part := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(part)))
	}
	for _, part := range parts {
		b = append(b, part...)
	}
	return b
}
func request(v sourceVector) []byte { return fixtureFrame("ARXCQ01\n", v.Policy, v.Facts) }
func reply(v sourceVector) []byte {
	return fixtureFrame("ARXCB01\n", v.Expected.Policy, v.Facts, v.Expected.PF, v.Expected.Review)
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestIndependentFramesAndRealCompiler(t *testing.T) {
	accepted, refused := sources(t)
	b, err := os.ReadFile("testdata/frame-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var frames []frameVector
	if err := json.Unmarshal(b, &frames); err != nil {
		t.Fatal(err)
	}
	if len(frames) != 3 {
		t.Fatal("missing frozen frames")
	}
	for _, f := range frames {
		t.Run(f.ID, func(t *testing.T) {
			v := accepted[f.ID]
			input, expected := request(v), reply(v)
			if hex.EncodeToString(input[:16]) != f.RequestHeader || hash(input) != f.RequestHash ||
				hex.EncodeToString(expected[:24]) != f.ReplyHeader || hash(expected) != f.ReplyHash {
				t.Fatal("independent framing literal mismatch")
			}
			var out bytes.Buffer
			if err := Compile(bytes.NewReader(input), &out); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), expected) {
				t.Fatal("fixed compiler reply differs from independent PF/review")
			}
			baseline, err := ReadBaseline(bytes.NewReader(expected))
			if err != nil {
				t.Fatal(err)
			}
			if string(baseline.Policy()) != v.Expected.Policy || string(baseline.DeclaredFacts()) != v.Facts ||
				string(baseline.PF()) != v.Expected.PF || string(baseline.Review()) != v.Expected.Review {
				t.Fatal("baseline readback changed source/output")
			}
			for _, export := range []func() []byte{baseline.Policy, baseline.DeclaredFacts, baseline.PF, baseline.Review} {
				before := export()
				export()[0] ^= 1
				if !bytes.Equal(before, export()) {
					t.Fatal("baseline storage aliases exported bytes")
				}
			}
		})
	}
	for _, id := range []string{"policy-byte-exact", "facts-byte-exact"} {
		v := accepted[id]
		var out bytes.Buffer
		if err := Compile(bytes.NewReader(request(v)), &out); err != nil {
			t.Fatal(id, err)
		}
		if !bytes.Equal(out.Bytes(), reply(v)) {
			t.Fatal(id, "cap-exact source changed")
		}
	}
	// All existing independent parser/lowering refusals reach the actual compiler
	// through its production stream entry, with no partial output.
	for _, v := range refused {
		var out bytes.Buffer
		if err := Compile(bytes.NewReader(request(v)), &out); err == nil || out.Len() != 0 {
			t.Fatal(v.ID, "refused policy/facts produced output", err)
		}
	}
}

func TestFrameRefusalAndReadErrors(t *testing.T) {
	accepted, _ := sources(t)
	v := accepted["tcp-port-remap"]
	for _, response := range []bool{false, true} {
		valid, header, limits := request(v), 16, []int{256 * 1024, 64 * 1024}
		if response {
			valid, header, limits = reply(v), 24, []int{256 * 1024, 64 * 1024, 1 << 20, 2 << 20}
		}
		check := func(in io.Reader) {
			t.Helper()
			if response {
				if b, err := ReadBaseline(in); err == nil || b != nil {
					t.Fatal("invalid reply accepted")
				}
			} else {
				var out bytes.Buffer
				if err := Compile(in, &out); err == nil || out.Len() != 0 {
					t.Fatal("invalid request produced output")
				}
			}
		}
		check(bytes.NewReader(nil))
		for _, end := range []int{1, 7, header - 1, header, header + 1, len(valid) - 1} {
			check(bytes.NewReader(valid[:end]))
		}
		check(bytes.NewReader(append(bytes.Clone(valid), 0)))
		check(bytes.NewReader(append(bytes.Clone(valid), valid...)))
		wrong := bytes.Clone(valid)
		wrong[6] = '2'
		check(bytes.NewReader(wrong))
		for i, cap := range limits {
			for _, size := range []uint32{0, uint32(cap + 1), ^uint32(0)} {
				bad := bytes.Clone(valid[:header])
				binary.BigEndian.PutUint32(bad[8+i*4:], size)
				reader := &countReader{Reader: bytes.NewReader(bad)}
				check(reader)
				if reader.n != header {
					t.Fatal("invalid lengths read a body")
				}
			}
		}
		for _, end := range []int{0, 8, header, len(valid)} {
			check(io.MultiReader(bytes.NewReader(valid[:end]), errorReader{}))
		}
	}
	var absent *Baseline
	var empty Baseline
	for _, b := range []*Baseline{absent, &empty} {
		if b.Policy() != nil || b.DeclaredFacts() != nil || b.PF() != nil || b.Review() != nil {
			t.Fatal("zero baseline available")
		}
	}
}

type countReader struct {
	io.Reader
	n int
}

func (r *countReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.n += n
	return n, err
}

var injected = errors.New("injected stream failure")

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, injected }

type shortWriter struct {
	fail  bool
	calls int
}

func (w *shortWriter) Write(b []byte) (int, error) {
	w.calls++
	if w.fail {
		return len(b) / 2, injected
	}
	return len(b) - 1, nil
}

func TestExactCompilerReadbackAndWriteFailure(t *testing.T) {
	accepted, _ := sources(t)
	v := accepted["tcp-port-remap"]
	cases := []sourceVector{}
	for _, field := range []string{"compiler_profile", "policy_revision", "facts_revision", "pf_sha256"} {
		bad := v
		var report map[string]any
		if err := json.Unmarshal([]byte(v.Expected.Review), &report); err != nil {
			t.Fatal(err)
		}
		report[field] = "sha256:" + strings.Repeat("a", 64)
		changed, _ := json.Marshal(report)
		bad.Expected.Review = string(changed)
		cases = append(cases, bad)
	}
	bad := v
	bad.Expected.PF = strings.Replace(v.Expected.PF, "block quick all", "pass quick all", 1)
	cases = append(cases, bad)
	bad = v
	bad.Expected.Policy = v.Policy + " "
	cases = append(cases, bad)
	bad = v
	bad.Expected.Policy = strings.Replace(v.Expected.Policy, "Explicit backend access", "Changed review", 1)
	cases = append(cases, bad)
	bad = v
	bad.Facts = strings.Replace(v.Facts, "198.51.100.1/24", "198.51.100.2/24", 1)
	cases = append(cases, bad)
	for i, bad := range cases {
		if baseline, err := ReadBaseline(bytes.NewReader(reply(bad))); err == nil || baseline != nil {
			t.Fatal(i, "forged/cross-wired compiler bytes became a baseline")
		}
	}
	for _, fail := range []bool{false, true} {
		out := shortWriter{fail: fail}
		err := Compile(bytes.NewReader(request(v)), &out)
		want := io.ErrShortWrite
		if fail {
			want = injected
		}
		if !errors.Is(err, want) || out.calls != 1 {
			t.Fatal("write uncertainty was not returned exactly once", err)
		}
	}
	// Shared output bytes are immutable; independent concurrent readbacks do not
	// mutate state or cache a caller's earlier consistency result as authority.
	encoded := reply(v)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			b, err := ReadBaseline(bytes.NewReader(encoded))
			if err != nil || string(b.PF()) != v.Expected.PF {
				t.Error("concurrent readback", err)
			}
		})
	}
	wg.Wait()
}

func FuzzCompilerRequest(f *testing.F) {
	accepted, _ := sources(f)
	f.Add(request(accepted["tcp-port-remap"]))
	f.Add([]byte("ARXCQ01\n"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 16+policyLimit+factsLimit+1 {
			return
		}
		var out bytes.Buffer
		err := Compile(bytes.NewReader(input), &out)
		if err != nil && out.Len() != 0 {
			t.Fatal("refused request emitted bytes")
		}
		if err == nil {
			if b, err := ReadBaseline(bytes.NewReader(out.Bytes())); err != nil || b == nil {
				t.Fatal("compiler/readback disagreement", err)
			}
		}
	})
}

func FuzzBaselineReadback(f *testing.F) {
	accepted, _ := sources(f)
	f.Add(reply(accepted["tcp-port-remap"]))
	f.Add([]byte("ARXCB01\n"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 24+policyLimit+factsLimit+pfLimit+reviewLimit+1 {
			return
		}
		baseline, err := ReadBaseline(bytes.NewReader(input))
		if err != nil && baseline != nil {
			t.Fatal("partial baseline on refusal")
		}
		if err == nil && (baseline == nil || len(baseline.PF()) == 0) {
			t.Fatal("empty accepted baseline")
		}
	})
}

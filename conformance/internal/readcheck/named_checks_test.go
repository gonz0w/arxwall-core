// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"strings"
	"testing"
)

func TestNamedPublicVectorsAndOriginalIntervals(t *testing.T) {
	vectors, e := namedVectors()
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, v := range vectors {
		if seen[v.Name] {
			t.Fatal("duplicate name")
		}
		seen[v.Name] = true
		doc, e := decode(v.Response)
		if e != nil {
			t.Fatal(e)
		}
		if v.Status == 200 {
			if !namedReport(doc, generation(doc)) {
				t.Fatal("valid vector refused", v.Name)
			}
			if namedReport(doc, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.1") {
				t.Fatal("generation mixed")
			}
		} else if obj(doc["error"])["code"] == nil || len(doc) != 2 {
			t.Fatal("invalid error")
		}
	}
}
func TestNamedOracleRejectsContradictoryEvidence(t *testing.T) {
	vectors, _ := namedVectors()
	for i, mutate := range namedMutations() {
		v, _ := decode(vectors[0].Response)
		mutate(v)
		if namedReport(v, "") {
			t.Fatal("contradiction accepted", i)
		}
	}
	for _, field := range []string{"result", "state", "latest_status"} {
		v, _ := decode(vectors[0].Response)
		if field == "result" {
			obj(v["checks"].([]any)[0])[field] = "future"
		} else {
			obj(v["section"])[field] = "future"
		}
		if namedReport(v, "") || namedLabel(v) != "Unknown" {
			t.Fatal("unfamiliar evidence qualified")
		}
	}
}
func TestNamedHTMLOracleRequiresAssociatedTimesAndNoHealthInference(t *testing.T) {
	vectors, _ := namedVectors()
	v, _ := decode(vectors[0].Response)
	body := `<p>Observation <code>` + generation(v) + `</code></p><h2>ntpd reports clock synchronized</h2><p class="badge">Reported synchronized</p><p>Local daemon report; health and enablement remain unknown; Optional absence is not an appliance alarm</p><a href="/system/services?generation=` + generation(v) + `">Process</a><a href="/system/checks?generation=` + generation(v) + `">Checks</a><dl><dt>Freshness</dt><dd>ready</dd><dt>Latest collection result</dt><dd>ready</dd><dt>Latest attempt started</dt><dd>2026-10-15 00:00:00 UTC</dd><dt>Latest attempt completed</dt><dd>2026-10-15 00:00:00.5 UTC</dd><dt>Facts started</dt><dd>2026-10-15 00:00:00 UTC</dd><dt>Facts completed</dt><dd>2026-10-15 00:00:00.5 UTC</dd></dl>`
	if !namedHTML([]byte(body), v) {
		t.Fatal("valid oracle control refused")
	}
	for _, bad := range []string{strings.Replace(body, "<dt>Facts completed</dt><dd>", "<dt>Unrelated time</dt><dd>", 1), strings.Replace(body, "Reported synchronized", "Healthy", 1), body + "<script>bad</script>", strings.ReplaceAll(body, generation(v), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.1")} {
		if namedHTML([]byte(bad), v) {
			t.Fatal("corrupt HTML passed")
		}
	}
}
func TestNamedEntryRequiresDisposableUnprivilegedCandidates(t *testing.T) {
	if _, e := RunNamedChecks(context.Background(), Config{}); e == nil {
		t.Fatal("implicit candidates accepted")
	}
}
func FuzzNamedCheckEnvelopeAndHTML(f *testing.F) {
	vectors, _ := namedVectors()
	for _, v := range vectors {
		f.Add([]byte(v.Response))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, e := decode(data)
		if e != nil {
			return
		}
		if !namedReport(v, "") {
			return
		}
		if namedLabel(v) == "" || len(v["checks"].([]any)) != 1 {
			t.Fatal("accepted fact lost")
		}
		_ = namedHTML(data, v)
	})
}

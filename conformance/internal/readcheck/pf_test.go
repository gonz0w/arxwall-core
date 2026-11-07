// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func pfExample(t testing.TB, name string) object {
	t.Helper()
	f, e := fixtureDocuments("pf-v1-examples.json")
	if e != nil {
		t.Fatal(e)
	}
	v, e := decode(f[name])
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestIndependentPFPublicSemantics(t *testing.T) {
	fixtures, e := fixtureDocuments("pf-v1-examples.json")
	if e != nil || len(fixtures) != 4 {
		t.Fatal("PF examples")
	}
	for name, data := range fixtures {
		v, e := decode(data)
		if e != nil || !pfSection(v, generation(v)) {
			t.Fatal(name)
		}
	}
	mutations := map[string]func(object){
		"numeric count":    func(v object) { obj(obj(v["pf"])["facts"])["state_count"] = json.Number("1") },
		"overflow":         func(v object) { obj(obj(v["pf"])["facts"])["state_count"] = "18446744073709551616" },
		"count mismatch":   func(v object) { obj(v["pf"])["count"] = json.Number("0") },
		"missing facts":    func(v object) { delete(obj(v["pf"]), "facts") },
		"nullable enabled": func(v object) { obj(obj(v["pf"])["facts"])["enabled"] = nil },
		"ready error":      func(v object) { obj(v["pf"])["latest_status"] = "native-error" },
		"future attempt":   func(v object) { obj(v["pf"])["attempt_completed"] = "2026-10-08T00:00:01Z" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			v := pfExample(t, "ready-precision")
			mutate(v)
			if pfSection(v, generation(v)) {
				t.Fatal("contradictory PF accepted")
			}
		})
	}
	v := pfExample(t, "missing-native-error")
	obj(v["pf"])["facts"] = obj(pfExample(t, "ready-disabled-zero")["pf"])["facts"]
	if pfSection(v, generation(v)) {
		t.Fatal("missing fabricated zero")
	}
	v = pfExample(t, "stale-native-error")
	obj(v["pf"])["latest_status"] = "future-status"
	if !pfSection(v, generation(v)) {
		t.Fatal("additive status lost")
	}
}
func TestIndependentPFNativeTextOracle(t *testing.T) {
	for _, tc := range []struct {
		body    string
		valid   bool
		enabled bool
		count   string
	}{
		{"Status: Disabled\n current entries 0\n", true, false, "0"},
		{"Status: Enabled for 0 days\n current entries 18446744073709551615\n", true, true, "18446744073709551615"},
		{"Status: Unknown\n current entries 1\n", false, false, ""},
		{"Status: Enabled\nStatus: Disabled\n current entries 1\n", false, false, ""},
		{"Status: Enabled\n current entries 1\n current entries 1\n", false, false, ""},
		{"Status: Disabled\n", false, false, ""},
		{"Status: Disabled\n current entries 18446744073709551616\n", false, false, ""},
		{"Status: Disabled\n current entries 01\n", false, false, ""},
	} {
		f, ok := pfOracle([]byte(tc.body))
		if ok != tc.valid || ok && (f.enabled != tc.enabled || f.states != tc.count) {
			t.Fatal("PF text oracle")
		}
	}
}

const disabledPFHTML = `<p>Observation <code>01000000000000000000000000000000.1</code></p><section class="section" aria-label="PF observation"><span class="badge">ready</span><div><dt>Last observed PF state</dt><dd>Disabled</dd></div><div><dt>Recorded state count</dt><dd class="mono">0</dd></div><div><dt>Latest collection result</dt><dd>ready</dd></div><div><dt>Latest attempt started</dt><dd>2026-10-08 00:00:00 UTC</dd></div><div><dt>Latest attempt completed</dt><dd>2026-10-08 00:00:00 UTC</dd></div><div><dt>Facts started</dt><dd>2026-10-08 00:00:00 UTC</dd></div><div><dt>Facts completed</dt><dd>2026-10-08 00:00:00 UTC</dd></div></section>`

func TestIndependentPFHTMLRejectsFabricatedFacts(t *testing.T) {
	v := pfExample(t, "ready-disabled-zero")
	if !pfHTML([]byte(disabledPFHTML), v) {
		t.Fatal("disabled zero")
	}
	for _, body := range []string{strings.Replace(disabledPFHTML, "<dd>Disabled</dd>", "<dd>Enabled</dd>", 1), strings.Replace(disabledPFHTML, `<dd class="mono">0</dd>`, `<dd class="mono">1</dd>`, 1), strings.Replace(disabledPFHTML, ">ready</dd>", ">native-error</dd>", 1), strings.Replace(disabledPFHTML, "</section>", "<div><dt>Recorded state count</dt><dd>0</dd></div></section>", 1), disabledPFHTML + disabledPFHTML} {
		if pfHTML([]byte(body), v) {
			t.Fatal("fabricated PF HTML accepted")
		}
	}
}
func TestPFControllerRefusesPortableOrUnprivileged(t *testing.T) {
	if _, e := RunPF(context.Background(), PFConfig{Disposable: true}); e == nil {
		t.Fatal("fixture without qualified candidates accepted")
	}
	if PFRequest("/tmp/fixture/socket", "ready") == nil {
		t.Fatal("portable or unauthorized probe accepted")
	}
}
func FuzzPFContractAndNativeText(f *testing.F) {
	fixtures, e := fixtureDocuments("pf-v1-examples.json")
	if e != nil {
		f.Fatal(e)
	}
	for _, b := range fixtures {
		f.Add(b, []byte("Status: Disabled\n current entries 0\n"))
	}
	f.Add(fixtures["ready-disabled-zero"], []byte(`{"version":1,"status":"invalid-request"}`))
	f.Add(fixtures["ready-disabled-zero"], []byte(`{"version":1,"status":"unauthorized"}`))
	f.Fuzz(func(t *testing.T, b, raw []byte) {
		if v, e := decode(b); e == nil {
			_ = pfSection(v, generation(v))
			_ = pfHTML(raw, v)
		}
		_, _ = pfOracle(raw)
		_, _ = pfDescriptorTable(raw, 41)
		_ = pfIdleResult(3*time.Second, raw, 0, 0, nil)
		_ = pfPeerRefusal(raw, time.Second)
		_ = pfNoFactDenial(raw, time.Second, "invalid-request")
		_ = pfConcurrentReply(raw, "ready")
		_ = pfConcurrentReply(raw, "invalid-request")
		_ = pfKernelIdentity(raw)
		_ = pfKernelSandbox(raw)
		resourceFrame(raw)
		pfHeldPeer(raw, raw, 41, 42, []int{0, 1, 2}, "/tmp/fixture/socket")
		pfSlowIdleFrame(raw, 0, 0, nil, 3*time.Second)
		_, _ = pfReadOnlyCapability(raw, 41, []int{0, 1, 2, 7})
	})
}

func TestPFHTMLReadBracketRetainsExactFactsMissingAndFailedStates(t *testing.T) {
	v := pfExample(t, "ready-disabled-zero")
	at := timeValue(obj(v["pf"])["facts_completed"])
	stale := strings.Replace(strings.Replace(disabledPFHTML, `<span class="badge">ready</span>`, `<span class="badge">stale</span>`, 1), "</section>", "<p>These are retained PF readings.</p></section>", 1)
	full := response{status: 200, header: map[string][]string{"Content-Type": {"text/html"}}, body: []byte("<!doctype html>" + stale)}
	obj(v["observation"])["as_of"] = at.Add(29 * time.Second).Format(time.RFC3339Nano)
	if pfHTML(full.body, v) {
		t.Fatal("old API projection unexpectedly matches later stale HTML")
	}
	if !pfPageDuring(full, v, at.Add(29*time.Second), at.Add(31*time.Second), false) {
		t.Fatal("legitimate exact freshness crossing refused")
	}
	if pfPageDuring(full, v, at.Add(time.Second), at.Add(2*time.Second), false) {
		t.Fatal("stale projection outside request bracket accepted")
	}
	obj(v["pf"])["latest_status"] = "native-error"
	obj(v["pf"])["state"] = "stale"
	full.body = []byte("<!doctype html>" + strings.Replace(stale, ">ready</dd>", ">native-error</dd>", 1))
	if !pfPageDuring(full, v, at.Add(time.Second), at.Add(2*time.Second), false) {
		t.Fatal("failed attempt incorrectly promoted to fresh by recent facts")
	}
	v = pfExample(t, "missing-native-error")
	full.body = []byte(`<!doctype html><p>Observation <code>01000000000000000000000000000000.1</code></p><section class="section" aria-label="PF observation"><span class="badge">missing</span><p>No disabled state or zero count is inferred.</p><div><dt>Latest collection result</dt><dd>native-error</dd></div><div><dt>Latest attempt started</dt><dd>2026-10-08 00:00:00 UTC</dd></div><div><dt>Latest attempt completed</dt><dd>2026-10-08 00:00:00 UTC</dd></div><div><dt>Facts started</dt><dd>Unavailable</dd></div><div><dt>Facts completed</dt><dd>Unavailable</dd></div></section>`)
	if !pfPageDuring(full, v, at.Add(time.Second), at.Add(2*time.Second), false) {
		t.Fatal("missing facts converted to stale/zero instead of retained absence")
	}
}

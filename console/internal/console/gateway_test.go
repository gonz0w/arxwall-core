// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type draftReader struct {
	reader
	calls int
	fail  bool
}

func (f *draftReader) Gateway(_ context.Context, d backend.Draft) (backend.GatewayReview, error) {
	f.calls++
	if f.fail {
		return backend.GatewayReview{}, backend.ErrConnection
	}
	r := backend.GatewayReview{Version: 1, Draft: d}
	if d == nil {
		r.Draft = backend.Draft{"version": "1"}
		for _, g := range gatewayGroups() {
			for _, field := range g.Fields {
				r.Draft[field.Key] = ""
			}
		}
		r.Draft["wan"] = "em0"
	} else if d["lan"] == d["wan"] {
		r.Errors = map[string]string{"lan": "Choose another interface."}
	} else {
		r.Zones = []backend.GatewayZone{{Name: "LAN"}}
	}
	return r, nil
}
func TestGatewayWorkflow(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrfValue := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	const path = "/networks/setup"
	if w := serve(h, request(h, "GET", path, "")); w.Code != 303 || f.calls != 0 {
		t.Fatal("anonymous access")
	}
	w := serve(h, request(h, "GET", path, "", cookie))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Review gateway draft") {
		t.Fatal(w.Code)
	}
	v := url.Values{"version": {"1"}, "action": {"review"}, "csrf": {"invalid"}}
	for _, g := range gatewayGroups() {
		for _, field := range g.Fields {
			v.Set(field.Key, "")
		}
	}
	post := func() (int, string) {
		r := serve(h, request(h, "POST", path, v.Encode(), cookie))
		return r.Code, r.Body.String()
	}
	if code, _ := post(); code != 403 || f.calls != 1 {
		t.Fatal("missing CSRF refused too late")
	}
	v.Set("csrf", csrfValue)
	v.Set("lan", "em0")
	v.Set("wan", "em0")
	v.Set("vpn", "<script>bad()</script>")
	code, body := post()
	if code != 200 || !strings.Contains(body, "Choose another interface.") || strings.Contains(body, "<script>bad()") || strings.Contains(body, "Download reviewed") || !strings.Contains(body, "aria-invalid") {
		t.Fatal("invalid draft")
	}
	v.Set("lan", "em1")
	code, body = post()
	if code != 200 || !strings.Contains(body, "Download reviewed") || !strings.Contains(body, "Proposed network settings") {
		t.Fatal("review")
	}
	v.Set("action", "download")
	if w = serve(h, request(h, "POST", path, v.Encode(), cookie)); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") || strings.Contains(w.Body.String(), csrfValue) {
		t.Fatal("unsafe export")
	}
	f.fail = true
	code, body = post()
	if code != 502 || strings.Contains(body, "Proposed network settings") || !strings.Contains(body, "em1") {
		t.Fatal("lost draft or stale report")
	}
	v.Add("lan", "em2")
	if code, _ = post(); code != 403 {
		t.Fatal("duplicate accepted")
	}
}

func TestReopenGatewayDraft(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	const path = "/networks/setup"
	post := func(raw, key string) (int, string) {
		form := url.Values{"csrf": {key}, "draft": {raw}}
		w := serve(h, request(h, "POST", path, form.Encode(), cookie))
		return w.Code, w.Body.String()
	}
	d := backend.Draft{"version": "1"}
	for _, g := range gatewayGroups() {
		for _, field := range g.Fields {
			d[field.Key] = ""
			if len(field.Choices) > 0 {
				d[field.Key] = field.Choices[0].Key
			}
		}
	}
	d["wan"], d["lan"], d["lease"] = "em0", "em2", "24"
	b, _ := json.Marshal(d)
	raw := string(b)
	if code, _ := post(raw, "invalid"); code != 403 || f.calls != 0 {
		t.Fatal("invalid CSRF reached Core")
	}
	for _, bad := range []string{raw + raw, strings.Replace(raw, "{", `{"wan":"em9",`, 1), `{"version":"1"}`, strings.Repeat(" ", 8192) + raw} {
		if code, body := post(bad, csrf); code != 400 || f.calls != 0 || !strings.Contains(body, "Open a saved draft") || strings.Contains(body, "Download reviewed JSON") {
			t.Fatal("expected recoverable refusal", code)
		}
	}
	if code, body := post(raw, csrf); code != 200 || !strings.Contains(body, `name="lease" value="24"`) || !strings.Contains(body, "Download reviewed JSON") || f.calls != 1 {
		t.Fatal("missing reviewed draft", code)
	}
	if code, body := post(strings.Replace(raw, "em2", "em0", 1), csrf); code != 200 || !strings.Contains(body, "Choose another interface.") || strings.Contains(body, "Download reviewed JSON") {
		t.Fatal("missing field correction", code)
	}
}

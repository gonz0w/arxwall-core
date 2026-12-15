// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"github.com/gonz0w/arxwall-console/internal/backend"
	"net/url"
	"strings"
	"testing"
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

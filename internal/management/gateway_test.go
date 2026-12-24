// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"encoding/json"
	"github.com/gonz0w/arxwall-core/internal/gateway"
	"io"
	"net/http"
	"reflect"
	"testing"
)

func TestGatewayReview(t *testing.T) {
	h, _ := testHandler()
	const path = "/api/v1/gateway-review"
	w := request(h, "GET", path, nil)
	var form gateway.Result
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &form) != nil || !reflect.DeepEqual(form.Draft, gateway.Defaults()) {
		t.Fatal(w.Body.String())
	}
	raw, _ := json.Marshal(form.Draft)
	setup := func(r *http.Request) {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Arxwall-Request", "1")
	}
	w = request(h, "POST", path, setup)
	want, _ := gateway.Review(raw)
	var got gateway.Result
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Body.String())
	}
	for _, tt := range []struct {
		modify func(*http.Request)
		code   int
	}{
		{func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{func(r *http.Request) { r.Header.Set("Origin", "http://localhost") }, 403},
		{func(r *http.Request) { r.Header.Del("X-Arxwall-Request") }, 400},
		{func(r *http.Request) { r.URL.RawQuery = "action=apply" }, 400},
		{func(r *http.Request) { r.ContentLength = gateway.Limit + 1 }, 400},
		{func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, 400},
	} {
		w = request(h, "POST", path, func(r *http.Request) { setup(r); tt.modify(r) })
		if w.Code != tt.code {
			t.Fatal(w.Code, tt.code)
		}
	}
}

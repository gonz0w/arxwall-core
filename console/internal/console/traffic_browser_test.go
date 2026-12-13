// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

// Opt-in browser instrumentation is served only on this disposable loopback
// listener. Use /traffic?interface=em0 without the fragment for manual checks.
func TestTrafficQualification(t *testing.T) {
	mode := os.Getenv("ARXWALL_TRAFFIC_QUALIFY")
	if mode != "1" && mode != "svg" {
		t.Skip("manual browser qualification")
	}
	h, _, _ := fixture(t)
	if mode == "1" {
		h.trafficPreview = &plotAssets
	}
	doc := syntheticTraffic(t, 360, false)
	probe, err := os.ReadFile("testdata/traffic-browser.js")
	if err != nil {
		t.Fatal(err)
	}
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		if resource != "history" || q.Get("interface") != "em0" {
			return backend.Document{}, backend.Failure{Code: "generation_expired"}
		}
		return doc, nil
	})
	server := httptest.NewUnstartedServer(nil)
	h.authority = server.Listener.Addr().String()
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if !h.boundary(r) || r.Method != "GET" {
			deny(w, 403)
			return
		}
		if h.asset(w, r) {
			return
		}
		switch r.URL.Path {
		case "/test.js":
			w.Header().Set("Content-Type", "text/javascript")
			w.Write(probe)
		case "/traffic":
			if fragmentRequest(r) {
				h.page(w, r, session{}, "Synthetic browser qualification")
				return
			}
			rec := httptest.NewRecorder()
			h.page(rec, r, session{}, "Synthetic browser qualification")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(rec.Code)
			w.Write(bytes.Replace(rec.Body.Bytes(), []byte("<head>"), []byte(`<head><script src="/test.js"></script>`), 1))
		default:
			deny(w, 404)
		}
	})
	server.Start()
	defer server.Close()
	page := server.URL + "/traffic?interface=em0"
	if mode == "svg" {
		fmt.Println("SVG control:", page+"#resources-svg")
	} else {
		fmt.Println("Synthetic qualification:", page+"#qualify")
		fmt.Println("Heap checkpoints:", page+"#resources")
		fmt.Println("Repeated checkpoints:", page+"#resources-repeat")
	}
	<-t.Context().Done()
}

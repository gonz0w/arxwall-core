// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/management"
)

func TestServiceChecksCLIOriginalBodyErrorsAndNoFallback(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	if _, err := management.CreateCredential(dir); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		status int
		body   string
		exit   int
	}{
		{200, "{\"version\":1, \"checks\":[{\"result\":\"unsatisfied\"}]}\n", 0},
		{200, "{\"version\":1, \"checks\":[{\"result\":\"unknown\"}]}\n", 0},
		{404, "{\"version\":1,\"error\":{\"code\":\"not_found\",\"message\":\"Resource not found.\"}}\n", 1},
		{410, "{\"version\":1,\"error\":{\"code\":\"generation_expired\",\"message\":\"Observation generation expired.\"}}\n", 1},
	} {
		var calls atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.Method != "GET" || r.URL.Path != "/api/v1/observations/current/service-checks" || r.URL.RawQuery != "generation=0123456789abcdef0123456789abcdef.1" {
				t.Error("request changed")
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(test.status)
			_, _ = io.WriteString(w, test.body)
		}))
		args := []string{"--state-dir", dir, "--endpoint", strings.TrimPrefix(s.URL, "http://")}
		var out, diagnostic bytes.Buffer
		code := Control(context.Background(), append(append([]string{}, args...), "--generation", "0123456789abcdef0123456789abcdef.1", "service-checks"), &out, &diagnostic)
		if code != test.exit || out.String() != test.body || calls.Load() != 1 {
			t.Fatal("original reply/exit/no retry violated")
		}
		for _, selector := range [][]string{{"--limit", "1"}, {"--cursor", "x"}, {"--interface", "ntpd"}, {"--generation", ""}} {
			out.Reset()
			diagnostic.Reset()
			bad := append(append([]string{}, args...), selector...)
			bad = append(bad, "service-checks")
			if Control(context.Background(), bad, &out, &diagnostic) != 1 || out.Len() != 0 || calls.Load() != 1 {
				t.Fatal("bad selector reached backend")
			}
		}
		s.Close()
	}
}

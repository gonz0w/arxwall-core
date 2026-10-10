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

func TestServicesCLIOriginalResponseAndPreflight(t *testing.T) {
	directory := t.TempDir()
	_ = os.Chmod(directory, 0700)
	if _, err := management.CreateCredential(directory); err != nil {
		t.Fatal(err)
	}
	body := "{\"version\":1, \"scope\":\"host-process-names\", \"items\":null}\n"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/api/v1/observations/current/services" || r.URL.Query().Get("generation") != "0123456789abcdef0123456789abcdef.1" {
			t.Error("wrong services request")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	args := []string{"--state-dir", directory, "--endpoint", strings.TrimPrefix(server.URL, "http://")}
	var out, diagnostic bytes.Buffer
	code := Control(context.Background(), append(args, "--generation", "0123456789abcdef0123456789abcdef.1", "services"), &out, &diagnostic)
	if code != 0 || out.String() != body || diagnostic.Len() != 0 || calls.Load() != 1 {
		t.Fatal("CLI changed/retried original response")
	}
	for _, selectors := range [][]string{{"--limit", "12"}, {"--cursor", "x"}, {"--generation", ""}, {"--interface", "sshd"}} {
		out.Reset()
		diagnostic.Reset()
		bad := append(append([]string{}, args...), selectors...)
		bad = append(bad, "services")
		if Control(context.Background(), bad, &out, &diagnostic) != 1 || out.Len() != 0 || calls.Load() != 1 {
			t.Fatal("CLI invalid services selectors reached backend")
		}
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/management"
)

func TestHistoryCLIOriginalResponseAndSelection(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := management.CreateCredential(directory); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	body := `{"version":1,"history":{"samples":[{"totals":{"received_bytes":"18446744073709551615","sent_bytes":"0"},"delta":null}]}}` + "\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/observations/current/history" || r.URL.Query().Get("interface") != "em0" || r.URL.Query().Get("generation") != "01000000000000000000000000000000.2" {
			t.Error("incorrect history selection")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	defer server.Close()
	base := []string{"--state-dir", directory, "--endpoint", strings.TrimPrefix(server.URL, "http://")}
	var out, diagnostic bytes.Buffer
	args := append(append([]string{}, base...), "--interface", "em0", "--generation", "01000000000000000000000000000000.2", "history")
	if Control(context.Background(), args, &out, &diagnostic) != 0 || out.String() != body || diagnostic.Len() != 0 {
		t.Fatal("CLI transformed JSON")
	}
	for _, selectors := range [][]string{{"history"}, {"--interface", "", "history"}, {"--interface", "em0", "--limit", "1", "history"}, {"--interface", "em0", "counters"}, {"--interface", "sensitive-fixture\x00", "history"}} {
		diagnostic.Reset()
		if Control(context.Background(), append(append([]string{}, base...), selectors...), io.Discard, &diagnostic) == 0 || strings.Contains(diagnostic.String(), "sensitive-fixture") {
			t.Fatal("CLI accepted or reflected invalid selection")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("invalid CLI selection reached server")
	}
}

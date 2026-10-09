// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func clientDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateCredential(directory); err != nil {
		t.Fatal(err)
	}
	return directory
}

func TestClientAuthorityPrecisionAndRefresh(t *testing.T) {
	directory := clientDirectory(t)
	verifier, _ := LoadCredential(directory)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Host != "127.0.0.1:8181" || !verifier.accepts(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) || r.Header.Get("Origin") != "" || r.ContentLength != 0 {
			t.Error("backend request authority/form")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/refresh" {
			if r.Method != "POST" || r.Header.Get("X-Arxwall-Request") != "1" {
				t.Error("refresh marker")
			}
			w.WriteHeader(202)
			fmt.Fprint(w, `{"version":1,"result":"scheduled"}`)
			return
		}
		if r.URL.Path != "/api/v1/observations/current/counters" || r.Method != "GET" || r.URL.Query().Get("limit") != "1" {
			t.Error("wrong public request")
		}
		fmt.Fprint(w, `{"version":1,"received_bytes":"18446744073709551615","mtu":null}`)
	}))
	defer server.Close()
	client, err := NewClient(directory, strings.TrimPrefix(server.URL, "http://"), "127.0.0.1:8181")
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Request(context.Background(), "counters", url.Values{"limit": {"1"}})
	if err != nil || !strings.Contains(string(response.Body), `"18446744073709551615"`) || !strings.Contains(string(response.Body), `null`) {
		t.Fatal("wire precision/unknowns changed")
	}
	if _, err := client.Request(context.Background(), "refresh", nil); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"status", "refresh", "current", "interfaces", "native-exec"} {
		if _, err := client.Request(context.Background(), operation, url.Values{"cursor": {"bad"}, "limit": {"1"}}); !errors.Is(err, ErrClient) {
			t.Fatal("invalid selector accepted")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("invalid input sent request")
	}
	token, _ := os.ReadFile(filepath.Join(directory, credentialFile))
	for _, value := range []any{client, *client} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), strings.TrimSpace(string(token))) {
				t.Fatal("printable credential")
			}
		}
	}
}

func TestClientRefusesUnsafeEndpointAndCredential(t *testing.T) {
	directory := clientDirectory(t)
	for _, endpoint := range []string{"localhost:8181", "0.0.0.0:8181", "192.0.2.1:8181", "127.0.0.1:0", "[::ffff:127.0.0.1]:8181", "http://127.0.0.1:8181", "[::1%lo0]:8181"} {
		if _, err := NewClient(directory, endpoint, ""); !errors.Is(err, ErrClient) {
			t.Fatal("unsafe endpoint accepted")
		}
		if _, err := NewClient(directory, "127.0.0.1:8181", endpoint); !errors.Is(err, ErrClient) {
			t.Fatal("unsafe authority accepted")
		}
	}
	if err := os.Chmod(filepath.Join(directory, credentialFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(directory, "127.0.0.1:8181", ""); !errors.Is(err, ErrCredential) {
		t.Fatal("weak credential accepted")
	}
}

func TestClientResponseBoundsRedirectProxyAndCancellation(t *testing.T) {
	directory := clientDirectory(t)
	var redirected atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer sink.Close()
	t.Setenv("HTTP_PROXY", sink.URL)
	t.Setenv("http_proxy", sink.URL)
	t.Setenv("NO_PROXY", "")
	for _, tc := range []struct {
		name, media, body string
		status            int
		want              error
	}{
		{"redirect", "application/json", `{"version":1}`, 302, ErrResponse},
		{"html", "text/html", `{"version":1}`, 200, ErrResponse},
		{"large", "application/json", strings.Repeat("x", (2<<20)+1), 200, ErrResponse},
		{"version", "application/json", `{"version":2}`, 200, ErrResponse},
		{"trailing", "application/json", `{"version":1} {}`, 200, ErrResponse},
		{"bad-error", "application/json", `{"version":1}`, 410, ErrResponse},
		{"expired", "application/json", `{"version":1,"error":{"code":"generation_expired","message":"Observation generation expired."}}`, 410, ErrAPI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.media)
				w.Header().Set("Location", sink.URL)
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			client, err := NewClient(directory, strings.TrimPrefix(server.URL, "http://"), "")
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Request(context.Background(), "status", nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("response error: %v", err)
			}
			if tc.want == ErrAPI && (response.Status != 410 || string(response.Body) != tc.body) {
				t.Fatal("API error changed")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := client.Request(ctx, "status", nil); !errors.Is(err, ErrTransport) {
				t.Fatal("cancellation")
			}
		})
	}
	if redirected.Load() != 0 {
		t.Fatal("redirect or environment proxy used")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

func vectors(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/management-v1-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var packet struct {
		Version  int `json:"version"`
		Fixtures []struct {
			Name     string          `json:"name"`
			Response json.RawMessage `json:"response"`
		} `json:"fixtures"`
	}
	if json.Unmarshal(data, &packet) != nil || packet.Version != 1 {
		t.Fatal("vectors")
	}
	result := map[string]json.RawMessage{}
	for _, fixture := range packet.Fixtures {
		result[fixture.Name] = fixture.Response
	}
	return result
}
func clientFixture(t *testing.T, handler http.HandlerFunc) (*Client, string, *httptest.Server) {
	t.Helper()
	directory := t.TempDir()
	os.Chmod(directory, 0o700)
	token, _ := privatefile.Random()
	os.WriteFile(filepath.Join(directory, "management.token"), []byte(token+"\n"), 0o600)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := New(directory, strings.TrimPrefix(server.URL, "http://"), "127.0.0.1:8181")
	if err != nil {
		t.Fatal(err)
	}
	return client, token, server
}
func TestPublishedContractAndExactGeneration(t *testing.T) {
	v := vectors(t)
	t.Log("published vector keys", len(v))
	for name, data := range v {
		t.Run(name, func(t *testing.T) {
			var d Document
			if json.Unmarshal(data, &d) != nil {
				t.Fatal("vector JSON")
			}
			resource := "current"
			switch {
			case strings.Contains(name, "interface"):
				resource = "interfaces"
			case strings.Contains(name, "counter"):
				resource = "counters"
			case strings.Contains(name, "route"):
				resource = "routes"
			}
			if d.Observation == nil || d.Page == nil && resource != "current" || d.OS == nil && resource == "current" {
				return
			}
			if !validDocument(d, resource) {
				t.Fatal("published success vector rejected")
			}
			client, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write(data)
			})
			result, err := client.Read(context.Background(), resource, url.Values{"generation": {d.Observation.Generation}})
			if err != nil {
				t.Fatal(err)
			}
			result.DecodeRows(resource)
			if resource == "counters" && len(result.CounterRows) > 0 && !decimal(result.CounterRows[0].Received) {
				t.Fatal("counter precision")
			}
			other := strings.Repeat("b", 32) + ".1"
			if other == d.Observation.Generation {
				other = strings.Repeat("c", 32) + ".1"
			}
			if _, err := client.Read(context.Background(), resource, url.Values{"generation": {other}}); !errors.Is(err, ErrResponse) {
				t.Fatal("generation mix")
			}
		})
	}
}
func TestBackendBoundaryErrorsAndRedaction(t *testing.T) {
	var redirected, calls atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer sink.Close()
	t.Setenv("HTTP_PROXY", sink.URL)
	client, token, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Host != "127.0.0.1:8181" || len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.Header.Get("Origin") != "" {
			t.Error("backend request boundary")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/refresh" {
			if r.Method != "POST" || r.Header.Get("X-Arxwall-Request") != "1" {
				t.Error("refresh authority")
			}
			w.WriteHeader(202)
			fmt.Fprint(w, `{"version":1,"result":"coalesced"}`)
			return
		}
		w.WriteHeader(410)
		fmt.Fprint(w, `{"version":1,"error":{"code":"generation_expired","message":"expired"}}`)
	})
	if _, err := client.Read(context.Background(), "refresh", nil); err != nil {
		t.Fatal(err)
	}
	_, err := client.Read(context.Background(), "current", nil)
	var refused Failure
	if !errors.As(err, &refused) || refused.Status != 410 || refused.Code != "generation_expired" {
		t.Fatal("API error")
	}
	if _, err := client.Read(context.Background(), "shell", nil); !errors.Is(err, ErrQuery) {
		t.Fatal("operation selector")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Read(ctx, "current", nil); !errors.Is(err, ErrConnection) {
		t.Fatal("cancellation")
	}
	for _, value := range []any{client, *client} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), token) {
				t.Fatal("credential formatting")
			}
		}
	}
	for _, tc := range []struct {
		media, body string
		status      int
	}{
		{"text/html", `{"version":1}`, 200}, {"application/json", `{"version":2}`, 200}, {"application/json", `{"version":1} {}`, 200}, {"application/json", strings.Repeat("x", (2<<20)+1), 200}, {"application/json", `{"version":1}`, 302}, {"application/json", `{"version":1}`, 401},
	} {
		c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", tc.media)
			w.Header().Set("Location", sink.URL)
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		})
		if _, err := c.Read(context.Background(), "current", nil); !errors.Is(err, ErrResponse) {
			t.Fatal("malformed response accepted")
		}
	}
	if redirected.Load() != 0 || calls.Load() != 2 {
		t.Fatal("unexpected request/redirect")
	}
}
func TestQueriesAndPrecision(t *testing.T) {
	for _, value := range []string{"0", "9007199254740993", "18446744073709551615"} {
		if !decimal(value) {
			t.Fatal("lost uint64")
		}
	}
	for _, value := range []string{"01", "-1", "18446744073709551616", "1.5"} {
		if decimal(value) {
			t.Fatal("noncanonical counter")
		}
	}
	for _, raw := range []string{"generation=x", "generation=", "limit=0", "limit=501", "limit=01", "cursor=bad&limit=1", "limit=1&limit=2", "token=secret"} {
		if _, err := Query(raw, true); !errors.Is(err, ErrQuery) {
			t.Fatal("query accepted")
		}
	}
	for _, value := range []string{"localhost:8181", "0.0.0.0:8181", "192.0.2.1:8181", "[::ffff:127.0.0.1]:8181", "[::1%lo0]:8181", "127.0.0.1:0"} {
		if Authority(value) {
			t.Fatal("unsafe authority")
		}
	}
	hash := sha256.Sum256([]byte("public-synthetic-counter-context"))
	id := fmt.Sprintf("%x.1", hash[:16])
	cursor := base64.RawURLEncoding.EncodeToString([]byte("/interfaces~" + id + "~1~1"))
	if !cursorMatches(cursor, "interfaces", id) || cursorMatches(cursor, "routes", id) {
		t.Fatal("cursor resource binding")
	}
}

func FuzzContractSelectors(f *testing.F) {
	for _, value := range []string{"", "limit=1", "cursor=x", "generation=abc", "limit=500"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		q, err := Query(value, true)
		if err == nil {
			if _, err := Query(q.Encode(), true); err != nil {
				t.Fatal("noncanonical re-encoding")
			}
		}
	})
}

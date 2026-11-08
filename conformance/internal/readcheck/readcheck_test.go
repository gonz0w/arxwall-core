// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func examples(t *testing.T) map[string][]byte {
	t.Helper()
	data, e := os.ReadFile("../../testdata/management-v1-examples.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if json.Unmarshal(data, &v) != nil {
		t.Fatal("examples")
	}
	out := map[string][]byte{}
	for _, f := range v.Fixtures {
		out[f.Name] = f.Response
	}
	return out
}
func TestPublishedContractAndPrecision(t *testing.T) {
	f := examples(t)
	for _, item := range [][2]string{{"summary", ""}, {"interface-page", "interfaces"}, {"counter-precision", "counters"}, {"routes", "routes"}} {
		v, e := decode(f[item[0]])
		if e != nil {
			t.Fatal(item[0])
		}
		if item[1] == "" {
			if !summary(v) {
				t.Fatal("summary")
			}
			continue
		}
		if _, _, e := page(v, item[1], generation(v)); e != nil {
			t.Fatal(item[0])
		}
	}
	for _, v := range []any{"18446744073709551615", "9007199254740993", "0"} {
		if !decimal(v) {
			t.Fatal("canonical uint64")
		}
	}
	for _, v := range []any{json.Number("1"), "01", "-1", "18446744073709551616", nil, "1.0"} {
		if decimal(v) {
			t.Fatal("precision/grammar accepted")
		}
	}
}
func TestMalformedSuccessCannotPass(t *testing.T) {
	f := examples(t)
	for _, change := range []func(object){
		func(v object) { obj(v["page"])["total"] = nil },
		func(v object) { delete(obj(v["page"]), "next_cursor") },
		func(v object) { obj(v["page"])["offset"] = json.Number("8193") },
		func(v object) { obj(v["page"])["limit"] = json.Number("0") },
		func(v object) { obj(v["page"])["items"] = nil },
		func(v object) { obj(v["observation"])["generation"] = strings.Repeat("0", 32) + ".1" },
		func(v object) { obj(v["section"])["state"] = "unknown" },
		func(v object) { obj(v["section"])["state"] = "missing" },
		func(v object) {
			items := obj(v["page"])["items"].([]any)
			obj(items[0])["sent_bytes"] = json.Number("1")
		},
	} {
		v, e := decode(f["counter-precision"])
		if e != nil {
			t.Fatal(e)
		}
		change(v)
		if _, _, e := page(v, "counters", generation(v)); e == nil {
			t.Fatal("malformed success accepted")
		}
	}
	v, _ := decode(f["summary"])
	obj(v["os"])["facts"] = nil
	if summary(v) {
		t.Fatal("ready without facts")
	}
	v, _ = decode(f["interface-page"])
	if _, _, e := page(v, "interfaces", strings.Repeat("b", 32)+".1"); e == nil {
		t.Fatal("selected generation ignored")
	}
}
func TestMissingEmptyAndDecoderBounds(t *testing.T) {
	f := examples(t)
	v, _ := decode(f["counter-precision"])
	p := obj(v["page"])
	s := obj(v["section"])
	s["state"] = "missing"
	s["count"] = nil
	s["facts_started"] = nil
	s["facts_completed"] = nil
	p["total"] = nil
	p["items"] = nil
	p["next_cursor"] = nil
	if rows, _, e := page(v, "counters", generation(v)); e != nil || rows != nil {
		t.Fatal("missing facts")
	}
	v, _ = decode(f["counter-precision"])
	p, s = obj(v["page"]), obj(v["section"])
	s["count"] = json.Number("0")
	p["total"] = json.Number("0")
	p["items"] = []any{}
	p["offset"] = json.Number("0")
	p["next_cursor"] = nil
	if rows, _, e := page(v, "counters", generation(v)); e != nil || rows == nil || len(rows) != 0 {
		t.Fatal("known empty facts")
	}
	for _, data := range [][]byte{[]byte(`null`), []byte(`{"version":"1"}`), []byte(`{"version":2}`), []byte(`{"version":1} {}`), make([]byte, (2<<20)+1)} {
		if _, e := decode(data); e == nil {
			t.Fatal("decoder accepted invalid envelope")
		}
	}
	if _, e := decode([]byte(`{"version":1,"future":{"field":true}}`)); e != nil {
		t.Fatal("additive fields")
	}
}
func TestHTTPIsolationAndDisclosureFailures(t *testing.T) {
	var calls atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer remote.Close()
	value := make([]byte, 32)
	if _, e := rand.Read(value); e != nil {
		t.Fatal(e)
	}
	secret := base64.RawURLEncoding.EncodeToString(value)
	for _, mode := range []string{"redirect", "oversize", "disclosure", "cache", "valid"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			switch mode {
			case "redirect":
				w.Header().Set("Location", remote.URL)
				w.WriteHeader(302)
			case "oversize":
				fmt.Fprint(w, strings.Repeat("x", (2<<20)+1))
			case "disclosure":
				fmt.Fprint(w, secret)
			case "cache":
				w.Header().Del("Cache-Control")
			case "valid":
				if r.Host != "expected.invalid" {
					t.Error("Host selector")
				}
				fmt.Fprint(w, "fixed response")
			}
		}))
		c := newClient(strings.TrimPrefix(s.URL, "http://"), "", false)
		c.secrets = []string{secret}
		r, e := c.request(context.Background(), "GET", "/", "", http.Header{"Host": {"expected.invalid"}})
		s.Close()
		if mode == "redirect" {
			if e != nil || r.status != 302 || calls.Load() != 0 {
				t.Fatal("redirect followed")
			}
		} else if mode == "valid" {
			if e != nil || r.status != 200 {
				t.Fatal("valid response")
			}
		} else if e == nil {
			t.Fatal("unsafe response accepted")
		}
	}
}
func TestAuthorityExecutionAndOutputBounds(t *testing.T) {
	for _, v := range []string{"localhost:8181", "0.0.0.0:8181", "127.0.0.1:0", "[::ffff:127.0.0.1]:8181", "[::1%zone]:8181"} {
		if authority(v) {
			t.Fatal("invalid authority")
		}
	}
	if !authority("127.0.0.1:8181") || !authority("[::1]:8181") {
		t.Fatal("valid authority")
	}
	b := &limitBuffer{limit: 8}
	if _, e := b.Write([]byte("bounded")); e != nil {
		t.Fatal(e)
	}
	if _, e := b.Write([]byte("overflow")); e == nil || len(b.data) > 8 {
		t.Fatal("unbounded output")
	}
	p := filepath.Join(t.TempDir(), "program")
	if os.WriteFile(p, []byte("not executable"), 0600) != nil {
		t.Fatal("fixture")
	}
	if executable(p) {
		t.Fatal("non executable")
	}
	os.Chmod(p, 0700)
	link := p + ".link"
	os.Symlink(p, link)
	if executable(link) {
		t.Fatal("symlink executable")
	}
	if r, e := Run(context.Background(), Config{}); e == nil || len(r.Passed) != 0 {
		t.Fatal("implicit candidate execution")
	}
}
func TestCandidateEnvironmentIsClean(t *testing.T) {
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "environment-child" {
		if os.Getenv("ARXWALL_TEST_INHERITED") != "" || os.Getenv("SSH_AUTH_SOCK") != "" || os.Getenv("HTTP_PROXY") != "" {
			os.Exit(1)
		}
		fmt.Print("clean")
		os.Exit(0)
	}
	t.Setenv("ARXWALL_TEST_INHERITED", "test-marker")
	t.Setenv("SSH_AUTH_SOCK", "/nonexistent/test-agent")
	t.Setenv("HTTP_PROXY", "http://invalid.example")
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	data, ok := command(context.Background(), binary, "-test.run=^TestCandidateEnvironmentIsClean$", "--", "environment-child")
	if !ok || string(data) != "clean" {
		t.Fatal("inherited candidate environment")
	}
}
func FuzzPublicEnvelope(f *testing.F) {
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`{"version":1,"observation":null}`))
	f.Add([]byte(`{"version":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, e := decode(data)
		if e != nil {
			return
		}
		_ = summary(v)
		for _, resource := range []string{"interfaces", "counters", "routes"} {
			_, _, _ = page(v, resource, generation(v))
		}
	})
}

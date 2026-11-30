// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type response struct {
	status  int
	body    []byte
	header  http.Header
	cookies []*http.Cookie
}
type client struct {
	http    *http.Client
	base    string
	token   string
	secrets []string
}

func newClient(endpoint, token string, browser bool) *client {
	c := &http.Client{Transport: &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 8192}, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if browser {
		c.Jar, _ = cookiejar.New(nil)
	}
	return &client{http: c, base: "http://" + endpoint, token: token, secrets: []string{token}}
}
func (c *client) request(ctx context.Context, method, path, body string, headers http.Header) (response, error) {
	r, e := http.NewRequestWithContext(ctx, method, c.base+path, strings.NewReader(body))
	if e != nil {
		return response{}, errContract
	}
	for name, values := range headers {
		r.Header[name] = values
	}
	if hosts := r.Header.Values("Host"); len(hosts) == 1 {
		r.Host = hosts[0]
		r.Header.Del("Host")
	}
	if c.token != "" && r.Header.Get("Authorization") == "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, e := c.http.Do(r)
	if e != nil {
		return response{}, errContract
	}
	defer res.Body.Close()
	data, e := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if e != nil || len(data) > 2<<20 {
		return response{}, errContract
	}
	for _, secret := range c.secrets {
		if secret != "" && strings.Contains(string(data), secret) {
			return response{}, errContract
		}
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		return response{}, errContract
	}
	return response{res.StatusCode, data, res.Header, res.Cookies()}, nil
}
func (c *client) get(ctx context.Context, path string) (response, error) {
	return c.request(ctx, "GET", path, "", nil)
}
func (c *client) form(ctx context.Context, path string, v url.Values) (response, error) {
	return c.request(ctx, "POST", path, v.Encode(), http.Header{"Origin": {c.base}, "Sec-Fetch-Site": {"same-origin"}, "Content-Type": {"application/x-www-form-urlencoded"}})
}
func api(c *client, ctx context.Context, path string, want int) (object, error) {
	r, e := c.get(ctx, path)
	if e != nil || r.status != want || !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
		return nil, errContract
	}
	return decode(r.body)
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_.-]+)"`)
var generationRE = regexp.MustCompile(`Observation <code>([a-f0-9]{32}\.[0-9]+)</code>`)

func csrf(data []byte) string {
	m := csrfRE.FindSubmatch(data)
	if len(m) != 2 {
		return ""
	}
	return string(m[1])
}
func htmlGeneration(data []byte) string {
	m := generationRE.FindSubmatch(data)
	if len(m) != 2 {
		return ""
	}
	return string(m[1])
}
func htmlFacts(data []byte, rows []object, resource string) bool {
	// Inspect bounded, escaped public table cells, never a product rendering API.
	body := string(data)
	if !safeHTMLScripts(data) || !strings.Contains(body, "<table>") {
		return false
	}
	for _, row := range rows {
		if resource != "routes" && !strings.Contains(body, ">"+html.EscapeString(text(row["name"]))+"</th>") {
			return false
		}
		keys := []string{}
		switch resource {
		case "counters":
			keys = []string{"received_bytes", "sent_bytes"}
		case "routes":
			keys = []string{"destination", "gateway", "interface", "references", "uses"}
		}
		for _, key := range keys {
			if !strings.Contains(body, ">"+html.EscapeString(text(row[key]))+"</td>") {
				return false
			}
		}
	}
	return true
}

// Allow only the reviewed local enhancement pair in the document head. Fact
// oracles stay independent and continue to reject scripts in observation data.
const localEnhancement = `<script src="/assets/htmx.min.js" integrity="sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg" defer></script><script src="/assets/console.js" defer></script>`

func safeHTMLScripts(data []byte) bool {
	if len(data) > 2<<20 {
		return false
	}
	body := string(data)
	if strings.Contains(body, localEnhancement) {
		end := strings.Index(body, "</head>")
		start := strings.Index(body, localEnhancement)
		if !strings.HasPrefix(body, "<!doctype html><html lang=\"en\"><head>") || start+len(localEnhancement) != end {
			return false
		}
		body = strings.Replace(body, localEnhancement, "", 1)
	}
	return !strings.Contains(strings.ToLower(body), "<script")
}

func (c *client) fragment(ctx context.Context, path string) (response, error) {
	return c.request(ctx, "GET", path, "", http.Header{"HX-Request": {"true"}, "HX-Target": {"workspace"}, "Sec-Fetch-Site": {"same-origin"}})
}
func workspaceFragment(r response) bool {
	body := string(r.body)
	return r.header.Get("X-Arxwall-Fragment") == "workspace" && strings.HasPrefix(body, `<main id="workspace"`) && strings.HasSuffix(body, "</main>") && !strings.Contains(body, "<script") && !strings.Contains(body, "<!doctype") && strings.Contains(body, `id="reload-view"`)
}

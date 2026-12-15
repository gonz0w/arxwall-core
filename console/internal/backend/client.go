// SPDX-License-Identifier: BSD-3-Clause
// Package backend independently consumes the public Core JSON contract.
package backend

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

var ErrConnection = errors.New("Core connection unavailable")
var ErrResponse = errors.New("Core response unavailable or unsupported")
var ErrQuery = errors.New("invalid observation selection")

type Client struct {
	http                       *http.Client
	endpoint, authority, token string
	changeToken, verifier      string
}

func (Client) String() string   { return "backend.Client{credential:redacted}" }
func (Client) GoString() string { return "backend.Client{credential:redacted}" }
func Authority(value string) bool {
	ap, err := netip.ParseAddrPort(value)
	return err == nil && ap.Port() != 0 && ap.Addr().IsLoopback() && ap.Addr().Zone() == "" && !ap.Addr().Is4In6() && ap.String() == value
}
func New(directory, endpoint, authority string) (*Client, error) {
	if authority == "" {
		authority = endpoint
	}
	if !Authority(endpoint) || !Authority(authority) {
		return nil, ErrConnection
	}
	token, err := privatefile.Load(directory, "management.token")
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true,
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 8192}
	return &Client{endpoint: endpoint, authority: authority, token: token, http: &http.Client{Transport: transport, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func Generation(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 2 || len(parts[0]) != 32 || strings.Trim(parts[0], "0123456789abcdef") != "" || parts[0] == strings.Repeat("0", 32) {
		return false
	}
	sequence, err := strconv.ParseUint(parts[1], 10, 64)
	return err == nil && sequence > 0 && strconv.FormatUint(sequence, 10) == parts[1]
}
func Query(raw string, paged bool) (url.Values, error) {
	if len(raw) > 512 {
		return nil, ErrQuery
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, ErrQuery
	}
	for key, values := range q {
		if len(values) != 1 || values[0] == "" {
			return nil, ErrQuery
		}
		switch key {
		case "generation":
			if !Generation(values[0]) {
				return nil, ErrQuery
			}
		case "limit":
			n, err := strconv.Atoi(values[0])
			if !paged || err != nil || n < 1 || n > 500 || strconv.Itoa(n) != values[0] {
				return nil, ErrQuery
			}
		case "cursor":
			if !paged || len(q) != 1 || len(values[0]) > 216 || strings.Trim(values[0], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
				return nil, ErrQuery
			}
		default:
			return nil, ErrQuery
		}
	}
	return q, nil
}

type Failure struct {
	Status int
	Code   string
}

func (Failure) Error() string { return "Core refused the observation request" }
func (c *Client) Read(ctx context.Context, resource string, q url.Values) (Document, error) {
	path, method := "/api/v1/observations/current", http.MethodGet
	switch resource {
	case "current":
	case "interfaces", "counters", "routes", "pf", "pf-rules", "history", "services", "service-checks":
		path += "/" + resource
	case "refresh":
		path, method = "/api/v1/refresh", http.MethodPost
	default:
		return Document{}, ErrQuery
	}
	if resource == "refresh" && len(q) != 0 {
		return Document{}, ErrQuery
	}
	if resource != "refresh" {
		validate := func(raw string) (url.Values, error) {
			return Query(raw, resource != "current" && resource != "pf" && resource != "services" && resource != "service-checks")
		}
		if resource == "history" {
			validate = HistoryQuery
		}
		if _, err := validate(q.Encode()); err != nil {
			return Document{}, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.endpoint+path, nil)
	if err != nil {
		return Document{}, ErrQuery
	}
	req.Host, req.URL.RawQuery = c.authority, q.Encode()
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("X-Arxwall-Request", "1")
	}
	response, err := c.http.Do(req)
	if err != nil {
		return Document{}, ErrConnection
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || response.Header.Get("Content-Encoding") != "" || response.StatusCode >= 300 && response.StatusCode < 400 {
		return Document{}, ErrResponse
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		return Document{}, ErrResponse
	}
	var d Document
	if json.Unmarshal(data, &d) != nil || d.Version != 1 {
		return Document{}, ErrResponse
	}
	if response.StatusCode >= 400 {
		if d.Error == nil || len(d.Error.Code) == 0 || len(d.Error.Code) > 64 {
			return Document{}, ErrResponse
		}
		return Document{}, Failure{response.StatusCode, d.Error.Code}
	}
	if d.Error != nil {
		return Document{}, ErrResponse
	}
	if resource == "refresh" {
		if response.StatusCode != 202 || (d.Result != "scheduled" && d.Result != "coalesced") {
			return Document{}, ErrResponse
		}
		return d, nil
	}
	if response.StatusCode != 200 || !validDocument(d, resource) {
		return Document{}, ErrResponse
	}
	if selected := q.Get("generation"); selected != "" && selected != d.Observation.Generation {
		return Document{}, ErrResponse
	}
	if resource == "history" && d.History.Interface != q.Get("interface") {
		return Document{}, ErrResponse
	}
	if resource == "pf-rules" && !ruleSelectionMatches(q, d) {
		return Document{}, ErrResponse
	}
	if cursor := q.Get("cursor"); cursor != "" { // Verify the documented cursor generation without choosing a newer one.
		if !cursorMatches(cursor, resource, d.Observation.Generation) {
			return Document{}, ErrResponse
		}
	}
	return d, nil
}

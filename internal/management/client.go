// SPDX-License-Identifier: BSD-3-Clause
package management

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
	"time"
)

var (
	ErrClient    = errors.New("invalid management client configuration or operation")
	ErrTransport = errors.New("management connection failed")
	ErrResponse  = errors.New("invalid management response")
	ErrAPI       = errors.New("management request refused")
)

// Client holds backend authority. Its formatting deliberately hides the token.
// It uses only the public JSON API; no operation starts a native collector.
type Client struct {
	http                       *http.Client
	endpoint, authority, token string
}

func (Client) String() string   { return "management.Client{credential:redacted}" }
func (Client) GoString() string { return "management.Client{credential:redacted}" }

func loopbackAuthority(value string) bool {
	ap, err := netip.ParseAddrPort(value)
	return err == nil && ap.Port() != 0 && ap.Addr().IsLoopback() && ap.Addr().Zone() == "" && !ap.Addr().Is4In6() && ap.String() == value
}

// NewClient accepts literal loopback IP:port only. An optional authority binds
// Host to Core's listener when an SSH tunnel uses a different local port.
func NewClient(directory, endpoint, authority string) (*Client, error) {
	if authority == "" {
		authority = endpoint
	}
	if !loopbackAuthority(endpoint) || !loopbackAuthority(authority) {
		return nil, ErrClient
	}
	token, err := loadToken(directory)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: nil, DisableCompression: true, DisableKeepAlives: true,
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 8192,
	}
	return &Client{endpoint: endpoint, authority: authority, token: token,
		http: &http.Client{Transport: transport, Timeout: 6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type Response struct {
	Status int
	Body   []byte // Original JSON: uint64 decimal strings and unknown nulls stay intact.
}

// Request makes one bounded request. It never retries, changes generations or
// follows pagination automatically. Selectors use the same versioned grammar
// as the public server contract, without sharing server wire structs.
func (c *Client) Request(ctx context.Context, operation string, query url.Values) (Response, error) {
	path, method, resource := "", http.MethodGet, ""
	switch operation {
	case "status":
		path = "/api/v1/status"
	case "refresh":
		path, method = "/api/v1/refresh", http.MethodPost
	case "current":
		path = "/api/v1/observations/current"
	case "interfaces", "counters", "routes", "pf", "pf-rules", "history", "services", "service-checks", "service-readiness":
		resource = "/" + operation
		path = "/api/v1/observations/current" + resource
	default:
		return Response{}, ErrClient
	}
	raw := query.Encode()
	if operation == "status" || operation == "refresh" {
		if raw != "" {
			return Response{}, ErrClient
		}
	} else if operation == "services" || operation == "service-checks" || operation == "service-readiness" {
		if _, err := selectServices(raw); err != nil {
			return Response{}, ErrClient
		}
	} else if operation == "history" {
		if _, err := selectHistory(raw); err != nil {
			return Response{}, ErrClient
		}
	} else if _, err := selectPage(raw, resource, operation != "current" && operation != "pf" && operation != "services"); err != nil {
		return Response{}, ErrClient
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.endpoint+path, nil)
	if err != nil {
		return Response{}, ErrClient
	}
	req.URL.RawQuery, req.Host = raw, c.authority
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("X-Arxwall-Request", "1")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return Response{}, ErrTransport
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || resp.Header.Get("Content-Encoding") != "" || resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return Response{}, ErrResponse
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(body) > 2<<20 {
		return Response{}, ErrResponse
	}
	var envelope struct {
		Version int           `json:"version"`
		Error   *errorDetails `json:"error"`
	}
	if json.Unmarshal(body, &envelope) != nil || envelope.Version != 1 {
		return Response{}, ErrResponse
	}
	result := Response{Status: resp.StatusCode, Body: body}
	if resp.StatusCode >= 400 {
		if envelope.Error == nil || envelope.Error.Code == "" {
			return Response{}, ErrResponse
		}
		return result, ErrAPI
	}
	if envelope.Error != nil {
		return Response{}, ErrResponse
	}
	return result, nil
}

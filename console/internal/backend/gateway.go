// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
)

type Draft map[string]string
type GatewayZone struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Network   string `json:"network"`
	Gateway   string `json:"gateway"`
	Pool      string `json:"pool"`
	DNS       string `json:"dns"`
	NTP       string `json:"ntp"`
	IPv6      string `json:"ipv6"`
	Fixed     string `json:"fixed"`
}
type GatewayRule struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Decision string `json:"decision"`
}
type GatewayReview struct {
	Version  int               `json:"version"`
	Draft    Draft             `json:"draft"`
	Errors   map[string]string `json:"errors"`
	Notes    []string          `json:"notes"`
	Zones    []GatewayZone     `json:"zones"`
	Access   []GatewayRule     `json:"access"`
	Resolver string            `json:"resolver"`
	NAT      string            `json:"nat"`
	Uplink   string            `json:"uplink"`
}

// Gateway exchanges only the supplied draft. Never use a previous report
// as a substitute for a failure, a different draft or missing rows.
func (c *Client) Gateway(ctx context.Context, draft Draft) (GatewayReview, error) {
	var empty GatewayReview
	method := http.MethodGet
	var body io.Reader
	if draft != nil {
		b, err := json.Marshal(draft)
		if err != nil || len(b) > 8192 {
			return empty, ErrQuery
		}
		method = http.MethodPost
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.endpoint+"/api/v1/gateway-review", body)
	if err != nil {
		return empty, ErrQuery
	}
	req.Host = c.authority
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if draft != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Arxwall-Request", "1")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return empty, ErrConnection
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return empty, ErrResponse
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 32769))
	if err != nil || len(raw) > 32768 {
		return empty, ErrResponse
	}
	var x GatewayReview
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&x) != nil || dec.Decode(new(any)) != io.EOF || x.Version != 1 || x.Draft["version"] != "1" {
		return empty, ErrResponse
	}
	if draft == nil {
		if x.Errors != nil || len(x.Zones)+len(x.Access) != 0 {
			return empty, ErrResponse
		}
		return x, nil
	}
	if !maps.Equal(draft, x.Draft) || x.Errors == nil {
		return empty, ErrResponse
	}
	if len(x.Errors) > 0 {
		for key, e := range x.Errors {
			if _, ok := draft[key]; !ok || key == "version" || e == "" {
				return empty, ErrResponse
			}
		}
		if len(x.Zones)+len(x.Access) != 0 || x.Resolver != "" || x.NAT != "" || x.Uplink != "" {
			return empty, ErrResponse
		}
		return x, nil
	}
	zones, rules := 2, 7
	if draft["dmz_mode"] == "off" {
		zones, rules = 1, 3
	}
	if len(x.Zones) != zones || len(x.Access) != rules || len(x.Notes) == 0 || x.Resolver == "" || x.NAT == "" || x.Uplink == "" {
		return empty, ErrResponse
	}
	for i, z := range x.Zones {
		if z.Name != []string{"LAN", "DMZ"}[i] || z.Interface == "" || z.Network == "" || z.Gateway == "" || z.DNS != z.Gateway || z.NTP != z.Gateway || z.Pool == "" || z.IPv6 == "" {
			return empty, ErrResponse
		}
	}
	for _, a := range x.Access {
		if a.From == "" || a.To == "" || a.Decision == "" {
			return empty, ErrResponse
		}
	}
	return x, nil
}

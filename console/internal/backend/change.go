// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

type ChangeRequest struct {
	Version           int    `json:"version"`
	Operation         string `json:"operation"`
	Session           string `json:"session"`
	Epoch             string `json:"epoch"`
	Sequence          string `json:"sequence"`
	ConfirmedRevision string `json:"confirmed_revision"`
	Plan              string `json:"plan"`
	CandidateRevision string `json:"candidate_revision"`
	Policy            string `json:"policy"`
	Disconnect        bool   `json:"disconnect"`
}
type ChangeResult struct {
	Version           int    `json:"version"`
	State             string `json:"state"`
	Epoch             string `json:"epoch"`
	Sequence          string `json:"sequence"`
	ConfirmedRevision string `json:"confirmed_revision"`
	Plan              string `json:"plan"`
	CandidateRevision string `json:"candidate_revision"`
	Endpoint          string `json:"endpoint"`
	Diff              string `json:"diff"`
	Exposure          string `json:"exposure"`
	Native            string `json:"native"`
}

var ErrStale = errors.New("firewall change conflict")
var ErrPolicy = errors.New("invalid policy")

// Pin the verifier from the operator's startup input. The browser cannot
// provide a destination and even an unexpected backend host is refused.
func (c *Client) EnableChanges(directory, authority string) error {
	target := authority
	if !strings.Contains(target, ":") || strings.HasSuffix(target, "]") {
		target += ":443"
	}
	ap, e := netip.ParseAddrPort(target)
	if e != nil || ap.String() != target || ap.Port() == 0 || !ap.Addr().IsGlobalUnicast() || ap.Addr().Zone() != "" || ap.Addr().Is4In6() || ap.Port() == 443 && target == authority {
		return ErrQuery
	}
	token, e := privatefile.Load(directory, "changes.token")
	if e != nil || token == c.token {
		return ErrQuery
	}
	c.changeToken, c.verifier = token, authority
	return nil
}
func (c *Client) ChangesEnabled() bool            { return c.changeToken != "" && c.verifier != "" }
func (c *Client) SeparateLogin(value string) bool { return value != c.changeToken && value != c.token }
func (c *Client) Change(ctx context.Context, q ChangeRequest) (ChangeResult, error) {
	var empty ChangeResult
	b, e := json.Marshal(q)
	if e != nil || len(b) > 1<<20 || !c.ChangesEnabled() {
		return empty, ErrQuery
	}
	req, e := http.NewRequestWithContext(ctx, "POST", "http://"+c.endpoint+"/api/v1/firewall-change", bytes.NewReader(b))
	if e != nil {
		return empty, ErrQuery
	}
	req.Host = c.authority
	req.Header.Set("Authorization", "Bearer "+c.changeToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Arxwall-Request", "1")
	// Keep the short observation deadlines. Only this bounded change request
	// waits for a full guardian source read and independent compilation.
	transport, ok := c.http.Transport.(*http.Transport)
	if !ok {
		return empty, ErrConnection
	}
	isolated := transport.Clone()
	isolated.ResponseHeaderTimeout = 21 * time.Second
	client := &http.Client{Transport: isolated, Timeout: 22 * time.Second, CheckRedirect: c.http.CheckRedirect}
	res, e := client.Do(req)
	if e != nil {
		return empty, ErrConnection
	}
	defer res.Body.Close()
	if res.StatusCode == 409 {
		return empty, ErrStale
	}
	if res.StatusCode == 422 {
		return empty, ErrPolicy
	}
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/json" || res.Header.Get("Cache-Control") != "no-store" {
		return empty, ErrResponse
	}
	b, e = io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	var r ChangeResult
	if e != nil || len(b) > 2<<20 || json.Unmarshal(b, &r) != nil {
		return empty, ErrResponse
	}
	exact, e := json.Marshal(r)
	if e != nil || !bytes.Equal(append(exact, '\n'), b) || !r.valid(q, c.verifier) {
		return empty, ErrResponse
	}
	return r, nil
}
func changeID(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" && strings.Trim(s, "0") != ""
}
func revision(s string) bool { return strings.HasPrefix(s, "sha256:") && changeID(s[7:]) }
func (r ChangeResult) valid(q ChangeRequest, verifier string) bool {
	n, e := strconv.ParseUint(r.Sequence, 10, 64)
	if e != nil || strconv.FormatUint(n, 10) != r.Sequence || !changeID(r.Epoch) || !revision(r.ConfirmedRevision) || r.Version != 1 {
		return false
	}
	if q.Operation == "withdraw" || q.Operation == "status" {
		if q.Disconnect || q.Policy != "" || r.Plan != q.Plan || r.CandidateRevision != q.CandidateRevision || r.Epoch != q.Epoch || r.Endpoint != "" || !revision(q.ConfirmedRevision) || q.ConfirmedRevision == q.CandidateRevision {
			return false
		}
		switch r.State {
		case "closed":
			if r.Sequence != q.Sequence || r.ConfirmedRevision != q.ConfirmedRevision {
				return false
			}
		case "confirmed", "restored":
			previous, err := strconv.ParseUint(q.Sequence, 10, 64)
			if q.Operation != "status" || err != nil || strconv.FormatUint(previous, 10) != q.Sequence || n < 2 || n-2 != previous ||
				r.State == "restored" && r.ConfirmedRevision != q.ConfirmedRevision {
				return false
			}
		default:
			return false
		}
	}
	if q.Operation == "open" || q.Operation == "plan" {
		if r.Epoch != q.Epoch || r.Sequence != q.Sequence || r.ConfirmedRevision != q.ConfirmedRevision {
			return false
		}
	}
	if r.State != "review" && (r.Diff != "" || r.Native != "" || r.Exposure != "") {
		return false
	}
	if r.State == "current" {
		return q.Operation == "current" && r.Plan == "" && r.CandidateRevision == "" && r.Endpoint == ""
	}
	if !revision(r.CandidateRevision) {
		return false
	}
	if r.State == "compiling" {
		return (q.Operation == "plan" || q.Operation == "check") && r.Plan == "" && r.Endpoint == ""
	}
	if !changeID(r.Plan) {
		return false
	}
	switch r.State {
	case "review":
		return q.Operation == "check" && r.Endpoint == verifier && r.Native != "" && json.Valid([]byte(r.Diff)) && json.Valid([]byte(r.Exposure))
	case "handoff":
		return q.Operation == "open" && r.Endpoint == verifier && q.Plan == r.Plan && q.CandidateRevision == r.CandidateRevision && q.Disconnect
	case "closed":
		return (q.Operation == "check" || q.Operation == "withdraw" || q.Operation == "status") && r.Endpoint == "" && r.ConfirmedRevision != r.CandidateRevision
	case "confirmed", "restored":
		return (q.Operation == "check" || q.Operation == "status") && r.Endpoint == "" && (r.State == "confirmed") == (r.CandidateRevision == r.ConfirmedRevision)
	}
	return false
}

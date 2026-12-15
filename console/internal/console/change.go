// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type changeClient interface {
	Change(context.Context, backend.ChangeRequest) (backend.ChangeResult, error)
}
type changePage struct {
	Summary                         *reviewSummary
	Result                          backend.ChangeResult
	Policy, Failure, Apply, Confirm string
	Retry                           bool
}

func prettyChange(raw string) string {
	var out bytes.Buffer
	if json.Indent(&out, []byte(raw), "", "  ") != nil || out.Len() > 512<<10 {
		return raw
	}
	return out.String()
}

func (h *handler) change(w http.ResponseWriter, r *http.Request, s session) {
	if h.changes == nil {
		deny(w, 404)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		deny(w, 400)
		return
	}
	binding := sha256.Sum256([]byte("arxwall-console-review-v1\n" + s.csrf))
	q := backend.ChangeRequest{Version: 1, Operation: "current", Session: hex.EncodeToString(binding[:])}
	if r.Method == "POST" {
		if len(r.Header.Values("Content-Type")) != 1 || len(r.TransferEncoding) != 0 || r.ContentLength < 1 || r.ContentLength > 1<<20 {
			deny(w, 400)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if r.ParseForm() != nil {
			deny(w, 400)
			return
		}
		q.Operation = r.PostForm.Get("action")
		fields := []string{"csrf", "action"}
		switch q.Operation {
		case "plan":
			fields = append(fields, "epoch", "sequence", "confirmed", "policy")
		case "open":
			fields = append(fields, "epoch", "sequence", "confirmed", "plan", "candidate", "disconnect")
		case "check":
		default:
			deny(w, 400)
			return
		}
		v, ok := form(w, r, fields...)
		if !ok || subtle.ConstantTimeCompare([]byte(v.Get("csrf")), []byte(s.csrf)) != 1 {
			deny(w, 403)
			return
		}
		q.Epoch = v.Get("epoch")
		q.Sequence = v.Get("sequence")
		q.ConfirmedRevision = v.Get("confirmed")
		q.Plan = v.Get("plan")
		q.CandidateRevision = v.Get("candidate")
		q.Policy = v.Get("policy")
		q.Disconnect = v.Get("disconnect") == "all-states"
		if q.Operation == "open" && !q.Disconnect {
			deny(w, 400)
			return
		}
	}
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(24 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		deny(w, 503)
		return
	}
	result, e := h.changes.Change(r.Context(), q)
	page := &changePage{Result: result}
	status := 200
	if e != nil {
		status = 503
		page.Failure = "Outcome unknown. The guardian pauses status reads during LAN review and activation. Keep the original deadline. Check again after settlement or use the recovery console. Do not resubmit."
		page.Retry = true
		if errors.Is(e, backend.ErrStale) {
			status = 409
			page.Failure = "No matching current review. Check the installed policy before starting again."
		} else if errors.Is(e, backend.ErrPolicy) && q.Operation == "plan" {
			status = 422
			page.Failure = "Check the policy v1 JSON and make sure it changes the confirmed policy."
			page.Policy = q.Policy
			page.Result = backend.ChangeResult{State: "current", Epoch: q.Epoch, Sequence: q.Sequence, ConfirmedRevision: q.ConfirmedRevision}
		}
	} else if result.State == "review" {
		page.Summary = summaryOf(result)
		page.Result.Diff = prettyChange(result.Diff)
		page.Result.Exposure = prettyChange(result.Exposure)
	} else if result.State == "handoff" {
		page.Apply = "https://" + result.Endpoint + "/apply"
		page.Confirm = "https://" + result.Endpoint + "/confirm"
	}
	h.render(w, status, "page", viewData{Title: "Firewall changes", Path: r.URL.Path, Nav: navigation(r.URL.Path), CSRF: s.csrf, Change: page})
}

// Counts describe changed policy objects. Exposure rows describe the whole
// candidate so a service-only change cannot hide an unchanged publication.
type reviewSummary struct {
	Rules, Services, Zones, Translations []json.RawMessage
	Management                           *struct {
		Before, After struct {
			Sources []string `json:"source_cidrs"`
		}
	} `json:"management_path"`
	Exposure struct {
		Management struct {
			Sources []string `json:"source_cidrs"`
		}
		Translations []struct {
			Disposition string
			Intent      struct {
				Kind, Protocol string
				Address        string `json:"external_address"`
				Port           int    `json:"external_port"`
				Target         string `json:"target_address"`
				TargetPort     int    `json:"target_port"`
			}
		}
	}
}

func summaryOf(r backend.ChangeResult) *reviewSummary {
	var s reviewSummary
	if json.Unmarshal([]byte(r.Diff), &s) != nil || json.Unmarshal([]byte(r.Exposure), &s.Exposure) != nil ||
		len(s.Exposure.Management.Sources) == 0 || s.Rules == nil || s.Services == nil || s.Zones == nil || s.Translations == nil {
		return nil
	}
	return &s
}

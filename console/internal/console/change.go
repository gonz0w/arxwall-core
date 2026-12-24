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
	Follow                          *backend.ChangeRequest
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
		case "open", "withdraw", "status":
			fields = append(fields, "epoch", "sequence", "confirmed", "plan", "candidate")
			if q.Operation == "open" {
				fields = append(fields, "disconnect")
			}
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
		if q.Operation == "withdraw" || q.Operation == "status" || q.Operation == "open" {
			page.Follow = &q
			if q.Operation == "withdraw" {
				page.Failure = "Withdrawal unverified. Check this review’s status or use the recovery console. Do not repeat either action."
			}
		}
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
		if page.Summary == nil {
			status = http.StatusServiceUnavailable
			page = &changePage{Failure: "Review unavailable. The policy comparison or exposure report is incomplete or inconsistent. Check change status again before proceeding.", Retry: true}
		} else {
			page.Result.Diff = prettyChange(result.Diff)
			page.Result.Exposure = prettyChange(result.Exposure)
		}
	} else if result.State == "handoff" {
		page.Follow = &q
		page.Apply = "https://" + result.Endpoint + "/apply"
		page.Confirm = "https://" + result.Endpoint + "/confirm"
	}
	h.render(w, status, "page", viewData{Title: "Firewall changes", Path: r.URL.Path, Nav: navigation(r.URL.Path), CSRF: s.csrf, Change: page})
}

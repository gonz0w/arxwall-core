// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gonz0w/arxwall-core/internal/policy"
)

type changeRequest struct {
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
type changeResult struct {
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

// One retained attempt per foreground process. The private key never
// travels to the Console. Only the guardian can register a job.
type changeRelay struct {
	principal  [32]byte
	credential Credential
	exchange   func(context.Context, []byte, int) ([]byte, error)
	mu         sync.Mutex
	active     *changeAttempt
}
type changeAttempt struct {
	session, key string
	base         [72]byte
	result       changeResult
}

var errConflict = errors.New("firewall review no longer current")
var errInvalidPolicy = errors.New("invalid firewall policy")

func (h *handler) serveChange(w http.ResponseWriter, r *http.Request) {
	c := h.changes
	v := r.Header.Values("Authorization")
	if len(v) != 1 || !strings.HasPrefix(v[0], "Bearer ") || !c.credential.accepts(strings.TrimPrefix(v[0], "Bearer ")) {
		if !h.failures.allow(time.Now()) {
			deny(w, 429, "authentication_throttled", "Try again later.")
			return
		}
		deny(w, 403, "operation_forbidden", "Operation forbidden.")
		return
	}
	bad := func() { deny(w, 400, "invalid_request", "Invalid change request.") }
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("X-Arxwall-Request")) != 1 || r.Header.Get("X-Arxwall-Request") != "1" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.ContentLength < 1 || r.ContentLength > 1<<20 {
		bad()
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var q changeRequest
	if e != nil || int64(len(raw)) != r.ContentLength || json.Unmarshal(raw, &q) != nil {
		bad()
		return
	}
	exact, e := json.Marshal(q)
	if e != nil || !bytes.Equal(exact, raw) || !q.valid() {
		bad()
		return
	}
	// The source view can take several bounded, independently checked reads.
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(20 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		deny(w, 503, "change_unknown", "Review unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	doc, e := c.run(ctx, q)
	switch e {
	case nil:
		send(w, 200, doc)
	case errConflict:
		deny(w, 409, "change_conflict", "Review expired or policy changed.")
	case errInvalidPolicy:
		deny(w, 422, "policy_invalid", "Check the policy and proposed change.")
	default:
		deny(w, 503, "change_unknown", "Check status before any further action.")
	}
}

func (q changeRequest) valid() bool {
	if _, e := planningHex(q.Session); q.Version != 1 || e != nil {
		return false
	}
	initial := changeRequest{Version: 1, Operation: q.Operation, Session: q.Session}
	switch q.Operation {
	case "current", "check":
		return q == initial
	case "plan", "open", "withdraw", "status":
		if len(q.Epoch) != 64 || len(q.Sequence) > 20 || len(q.ConfirmedRevision) != 71 {
			return false
		}
		if q.Operation == "plan" {
			return len(q.Policy) > 0 && len(q.Policy) <= 256<<10 && !q.Disconnect && q.Plan == "" && q.CandidateRevision == ""
		}
		return q.Policy == "" && q.Disconnect == (q.Operation == "open") && len(q.Plan) == 64 && len(q.CandidateRevision) == 71
	}
	return false
}
func currentResult(d planningAuthority) changeResult {
	return changeResult{Version: 1, State: "current", Epoch: d.Epoch, Sequence: d.Sequence, ConfirmedRevision: d.ConfirmedRevision}
}
func (q changeRequest) matches(r changeResult) bool {
	return q.Epoch == r.Epoch && q.Sequence == r.Sequence && q.ConfirmedRevision == r.ConfirmedRevision
}
func (c *changeRelay) current(ctx context.Context) (changeResult, []byte, error) {
	req := authorityRequest()
	raw, e := c.exchange(ctx, req[:], 256)
	if e != nil {
		return changeResult{}, nil, ErrPlanning
	}
	// This path already authenticated the distinct relay principal. Only use
	// the confirmed tuple from the common parser, never its principal field.
	d, e := authorityDocument(c.principal, raw)
	if e != nil {
		return changeResult{}, nil, e
	}
	return currentResult(d.Authority), raw, nil
}

func (c *changeRelay) run(ctx context.Context, q changeRequest) (changeResult, error) {
	var empty changeResult
	if !c.mu.TryLock() {
		return empty, ErrPlanning
	}
	defer c.mu.Unlock()
	if q.Operation == "current" || q.Operation == "plan" {
		cur, raw, e := c.current(ctx)
		if e != nil || q.Operation == "current" {
			return cur, e
		}
		if !q.matches(cur) || raw[9] != 0 || binary.BigEndian.Uint64(raw[208:216]) > ^uint64(0)-2 {
			return empty, errConflict
		}
		candidate, e := policy.ParseCandidate([]byte(q.Policy))
		if e != nil || candidate.Revision() == cur.ConfirmedRevision {
			return empty, errInvalidPolicy
		}
		var key [32]byte
		rand.Read(key[:])
		a := &changeAttempt{session: q.Session, key: hex.EncodeToString(key[:]), result: cur}
		copy(a.base[:], raw[176:248])
		a.result.CandidateRevision = candidate.Revision()
		a.result.State = "compiling"
		c.active = a
		reply, e := c.exchange(ctx, a.intent(7, candidate.Canonical()), 256)
		if e != nil || len(reply) != 256 || string(reply[:8]) != "ARXGS02\n" {
			return empty, ErrPlanning
		}
		if reply[8] != 0 || reply[9] != 1 || planningNonzero(reply[10:176]) || !bytes.Equal(reply[176:248], a.base[:]) || planningNonzero(reply[248:]) {
			return empty, errConflict
		}
		return a.result, nil
	}
	a := c.active
	if a == nil || q.Session != a.session {
		return empty, errConflict
	}
	switch q.Operation {
	case "check":
		return c.check(ctx, a)
	case "status", "open", "withdraw":
		if !q.matches(a.result) || q.Plan == "" || q.Plan != a.result.Plan || q.CandidateRevision != a.result.CandidateRevision {
			return empty, errConflict
		}
		if q.Operation == "status" {
			if a.result.State != "handoff" && a.result.State != "withdrawing" {
				return empty, errConflict
			}
			return c.check(ctx, a)
		}
		if a.result.State != "review" || q.Disconnect != (q.Operation == "open") {
			return empty, errConflict
		}
		// Check the exact current attempt again. The guardian independently
		// checks the owner, context, key and grant before the first write.
		phase, id, e := c.attempt(ctx, a)
		if e != nil || phase != 2 || hex.EncodeToString(id) != q.Plan {
			return empty, errConflict
		}
		cur, raw, e := c.current(ctx)
		if e != nil || !q.matches(cur) || !readyMatches(raw, a) {
			return empty, errConflict
		}
		a.result.Diff = ""
		a.result.Exposure = ""
		a.result.Native = ""
		if q.Operation == "withdraw" {
			// Consume this decision before sending. A missing acknowledgement
			// allows read-only reconciliation, never a handoff or retransmit.
			a.result.State = "withdrawing"
			a.result.Endpoint = ""
			ack, err := c.exchange(ctx, a.intent(13, id), 256)
			if err != nil || !idleAt(ack, a) {
				return empty, ErrPlanning
			}
			phase, _, e := c.attempt(ctx, a)
			if e != nil || phase != 3 {
				return empty, ErrPlanning
			}
			return a.closed(), nil
		}
		a.result.State = "handoff"
		ack, e := c.exchange(ctx, a.intent(11, id), 256)
		if e != nil || !bytes.Equal(ack, raw) {
			return empty, ErrPlanning
		}
		return a.result, nil
	}
	return empty, errConflict
}

func (a *changeAttempt) intent(op byte, payload []byte) []byte {
	req := make([]byte, 160+len(payload))
	copy(req, "ARXGI02\n")
	req[8] = op
	binary.BigEndian.PutUint32(req[16:20], uint32(len(payload)))
	copy(req[24:88], a.key)
	copy(req[88:160], a.base[:])
	copy(req[160:], payload)
	return req
}
func (c *changeRelay) attempt(ctx context.Context, a *changeAttempt) (byte, []byte, error) {
	req := a.intent(9, nil)
	b, e := c.exchange(ctx, req, 192)
	if e != nil || len(b) != 192 || string(b[:8]) != "ARXGK01\n" || b[8] != 0 || planningNonzero(b[10:16]) || !bytes.Equal(req[24:160], b[16:152]) || planningNonzero(b[184:]) {
		return 0, nil, ErrPlanning
	}
	phase := b[9]
	if phase < 1 || phase > 6 || planningNonzero(b[152:184]) != (phase == 2 || phase == 5 || phase == 6) {
		return 0, nil, ErrPlanning
	}
	return phase, b[152:184], nil
}
func readyMatches(raw []byte, a *changeAttempt) bool {
	return raw[9] == 2 && hex.EncodeToString(raw[16:48]) == a.result.Plan && "sha256:"+hex.EncodeToString(raw[88:120]) == a.result.CandidateRevision && bytes.Equal(raw[176:248], a.base[:])
}
func (a *changeAttempt) closed() changeResult {
	r := a.result
	r.State = "closed"
	return r
}

func idleAt(raw []byte, a *changeAttempt) bool {
	return len(raw) == 256 && string(raw[:8]) == "ARXGS02\n" && !planningNonzero(raw[8:176]) &&
		bytes.Equal(raw[176:248], a.base[:]) && !planningNonzero(raw[248:])
}

func (c *changeRelay) check(ctx context.Context, a *changeAttempt) (changeResult, error) {
	var empty changeResult
	phase, id, e := c.attempt(ctx, a)
	if e != nil {
		return empty, ErrPlanning
	}
	if a.result.State == "withdrawing" {
		// Phase 3 is the original retired, unconsumed attempt. It says
		// nothing about why it closed. Also require unchanged idle authority.
		if phase != 3 {
			return empty, ErrPlanning
		}
		_, raw, err := c.current(ctx)
		if err != nil || !idleAt(raw, a) {
			return empty, ErrPlanning
		}
		return a.closed(), nil
	}
	if phase == 1 && a.result.State == "compiling" {
		return a.result, nil
	}
	if phase == 3 {
		return empty, errConflict
	}
	if phase == 2 && (a.result.State == "compiling" || a.result.State == "review") {
		r, e := c.review(ctx, a, id)
		if e != nil {
			return empty, e
		}
		a.result = r
		return r, nil
	}
	if a.result.State != "handoff" || phase < 5 || hex.EncodeToString(id) != a.result.Plan {
		return empty, ErrPlanning
	}
	cur, _, e := c.current(ctx)
	if e != nil || cur.Epoch != a.result.Epoch || cur.Sequence != strconv.FormatUint(binary.BigEndian.Uint64(a.base[32:40])+2, 10) {
		return empty, ErrPlanning
	}
	cur.Plan = a.result.Plan
	cur.CandidateRevision = a.result.CandidateRevision
	if phase == 5 && cur.ConfirmedRevision == a.result.CandidateRevision {
		cur.State = "confirmed"
		return cur, nil
	}
	if phase == 6 && cur.ConfirmedRevision == a.result.ConfirmedRevision {
		cur.State = "restored"
		return cur, nil
	}
	return empty, ErrPlanning
}

// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

type changeFunc func(context.Context, backend.ChangeRequest) (backend.ChangeResult, error)

func (f changeFunc) Change(ctx context.Context, q backend.ChangeRequest) (backend.ChangeResult, error) {
	return f(ctx, q)
}

func reviewResult() backend.ChangeResult {
	return backend.ChangeResult{
		State: "review", Epoch: "first", Sequence: "1", ConfirmedRevision: "original", CandidateRevision: "next", Plan: "plan1", Endpoint: "192.0.2.1",
		Native: "- old\n+ new",
		Diff:   `{"version":1,"base_revision":"original","candidate_revision":"next","management_path":null,"services":[],"zones":[],"rules":[],"translations":[]}`,
		Exposure: `{"version":1,"policy_revision":"next","pf_sha256":"sha256:` + strings.Repeat("a", 64) + `","coverage_gaps":["Check coverage <script>"],
			"management":{"source_cidrs":["192.0.2.10/32"]},"translations":[],
			"rules":[
			{"intent":{"id":"web","enabled":true,"action":"allow","family":"ipv4","service_id":"https","source":{"zone_id":"lan"},"destination":{"zone_id":"dmz"}},"service":{"id":"https","protocol":"tcp","ports":[{"first":443,"last":443}]},"source_cidrs":["192.0.2.25/32"],"destination_cidrs":["198.51.100.20/32"],"disposition":"emitted"},
			{"intent":{"id":"fallback","enabled":false,"action":"deny","family":"ipv4","service_id":"https","source":{"zone_id":"lan"},"destination":{"zone_id":"dmz"}},"service":{"id":"https","protocol":"tcp","ports":[{"first":443,"last":443}]},"source_cidrs":[],"destination_cidrs":[],"disposition":"disabled"}]}`,
	}
}

func TestIncompleteFirewallReview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	v := url.Values{"action": {"check"}, "csrf": {csrf}}
	for _, tc := range []struct{ from, to string }{
		{`"rules":[`, `"missing":[`}, {`"translations":[]`, `"translations":null`},
		{`"source_cidrs":["192.0.2.25/32"]`, `"source_cidrs":[]`},
		{`"policy_revision":"next"`, `"policy_revision":"other"`},
		{`"base_revision":"original"`, `"base_revision":"different"`},
		{`"management_path":null`, `"other":null`},
		{`"pf_sha256"`, `"missing_hash"`}, {`"coverage_gaps"`, `"missing_gaps"`},
		{`"enabled":true`, `"enabled":false`},
		{`"192.0.2.10/32"`, `""`},
		{`"disposition":"disabled"`, `"disposition":"unknown"`},
	} {
		r := reviewResult()
		r.Exposure = strings.Replace(r.Exposure, tc.from, tc.to, 1)
		r.Diff = strings.Replace(r.Diff, tc.from, tc.to, 1)
		h.changes = changeFunc(func(context.Context, backend.ChangeRequest) (backend.ChangeResult, error) { return r, nil })
		w := serve(h, request(h, "POST", "/access/changes", v.Encode(), cookie))
		body := w.Body.String()
		if w.Code != 503 || !strings.Contains(body, "Review unavailable") || strings.Contains(body, `value="open"`) || strings.Contains(body, "Management path unchanged") {
			t.Errorf("incomplete review for %s, HTTP %d", tc.from, w.Code)
		}
	}
}

func TestFirewallReviewEmptyAndTranslated(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	r := reviewResult()
	r.Exposure = strings.SplitN(r.Exposure, `"translations":`, 2)[0] + `"rules":[],"translations":[]}`
	h.changes = changeFunc(func(context.Context, backend.ChangeRequest) (backend.ChangeResult, error) { return r, nil })
	check := func(want int, terms ...string) {
		t.Helper()
		v := url.Values{"action": {"check"}, "csrf": {csrf}}
		w := serve(h, request(h, "POST", "/access/changes", v.Encode(), cookie))
		if w.Code != want {
			t.Fatalf("got HTTP %d, want %d", w.Code, want)
		}
		for _, term := range terms {
			if !strings.Contains(w.Body.String(), term) {
				t.Errorf("missing %q", term)
			}
		}
	}
	check(200, "No access rules in this proposal.", "Management path unchanged", `value="open"`)
	r.Diff = strings.Replace(r.Diff, `"management_path":null`, `"management_path":{"before":{"source_cidrs":["192.0.2.30/32"]},"after":{"source_cidrs":["192.0.2.10/32"]}}`, 1)
	r.Exposure = strings.Replace(r.Exposure, `"translations":[]`, `"translations":[
		{"intent":{"kind":"source-nat-ipv4","source_zone_id":"lan","egress_zone_id":"outside","translated_address":"198.51.100.1"},"disposition":"no_authorized_allow"}]`, 1)
	check(200, "Previous sources <code>192.0.2.30/32", "Proposed sources <code>192.0.2.10/32", "Source NAT from <code>lan", "No matching allow rule")
	r.Exposure = strings.Replace(r.Exposure, `"translated_address"`, `"missing"`, 1)
	check(503, "Review unavailable")
}

func TestFirewallChangeForms(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, formToken := signIn(t, h, token)
	const path = "/access/changes"
	get := func() int { return serve(h, request(h, "GET", path, "", cookie)).Code }
	if get() != 404 {
		t.Fatal("normal login admitted")
	}
	var calls int
	var binding string
	h.changes = changeFunc(func(_ context.Context, q backend.ChangeRequest) (backend.ChangeResult, error) {
		calls++
		if binding == "" {
			binding = q.Session
		}
		if len(binding) != 64 || binding != q.Session || binding == formToken {
			t.Fatal("session boundary")
		}
		r := backend.ChangeResult{Epoch: "first", Sequence: "1", ConfirmedRevision: "original", State: "current"}
		switch q.Operation {
		case "plan":
			if q.Policy != "{}" {
				t.Fatal("policy")
			}
			r.State = "compiling"
		case "check":
			r = reviewResult()
		case "open":
			if q.Plan != "plan1" || !q.Disconnect || q.ConfirmedRevision != "original" {
				t.Fatal("handoff request")
			}
			r.State = "handoff"
			r.Endpoint = "192.0.2.1"
		}
		return r, nil
	})
	if get() != 200 {
		t.Fatal("current")
	}
	post := func(v url.Values, want int, needle string) string {
		t.Helper()
		w := serve(h, request(h, "POST", path, v.Encode(), cookie))
		if w.Code != want || !strings.Contains(w.Body.String(), needle) || strings.Contains(w.Body.String(), "<script>") || strings.Contains(w.Body.String(), `name="secret"`) {
			t.Fatal("page", w.Code, want, needle)
		}
		return w.Body.String()
	}
	v := url.Values{"csrf": {formToken}, "action": {"plan"}, "epoch": {"first"}, "sequence": {"1"}, "confirmed": {"original"}, "policy": {"{}"}}
	post(v, 200, "Preparing your review")
	body := post(url.Values{"action": {"check"}, "csrf": {formToken}}, 200, "PF changes in rule order")
	for _, want := range []string{"Proposed rule order", "<code>web</code>", "<code>fallback</code>", "Disabled", "tcp 443", "Compiled PF digest", "120 seconds", "before PF changes", "Check coverage &lt;script&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing review text %q", want)
		}
	}
	if strings.Index(body, "<code>web</code>") >= strings.Index(body, "<code>fallback</code>") {
		t.Error("rule order")
	}

	v.Del("policy")
	v.Set("action", "open")
	v.Set("plan", "plan1")
	v.Set("candidate", "next")
	post(v, 403, "Forbidden")
	v.Set("disconnect", "none")
	post(v, 400, "Bad Request")
	v.Set("disconnect", "all-states")
	v.Add("plan", "other")
	post(v, 403, "Forbidden")
	v.Set("plan", "plan1")
	v.Set("csrf", "wrong")
	post(v, 403, "Forbidden")
	v.Set("csrf", formToken)
	r := request(h, "POST", path, v.Encode(), cookie)
	r.Header.Set("Origin", "https://example.invalid")
	if serve(h, r).Code != http.StatusForbidden || calls != 3 {
		t.Fatal("invalid action reached relay")
	}
	handoff := post(v, 200, "https://192.0.2.1/confirm")
	if !strings.Contains(handoff, "30 seconds") || !strings.Contains(handoff, "120 seconds") || !strings.Contains(handoff, "before PF changes") {
		t.Fatal("handoff must distinguish challenge lifetime from rollback deadline")
	}
	if calls != 4 {
		t.Fatal("unexpected calls")
	}
}

func TestWithdrawReviewForms(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	const path = "/access/changes"
	calls := 0
	h.changes = changeFunc(func(_ context.Context, q backend.ChangeRequest) (backend.ChangeResult, error) {
		calls++
		r := reviewResult()
		if q.Operation == "check" {
			return r, nil
		}
		if q.Disconnect || q.Policy != "" || q.Plan != r.Plan || q.CandidateRevision != r.CandidateRevision || q.Epoch != r.Epoch || q.Sequence != r.Sequence || q.ConfirmedRevision != r.ConfirmedRevision {
			t.Fatal("review identity lost")
		}
		if q.Operation == "withdraw" && calls == 2 {
			return backend.ChangeResult{}, backend.ErrConnection
		}
		if q.Operation != "status" {
			t.Fatal("replayed decision")
		}
		r.State = "closed"
		r.Endpoint = ""
		r.Native = ""
		r.Diff = ""
		r.Exposure = ""
		return r, nil
	})
	v := url.Values{"csrf": {csrf}, "action": {"check"}}
	post := func(code int) string {
		t.Helper()
		w := serve(h, request(h, "POST", path, v.Encode(), cookie))
		if w.Code != code {
			t.Fatalf("HTTP %d, want %d", w.Code, code)
		}
		return w.Body.String()
	}
	if !strings.Contains(post(200), `value="withdraw"`) {
		t.Fatal("missing withdrawal form")
	}
	v = url.Values{"action": {"withdraw"}, "epoch": {"first"}, "sequence": {"1"}, "confirmed": {"original"}, "plan": {"plan1"}, "candidate": {"next"}, "csrf": {"invalid"}}
	post(403)
	v.Set("csrf", csrf)
	v.Set("disconnect", "all-states")
	post(403)
	v.Del("disconnect")
	v.Add("plan", "plan2")
	post(403)
	v.Set("plan", "plan1")
	body := post(503)
	if !strings.Contains(body, `value="status"`) || !strings.Contains(body, `value="plan1"`) || strings.Contains(body, `value="withdraw"`) || strings.Contains(body, `value="open"`) {
		t.Fatal("uncertain response exposed another decision")
	}
	v.Set("action", "status")
	body = post(200)
	if !strings.Contains(body, "Review closed") || strings.Contains(body, "Policy confirmed") || strings.Contains(body, "Previous policy restored") || strings.Contains(body, `value="open"`) || calls != 3 {
		t.Fatal("ambiguous closure")
	}
}

func TestFirewallChangeLogin(t *testing.T) {
	root := t.TempDir()
	if os.Chmod(root, 0700) != nil || privatefile.Create(root) != nil || privatefile.CreateOperator(root) != nil {
		t.Fatal("login fixture")
	}
	observer, e := privatefile.Load(root, "console.token")
	if e != nil {
		t.Fatal(e)
	}
	operator, e := privatefile.Load(root, "operator.token")
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"management.token", "changes.token"} {
		v, e := privatefile.Random()
		if e != nil || os.WriteFile(filepath.Join(root, name), []byte(v+"\n"), 0600) != nil {
			t.Fatal(name)
		}
	}
	client, e := backend.New(root, "127.0.0.1:8181", "")
	if e != nil {
		t.Fatal(e)
	}
	old, e := newAuth(root, client)
	if e != nil || !old.accepts(observer) || old.accepts(operator) {
		t.Fatal("default role")
	}
	for _, bad := range []string{"localhost", "127.0.0.1", "192.0.2.1:443", "192.0.2.1/confirm", "[::1]", "192.0.2.1@other"} {
		if client.EnableChanges(root, bad) == nil {
			t.Fatal("invalid verifier")
		}
	}
	if client.EnableChanges(root, "192.0.2.1") != nil {
		t.Fatal("pin")
	}
	active, e := newAuth(root, client)
	if e != nil || !active.accepts(operator) || active.accepts(observer) {
		t.Fatal("operator role")
	}
	if os.WriteFile(filepath.Join(root, "operator.token"), []byte(observer+"\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	if _, e := newAuth(root, client); e == nil {
		t.Fatal("reused login")
	}
}

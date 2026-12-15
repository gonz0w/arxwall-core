// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type changeFunc func(context.Context, backend.ChangeRequest) (backend.ChangeResult, error)

func (f changeFunc) Change(ctx context.Context, q backend.ChangeRequest) (backend.ChangeResult, error) {
	return f(ctx, q)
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
			r.State = "review"
			r.Endpoint = "192.0.2.1"
			r.Diff = `{"change":"<script>"}`
			r.Native = "block"
			r.Plan = "plan1"
			r.CandidateRevision = "next"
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
	post(url.Values{"action": {"check"}, "csrf": {formToken}}, 200, "PF changes in rule order")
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
	if !strings.Contains(handoff, "30 seconds") || !strings.Contains(handoff, "120 seconds") {
		t.Fatal("handoff must distinguish challenge lifetime from rollback deadline")
	}
	if calls != 4 {
		t.Fatal("unexpected calls")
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

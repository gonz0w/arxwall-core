// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/policycompiler"
)

// Fixed public compiler vectors, with the OS/guardian transport intercepted.
type changeFixture struct {
	base, ready, view, request []byte
	policy                     string
	phase                      byte
	opens                      int
	lost                       bool
}

func newChangeFixture(t *testing.T) *changeFixture {
	t.Helper()
	read := func(name string) ([]byte, *policycompiler.Baseline) {
		data, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		b, e := policycompiler.ReadBaseline(bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		return data, b
	}
	_, old := read("../policycompiler/testdata/initial-baseline.bin")
	// The appliance can assign different interface indices on a later boot.
	// A reconstruction with today's facts cannot prove the original bundle.
	previousFacts := bytes.Replace(old.DeclaredFacts(), []byte(`"index":2`), []byte(`"index":12`), 1)
	if bytes.Equal(previousFacts, old.DeclaredFacts()) {
		t.Fatal("old facts fixture")
	}
	req := binary.BigEndian.AppendUint32([]byte("ARXCQ01\n"), uint32(len(old.Policy())))
	req = binary.BigEndian.AppendUint32(req, uint32(len(previousFacts)))
	req = append(req, old.Policy()...)
	req = append(req, previousFacts...)
	var previous bytes.Buffer
	if err := policycompiler.Compile(bytes.NewReader(req), &previous); err != nil {
		t.Fatal(err)
	}
	older := previous.Bytes()
	frame, next := read("../../native/guardian/tests/testdata/pending-candidate.bin")
	f := &changeFixture{base: make([]byte, 256), view: make([]byte, 512), policy: string(next.Policy())}
	copy(f.base, "ARXGS02\n")
	f.base[176] = 7
	hash := func(to, raw []byte) { sum := sha256.Sum256(raw); copy(to, sum[:]) }
	hash(f.base[216:], append([]byte("arxwall-policy-v1\n"), old.Policy()...))
	r := bytes.Clone(f.base)
	r[9] = 2
	r[16] = 1
	copy(r[48:88], r[176:216])
	hash(r[88:], append([]byte("arxwall-policy-v1\n"), next.Policy()...))
	hash(r[120:], frame)
	binary.BigEndian.PutUint64(r[152:], uint64(5*time.Minute)+1)
	r[167] = 1
	f.ready = r
	v := f.view
	copy(v, "ARXGV02\n")
	copy(v[16:], r[16:48])
	copy(v[48:], r[176:248])
	hash(v[120:], older)
	copy(v[152:], r[88:152])
	copy(v[216:], "openbsd-7.9-routed-static-publish-v1")
	v[280] = 1
	v[312] = 1
	v[376] = 1
	hash(v[344:], next.PF())
	copy(v[408:], "observed-openbsd80-static-v1")
	for i, b := range [][]byte{old.Policy(), next.Policy(), next.DeclaredFacts(), previousFacts} {
		binary.BigEndian.PutUint32(f.view[480+4*i:], uint32(len(b)))
		f.view = append(f.view, b...)
	}
	return f
}

func (f *changeFixture) exchange(_ context.Context, req []byte, _ int) ([]byte, error) {
	if len(req) < 160 || string(req[:8]) != "ARXGI02\n" {
		return nil, ErrPlanning
	}
	switch req[8] {
	case 3:
		if f.phase == 2 {
			return f.ready, nil
		}
		r := bytes.Clone(f.base)
		if f.phase >= 5 {
			r[215] = 2
		}
		if f.phase == 5 {
			copy(r[216:], f.ready[88:120])
		}
		return r, nil
	case 7:
		if f.phase != 0 || !bytes.Equal(req[88:160], f.base[176:248]) || string(req[160:]) != f.policy {
			return nil, ErrPlanning
		}
		f.request = bytes.Clone(req)
		f.phase = 2
		r := bytes.Clone(f.base)
		r[9] = 1
		return r, nil
	case 12:
		if !bytes.Equal(req[88:120], f.ready[16:48]) {
			return nil, ErrPlanning
		}
		return f.view, nil
	case 9:
		if !bytes.Equal(req[24:160], f.request[24:160]) {
			return nil, ErrPlanning
		}
		r := make([]byte, 192)
		copy(r, "ARXGK01\n")
		r[9] = f.phase
		copy(r[16:], req[24:160])
		if f.phase == 2 || f.phase >= 5 {
			copy(r[152:], f.ready[16:48])
		}
		return r, nil
	case 11:
		f.opens++
		if f.lost || !bytes.Equal(req[24:160], f.request[24:160]) || !bytes.Equal(req[160:], f.ready[16:48]) {
			return nil, ErrPlanning
		}
		return f.ready, nil
	}
	return nil, ErrPlanning
}

func TestFirewallChangeFlow(t *testing.T) {
	for _, phase := range []byte{5, 6} {
		f := newChangeFixture(t)
		c := &changeRelay{principal: [32]byte{1}, exchange: f.exchange}
		ctx := context.Background()
		session := strings.Repeat("1", 64)
		q := changeRequest{Version: 1, Operation: "current", Session: session}
		cur, e := c.run(ctx, q)
		if e != nil {
			t.Fatal(e)
		}
		q.Operation = "plan"
		q.Epoch = cur.Epoch
		q.Sequence = cur.Sequence
		q.ConfirmedRevision = cur.ConfirmedRevision
		q.Policy = f.policy
		if a, e := c.run(ctx, q); e != nil || a.State != "compiling" {
			t.Fatal("start", e)
		}
		check := changeRequest{Version: 1, Operation: "check", Session: session}
		f.view[344] ^= 1
		if _, e := c.run(ctx, check); e == nil {
			t.Fatal("corrupt native hash")
		}
		f.view[344] ^= 1
		whole := f.view
		f.view = whole[:len(whole)-int(binary.BigEndian.Uint32(whole[492:496]))]
		if _, err := c.run(ctx, check); err == nil {
			t.Fatal("accepted truncated facts")
		}
		f.view = whole
		r, e := c.run(ctx, check)
		if e != nil || r.State != "review" || r.Endpoint != "192.0.2.1" || !json.Valid([]byte(r.Diff)) || !strings.Contains(r.Exposure, "translations") || !strings.Contains(r.Native, "+ ") {
			t.Fatal("review", e, r.Endpoint)
		}
		q.Policy = ""
		q.Operation = "open"
		q.Plan = r.Plan
		q.CandidateRevision = r.CandidateRevision
		q.Disconnect = true
		for _, change := range []func(*changeRequest){
			func(b *changeRequest) { b.Session = strings.Repeat("3", 64) }, func(b *changeRequest) { b.Sequence = "1" }, func(b *changeRequest) { b.Plan = strings.Repeat("e", 64) }, func(b *changeRequest) { b.CandidateRevision = cur.ConfirmedRevision }, func(b *changeRequest) { b.Disconnect = false },
		} {
			b := q
			change(&b)
			if _, e := c.run(ctx, b); e == nil || f.opens != 0 {
				t.Fatal("substituted open")
			}
		}
		f.ready[215] = 1
		if _, e := c.run(ctx, q); e == nil || f.opens != 0 {
			t.Fatal("open after drift")
		}
		f.ready[215] = 0
		f.lost = phase == 6
		opened, e := c.run(ctx, q)
		if f.lost != (e != nil) || !f.lost && opened.State != "handoff" {
			t.Fatal("handoff")
		}
		if _, e = c.run(ctx, q); e == nil || f.opens != 1 {
			t.Fatal("replay")
		}
		f.phase = 4
		if _, e = c.run(ctx, check); e == nil {
			t.Fatal("uncertain job reported terminal")
		}
		f.phase = phase
		done, e := c.run(ctx, check)
		if e != nil || done.Sequence != "2" || done.State != map[byte]string{5: "confirmed", 6: "restored"}[phase] {
			t.Fatal("settlement", e)
		}
	}
}

func TestFirewallChangeHTTP(t *testing.T) {
	h, _ := testHandler()
	f := newChangeFixture(t)
	token := strings.Repeat("A", 43)
	if h.credential.accepts(token) {
		t.Fatal("fixture reused observation bearer")
	}
	h.changes = &changeRelay{principal: [32]byte{1}, exchange: f.exchange, credential: Credential{valid: true, verifier: sha256.Sum256([]byte(token))}}
	q := changeRequest{Version: 1, Operation: "current", Session: strings.Repeat("3", 64)}
	raw, _ := json.Marshal(q)
	call := func(b []byte, credential string, browser bool) int {
		return request(h, "POST", "/api/v1/firewall-change", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+credential)
			if browser {
				r.Header.Set("Origin", "http://"+r.Host)
			}
			r.Header.Set("X-Arxwall-Request", "1")
			r.Header.Set("Content-Type", "application/json")
			r.ContentLength = int64(len(b))
			r.Body = io.NopCloser(bytes.NewReader(b))
		}).Code
	}
	if call(raw, token, false) != 200 || call(raw, testToken, false) != 403 || call(raw, token, true) != 403 {
		t.Fatal("credential boundary")
	}
	if call(bytes.Replace(raw, []byte("{"), []byte(`{"version":1,`), 1), token, false) != 400 {
		t.Fatal("duplicate")
	}
}

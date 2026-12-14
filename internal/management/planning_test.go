// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPlanningObservationVerifier(t *testing.T) {
	token := strings.Repeat("A", 43)
	digest := sha256.Sum256([]byte(token))
	value := hex.EncodeToString(digest[:])
	c, err := parseObservationVerifier([]byte(value + "\n"))
	if err != nil || !c.accepts(token) || c.accepts(strings.Repeat("B", 42)+"A") {
		t.Fatal("incorrect observation verifier")
	}
	for _, bad := range []string{"", value, value + "\n\n", strings.ToUpper(value) + "\n", strings.Repeat("0", 64) + "\n", "sha256:" + value + "\n", value + "\r\n", token + "\n"} {
		if c, err := parseObservationVerifier([]byte(bad)); err == nil || c.valid {
			t.Fatal("malformed observation verifier accepted")
		}
	}
}

// Synthetic profiles and frames do not establish installation custody.
func TestPlanningProfileClosedCanonicalFields(t *testing.T) {
	id, verifier := strings.Repeat("1", 64), strings.Repeat("2", 64)
	raw := `{"version":1,"principal":"` + id + `","verifier":"sha256:` + verifier + `"}`
	p, e := parsePlanningProfile([]byte(raw))
	if e != nil || hex.EncodeToString(p.principal[:]) != id || hex.EncodeToString(p.verifier[:]) != verifier {
		t.Fatal("canonical profile refused")
	}
	bad := []string{
		"", `{}`, raw + ` {}`, raw + `x`, strings.Repeat(" ", 4097),
		strings.Replace(raw, `"version":1`, `"version":1.0`, 1),
		strings.Replace(raw, `"version":1`, `"version":2`, 1),
		strings.Replace(raw, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(raw, `"principal"`, `"\u0070rincipal"`, 1),
		strings.Replace(raw, `"principal"`, `"scopes"`, 1),
		strings.Replace(raw, id, strings.Repeat("0", 64), 1),
		strings.Replace(raw, id, strings.Repeat("A", 64), 1),
		strings.Replace(raw, verifier, strings.Repeat("0", 64), 1),
		strings.Replace(raw, `sha256:`, `SHA256:`, 1),
		strings.Replace(raw, `"verifier":"sha256:`+verifier+`"`, `"verifier":null`, 1),
	}
	for i, value := range bad {
		if _, e := parsePlanningProfile([]byte(value)); e == nil {
			t.Fatalf("accepted malformed profile %d", i)
		}
	}
}

func TestPlannerFormattingRedactsPointerAndCopiedValue(t *testing.T) {
	p := Planner{}
	p.profile.principal[0] = 7
	p.profile.verifier[0] = 9
	for _, value := range []any{p, &p} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if got := fmt.Sprintf(verb, value); got != "management.Planner{credential:redacted}" {
				t.Fatal("private profile escaped formatting redaction")
			}
		}
	}
}

func TestPlanningHTTPRefusalsShareExistingM1Limits(t *testing.T) {
	m1Text, plannerText := strings.Repeat("A", 43), strings.Repeat("B", 42)+"A"
	base := &handler{authority: "127.0.0.1:8181", credential: Credential{valid: true, verifier: sha256.Sum256([]byte(m1Text))},
		slots: make(chan struct{}, 32), failures: bucket{tokens: 20, capacity: 20, rate: 2, updated: time.Now()}}
	p := &Planner{profile: planningProfile{verifier: sha256.Sum256([]byte(plannerText))}}
	p.profile.principal[0] = 1
	for token, want := range map[string]int{m1Text: 404, plannerText: 401} {
		req := httptest.NewRequest(http.MethodGet, planningAuthorityPath, nil)
		req.Host = base.authority
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		base.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("unexpected default server response %d, want %d", w.Code, want)
		}
	}
	base.planner = p
	h := base
	// A synthetic profile is deliberately NOT a real loaded role/client. These
	// cases stop before any guardian call; no positive owner/provider is injected.
	cases := []struct {
		method, path, token string
		status              int
	}{
		{"GET", planningAuthorityPath, m1Text, 403},
		{"GET", planningAuthorityPath, "", 401},
		{"GET", planningAuthorityPath, plannerText, 503},
		{"POST", planningAuthorityPath, plannerText, 405},
		{"GET", planningAuthorityPath + "?x=1", plannerText, 400},
		{"GET", "/api/v1/%70olicy-authority", plannerText, 400},
		{"GET", "/api/v1/status", plannerText, 401},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Host = base.authority
		if c.token != "" {
			r.Header.Set("Authorization", "Bearer "+c.token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status || w.Header().Get("Cache-Control") != "no-store" || len(base.slots) != 0 {
			t.Fatalf("%s %s: status %d, expected %d", c.method, c.path, w.Code, c.status)
		}
	}
	for i := 0; i < 32; i++ {
		base.slots <- struct{}{}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://"+base.authority+planningAuthorityPath, nil))
	if w.Code != 429 || len(base.slots) != 32 {
		t.Fatal("a second handler allowance was created")
	}
}

func TestPlannerHashesBearerTextAndDoesNotReuseM1(t *testing.T) {
	// Canonical base64url of 32 zero bytes is a public synthetic token fixture.
	token := strings.Repeat("A", 43)
	p := planningProfile{verifier: sha256.Sum256([]byte(token))}
	p.principal[0] = 1
	if !p.accepts(token) || p.accepts(token+"=") || p.accepts("Bearer "+token) {
		t.Fatal("canonical bearer-text contract changed")
	}
	decodedHash := sha256.Sum256(make([]byte, 32))
	p.verifier = decodedHash
	if p.accepts(token) {
		t.Fatal("hashed decoded bytes instead of bearer text")
	}
	if p.distinctFrom(Credential{valid: true, verifier: decodedHash}) {
		t.Fatal("M1 verifier reuse admitted")
	}
	other := decodedHash
	other[0] ^= 1
	if !p.distinctFrom(Credential{valid: true, verifier: other}) || p.distinctFrom(Credential{}) {
		t.Fatal("credential class separation lost")
	}
}

func TestPlanningAuthorityUsesOnlyConfirmedData(t *testing.T) {
	var principal [32]byte
	principal[0] = 1
	raw := make([]byte, 256)
	copy(raw, "ARXGS02\n")
	raw[176], raw[216] = 2, 3
	for _, v := range []struct {
		seq  uint64
		want string
	}{{0, "0"}, {^uint64(0), "18446744073709551615"}} {
		binary.BigEndian.PutUint64(raw[208:216], v.seq)
		d, e := authorityDocument(principal, raw)
		if e != nil || d.Version != 1 || d.Principal != hex.EncodeToString(principal[:]) || d.Authority.Epoch != hex.EncodeToString(raw[176:208]) || d.Authority.Sequence != v.want || d.Authority.ConfirmedRevision != "sha256:"+hex.EncodeToString(raw[216:248]) {
			t.Fatal("incorrect confirmed tuple")
		}
	}
	raw[9] = 2
	raw[16], raw[48], raw[88], raw[120] = 1, 2, 9, 10
	copy(raw[80:88], raw[208:216])
	binary.BigEndian.PutUint64(raw[160:168], 17)
	binary.BigEndian.PutUint64(raw[152:160], 300000000017)
	ready, e := authorityDocument(principal, raw)
	if e != nil || ready.Authority.ConfirmedRevision != "sha256:"+hex.EncodeToString(raw[216:248]) {
		t.Fatal("READY lost confirmed revision")
	}
	body, e := json.Marshal(ready)
	if e != nil || bytes.Contains(body, []byte(hex.EncodeToString(raw[88:120]))) || bytes.Contains(body, []byte("candidate")) || bytes.Contains(body, []byte("verifier")) {
		t.Fatal("unexpected public material")
	}
	reject := func(input []byte) {
		t.Helper()
		if value, err := authorityDocument(principal, input); err == nil || value != (planningDocument{}) {
			t.Fatal("bad frame returned authority")
		}
	}
	for _, at := range []int{6, 8, 9, 10, 15, 48, 80, 152, 160, 168, 176, 208, 248, 255} {
		bad := bytes.Clone(raw)
		bad[at] ^= 1
		reject(bad)
	}
	for _, at := range []int{16, 48, 88, 120, 176, 216} {
		bad := bytes.Clone(raw)
		clear(bad[at : at+32])
		reject(bad)
	}
	for _, cut := range []int{0, 8, 176, 255} {
		reject(raw[:cut])
	}
	reject(append(raw, 0))
	for _, result := range []byte{1, 2, 3, 4, 255} {
		bad := bytes.Clone(raw)
		bad[8] = result
		reject(bad)
	}
	raw[9] = 0
	reject(raw)
	clear(raw[16:168])
	for _, phase := range []byte{1, 3, 4, 255} {
		raw[9] = phase
		reject(raw)
	}
	if got := authorityRequest(); len(got) != 160 || string(got[:9]) != "ARXGI02\n\x03" || !bytes.Equal(got[9:], make([]byte, 151)) {
		t.Fatal("request must only select AUTHORITY")
	}
}

func TestPlanningRequestBoundary(t *testing.T) {
	token := strings.Repeat("B", 42) + "A"
	h := &handler{authority: "127.0.0.1:8181", slots: make(chan struct{}, 1), planner: &Planner{profile: planningProfile{verifier: sha256.Sum256([]byte(token))}}}
	h.credential = testCredential()
	h.failures = bucket{tokens: 1, capacity: 1, updated: time.Now()}
	request := func(change func(*http.Request), want int) {
		t.Helper()
		r := httptest.NewRequest("GET", planningAuthorityPath, nil)
		r.Host = h.authority
		r.Header.Set("Authorization", "Bearer "+token)
		change(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "confirmed_revision") || len(h.slots) != 0 {
			t.Fatalf("status %d want %d", w.Code, want)
		}
	}
	request(func(r *http.Request) { r.Host = "example.invalid" }, 403)
	request(func(r *http.Request) { r.URL.Scheme = "http"; r.URL.Host = h.authority }, 403)
	request(func(r *http.Request) { r.Header.Set("Origin", "null") }, 403)
	request(func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, 403)
	request(func(r *http.Request) { r.URL.ForceQuery = true }, 400)
	request(func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, 400)
	request(func(r *http.Request) { r.ContentLength = 1 }, 400)
	request(func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+token) }, 401)
	request(func(r *http.Request) { r.Header.Del("Authorization"); r.URL.Path = "/api/v1/status" }, 429)
}

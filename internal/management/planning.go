// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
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
)

const planningAuthorityPath = "/api/v1/policy-authority"

var ErrPlanning = errors.New("planning read unavailable or unqualified")

// The observation file is a single canonical SHA-256 digest line. It cannot
// be substituted for the JSON planning profile or contain a bearer token.
func parseObservationVerifier(raw []byte) (Credential, error) {
	if len(raw) != 65 || raw[64] != '\n' {
		return Credential{}, ErrPlanning
	}
	v, e := planningHex(string(raw[:64]))
	if e != nil {
		return Credential{}, ErrPlanning
	}
	return Credential{verifier: v, valid: true}, nil
}

// A parsed profile alone is never an admitted principal.
type planningProfile struct{ principal, verifier [32]byte }

func planningNonzero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

func planningHex(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, ErrPlanning
	}
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 32 || hex.EncodeToString(b) != s || !planningNonzero(b) {
		return out, ErrPlanning
	}
	copy(out[:], b)
	return out, nil
}

func parsePlanningProfile(raw []byte) (planningProfile, error) {
	var p planningProfile
	if len(raw) == 0 || len(raw) > 4096 || bytes.IndexByte(raw, '\\') >= 0 {
		return p, ErrPlanning
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return p, ErrPlanning
	}
	seen := map[string]bool{}
	for d.More() {
		t, e = d.Token()
		key, ok := t.(string)
		if e != nil || !ok || seen[key] {
			return planningProfile{}, ErrPlanning
		}
		seen[key] = true
		v, e := d.Token()
		if e != nil {
			return planningProfile{}, ErrPlanning
		}
		if key == "version" {
			if v != json.Number("1") {
				return planningProfile{}, ErrPlanning
			}
			continue
		}
		s, ok := v.(string)
		if !ok {
			return planningProfile{}, ErrPlanning
		}
		switch key {
		case "principal":
			p.principal, e = planningHex(s)
		case "verifier":
			if !strings.HasPrefix(s, "sha256:") {
				return planningProfile{}, ErrPlanning
			}
			p.verifier, e = planningHex(strings.TrimPrefix(s, "sha256:"))
		default:
			return planningProfile{}, ErrPlanning
		}
		if e != nil {
			return planningProfile{}, ErrPlanning
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') || len(seen) != 3 || !seen["version"] || !seen["principal"] || !seen["verifier"] {
		return planningProfile{}, ErrPlanning
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return planningProfile{}, ErrPlanning
	}
	return p, nil
}

func (p planningProfile) accepts(token string) bool {
	if !validToken(token) {
		return false
	}
	h := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(h[:], p.verifier[:]) == 1
}

func (p planningProfile) distinctFrom(c Credential) bool {
	return c.valid && subtle.ConstantTimeCompare(c.verifier[:], p.verifier[:]) != 1
}

// Planner carries a separate read-only identity. Copies share the same
// single-flight guard, including a permanent refusal after an uncertain close.
type Planner struct {
	profile planningProfile
	reader  *authorityReader
}

type authorityReader struct {
	uid, gid  uint32
	mu        sync.Mutex
	uncertain bool
}

func (Planner) String() string { return "management.Planner{credential:redacted}" }

func (Planner) GoString() string { return "management.Planner{credential:redacted}" }

type planningAuthority struct {
	Epoch             string `json:"epoch"`
	Sequence          string `json:"sequence"`
	ConfirmedRevision string `json:"confirmed_revision"`
}

type planningDocument struct {
	Version   int               `json:"version"`
	Principal string            `json:"principal"`
	Authority planningAuthority `json:"authority"`
}

// Operation 3 has no payload, idempotency key or expected tuple. There is no
// operation selector, v1 fallback, automatic retry or plan creation here.
func authorityRequest() [160]byte {
	var req [160]byte
	copy(req[:], "ARXGI02\n")
	req[8] = 3
	return req
}

// Only the final current-authority region can supply the confirmed tuple.
// READY carries a different candidate whose context must also agree.
func authorityDocument(principal [32]byte, raw []byte) (planningDocument, error) {
	var empty planningDocument
	if principal == ([32]byte{}) || len(raw) != 256 || string(raw[:8]) != "ARXGS02\n" || raw[8] != 0 ||
		planningNonzero(raw[10:16]) || planningNonzero(raw[168:176]) || planningNonzero(raw[248:]) ||
		!planningNonzero(raw[176:208]) || !planningNonzero(raw[216:248]) {
		return empty, ErrPlanning
	}
	switch raw[9] {
	case 0: // IDLE
		if planningNonzero(raw[16:168]) {
			return empty, ErrPlanning
		}
	case 2: // READY, with the guardian's five-minute monotonic lifetime
		expires, created := binary.BigEndian.Uint64(raw[152:160]), binary.BigEndian.Uint64(raw[160:168])
		if !planningNonzero(raw[16:48]) || !planningNonzero(raw[88:120]) || !planningNonzero(raw[120:152]) ||
			!bytes.Equal(raw[48:88], raw[176:216]) || created == 0 || expires <= created || expires-created != uint64(5*time.Minute) {
			return empty, ErrPlanning
		}
	default:
		return empty, ErrPlanning
	}
	return planningDocument{Version: 1, Principal: hex.EncodeToString(principal[:]), Authority: planningAuthority{
		Epoch:             hex.EncodeToString(raw[176:208]),
		Sequence:          strconv.FormatUint(binary.BigEndian.Uint64(raw[208:216]), 10),
		ConfirmedRevision: "sha256:" + hex.EncodeToString(raw[216:248]),
	}}, nil
}

func (h *handler) serveAuthority(w http.ResponseWriter, r *http.Request) {
	values := r.Header.Values("Authorization")
	token := ""
	if len(values) == 1 && strings.HasPrefix(values[0], "Bearer ") {
		token = strings.TrimPrefix(values[0], "Bearer ")
	}
	if !h.planner.profile.accepts(token) {
		if h.credential.accepts(token) {
			deny(w, 403, "operation_forbidden", "Operation forbidden.")
			return
		}
		if !h.failures.allow(time.Now()) {
			w.Header().Set("Retry-After", "1")
			deny(w, 429, "authentication_throttled", "Authentication temporarily throttled.")
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="arxwall-policy-read"`)
		deny(w, 401, "authentication_required", "Authentication required.")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		deny(w, 405, "method_not_allowed", "Method refused.")
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		deny(w, 400, "invalid_request", "Request form refused.")
		return
	}

	doc, err := h.planner.readAuthority(r.Context())
	if err != nil {
		deny(w, 503, "policy_authority_unavailable", "Policy authority unavailable.")
		return
	}
	send(w, http.StatusOK, doc)
}

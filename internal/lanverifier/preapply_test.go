// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
)

func preapplyLiteral(t testing.TB) ([]byte, []byte) {
	t.Helper()
	h, e := os.ReadFile("testdata/preapply-bootstrap.bin")
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.ReadFile("../policycompiler/testdata/initial-baseline.bin")
	if e != nil {
		t.Fatal(e)
	}
	return h, f
}
func TestPreapplyIndependentWireAndArtifactRefusals(t *testing.T) {
	h, f := preapplyLiteral(t)
	raw, e := os.ReadFile("testdata/preapply-independent.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		HeaderSHA string   `json:"header_sha256"`
		PacketSHA string   `json:"packet_sha256"`
		ResultSHA []string `json:"result_sha256"`
	}
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	hash := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	if hash(h) != v.HeaderSHA || hash(append(bytes.Clone(h), f...)) != v.PacketSHA {
		t.Fatal("independent840/frame vector")
	}
	c, e := parsePreapply(h, f)
	if e != nil || c == nil || c.authority() != "192.0.2.1:8443" {
		t.Fatal("independent parsed DATA", e)
	}
	for i, code := range []byte{1, 2, 3} {
		if hash(c.result(code)) != v.ResultSHA[i] {
			t.Fatal("independent73 result", code)
		}
	}
	refuse := func(h, f []byte) {
		t.Helper()
		if _, e := parsePreapply(h, f); e == nil {
			t.Fatal("accepted malformed binding")
		}
	}
	refuse(h[:839], f)
	refuse(append(bytes.Clone(h), 0), f)
	refuse(h, f[:len(f)-1])
	refuse(h, append(bytes.Clone(f), 0))
	for _, offset := range []int{0, 8, 40, 72, 80, 112, 144, 176, 208, 240, 272, 304, 336, 368, 400, 464, 496, 528, 560, 592, 624, 625, 648, 656, 660, 664, 665, 671, 672, 680, 688, 696, 704, 736, 744, 776, 808} {
		x := bytes.Clone(h)
		x[offset] ^= 1
		refuse(x, f)
	}
	for _, offset := range []int{8, 12, 16, 20, 24, len(f) - 1} {
		x := bytes.Clone(f)
		x[offset] ^= 1
		refuse(h, x)
	}
	// All exports/response views stay bound to detached actual compiler DATA.
	before := bytes.Clone(c.parts[0])
	h[80] ^= 1
	f[24] ^= 1
	if !bytes.Equal(c.parts[0], before) {
		t.Fatal("input alias")
	}
}
func TestPreapplyAuthenticatesEveryViewAndExplicitDisconnect(t *testing.T) {
	h, f := preapplyLiteral(t)
	c, e := parsePreapply(h, f)
	if e != nil {
		t.Fatal(e)
	}
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	} // existing PUBLIC synthetic fixture
	secret := base64.RawURLEncoding.EncodeToString(raw)
	values := func() url.Values {
		return url.Values{"secret": {secret}, "challenge": {base64.RawURLEncoding.EncodeToString(c.nonce[:])}, "action": {"view"}, "view": {"summary"}}
	}
	request := func(path string, v url.Values) string {
		b := v.Encode()
		return "POST " + path + " HTTP/1.1\r\nHost: " + c.authority() + "\r\nOrigin: " + c.origin() + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(b)) + "\r\n\r\n" + b
	}
	eval := func(text string) (byte, []byte) {
		t.Helper()
		q, e := readPreapplyRequest(strings.NewReader(text))
		if e != nil {
			return denied, nil
		}
		a, _, b := c.evaluate(q)
		return a, b
	}
	a, b := eval("GET /apply HTTP/1.1\r\nHost: " + c.authority() + "\r\n\r\n")
	if a != display || bytes.Contains(b, []byte(hex.EncodeToString(h[336:368]))) || bytes.Contains(b, []byte("disconnecting ALL")) {
		t.Fatal("GET exposed candidate/context")
	}
	for i, view := range []string{"policy", "facts", "pf", "review"} {
		v := values()
		v.Set("view", view)
		a, b = eval(request("/apply/view", v))
		if a != display || !bytes.Equal(b, c.parts[i]) {
			t.Fatal("authenticated exact artifact", view)
		}
		v.Set("secret", "wrong")
		a, b = eval(request("/apply/view", v))
		if a != denied || bytes.Equal(b, c.parts[i]) {
			t.Fatal("unauthenticated artifact", view)
		}
	}
	v := values()
	a, b = eval(request("/apply/view", v))
	if a != display || !bytes.Contains(b, []byte("supplied/declared")) || bytes.Contains(b, []byte(secret)) {
		t.Fatal("trusted summary/secret retention")
	}
	delete(v, "view")
	v.Set("action", "apply")
	v.Set("disconnect", "all-states")
	a, _ = eval(request("/apply", v))
	if a != authenticatedConfirm {
		t.Fatal("explicit apply")
	}
	for _, key := range []string{"secret", "challenge", "action", "disconnect"} {
		x := url.Values{}
		for k, w := range v {
			x[k] = append([]string(nil), w...)
		}
		x.Del(key)
		a, _ = eval(request("/apply", x))
		if a != denied {
			t.Fatal("missing field", key)
		}
		x[key] = []string{"wrong"}
		a, _ = eval(request("/apply", x))
		if a != denied {
			t.Fatal("changed field", key)
		}
		x[key] = append(v[key], v[key]...)
		a, _ = eval(request("/apply", x))
		if a != denied {
			t.Fatal("duplicate field", key)
		}
	}
	for _, text := range []string{strings.Replace(request("/apply", v), c.origin(), "https://foreign.invalid", 1), strings.Replace(request("/apply", v), "Host:", "Cookie: x=y\r\nHost:", 1), strings.Replace(request("/apply", v), "/apply HTTP", "/apply?x=y HTTP", 1)} {
		a, _ = eval(text)
		if a != denied {
			t.Fatal("foreign/framing input")
		}
	}
}
func TestPreapplyBoundedCompleteResponseAndVersionedFinal(t *testing.T) {
	var out bytes.Buffer
	body := bytes.Repeat([]byte("x"), 2*1024*1024)
	if writePreapplyResponse(&out, 200, "text/plain; charset=utf-8", body) != nil || !bytes.HasSuffix(out.Bytes(), body) {
		t.Fatal("complete max artifact")
	}
	if writePreapplyResponse(&out, 200, "text/plain; charset=utf-8", append(body, 0)) == nil {
		t.Fatal("oversize artifact")
	}
	raw, e := os.ReadFile("testdata/final-v2-bootstrap.bin")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = parseBootstrap(raw); e == nil {
		t.Fatal("legacy accepted02")
	}
	c, e := parseBootstrapV2(raw)
	if e != nil || c.version != 2 || string(c.result(2)[:8]) != "ARXVA02\n" {
		t.Fatal("V2final", e)
	}
	if _, e = parseBootstrapV2(literal(t)); e == nil {
		t.Fatal("V2accepted01")
	}
	x := bytes.Clone(raw)
	x[464] ^= 1
	if _, e = parseBootstrapV2(x); e == nil {
		t.Fatal("V2initial enrollment transplant")
	}
	// Legacy's existing epoch-transplant refusal is untouched.
	x = literal(t)
	x[432] ^= 1
	if _, e = parseBootstrap(x); e == nil {
		t.Fatal("legacy epoch semantics weakened")
	}
}

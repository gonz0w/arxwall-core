// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
)

// These expectations precede the producer. The bootstrap and existing
// administrator record are public synthetic literals, never credentials.
func literal(t *testing.T) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/bootstrap.bin")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestBootstrapExactBindingAndRefusals(t *testing.T) {
	b := literal(t)
	c, e := parseBootstrap(b)
	if e != nil || c.authority() != "192.0.2.1:8443" || c.origin() != "https://192.0.2.1:8443" || c.sequence != 1 || c.expires != 32000000000 {
		t.Fatal("independent bootstrap")
	}
	refuse := func(b []byte) {
		t.Helper()
		if _, e := parseBootstrap(b); e == nil {
			t.Fatal("accepted malformed bootstrap")
		}
	}
	refuse(b[:527])
	refuse(append(bytes.Clone(b), 0))
	for _, at := range []int{0, 360, 393, 400, 416, 424} {
		x := bytes.Clone(b)
		x[at] ^= 1
		refuse(x)
	}
	for _, at := range []int{8, 40, 72, 104, 136, 168, 200, 232} {
		x := bytes.Clone(b)
		clear(x[at : at+32])
		refuse(x)
	}
	for _, at := range []int{328, 336, 344, 352} {
		x := bytes.Clone(b)
		clear(x[at : at+8])
		refuse(x)
	}
	for _, expiry := range []uint64{2000000000, 32000000001, 122000000000} {
		x := bytes.Clone(b)
		binary.BigEndian.PutUint64(x[352:360], expiry)
		refuse(x)
	}
	x := bytes.Clone(b)
	x[432] ^= 1
	refuse(x) // enrollment epoch cannot transplant
	x = bytes.Clone(b)
	x[464] ^= 1
	refuse(x) // enrollment initial commit cannot transplant
	for _, action := range []byte{display, authenticatedConfirm, denied} {
		r := c.result(action)
		if len(r) != 41 || string(r[:8]) != "ARXVA01\n" || !bytes.Equal(r[8:40], b[8:40]) || r[40] != action {
			t.Fatal("private result binding")
		}
	}
}
func TestIndependentFormRequiresExactExplicitFreshAuthentication(t *testing.T) {
	c, e := parseBootstrap(literal(t))
	if e != nil {
		t.Fatal(e)
	}
	get := "GET /confirm HTTP/1.1\r\nHost: 192.0.2.1:8443\r\n\r\n"
	r, e := readRequest(strings.NewReader(get))
	if e != nil {
		t.Fatal(e)
	}
	a, body := c.evaluate(r)
	if a != display || !strings.Contains(body, "type=\"password\"") || !strings.Contains(body, "name=\"action\" value=\"confirm\"") || strings.Contains(body, "c8b3df9e") {
		t.Fatal("independent bounded form")
	}
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	} // existing public synthetic class
	secret := base64.RawURLEncoding.EncodeToString(raw)
	values := url.Values{"secret": {secret}, "challenge": {base64.RawURLEncoding.EncodeToString(c.nonce[:])}, "action": {"confirm"}}
	request := func(v url.Values, origin, host string) string {
		b := v.Encode()
		return "POST /confirm HTTP/1.1\r\nHost: " + host + "\r\nOrigin: " + origin + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(b)) + "\r\n\r\n" + b
	}
	check := func(text string, want byte) {
		t.Helper()
		r, e := readRequest(strings.NewReader(text))
		if e != nil {
			if want != denied {
				t.Fatal(e)
			}
			return
		}
		a, _ := c.evaluate(r)
		if a != want {
			t.Fatal("unexpected request disposition")
		}
	}
	check(request(values, c.origin(), c.authority()), authenticatedConfirm)
	check(request(values, "https://foreign.invalid", c.authority()), denied)
	check(request(values, c.origin(), "foreign.invalid"), denied)
	for _, key := range []string{"secret", "challenge", "action"} {
		v := url.Values{}
		for k, x := range values {
			v[k] = append([]string(nil), x...)
		}
		v[key] = []string{"wrong"}
		check(request(v, c.origin(), c.authority()), denied)
		v[key] = append([]string(nil), values[key]...)
		v[key] = append(v[key], v[key][0])
		check(request(v, c.origin(), c.authority()), denied)
	}
	v := url.Values{}
	for k, x := range values {
		v[k] = x
	}
	v["extra"] = []string{"x"}
	check(request(v, c.origin(), c.authority()), denied)
	check(strings.Replace(request(values, c.origin(), c.authority()), "Origin:", "X-Forwarded-For: 192.0.2.2\r\nOrigin:", 1), denied)
	for _, text := range []string{"GET /confirm HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("x", 4096) + "\r\n\r\n", "POST /confirm HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"} {
		check(text, denied)
	}
}

func TestInstalledEntryRefusesBeforeInheritedDescriptorWork(t *testing.T) {
	if nativeAdmission() || Run() != 78 {
		t.Fatal("unqualified installed entry admitted")
	}
}

func TestReissuedPublicBootstrapRejectsPreviousChallenge(t *testing.T) {
	oldRaw := literal(t)
	newRaw, err := os.ReadFile("../../native/guardian/tests/testdata/lan-reissue-bootstrap.bin")
	if err != nil {
		t.Fatal(err)
	}
	old, err := parseBootstrap(oldRaw)
	if err != nil {
		t.Fatal(err)
	}
	current, err := parseBootstrap(newRaw)
	if err != nil {
		t.Fatal(err)
	}
	// These independently fixed public literals represent the same activation.
	// Only its challenge and issue window change; C owns actual revocation and
	// original-child retirement, which cannot be proved by parsing these bytes.
	if bytes.Equal(oldRaw[8:40], newRaw[8:40]) || !bytes.Equal(oldRaw[40:344], newRaw[40:344]) || !bytes.Equal(oldRaw[360:], newRaw[360:]) || current.issued != 7000000000 || current.expires != 37000000000 || current.deadline != 121000000000 {
		t.Fatal("reissue changed activation binding or original deadline")
	}
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	secret := base64.RawURLEncoding.EncodeToString(raw) // public synthetic class
	check := func(nonce [32]byte, want byte) {
		t.Helper()
		values := url.Values{"secret": {secret}, "challenge": {base64.RawURLEncoding.EncodeToString(nonce[:])}, "action": {"confirm"}}
		body := values.Encode()
		request := "POST /confirm HTTP/1.1\r\nHost: " + current.authority() + "\r\nOrigin: " + current.origin() + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
		q, err := readRequest(strings.NewReader(request))
		if err != nil {
			t.Fatal(err)
		}
		action, _ := current.evaluate(q)
		if action != want {
			t.Fatal("reissued challenge disposition")
		}
		result := current.result(action)
		if len(result) != 41 || !bytes.Equal(result[8:40], newRaw[8:40]) || result[40] != want {
			t.Fatal("result lost the replacement nonce binding")
		}
	}
	check(old.nonce, denied)
	check(current.nonce, authenticatedConfirm)
}

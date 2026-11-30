// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/gonz0w/arxwall-core/internal/adminverifier"
	"github.com/gonz0w/arxwall-core/internal/policycompiler"
)

const preapplyHeaderSize = 840
const compilerFrameMaximum = 24 + 256*1024 + 64*1024 + 1024*1024 + 2048*1024

// Private parsed DATA only. The actual guardian owner and same original child
// transport, not these bytes, can construct/consume an apply grant.
type preapply struct {
	header        [preapplyHeaderSize]byte
	nonce, action [32]byte
	address       netip.Addr
	port          uint16
	verifier      *adminverifier.Verifier
	parts         [4][]byte
}

func parsePreapply(raw, frame []byte) (*preapply, error) {
	if len(raw) != preapplyHeaderSize || string(raw[:8]) != "ARXPL02\n" || len(frame) < 24 || len(frame) > compilerFrameMaximum || uint64(binary.BigEndian.Uint32(raw[656:660])) != uint64(len(frame)) || string(frame[:8]) != "ARXCB01\n" {
		return nil, ErrUnavailable
	}
	// Every bound is validated before the fixed compiler's pure readback parser.
	var total uint64 = 24
	for i, maximum := range []uint32{256 * 1024, 64 * 1024, 1024 * 1024, 2048 * 1024} {
		n := binary.BigEndian.Uint32(frame[8+4*i : 12+4*i])
		if n == 0 || n > maximum {
			return nil, ErrUnavailable
		}
		total += uint64(n)
	}
	if total != uint64(len(frame)) || !bytes.Equal(raw[660:664], make([]byte, 4)) || !bytes.Equal(raw[664:672], []byte{1, 1, 0, 0, 0, 0, 0, 0}) {
		return nil, ErrUnavailable
	}
	for _, offset := range []int{8, 40, 80, 112, 144, 176, 208, 240, 272, 304, 336, 368, 464, 496, 528, 560, 592} {
		if bytes.Equal(raw[offset:offset+32], make([]byte, 32)) {
			return nil, ErrUnavailable
		}
	}
	var profile [64]byte
	copy(profile[:], "openbsd-7.9-routed-static-publish-v1")
	sequence := binary.BigEndian.Uint64(raw[72:80])
	created, end := binary.BigEndian.Uint64(raw[672:680]), binary.BigEndian.Uint64(raw[680:688])
	issued, expires := binary.BigEndian.Uint64(raw[688:696]), binary.BigEndian.Uint64(raw[696:704])
	if !bytes.Equal(raw[400:464], profile[:]) || sequence > ^uint64(0)-2 || created == 0 || end <= created || end-created > 300000000000 || issued < created || issued >= end || expires <= issued || expires > end || expires-issued > 30000000000 {
		return nil, ErrUnavailable
	}
	p := raw[624:656]
	if p[1] != 0 || !bytes.Equal(p[24:], make([]byte, 8)) || binary.BigEndian.Uint32(p[20:24]) == 0 {
		return nil, ErrUnavailable
	}
	c := new(preapply)
	copy(c.header[:], raw)
	copy(c.nonce[:], raw[8:40])
	copy(c.action[:], raw[704:736])
	c.port = binary.BigEndian.Uint16(p[2:4])
	if p[0] == 4 && bytes.Equal(p[8:20], make([]byte, 12)) {
		var a [4]byte
		copy(a[:], p[4:8])
		c.address = netip.AddrFrom4(a)
	} else if p[0] == 6 {
		var a [16]byte
		copy(a[:], p[4:20])
		c.address = netip.AddrFrom16(a)
	} else {
		return nil, ErrUnavailable
	}
	if c.port == 0 || c.address.IsUnspecified() || c.address.IsLoopback() || c.address.IsMulticast() || c.address.IsLinkLocalUnicast() || c.address.Is4In6() || c.address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return nil, ErrUnavailable
	}
	var enrollment, initial [32]byte
	copy(enrollment[:], raw[744:776])
	copy(initial[:], raw[776:808])
	v, e := adminverifier.Parse(raw[736:840], enrollment, initial)
	if e != nil {
		return nil, ErrUnavailable
	}
	c.verifier = v
	full := sha256.Sum256(frame)
	h := sha256.New()
	h.Write([]byte("arxwall-preapply-action-v1\n"))
	h.Write(raw[8:704])
	h.Write(raw[736:840])
	h.Write(frame)
	if !bytes.Equal(full[:], raw[368:400]) || !bytes.Equal(full[:], raw[496:528]) || subtle.ConstantTimeCompare(h.Sum(nil), c.action[:]) != 1 {
		return nil, ErrUnavailable
	}
	baseline, e := policycompiler.ReadBaseline(bytes.NewReader(frame))
	if e != nil {
		return nil, ErrUnavailable
	}
	c.parts = [4][]byte{baseline.Policy(), baseline.DeclaredFacts(), baseline.PF(), baseline.Review()}
	policyHash := sha256.New()
	policyHash.Write([]byte("arxwall-policy-v1\n"))
	policyHash.Write(c.parts[0])
	pf := sha256.Sum256(c.parts[2])
	if !bytes.Equal(policyHash.Sum(nil), raw[336:368]) || !bytes.Equal(pf[:], raw[464:496]) {
		return nil, ErrUnavailable
	}
	return c, nil
}
func (c *preapply) authority() string {
	return (&bootstrap{address: c.address, port: c.port}).authority()
}
func (c *preapply) origin() string { return "https://" + c.authority() }
func (c *preapply) result(action byte) []byte {
	r := make([]byte, 73)
	copy(r, "ARXPA02\n")
	copy(r[8:40], c.nonce[:])
	copy(r[40:72], c.action[:])
	r[72] = action
	return r
}
func readPreapplyRequest(r io.Reader) (*http.Request, error) {
	q, e := http.ReadRequest(bufio.NewReaderSize(io.LimitReader(r, 4096), 4096))
	if e != nil || q.ProtoMajor != 1 || q.ProtoMinor != 1 || (q.RequestURI != "/apply" && q.RequestURI != "/apply/view") || len(q.TransferEncoding) != 0 || q.ContentLength < 0 || q.ContentLength > 256 {
		return nil, ErrUnavailable
	}
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Authorization", "Cookie"} {
		if _, ok := q.Header[h]; ok {
			return nil, ErrUnavailable
		}
	}
	return q, nil
}
func (c *preapply) form(summary bool) string {
	challenge := base64.RawURLEncoding.EncodeToString(c.nonce[:])
	fields := fmt.Sprintf("<input type=\"hidden\" name=\"challenge\" value=\"%s\"><label>Administrator secret <input type=\"password\" name=\"secret\" autocomplete=\"off\" minlength=\"43\" maxlength=\"43\" required></label>", challenge)
	body := "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Authorize Arxwall apply</title><h1>Authorize Arxwall apply</h1>"
	if summary {
		body += fmt.Sprintf("<p>Authority %s, sequence %d. Confirmed revision %s, bundle %s.</p><p>Plan %s, candidate %s, bundle %s.</p><p>Native binding %s; topology binding %s. Facts are supplied/declared, not independent topology observations.</p><p>Applying this exact change disconnects ALL states. Review every complete artifact. Final confirmation needs a separate fresh connection after activation.</p>", hex.EncodeToString(c.header[40:72]), binary.BigEndian.Uint64(c.header[72:80]), hex.EncodeToString(c.header[80:112]), hex.EncodeToString(c.header[112:144]), hex.EncodeToString(c.header[144:176]), hex.EncodeToString(c.header[336:368]), hex.EncodeToString(c.header[368:400]), hex.EncodeToString(c.header[560:592]), hex.EncodeToString(c.header[592:624]))
		body += fmt.Sprintf("<p>Reserved job %s (not yet registered), request %s. Expected selector %s. Normalized private request %s.</p><p>This issue expires at boot-monotonic %d ns; original plan expires at %d ns. Reissuing never extends that plan.</p>", hex.EncodeToString(c.header[208:240]), hex.EncodeToString(c.header[176:208]), hex.EncodeToString(c.header[528:560]), hex.EncodeToString(c.header[304:336]), binary.BigEndian.Uint64(c.header[696:704]), binary.BigEndian.Uint64(c.header[680:688]))
	}
	body += "<form method=\"post\" action=\"" + html.EscapeString(c.origin()) + "/apply/view\">" + fields + "<input type=\"hidden\" name=\"action\" value=\"view\"><label>Authenticated view <select name=\"view\"><option>summary</option><option>policy</option><option>facts</option><option>pf</option><option>review</option></select></label><button>Read selected view</button></form>"
	if summary {
		body += "<form method=\"post\" action=\"" + html.EscapeString(c.origin()) + "/apply\">" + fields + "<label><input type=\"checkbox\" name=\"disconnect\" value=\"all-states\" required>I acknowledge disconnecting ALL states.</label><button name=\"action\" value=\"apply\">Authorize this exact apply</button></form>"
	}
	return body + "</html>"
}
func (c *preapply) evaluate(q *http.Request) (byte, string, []byte) {
	refuse := func() (byte, string, []byte) {
		return denied, "text/html; charset=utf-8", []byte("<p>Authorization unavailable.</p>")
	}
	if q == nil || q.Host != c.authority() {
		return refuse()
	}
	if q.Method == "GET" && q.RequestURI == "/apply" && q.ContentLength == 0 {
		return display, "text/html; charset=utf-8", []byte(c.form(false))
	}
	if q.Method != "POST" || q.ContentLength <= 0 || len(q.Header.Values("Origin")) != 1 || q.Header.Get("Origin") != c.origin() || len(q.Header.Values("Content-Type")) != 1 || q.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return refuse()
	}
	b, e := io.ReadAll(io.LimitReader(q.Body, 257))
	if e != nil || len(b) != int(q.ContentLength) || len(b) > 256 {
		clear(b)
		return refuse()
	}
	v, e := url.ParseQuery(string(b))
	clear(b)
	if e != nil || len(v) != 4 || len(v["secret"]) != 1 || len(v["challenge"]) != 1 || len(v["action"]) != 1 {
		return refuse()
	}
	if subtle.ConstantTimeCompare([]byte(v.Get("challenge")), []byte(base64.RawURLEncoding.EncodeToString(c.nonce[:]))) != 1 || !c.verifier.Matches(v.Get("secret")) {
		return refuse()
	}
	if q.RequestURI == "/apply/view" && v.Get("action") == "view" && len(v["view"]) == 1 {
		if v.Get("view") == "summary" {
			return display, "text/html; charset=utf-8", []byte(c.form(true))
		}
		for i, name := range []string{"policy", "facts", "pf", "review"} {
			if v.Get("view") == name {
				return display, "text/plain; charset=utf-8", c.parts[i]
			}
		}
	}
	if q.RequestURI == "/apply" && v.Get("action") == "apply" && len(v["disconnect"]) == 1 && v.Get("disconnect") == "all-states" {
		return authenticatedConfirm, "text/html; charset=utf-8", nil
	}
	return refuse()
}
func writePreapplyResponse(w io.Writer, code int, contentType string, body []byte) error {
	if len(body) > 2*1024*1024 || (contentType != "text/plain; charset=utf-8" && contentType != "text/html; charset=utf-8") || (contentType == "text/html; charset=utf-8" && len(body) > 8192) {
		return ErrUnavailable
	}
	header := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\r\n", code, http.StatusText(code), contentType, len(body))
	if n, e := io.WriteString(w, header); e != nil || n != len(header) {
		return ErrUnavailable
	}
	if n, e := w.Write(body); e != nil || n != len(body) {
		return ErrUnavailable
	}
	return nil
}

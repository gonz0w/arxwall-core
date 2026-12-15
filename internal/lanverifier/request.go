// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

import (
	"bufio"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
)

// A direct, single request with at most4096 total plaintext bytes. There is no
// proxy/backend, cookie/session authority or second request on this connection.
func readRequest(r io.Reader) (*http.Request, error) {
	q, e := http.ReadRequest(bufio.NewReaderSize(io.LimitReader(r, 4096), 4096))
	if e != nil || q.ProtoMajor != 1 || q.ProtoMinor != 1 || q.RequestURI != "/confirm" || len(q.TransferEncoding) != 0 || q.ContentLength < 0 || q.ContentLength > 256 {
		return nil, ErrUnavailable
	}
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Authorization", "Cookie"} {
		if _, ok := q.Header[h]; ok {
			return nil, ErrUnavailable
		}
	}
	return q, nil
}
func (c *bootstrap) evaluate(q *http.Request) (byte, string) {
	if q == nil || q.Host != c.authority() {
		return denied, ""
	}
	if q.Method == "GET" && q.ContentLength == 0 {
		return display, fmt.Sprintf("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Confirm Arxwall policy</title><h1>Confirm Arxwall policy</h1><p>Candidate %s, job %s.</p><form method=\"post\" action=\"%s/confirm\"><input type=\"hidden\" name=\"challenge\" value=\"%s\"><label>Administrator secret <input type=\"password\" name=\"secret\" autocomplete=\"off\" minlength=\"43\" maxlength=\"43\" required></label><button type=\"submit\" name=\"action\" value=\"confirm\">Confirm this policy</button></form></html>", hex.EncodeToString(c.revision[:]), hex.EncodeToString(c.job[:]), html.EscapeString(c.origin()), base64.RawURLEncoding.EncodeToString(c.nonce[:]))
	}
	if q.Method != "POST" || q.ContentLength == 0 || len(q.Header.Values("Origin")) != 1 || q.Header.Get("Origin") != c.origin() || len(q.Header.Values("Content-Type")) != 1 || q.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return denied, ""
	}
	b, e := io.ReadAll(io.LimitReader(q.Body, 257))
	if e != nil || len(b) != int(q.ContentLength) || len(b) > 256 {
		clear(b)
		return denied, ""
	}
	v, e := url.ParseQuery(string(b))
	clear(b)
	if e != nil || len(v) != 3 || len(v["secret"]) != 1 || len(v["challenge"]) != 1 || len(v["action"]) != 1 || v.Get("action") != "confirm" {
		return denied, ""
	}
	nonce := base64.RawURLEncoding.EncodeToString(c.nonce[:])
	if subtle.ConstantTimeCompare([]byte(v.Get("challenge")), []byte(nonce)) != 1 || !c.verifier.Matches(v.Get("secret")) {
		return denied, ""
	}
	// This disposition is accepted only on the actual guardian-owned child's
	// private channel, bound to its actual new full TLS connection. It is no API.
	return authenticatedConfirm, ""
}
func writeResponse(w io.Writer, code int, body string) error {
	if len(body) > 4096 {
		return ErrUnavailable
	}
	text := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\r\n%s", code, http.StatusText(code), len(body), body)
	n, e := io.WriteString(w, text)
	if e != nil || n != len(text) {
		return ErrUnavailable
	}
	return nil
}

// No raw request, secret, key, verifier or protocol diagnostic is logged.

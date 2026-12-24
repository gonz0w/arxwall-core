// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifierBrowserFormsKeepSameOrigin(t *testing.T) {
	var a, b bytes.Buffer
	if writeResponse(&a, 200, "ok") != nil || writePreapplyResponse(&b, 200, "text/html; charset=utf-8", []byte("ok")) != nil {
		t.Fatal("response")
	}
	for _, r := range []string{a.String(), b.String()} {
		if !strings.Contains(r, "Referrer-Policy: same-origin\r\n") || !strings.Contains(r, "form-action 'self'") || !strings.Contains(r, "Cache-Control: no-store") {
			t.Fatal("unsafe browser form response")
		}
	}
}

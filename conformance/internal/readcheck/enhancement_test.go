// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"testing"
)

func TestReviewedLocalScriptsOnly(t *testing.T) {
	prefix := `<!doctype html><html lang="en"><head>`
	suffix := `</head><body>Facts</body></html>`
	for _, body := range []string{"<main>Facts</main>", prefix + suffix, prefix + localEnhancement + suffix} {
		if !safeHTMLScripts([]byte(body)) {
			t.Fatal("valid representation refused")
		}
	}
	for _, body := range []string{
		prefix + localEnhancement + localEnhancement + suffix,
		prefix + strings.Replace(localEnhancement, "/assets/console.js", "https://example.com/console.js", 1) + suffix,
		prefix + strings.Replace(localEnhancement, " defer></script>", " defer>alert(1)</script>", 1) + suffix,
		prefix + localEnhancement + `<meta name="extra">` + suffix,
		prefix + `</head><body>` + localEnhancement + `</body></html>`,
		prefix + localEnhancement + `</head><body><SCRIPT>alert(1)</SCRIPT></body></html>`,
		prefix + strings.Replace(localEnhancement, "sha384-2Oatz", "sha384-wrong", 1) + suffix,
		strings.Repeat("x", 2<<20+1),
	} {
		if safeHTMLScripts([]byte(body)) {
			t.Fatal("unreviewed scripts allowed")
		}
	}
	// Existing history facts/coordinate oracle remains active with local scripts.
	full := prefix + localEnhancement + `</head><body>` + zeroHistoryHTML + `</body></html>`
	v := historyExample(t, "zero-delta")
	if !historyHTML([]byte(full), v) {
		t.Fatal("reviewed enhancement changed fact oracle")
	}
	if historyHTML([]byte(strings.Replace(full, "0.00", "1.00", 1)), v) {
		t.Fatal("script exception hid false rate")
	}
}

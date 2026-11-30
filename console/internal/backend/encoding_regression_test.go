// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"strings"
	"testing"
)

func TestHistorySelectorEncodingBound(t *testing.T) {
	if _, err := HistoryQuery("interface=" + strings.Repeat("é", 100)); err == nil {
		t.Fatal("accepted selector exceeds encoded request bound")
	}
	q, err := HistoryQuery("interface=" + strings.Repeat("é", 80))
	if err != nil {
		t.Fatal("bounded Unicode name refused")
	}
	if _, err := HistoryQuery(q.Encode()); err != nil {
		t.Fatal("canonical query unstable")
	}
}

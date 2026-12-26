// SPDX-License-Identifier: BSD-3-Clause
package inventory

import "testing"

func TestEndpointFrame(t *testing.T) {
	const good = "AXR1???????11??\n"
	f, err := parseEndpoints([]byte(good))
	if err != nil || string(f[:]) != "???????11??" {
		t.Fatal("frame order")
	}
	for _, v := range []string{"", good[1:], good + good, good + "x", good[:15], "AXR2???????11??\n", "AXR1???????1x??\n"} {
		if _, err := parseEndpoints([]byte(v)); err == nil {
			t.Fatalf("accepted %q", v)
		}
	}
}

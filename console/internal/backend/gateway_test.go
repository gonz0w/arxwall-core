// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestGatewayBoundToInput(t *testing.T) {
	d := Draft{"version": "1", "lan": "em1"}
	for _, mode := range []string{"correct", "changed", "incomplete", "mixed", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/gateway-review" || r.URL.RawQuery != "" || r.Method != "POST" || r.Host != "127.0.0.1:8181" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.Header.Get("X-Arxwall-Request") != "1" {
					t.Error("bad backend request")
				}
				var got Draft
				if json.NewDecoder(r.Body).Decode(&got) != nil || got["lan"] != "em1" {
					t.Error("missing draft")
				}
				reply := GatewayReview{Version: 1, Draft: got, Errors: map[string]string{"lan": "Check the port."}}
				switch mode {
				case "changed":
					got["lan"] = "em0"
				case "incomplete":
					reply.Errors = map[string]string{}
				case "mixed":
					reply.Zones = []GatewayZone{{Name: "LAN"}}
				case "unknown":
					reply.Errors = map[string]string{"other": "invalid"}
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(reply)
			})
			_, err := c.Gateway(context.Background(), d)
			if (err == nil) != (mode == "correct") {
				t.Fatal(err)
			}
		})
	}
}

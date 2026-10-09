// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

func TestPFAggregatePublicContractAndExpiry(t *testing.T) {
	h, f := testHandler()
	f.pfConfigured = true
	f.view.PF = sectionFixture(inventory.PFStatus{Enabled: false, StateCount: ^uint64(0)})
	selected := generation(f.view.ID)
	value := object(t, request(h, "GET", "/api/v1/status", nil))
	if value["implemented"].(map[string]any)["pf"] != true {
		t.Fatal("PF capability hidden")
	}
	check := func(w *httptest.ResponseRecorder, state, status string, known bool) {
		t.Helper()
		v := object(t, w)
		pf := v["pf"].(map[string]any)
		if w.Code != 200 || v["observation"].(map[string]any)["generation"] != selected || pf["state"] != state || pf["latest_status"] != status {
			t.Fatal("mixed generation/status")
		}
		if known {
			facts := pf["facts"].(map[string]any)
			if facts["enabled"] != false || facts["state_count"] != "18446744073709551615" || pf["facts_completed"] == nil {
				t.Fatal("bool/string precision")
			}
		} else if pf["facts"] != nil || pf["count"] != nil || pf["facts_completed"] != nil {
			t.Fatal("missing PF substituted")
		}
	}
	check(request(h, "GET", "/api/v1/observations/current/pf?generation="+selected, nil), "ready", "ready", true)
	check(request(h, "GET", "/api/v1/observations/current?generation="+selected, nil), "ready", "ready", true)
	f.view.PF.State = observation.Stale
	f.view.PF.LatestStatus = inventory.Timeout
	f.view.PF.AttemptCompleted = f.view.PF.FactsCompleted.Add(time.Second)
	check(request(h, "GET", "/api/v1/observations/current/pf", nil), "stale", "timeout", true)
	f.view.PF = observation.Section[inventory.PFStatus]{State: observation.Missing, LatestStatus: inventory.PermissionDenied, AttemptStarted: f.view.Started, AttemptCompleted: f.view.Completed}
	check(request(h, "GET", "/api/v1/observations/current/pf", nil), "missing", "permission-denied", false)
	if w := request(h, "GET", "/api/v1/observations/current/pf?generation="+generation(observation.ID{Context: f.view.ID.Context, Sequence: 2}), nil); w.Code != 410 {
		t.Fatal("PF generation fallback")
	}
	for _, query := range []string{"limit=1", "cursor=x", "generation=" + selected + "&generation=" + selected} {
		if request(h, "GET", "/api/v1/observations/current/pf?"+query, nil).Code != 400 {
			t.Fatal("PF page selector accepted")
		}
	}
	f.pfConfigured = false
	f.view.PF = sectionFixture(inventory.PFStatus{Enabled: false, StateCount: 0})
	f.pfConfigured = true
	zero := object(t, request(h, "GET", "/api/v1/observations/current/pf", nil))["pf"].(map[string]any)["facts"].(map[string]any)
	if zero["enabled"] != false || zero["state_count"] != "0" {
		t.Fatal("genuine disabled/zero became absence")
	}
	f.pfConfigured = false
	if request(h, "GET", "/api/v1/observations/current/pf", nil).Code != 501 {
		t.Fatal("unconfigured PF impersonated")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func publicWorkerFailureExample(t *testing.T) (object, object) {
	t.Helper()
	fixtures, e := ruleFixtures()
	if e != nil {
		t.Fatal(e)
	}
	before, e := decode(fixtures["precision-page"])
	if e != nil {
		t.Fatal(e)
	}
	obj(before["section"])["count"] = json.Number("1")
	obj(before["page"])["total"] = json.Number("1")
	obj(before["page"])["next_cursor"] = nil
	raw, _ := json.Marshal(before)
	after, e := decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	o := obj(after["observation"])
	o["generation"] = "01000000000000000000000000000000.2"
	o["started"] = "2026-10-08T00:00:05Z"
	o["completed"] = "2026-10-08T00:00:06Z"
	o["as_of"] = "2026-10-08T00:00:07Z"
	sec := obj(after["section"])
	sec["state"] = "stale"
	sec["latest_status"] = "native-error"
	sec["attempt_started"] = "2026-10-08T00:00:05Z"
	sec["attempt_completed"] = "2026-10-08T00:00:06Z"
	return before, after
}

func TestDrainedRuleSelectionPinsLastCompletedPage(t *testing.T) {
	earlier, stale := publicWorkerFailureExample(t)
	last := timingClone(t, earlier)
	lastID := nextHistoryGeneration(generation(earlier))
	obj(last["observation"])["generation"] = lastID
	obj(stale["observation"])["generation"] = nextHistoryGeneration(lastID)
	for _, page := range []object{last, stale} {
		obj(obj(page["page"])["items"].([]any)[0])["bytes_in"] = "123"
	}
	summary, err := decode(examples(t)["summary"])
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		var response object
		switch step := calls.Add(1); step {
		case 1, 2:
			if r.URL.RequestURI() == "/api/v1/observations/current" {
				response = timingClone(t, summary)
				o := obj(response["observation"])
				if step == 1 {
					o["collecting"], o["generation"] = true, generation(earlier)
				} else {
					o["collecting"], o["generation"] = false, lastID
				}
			}
		case 3:
			if r.URL.RequestURI() == ruleResource+"?generation="+lastID {
				response = last
			}
		}
		if response == nil {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	rows, _, err := rulePage(last, lastID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s := &suite{ctx: ctx, stage: "test-drain"}
	client := newClient(strings.TrimPrefix(server.URL, "http://"), "fixture", false)
	pinned, err := s.finalRuleSelection(client, rows, func() ([]object, error) { return rows, nil })
	if err != nil || generation(pinned) != lastID || calls.Load() != 3 {
		t.Fatalf("final selection: stage=%s err=%v requests=%d", s.stage, err, calls.Load())
	}
	if !reflect.DeepEqual(pinned["page"], stale["page"]) || reflect.DeepEqual(earlier["page"], stale["page"]) {
		t.Fatal("retained facts must match the final successful page")
	}
}

func TestPublicWorkerFailureRetainsExactNativeFacts(t *testing.T) {
	before, after := publicWorkerFailureExample(t)
	if !ruleRetainedFailure(before, after) {
		t.Fatal("honest public stale preservation refused")
	}
	changes := map[string]func(object){
		"fabricated fresh":              func(v object) { obj(v["section"])["state"] = "ready" },
		"invented typed timeout":        func(v object) { obj(v["section"])["latest_status"] = "timeout" },
		"retimed successful start":      func(v object) { obj(v["section"])["facts_started"] = "2026-10-08T00:00:01Z" },
		"retimed successful completion": func(v object) { obj(v["section"])["facts_completed"] = "2026-10-08T00:00:01Z" },
		"empty replacement":             func(v object) { obj(v["page"])["items"] = []any{} },
		"changed counter":               func(v object) { obj(obj(v["page"])["items"].([]any)[0])["bytes_in"] = "0" },
		"scope replacement":             func(v object) { v["scope"] = "all-rules" },
		"changed scan":                  func(v object) { v["scanned"] = json.Number("6") },
		"count replacement":             func(v object) { obj(v["section"])["count"] = json.Number("0") },
		"reused generation":             func(v object) { obj(v["observation"])["generation"] = generation(before) },
		"context replacement":           func(v object) { obj(v["observation"])["generation"] = "02000000000000000000000000000000.2" },
		"prior attempt":                 func(v object) { obj(v["section"])["attempt_started"] = "2026-10-07T23:59:59Z" },
	}
	for name, mutate := range changes {
		t.Run(name, func(t *testing.T) {
			_, v := publicWorkerFailureExample(t)
			mutate(v)
			if ruleRetainedFailure(before, v) {
				t.Fatal("poisoned retained facts accepted")
			}
		})
	}
}

func TestPublicWorkerPinnedSelectionHonorsAge(t *testing.T) {
	before, _ := publicWorkerFailureExample(t)
	data, _ := json.Marshal(before)
	pinned, _ := decode(data)
	if !rulePinnedWorkerFacts(before, pinned) {
		t.Fatal("identical current snapshot refused")
	}
	obj(pinned["observation"])["as_of"] = "2026-10-08T00:00:31Z"
	if rulePinnedWorkerFacts(before, pinned) {
		t.Fatal("aged selection treated as fresh")
	}
	obj(pinned["section"])["state"] = "stale"
	if !rulePinnedWorkerFacts(before, pinned) {
		t.Fatal("honest age-only stale refused")
	}
	obj(pinned["section"])["attempt_completed"] = "2026-10-08T00:00:01Z"
	if rulePinnedWorkerFacts(before, pinned) {
		t.Fatal("immutable attempt replaced")
	}
}

func TestOwnedRuleCoreStateRejectsWrongAuthorityAndState(t *testing.T) {
	row := "42 65534 65534 65534 65534 T/0"
	if !ownedRuleCoreState([]byte(row), 42, true) || ownedRuleCoreState([]byte(row), 42, false) {
		t.Fatal("native stopped profile incorrect")
	}
	for _, bad := range []string{strings.Replace(row, "42", "43", 1), strings.Replace(row, "65534", "32767", 1), strings.Replace(row, "65534", "0", 1), row + " extra", row + "\n" + row, strings.Replace(row, "T/0", "Z", 1), strings.Replace(row, "T/0", "T/00", 1)} {
		if ownedRuleCoreState([]byte(bad), 42, true) {
			t.Fatal("unowned/ambiguous state accepted")
		}
	}
}

func TestRuleMarkerRequiresSafeSameRetainedInode(t *testing.T) {
	a := syscall.Stat_t{Mode: syscall.S_IFREG | 0600, Uid: 0, Gid: 0, Nlink: 1, Size: 1, Dev: 1, Ino: 2}
	b := a
	if !sameRuleMarker(&a, &b) {
		t.Fatal("safe same failed inode refused")
	}
	for _, mutate := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Ino = 3 }, func(s *syscall.Stat_t) { s.Dev = 2 }, func(s *syscall.Stat_t) { s.Uid = 65534 }, func(s *syscall.Stat_t) { s.Gid = 65534 }, func(s *syscall.Stat_t) { s.Mode = syscall.S_IFLNK | 0600 }, func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 0660 }, func(s *syscall.Stat_t) { s.Nlink = 2 }, func(s *syscall.Stat_t) { s.Size = 0 }, func(s *syscall.Stat_t) { s.Ino = 0 },
	} {
		bad := a
		mutate(&bad)
		if sameRuleMarker(&a, &bad) {
			t.Fatal("replaced/unsafe/cleared marker accepted")
		}
	}
	if safeRuleMarker(nil) || ruleArchivePath(0) != "" || ruleArchivePath(15) != "" {
		t.Fatal("unbounded marker profile accepted")
	}
}

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"errors"
	"reflect"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

type fakeReader struct {
	events            *[]string
	readErr, closeErr error
}

func (r fakeReader) ReadRulesBeforePledge() (openbsd.PFRules, error) {
	*r.events = append(*r.events, "read")
	return fixture(), r.readErr
}
func (r fakeReader) Close() error { *r.events = append(*r.events, "close"); return r.closeErr }

func TestCollectionClosesBeforePledgeAndNeverEmitsOnFailure(t *testing.T) {
	failed := errors.New("synthetic failure")
	for _, point := range []string{"", "view", "read", "close", "pledge"} {
		t.Run(point, func(t *testing.T) {
			var events []string
			r := fakeReader{events: &events}
			if point == "read" {
				r.readErr = failed
			}
			if point == "close" {
				r.closeErr = failed
			}
			data, err := collect(r, func() error {
				events = append(events, "view")
				if point == "view" {
					return failed
				}
				return nil
			}, func() error {
				events = append(events, "pledge")
				if point == "pledge" {
					return failed
				}
				return nil
			})
			want := []string{"view", "read", "close"}
			if point == "view" {
				want = []string{"view", "close"}
			}
			if point == "" || point == "pledge" {
				want = append(want, "pledge")
			}
			if !reflect.DeepEqual(events, want) {
				t.Fatal("unsafe lifecycle", events)
			}
			if point == "" {
				if _, decodeErr := Decode(data); err != nil || decodeErr != nil {
					t.Fatal("successful frame absent", err)
				}
			} else if data != nil || !errors.Is(err, failed) {
				t.Fatal("failure returned facts", err)
			}
		})
	}
}

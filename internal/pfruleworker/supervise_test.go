// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"errors"
	"reflect"
	"testing"
)

type fakeSupervision struct {
	events []string
	fail   string
	data   []byte
}

var syntheticSupervisionFailure = errors.New("synthetic supervision failure")

func (f *fakeSupervision) step(name string) error {
	f.events = append(f.events, name)
	if f.fail == name {
		return syntheticSupervisionFailure
	}
	return nil
}
func (f *fakeSupervision) prepare() error          { return f.step("prepare") }
func (f *fakeSupervision) worker() ([]byte, error) { return f.data, f.step("worker") }
func (f *fakeSupervision) close() error            { return f.step("close") }
func (f *fakeSupervision) seal() error             { return f.step("seal") }

func TestSupervisionClosesSealsAndValidatesBeforeFacts(t *testing.T) {
	valid, err := Encode(fixture())
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{"", "prepare", "worker", "close", "seal", "frame"} {
		t.Run(point, func(t *testing.T) {
			f := &fakeSupervision{fail: point, data: valid}
			if point == "frame" {
				f.data = []byte("{}")
			}
			data, err := supervise(f)
			want := []string{"prepare", "worker", "close"}
			if point == "prepare" {
				want = []string{"prepare", "close"}
			}
			if point == "" || point == "seal" || point == "frame" {
				want = append(want, "seal")
			}
			if !reflect.DeepEqual(f.events, want) {
				t.Fatal("unsafe lifecycle", f.events)
			}
			if point == "" {
				if err != nil || !reflect.DeepEqual(data, valid) {
					t.Fatal("valid facts lost", err)
				}
			} else {
				if data != nil || err == nil {
					t.Fatal("failure emitted facts")
				}
				if point == "frame" && !errors.Is(err, ErrFrame) {
					t.Fatal("missing frame refusal")
				}
			}
		})
	}
}

// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"bytes"
	"strings"
	"testing"
)

func TestRejectRequestsThatCouldBroadenNativeAccess(t *testing.T) {
	for _, request := range []string{
		`{"version":1,"operation":"pf-status","argv":["-d"]}`,
		`{"version":1,"operation":"pf-status","path":"/etc/pf.conf"}`,
		`{"version":1,"operation":"pf-status; pfctl -d"}`,
		`{"version":1,"operation":"pf-status","operation":"pf-flush"}`,
		`{"version":1,"version":1,"operation":"pf-status"}`,
		`{"Version":1,"operation":"pf-status"}`,
		`{"version":1,"operation":"pf-status"}{}`,
		`{"version":1.0,"operation":"pf-status"}`,
		`{"version":null,"operation":"pf-status"}`,
		`{"version":1,"operation":null}`,
		`{"version":2,"operation":"pf-status"}`,
		`[]`, `{}`, "", strings.Repeat(" ", MaxRequestBytes+1),
		"{\"version\":1,\"operation\":\"pf-status\xff\"}",
	} {
		if _, err := DecodeRequest([]byte(request)); err == nil {
			t.Fatalf("accepted unsafe request %q", request)
		}
	}
	for _, request := range []string{`{"version":1,"operation":"pf-status"}`, " {\"operation\":\"pf-status\",\"version\":1} \n"} {
		if _, err := DecodeRequest([]byte(request)); err != nil {
			t.Fatal(err)
		}
	}
}

func FuzzDecodeRequest(f *testing.F) {
	f.Add([]byte(`{"version":1,"operation":"pf-status"}`))
	f.Add([]byte(`{"version":1,"operation":"pf-status","version":2}`))
	f.Add(bytes.Repeat([]byte("x"), 129))
	f.Fuzz(func(t *testing.T, data []byte) {
		request, err := DecodeRequest(data)
		if err == nil && (len(data) > MaxRequestBytes || request.Version != Version || request.Operation != Operation) {
			t.Fatal("request escaped fixed operation")
		}
	})
}

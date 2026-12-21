// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/policy"
)

func TestGatewayRequiresIdleConfirmedRevision(t *testing.T) {
	raw, err := os.ReadFile("../../tools/installed-gateway/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := policy.ParseCandidate(raw)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := hex.DecodeString(strings.TrimPrefix(c.Revision(), "sha256:"))
	if err != nil {
		t.Fatal(err)
	}
	idle := make([]byte, 256)
	copy(idle, "ARXGS02\n")
	idle[176] = 1
	copy(idle[216:], rev)
	ready := bytes.Clone(idle)
	ready[9], ready[16], ready[88], ready[120] = 2, 1, 1, 1
	copy(ready[48:88], idle[176:216])
	binary.BigEndian.PutUint64(ready[160:], 1)
	binary.BigEndian.PutUint64(ready[152:], 1+uint64(5*time.Minute))
	principal := [32]byte{1}
	if _, err := authorityDocument(principal, ready); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		input, reply []byte
		want         bool
	}{
		{"confirmed", raw, idle, true},
		{"pending review", raw, ready, false},
		{"truncated reply", raw, idle[:248], false},
		{"only lease changed", bytes.Replace(raw, []byte(`"12"`), []byte(`"24"`), 1), idle, false},
		{"not a policy", []byte("{}"), idle, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := selectedGateway(t.Context(), tc.input, principal, func(_ context.Context, r []byte, n int) ([]byte, error) {
				req := authorityRequest()
				if !bytes.Equal(r, req[:]) || n != 256 {
					t.Fatal("unexpected guardian operation")
				}
				return tc.reply, nil
			})
			if tc.want {
				if err != nil || b.DHCPD == "" || b.Unbound == "" || b.RAD == "" {
					t.Fatal("confirmed services unavailable", err)
				}
			} else if err != ErrPlanning || b.DHCPD != "" || b.Unbound != "" || b.RAD != "" {
				t.Fatal("unverified service output")
			}
		})
	}
}

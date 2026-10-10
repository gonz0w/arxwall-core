// SPDX-License-Identifier: BSD-3-Clause
package pfruleworker

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func TestFixedListenerProfileAndNilRefusals(t *testing.T) {
	if listenerPath != "/var/run/arxwall-rule-read/read.sock" && listenerPath != "/home/arxwall-listener-socket/read.sock" {
		t.Fatal("unexpected authority")
	}
	var c *ListenerClient
	if _, err := c.Read(context.Background()); !errors.Is(err, ErrClient) {
		t.Fatal("nil reader")
	}
	if _, err := (&ListenerClient{}).Read(nil); !errors.Is(err, ErrClient) {
		t.Fatal("nil context")
	}
	if transportSupported() && (os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534) {
		if _, err := NewListenerClient(); !errors.Is(err, ErrClient) {
			t.Fatal("unauthorized configured")
		}
		if _, err := (&ListenerClient{}).Read(context.Background()); !errors.Is(err, ErrClient) {
			t.Fatal("unauthorized dialed")
		}
	}
	if !transportSupported() {
		if _, err := NewListenerClient(); !errors.Is(err, openbsd.ErrUnavailable) {
			t.Fatal("unsupported configured")
		}
		if _, err := (&ListenerClient{}).Read(context.Background()); !errors.Is(err, openbsd.ErrUnavailable) {
			t.Fatal("unsupported dialed")
		}
	}
}

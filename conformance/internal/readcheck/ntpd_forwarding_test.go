// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestNTPDForwardingControlOrdersCompleteAcknowledgments(t *testing.T) {
	var out bytes.Buffer
	c := ntpdForwardingControl{reader: bufio.NewScanner(strings.NewReader("kill\nrestart\nstop\n")), output: &out}
	for i, stage := range []string{"ready", "killed", "recovered"} {
		if c.checkpoint(context.Background(), stage) != nil || c.next != i+1 {
			t.Fatal("valid transition failed")
		}
		var v CoreForwardingReceipt
		if json.NewDecoder(&out).Decode(&v) != nil || v.Stage != stage || v.Version != 1 || len(v.Checks) != len(ntpdForwardingChecks[stage]) {
			t.Fatal("incomplete transition acknowledgment")
		}
	}
	if c.checkpoint(context.Background(), "ready") == nil {
		t.Fatal("accepted repeated sequence")
	}
}
func TestNTPDForwardingControlRefusesSkippedCanceledAndBrokenChannels(t *testing.T) {
	for _, input := range []string{"restart\n", "", "kill " + strings.Repeat("x", 100) + "\n"} {
		scan := bufio.NewScanner(strings.NewReader(input))
		scan.Buffer(make([]byte, 32), 64)
		c := ntpdForwardingControl{reader: scan, output: io.Discard}
		if c.checkpoint(context.Background(), "ready") == nil || c.next != 0 {
			t.Fatal("advanced after invalid command")
		}
	}
	c := ntpdForwardingControl{reader: bufio.NewScanner(strings.NewReader("kill\n")), output: io.Discard}
	if c.checkpoint(context.Background(), "recovered") == nil || c.next != 0 {
		t.Fatal("accepted skipped precondition")
	}
	in, writer := io.Pipe()
	defer in.Close()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c = ntpdForwardingControl{reader: bufio.NewScanner(in), output: io.Discard}
	if c.checkpoint(ctx, "ready") == nil || c.next != 0 {
		t.Fatal("accepted canceled channel")
	}
	c = ntpdForwardingControl{reader: bufio.NewScanner(strings.NewReader("kill\n")), output: ntpdFailedWriter{}}
	if c.checkpoint(context.Background(), "ready") == nil || c.next != 0 {
		t.Fatal("accepted failed acknowledgment")
	}
	if RunNTPDForwarding(context.Background(), Config{}, strings.NewReader("kill\n"), io.Discard) == nil {
		t.Fatal("accepted implicit native candidates")
	}
}

type ntpdFailedWriter struct{}

func (ntpdFailedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

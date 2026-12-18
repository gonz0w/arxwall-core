// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestGatewayCLI(t *testing.T) {
	var defaults, out, diag bytes.Buffer
	if gatewayCommand([]string{"defaults"}, nil, &defaults, &diag) != 0 {
		t.Fatal(diag.String())
	}
	if gatewayCommand([]string{"review"}, strings.NewReader(defaults.String()), &out, &diag) != 0 || !strings.Contains(out.String(), "192.168.60.100") {
		t.Fatal(out.String(), diag.String())
	}
	out.Reset()
	if gatewayCommand([]string{"review"}, strings.NewReader(strings.Replace(defaults.String(), "em2", "em1", 1)), &out, &diag) != 1 || !strings.Contains(out.String(), "third interface") {
		t.Fatal(out.String())
	}
	if gatewayCommand([]string{"apply"}, nil, &out, &diag) != 2 {
		t.Fatal("unexpected apply command")
	}
}

func TestGatewayCompile(t *testing.T) {
	var input, out, diag bytes.Buffer
	gatewayCommand([]string{"defaults"}, nil, &input, &diag)
	if gatewayCommand([]string{"compile"}, &input, &out, &diag) != 0 || !strings.Contains(out.String(), "dhcpd_conf") {
		t.Fatal(out.String(), diag.String())
	}
	out.Reset()
	if gatewayCommand([]string{"compile"}, strings.NewReader("{}"), &out, &diag) != 2 || out.Len() != 0 {
		t.Fatal("partial output")
	}
}

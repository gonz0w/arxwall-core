// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPlanningRefusesStartupOverrides(t *testing.T) {
	for _, mode := range []string{"serve-planning", "supervise-planning", "planning-worker", "supervise-changes", "changes-worker"} {
		for _, arg := range []string{"--listen", "--state-dir", "--development", "--pf-helper-socket"} {
			var out, diag bytes.Buffer
			code := Core(context.Background(), []string{mode, arg, "private-fixture"}, &out, &diag)
			if code != 2 || out.Len() != 0 || strings.Contains(diag.String(), "private-fixture") {
				t.Fatal("planning startup accepted or reflected arguments")
			}
		}
	}
}

type readyWriter chan string

func (w readyWriter) Write(p []byte) (int, error) { w <- string(p); return len(p), nil }

func TestExplicitStartupAndCLI(t *testing.T) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("covered by native root refusal")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	if code := Core(context.Background(), []string{"init", "--state-dir", directory}, &out, &diagnostic); code != 0 {
		t.Fatal("init failed")
	}
	if code := Core(context.Background(), []string{"init", "--state-dir", directory}, io.Discard, &diagnostic); code != 1 {
		t.Fatal("credential overwrite")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(readyWriter, 1), make(chan error, 1)
	go func() { done <- foreground(ctx, directory, "127.0.0.1:0", ready) }()
	var endpoint string
	select {
	case line := <-ready:
		endpoint = strings.TrimSpace(strings.TrimPrefix(line, "Development API listening on "))
	case <-time.After(5 * time.Second):
		t.Fatal("startup timeout")
	}
	args := []string{"--state-dir", directory, "--endpoint", endpoint}
	out.Reset()
	diagnostic.Reset()
	if code := Control(ctx, append(args, "status"), &out, &diagnostic); code != 0 || !strings.Contains(out.String(), `"version":1`) {
		t.Fatal("status CLI")
	}
	out.Reset()
	diagnostic.Reset()
	if code := Control(ctx, append(args, "pf"), &out, &diagnostic); code != 1 || !strings.Contains(out.String(), "not_implemented") || strings.Contains(diagnostic.String(), "Bearer") {
		t.Fatal("PF absence/error exit")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("owners did not shut down")
	}
	listener, err := net.Listen("tcp", endpoint)
	if err != nil {
		t.Fatal("listener leaked after cancellation")
	}
	listener.Close()
}

func TestStartupArgumentsRedactedAndDevelopmentRequired(t *testing.T) {
	for _, args := range [][]string{nil, {"serve", "--state-dir", "/private"}, {"serve", "--development", "--token", "sensitive-fixture"}, {"init", "--state-dir", "/private", "extra"}} {
		var diagnostic bytes.Buffer
		if code := Core(context.Background(), args, io.Discard, &diagnostic); code != 2 || strings.Contains(diagnostic.String(), "sensitive-fixture") {
			t.Fatal("unsafe argument handling")
		}
	}
	if code := Core(context.Background(), []string{"serve", "--development", "--state-dir", "/private", "--pf-helper-socket", ""}, io.Discard, io.Discard); code != 2 {
		t.Fatal("explicit PF request silently disabled")
	}
}

func TestRootStartupRefused(t *testing.T) {
	if os.Getuid() != 0 && os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, args := range [][]string{{"init", "--state-dir", "/private"}, {"serve", "--development", "--state-dir", "/private"}} {
		var diagnostic bytes.Buffer
		if Core(context.Background(), args, io.Discard, &diagnostic) != 1 || !strings.Contains(diagnostic.String(), "refuses root") {
			t.Fatal("root accepted")
		}
	}
}

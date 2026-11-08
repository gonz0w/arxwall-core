// SPDX-License-Identifier: BSD-3-Clause
package command

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

func TestExplicitStartupArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"serve", "--state-dir", "/private", "--core-state-dir", "/private"}, {"serve", "--development", "--token", "sensitive-fixture"}} {
		var diagnostic bytes.Buffer
		if Run(context.Background(), args, io.Discard, &diagnostic) != 2 || strings.Contains(diagnostic.String(), "sensitive-fixture") {
			t.Fatal("startup arguments")
		}
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("init needs unprivileged owner")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	if Run(context.Background(), []string{"init", "--state-dir", dir}, io.Discard, io.Discard) != 0 {
		t.Fatal("init")
	}
	if Run(context.Background(), []string{"init", "--state-dir", dir}, io.Discard, io.Discard) != 1 {
		t.Fatal("overwrite")
	}
}
func TestRootCommandRefusal(t *testing.T) {
	if os.Getuid() != 0 && os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, args := range [][]string{{"init", "--state-dir", "/private"}, {"serve", "--development", "--state-dir", "/private", "--core-state-dir", "/private"}} {
		if Run(context.Background(), args, io.Discard, io.Discard) != 1 {
			t.Fatal("root startup")
		}
	}
}

func TestExecutableStartupAndShutdown(t *testing.T) {
	binary := os.Getenv("ARXWALL_CONSOLE_BINARY")
	if binary == "" {
		t.Skip("compiled command path required")
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("unprivileged process required")
	}
	directory := t.TempDir()
	if os.Chmod(directory, 0o700) != nil {
		t.Fatal("directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, binary, "init", "--state-dir", directory).Run() != nil {
		t.Fatal("executable init")
	}
	token, err := privatefile.Random()
	if err != nil {
		t.Fatal(err)
	}
	if os.WriteFile(filepath.Join(directory, "management.token"), []byte(token+"\n"), 0o600) != nil {
		t.Fatal("backend credential")
	}
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(503)
		io.WriteString(w, `{"version":1,"error":{"code":"observation_pending"}}`)
	}))
	defer b.Close()
	command := exec.CommandContext(ctx, binary, "serve", "--development", "--state-dir", directory, "--core-state-dir", directory, "--core-endpoint", strings.TrimPrefix(b.URL, "http://"), "--listen", "127.0.0.1:0")
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = io.Discard
	if command.Start() != nil {
		t.Fatal("start")
	}
	defer command.Process.Kill()
	line := make(chan string, 1)
	go func() { text, _ := bufio.NewReader(io.LimitReader(stdout, 256)).ReadString('\n'); line <- text }()
	var address string
	select {
	case text := <-line:
		address = strings.TrimSpace(strings.TrimPrefix(text, "Development Console listening on "))
	case <-ctx.Done():
		command.Process.Kill()
		command.Wait()
		t.Fatal("startup deadline")
	}
	client := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	response, err := client.Get("http://" + address + "/login")
	if err != nil {
		command.Process.Kill()
		command.Wait()
		t.Fatal("executable listener")
	}
	data, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || !strings.Contains(string(data), "Your network, clearly.") {
		command.Process.Kill()
		command.Wait()
		t.Fatal("executable login")
	}
	command.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("signal exit")
		}
	case <-ctx.Done():
		command.Process.Kill()
		<-done
		t.Fatal("shutdown deadline")
	}
}

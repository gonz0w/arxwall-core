// SPDX-License-Identifier: BSD-3-Clause
// This black-box qualification program imports no Core packages or wire types.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var failure = errors.New("startup qualification assertion failed")

type service struct {
	command  *exec.Cmd
	done     chan error
	endpoint string
}

func start(core, directory string) (*service, error) {
	command := exec.Command(core, "serve", "--development", "--state-dir", directory, "--listen", "127.0.0.1:0")
	command.Stderr = io.Discard
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, failure
	}
	if command.Start() != nil {
		return nil, failure
	}
	s := &service{command: command, done: make(chan error, 1)}
	line := make(chan string, 1)
	go func() { text, _ := bufio.NewReader(io.LimitReader(stdout, 256)).ReadString('\n'); line <- text }()
	select {
	case text := <-line:
		if !strings.HasPrefix(text, "Development API listening on ") {
			command.Process.Kill()
			command.Wait()
			return nil, failure
		}
		s.endpoint = strings.TrimSpace(strings.TrimPrefix(text, "Development API listening on "))
	case <-time.After(30 * time.Second):
		command.Process.Kill()
		command.Wait()
		return nil, failure
	}
	go func() { s.done <- command.Wait() }()
	return s, nil
}
func (s *service) stop() error {
	if s == nil {
		return nil
	}
	s.command.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-s.done:
		if err != nil {
			return failure
		}
	case <-time.After(25 * time.Second):
		s.command.Process.Kill()
		<-s.done
		return failure
	}
	listener, err := net.Listen("tcp", s.endpoint)
	if err != nil {
		return failure
	}
	listener.Close()
	return nil
}

func cli(binary, directory, endpoint string, wantSuccess bool, selectors ...string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := append([]string{"--state-dir", directory, "--endpoint", endpoint}, selectors...)
	command := exec.CommandContext(ctx, binary, args...)
	command.Stderr = io.Discard
	data, err := command.Output()
	if (err == nil) != wantSuccess || ctx.Err() != nil || len(data) > 2<<20 {
		return nil, failure
	}
	var result map[string]any
	if json.Unmarshal(data, &result) != nil || result["version"] != float64(1) {
		return nil, failure
	}
	return result, nil
}

func object(value any) map[string]any { result, _ := value.(map[string]any); return result }
func generation(value map[string]any) string {
	result, _ := object(value["observation"])["generation"].(string)
	return result
}
func waitObservation(binary, directory, endpoint string) (map[string]any, error) {
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		status, err := cli(binary, directory, endpoint, true, "status")
		if err != nil {
			return nil, err
		}
		if status["pending"] == false {
			return cli(binary, directory, endpoint, true, "current")
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil, failure
}

func qualify(core, control string, native, fixture bool) error {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return failure
	}
	if err := qualifyDraft(control); err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "arxwall-startup-")
	if err != nil {
		return failure
	}
	defer os.RemoveAll(directory)
	if exec.Command(core, "init", "--state-dir", directory).Run() != nil {
		return failure
	}
	if exec.Command(core, "init", "--state-dir", directory).Run() == nil {
		return failure
	}
	if exec.Command(core, "serve", "--state-dir", directory).Run() == nil {
		return failure
	}
	s, err := start(core, directory)
	if err != nil {
		return err
	}
	defer func() {
		if s != nil {
			s.stop()
		}
	}()
	current, err := waitObservation(control, directory, s.endpoint)
	if err != nil || generation(current) == "" {
		return failure
	}
	selected := generation(current)
	if native {
		if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" {
			return failure
		}
		for _, section := range []string{"os", "interfaces", "counters", "ipv4_routes", "ipv6_routes"} {
			if object(current[section])["state"] != "ready" || object(current[section])["latest_status"] != "ready" {
				return failure
			}
		}
		facts := object(object(current["os"])["facts"])
		if facts["name"] != "OpenBSD" || facts["release"] != "7.9" || facts["architecture"] != "amd64" {
			return failure
		}
	}
	fmt.Println("PASS explicit-bootstrap-and-observation")

	// Independent HTTP authentication check, without CLI's client or server DTOs.
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	httpClient := &http.Client{Transport: transport, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := httpClient.Get("http://" + s.endpoint + "/api/v1/status")
	if err != nil {
		return failure
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		return failure
	}
	token, err := os.ReadFile(filepath.Join(directory, "management.token"))
	if err != nil {
		return failure
	}
	request, _ := http.NewRequest("GET", "http://"+s.endpoint+"/api/v1/observations/current?generation="+url.QueryEscape(selected), nil)
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err = httpClient.Do(request)
	if err != nil {
		return failure
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	resp.Body.Close()
	var raw map[string]any
	if err != nil || resp.StatusCode != 200 || json.Unmarshal(data, &raw) != nil || generation(raw) != selected {
		return failure
	}
	fmt.Println("PASS independent-http-authentication")

	query := []string{"--generation", selected, "--limit", "1", "interfaces"}
	var names []string
	for pages := 0; ; pages++ {
		if pages >= 128 {
			return failure
		}
		page, err := cli(control, directory, s.endpoint, true, query...)
		if err != nil || generation(page) != selected {
			return failure
		}
		items, _ := object(page["page"])["items"].([]any)
		for _, item := range items {
			name, _ := object(item)["name"].(string)
			if name == "" {
				return failure
			}
			names = append(names, name)
		}
		cursor, _ := object(page["page"])["next_cursor"].(string)
		if cursor == "" {
			break
		}
		query = []string{"--cursor", cursor, "interfaces"}
	}
	if native {
		interfaces, err := net.Interfaces()
		if err != nil {
			return failure
		}
		var expected []string
		for _, iface := range interfaces {
			expected = append(expected, iface.Name)
		}
		sort.Strings(names)
		sort.Strings(expected)
		if !bytes.Equal([]byte(strings.Join(names, "\n")), []byte(strings.Join(expected, "\n"))) {
			return failure
		}
	}
	fmt.Println("PASS generation-bound-paging-interface-oracle")
	for _, operation := range []string{"counters", "routes"} {
		result, err := cli(control, directory, s.endpoint, true, "--generation", selected, operation)
		if err != nil || generation(result) != selected {
			return failure
		}
		items, _ := object(result["page"])["items"].([]any)
		if native && len(items) == 0 {
			return failure
		}
		for _, item := range items {
			fields := []string{"received_bytes", "sent_bytes"}
			if operation == "routes" {
				fields = []string{"references", "uses"}
			}
			for _, field := range fields {
				value, ok := object(item)[field].(string)
				if !ok {
					return failure
				}
				if _, err := strconv.ParseUint(value, 10, 64); err != nil {
					return failure
				}
			}
		}
	}
	pf, err := cli(control, directory, s.endpoint, false, "pf")
	if err != nil || object(pf["error"])["code"] != "not_implemented" {
		return failure
	}
	refresh, err := cli(control, directory, s.endpoint, true, "refresh")
	if err != nil || (refresh["result"] != "scheduled" && refresh["result"] != "coalesced") {
		return failure
	}
	fmt.Println("PASS wire-totals-pf-gap-and-refresh")
	if err := qualifyServices(httpClient, s.endpoint, strings.TrimSpace(string(token)), control, directory, selected, native, fixture); err != nil {
		return err
	}
	history, err := qualifyHistory(httpClient, s.endpoint, strings.TrimSpace(string(token)), control, directory, native)
	if err != nil {
		return err
	}
	if history.generation == "" {
		history.generation = selected
	}
	if s.stop() != nil {
		s = nil
		return failure
	}
	s = nil
	s, err = start(core, directory)
	if err != nil {
		return failure
	}
	restarted, err := waitObservation(control, directory, s.endpoint)
	if err != nil || generation(restarted) == selected {
		return failure
	}
	expired, err := cli(control, directory, s.endpoint, false, "--generation", selected, "current")
	if err != nil || object(expired["error"])["code"] != "generation_expired" {
		return failure
	}
	fmt.Println("PASS signal-shutdown-and-restart-expiry")
	if result, err := cli(control, directory, s.endpoint, false, "--generation", selected, "services"); err != nil || object(result["error"])["code"] != "generation_expired" {
		return failure
	}
	fmt.Println("PASS services-restart-expiry")
	if err := expiredHistory(control, directory, s.endpoint, history); err != nil {
		return err
	}
	if s.stop() != nil {
		s = nil
		return failure
	}
	s = nil
	return nil
}

func main() {
	core := flag.String("core", "", "Core executable")
	control := flag.String("control", "", "CLI executable")
	native := flag.Bool("native", false, "require actual OpenBSD 7.9 inventory")
	fixture := flag.Bool("service-fixture", false, "require controlled relayd accounting names")
	flag.Parse()
	if err := qualify(*core, *control, *native, *fixture); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

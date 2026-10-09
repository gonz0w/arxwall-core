// SPDX-License-Identifier: BSD-3-Clause
// Independent public history checks: standard library only, no Core DTO imports.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"time"
)

type historyBinding struct{ generation, name string }
type counterRead struct {
	binding          historyBinding
	start, end       time.Time
	totals, identity map[string]any
}

func historyHTTP(client *http.Client, endpoint, token, path, method string, want int) (map[string]any, error) {
	r, err := http.NewRequest(method, "http://"+endpoint+path, nil)
	if err != nil {
		return nil, failure
	}
	r.Header.Set("Authorization", "Bearer "+token)
	if method == http.MethodPost {
		r.Header.Set("X-Arxwall-Request", "1")
	}
	resp, err := client.Do(r)
	if err != nil {
		return nil, failure
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	var v map[string]any
	if err != nil || len(data) > 2<<20 || resp.StatusCode != want || resp.Header.Get("Content-Type") != "application/json" || json.Unmarshal(data, &v) != nil || v["version"] != float64(1) {
		return nil, failure
	}
	return v, nil
}

func nativeCounterRead(client *http.Client, endpoint, token, id, name string) (counterRead, error) {
	var result counterRead
	query := "?generation=" + url.QueryEscape(id) + "&limit=500"
	counters, err := historyHTTP(client, endpoint, token, "/api/v1/observations/current/counters"+query, "GET", 200)
	if err != nil {
		return result, err
	}
	interfaces, err := historyHTTP(client, endpoint, token, "/api/v1/observations/current/interfaces"+query, "GET", 200)
	if err != nil {
		return result, err
	}
	if generation(counters) != id || generation(interfaces) != id || object(counters["section"])["latest_status"] != "ready" || object(interfaces["section"])["latest_status"] != "ready" {
		return result, failure
	}
	rows, ok := object(counters["page"])["items"].([]any)
	if !ok || object(counters["page"])["next_cursor"] != nil {
		return result, failure
	}
	ifaces, ok := object(interfaces["page"])["items"].([]any)
	if !ok || object(interfaces["page"])["next_cursor"] != nil {
		return result, failure
	}
	for _, row := range rows {
		counter := object(row)
		counterName, ok := counter["name"].(string)
		if !ok || counterName == "" || (name != "" && counterName != name) {
			continue
		}
		for _, row := range ifaces {
			iface := object(row)
			index, indexOK := iface["index"].(float64)
			mtu, mtuOK := iface["mtu"].(float64)
			if iface["name"] != counterName || !indexOK || index <= 0 || !mtuOK || mtu <= 0 || counter["mtu"] != mtu {
				continue
			}
			result.binding = historyBinding{id, counterName}
			result.identity = map[string]any{"index": index, "mtu": mtu, "routing_domain": iface["routing_domain"], "flags": iface["flags"]}
			result.totals = map[string]any{"received_bytes": counter["received_bytes"], "sent_bytes": counter["sent_bytes"]}
			start, startOK := object(counters["section"])["facts_started"].(string)
			end, endOK := object(counters["section"])["facts_completed"].(string)
			if !startOK || !endOK {
				return counterRead{}, failure
			}
			result.start, err = time.Parse(time.RFC3339Nano, start)
			if err != nil {
				return counterRead{}, failure
			}
			result.end, err = time.Parse(time.RFC3339Nano, end)
			if err != nil {
				return counterRead{}, failure
			}
			return result, nil
		}
	}
	return result, failure
}

func getHistory(client *http.Client, endpoint, token string, b historyBinding) (map[string]any, error) {
	q := url.Values{"interface": {b.name}, "generation": {b.generation}}
	v, err := historyHTTP(client, endpoint, token, "/api/v1/observations/current/history?"+q.Encode(), "GET", 200)
	if err != nil || generation(v) != b.generation {
		return nil, failure
	}
	h := object(v["history"])
	samples, ok := h["samples"].([]any)
	if !ok || len(samples) == 0 || len(samples) > 360 || h["interface"] != b.name || h["max_samples"] != float64(360) || h["window_seconds"] != float64(3600) {
		return nil, failure
	}
	return h, nil
}
func sampleAt(h map[string]any, id string) map[string]any {
	samples, _ := h["samples"].([]any)
	for _, p := range samples {
		s := object(p)
		if s["generation"] == id {
			return s
		}
	}
	return nil
}
func matchesCounter(sample map[string]any, r counterRead) bool {
	return sample != nil && sample["counter_status"] == "ready" && sample["interface_status"] == "ready" &&
		sample["counter_started"] == r.start.UTC().Format(time.RFC3339Nano) && sample["counter_completed"] == r.end.UTC().Format(time.RFC3339Nano) &&
		reflect.DeepEqual(object(sample["totals"]), r.totals) && reflect.DeepEqual(object(sample["identity"]), r.identity)
}
func decimal(value any) (uint64, error) {
	s, ok := value.(string)
	if !ok {
		return 0, failure
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != s {
		return 0, failure
	}
	return v, nil
}

func qualifyHistory(client *http.Client, endpoint, token, control, directory string, native bool) (historyBinding, error) {
	if !native {
		v, err := cli(control, directory, endpoint, false, "--interface", "em0", "history")
		if err != nil || object(v["error"])["code"] != "interface_not_observed" {
			return historyBinding{}, failure
		}
		return historyBinding{generation: "", name: "em0"}, nil
	}
	current, err := historyHTTP(client, endpoint, token, "/api/v1/observations/current", "GET", 200)
	if err != nil {
		return historyBinding{}, failure
	}
	first, err := nativeCounterRead(client, endpoint, token, generation(current), "")
	if err != nil {
		return historyBinding{}, fmt.Errorf("history initial counter read: %w", failure)
	}
	pinned, err := getHistory(client, endpoint, token, first.binding)
	if err != nil || !matchesCounter(sampleAt(pinned, first.binding.generation), first) {
		return historyBinding{}, fmt.Errorf("history initial oracle: %w", failure)
	}
	if samples := pinned["samples"].([]any); object(samples[0])["delta"] != nil {
		return historyBinding{}, failure
	}
	fromCLI, err := cli(control, directory, endpoint, true, "--interface", first.binding.name, "--generation", first.binding.generation, "history")
	if err != nil || generation(fromCLI) != first.binding.generation || !reflect.DeepEqual(fromCLI["history"], pinned) {
		return historyBinding{}, fmt.Errorf("history CLI equality: %w", failure)
	}
	for n := 0; n < 3; n++ {
		again, err := getHistory(client, endpoint, token, first.binding)
		if err != nil || !reflect.DeepEqual(again, pinned) {
			return historyBinding{}, failure
		}
	}
	if _, err := historyHTTP(client, endpoint, token, "/api/v1/refresh", "POST", 202); err != nil {
		return historyBinding{}, failure
	}
	limit := time.Now().Add(60 * time.Second)
	secondID := ""
	for time.Now().Before(limit) {
		v, err := historyHTTP(client, endpoint, token, "/api/v1/observations/current", "GET", 200)
		if err != nil {
			return historyBinding{}, failure
		}
		if generation(v) != first.binding.generation {
			secondID = generation(v)
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if secondID == "" {
		return historyBinding{}, failure
	}
	second, err := nativeCounterRead(client, endpoint, token, secondID, first.binding.name)
	if err != nil {
		return historyBinding{}, failure
	}
	h, err := getHistory(client, endpoint, token, second.binding)
	p := sampleAt(h, second.binding.generation)
	if err != nil || !matchesCounter(p, second) || !matchesCounter(sampleAt(h, first.binding.generation), first) {
		return historyBinding{}, fmt.Errorf("history second oracle: %w", failure)
	}
	elapsed := second.end.Sub(first.end)
	if elapsed <= 0 || elapsed > 30*time.Second || second.start.Before(first.end) || !reflect.DeepEqual(first.identity, second.identity) {
		return historyBinding{}, fmt.Errorf("history continuous native interval required: %w", failure)
	}
	d := object(p["delta"])
	for _, field := range []string{"received_bytes", "sent_bytes"} {
		a, errA := decimal(first.totals[field])
		b, errB := decimal(second.totals[field])
		delta, errD := decimal(d[field])
		if errA != nil || errB != nil || errD != nil || b < a || delta != b-a {
			return historyBinding{}, fmt.Errorf("history exact native difference: %w", failure)
		}
	}
	ns, err := decimal(d["elapsed_ns"])
	if err != nil || ns != uint64(elapsed) || p["continuity"] != "continuous" {
		return historyBinding{}, failure
	}
	fmt.Println("PASS history-native-counter-oracle-and-delta")
	again, err := getHistory(client, endpoint, token, first.binding)
	if err != nil || !reflect.DeepEqual(again, pinned) {
		return historyBinding{}, failure
	}
	cliSecond, err := cli(control, directory, endpoint, true, "--interface", second.binding.name, "--generation", second.binding.generation, "history")
	if err != nil || !reflect.DeepEqual(cliSecond["history"], h) {
		return historyBinding{}, failure
	}
	fmt.Println("PASS history-cli-and-pinned-cached-reads")
	return second.binding, nil
}

func expiredHistory(control, directory, endpoint string, b historyBinding) error {
	v, err := cli(control, directory, endpoint, false, "--interface", b.name, "--generation", b.generation, "history")
	if err != nil || object(v["error"])["code"] != "generation_expired" {
		return failure
	}
	fmt.Println("PASS history-restart-expiry")
	return nil
}

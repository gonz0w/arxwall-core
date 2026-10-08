// SPDX-License-Identifier: BSD-3-Clause

// Package pfhelper implements a private, bounded PF observation boundary.
// It is not the public management API or a native command runner.
package pfhelper

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const (
	Version          = 1
	MaxRequestBytes  = 128
	MaxResponseBytes = 256
	Operation        = "pf-status"
)

var ErrRequest = errors.New("invalid helper request")

type Request struct {
	Version   int    `json:"version"`
	Operation string `json:"operation"`
}

type Response struct {
	Version int               `json:"version"`
	Status  string            `json:"status"`
	PF      *openbsd.PFStatus `json:"pf,omitempty"`
}

// DecodeRequest rejects duplicate keys, unknown fields, non-UTF-8 input and
// trailing documents. No caller-selected string reaches a native operation.
func DecodeRequest(data []byte) (Request, error) {
	if len(data) == 0 || len(data) > MaxRequestBytes || !utf8.Valid(data) {
		return Request{}, ErrRequest
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return Request{}, ErrRequest
	}
	seen := make(map[string]bool, 2)
	var request Request
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return Request{}, ErrRequest
		}
		seen[key] = true
		switch key {
		case "version":
			err = decoder.Decode(&request.Version)
		case "operation":
			err = decoder.Decode(&request.Operation)
		default:
			return Request{}, ErrRequest
		}
		if err != nil {
			return Request{}, ErrRequest
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') {
		return Request{}, ErrRequest
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || len(seen) != 2 || request.Version != Version || request.Operation != Operation {
		return Request{}, ErrRequest
	}
	return request, nil
}

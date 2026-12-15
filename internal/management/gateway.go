// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"github.com/gonz0w/arxwall-core/internal/gateway"
	"io"
	"net/http"
)

// Pure calculation over operator input. No cache, authority reader or native call.
func serveGatewayReview(w http.ResponseWriter, r *http.Request) {
	reject := func() { deny(w, 400, "invalid_request", "Expected a bounded gateway draft.") }
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		reject()
		return
	}
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength != 0 {
			reject()
			return
		}
		send(w, 200, gateway.Result{Version: 1, Draft: gateway.Defaults()})
	case http.MethodPost:
		if r.ContentLength <= 0 || r.ContentLength > gateway.Limit || len(r.Header.Values("X-Arxwall-Request")) != 1 || r.Header.Get("X-Arxwall-Request") != "1" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			reject()
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, gateway.Limit))
		if err != nil || int64(len(body)) != r.ContentLength {
			reject()
			return
		}
		result, err := gateway.Review(body)
		if err != nil {
			reject()
			return
		}
		send(w, 200, result)
	default:
		w.Header().Set("Allow", "GET, POST")
		deny(w, 405, "method_not_allowed", "Method refused.")
	}
}

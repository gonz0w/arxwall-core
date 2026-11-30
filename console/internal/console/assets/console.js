// SPDX-License-Identifier: BSD-3-Clause
// Manual read-only reload; no polling, history snapshots or asynchronous POSTs.
(function () {
  "use strict";
  let restoreFocus = false;
  function reload(event) {
    const source = event.detail.requestConfig && event.detail.requestConfig.elt;
    return source && source.id === "reload-view";
  }
  function status(message) {
    const node = document.getElementById("reload-status");
    if (node) node.textContent = message;
  }
  document.addEventListener("htmx:beforeRequest", function (event) {
    if (!reload(event)) return;
    restoreFocus = document.activeElement === event.detail.requestConfig.elt;
    document.getElementById("workspace").setAttribute("aria-busy", "true");
    status("Reloading this view…");
  });
  document.addEventListener("htmx:beforeSwap", function (event) {
    const d = event.detail;
    if (!reload(event) || d.target.id !== "workspace") return;
    const valid = d.xhr.getResponseHeader("X-Arxwall-Fragment") === "workspace" &&
      [200, 400, 404, 410, 502, 503].includes(d.xhr.status);
    d.shouldSwap = valid;
    d.isError = !valid;
  });
  document.addEventListener("htmx:afterSwap", function (event) {
    if (!reload(event)) return;
    status(event.detail.xhr.status === 200 ? "View reloaded. Selection preserved." : "Observation unavailable. See the explanation below.");
    if (restoreFocus && document.activeElement === document.body) {
      document.getElementById("reload-view").focus({preventScroll: true});
    }
    restoreFocus = false;
  });
  document.addEventListener("htmx:afterRequest", function (event) {
    if (!reload(event)) return;
    document.getElementById("workspace").removeAttribute("aria-busy");
    if (event.detail.failed || event.detail.xhr.status === 0) {
      status("Reload failed. The displayed observation is unchanged. Select Reload view to try again.");
    }
  });
})();

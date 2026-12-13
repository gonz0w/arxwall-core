// SPDX-License-Identifier: BSD-3-Clause
// Manual read-only reload; no polling, history snapshots or asynchronous POSTs.
(function () {
  "use strict";
  let restoreFocus = false;
  let currentRequest = null;
  function reload(event) {
    const source = event.detail.requestConfig && event.detail.requestConfig.elt;
    return source && source.id === "reload-view";
  }
  function status(message) {
    const node = document.getElementById("reload-status");
    if (node) node.textContent = message;
  }
  // beforeRequest can still be cancelled. Only an actual send owns busy state.
  document.addEventListener("htmx:beforeSend", function (event) {
    if (!reload(event)) return;
    currentRequest = event.detail.xhr;
    restoreFocus = document.activeElement === event.detail.requestConfig.elt;
    document.getElementById("workspace").setAttribute("aria-busy", "true");
    status("Reloading this view…");
  });
  document.addEventListener("htmx:beforeSwap", function (event) {
    const d = event.detail;
    if (!reload(event)) return;
    if (d.xhr !== currentRequest || d.target !== document.getElementById("workspace")) {
      event.preventDefault();
      return;
    }
    const valid = d.xhr.getResponseHeader("X-Arxwall-Fragment") === "workspace" &&
      [200, 400, 404, 410, 502, 503].includes(d.xhr.status);
    d.shouldSwap = valid;
    d.isError = !valid;
  });
  document.addEventListener("htmx:afterSwap", function (event) {
    if (!reload(event) || event.detail.xhr !== currentRequest) return;
    // HTMX can retain the request element past an outerHTML swap. Release
    // its old table and inert data only once the workspace is detached.
    const retired = event.detail.requestConfig.elt.closest("#workspace");
    if (retired && !retired.isConnected) retired.replaceChildren();
    status(event.detail.xhr.status === 200 ? "View reloaded. Selection preserved." : "Observation unavailable. See the explanation below.");
    if (restoreFocus && document.activeElement === document.body) {
      document.getElementById("reload-view").focus({preventScroll: true});
    }
    restoreFocus = false;
  });
  document.addEventListener("htmx:afterRequest", function (event) {
    if (!reload(event) || event.detail.xhr !== currentRequest) return;
    currentRequest = null;
    document.getElementById("workspace").removeAttribute("aria-busy");
    if (event.detail.failed || event.detail.xhr.status === 0) {
      status("Reload failed. The displayed observation is unchanged. Select Reload view to try again.");
    }
  });
  window.addEventListener("pagehide", () => {
    if (!currentRequest) return;
    currentRequest = null;
    restoreFocus = false;
    document.getElementById("workspace").removeAttribute("aria-busy");
    status("Reload interrupted. Select Reload view to try again.");
  });
})();

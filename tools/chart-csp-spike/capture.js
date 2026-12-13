// SPDX-License-Identifier: BSD-3-Clause
// Research only. Loaded synchronously before styles, library and chart code.
(function () {
  "use strict";
  let phase = "bootstrap";
  const violations = [];
  let overflow = 0;
  document.addEventListener("securitypolicyviolation", event => {
    if (violations.length === 256) { overflow++; return; }
    violations.push({phase, directive: event.effectiveDirective, blocked: event.blockedURI,
      source: (event.sourceFile || "").replace(location.origin, "loopback"),
      line: event.lineNumber, column: event.columnNumber, disposition: event.disposition});
  });
  // Opt-in reproduction of an external annotation style. Both pages MUST fail.
  if (location.hash === "#shadow-control") {
    document.addEventListener("DOMContentLoaded", () => {
      const host = document.createElement("div");
      host.id = "synthetic-annotation-root";
      document.body.append(host);
      const style = document.createElement("style");
      style.textContent = ".annotation-selection-cursor{}.interaction-layer{}";
      host.attachShadow({mode: "open"}).append(style);
    }, {once: true});
  }
  const fingerprintStyles = async () => {
    const styles = [];
    let visited = 0;
    let truncated = false;
    const walk = node => {
      if (++visited > 5000) { truncated = true; return; }
      if (node.nodeType === Node.ELEMENT_NODE && node.tagName === "STYLE") {
        if (styles.length === 16 || node.textContent.length > 32768) truncated = true;
        else styles.push({node, text: node.textContent});
      }
      if (node.shadowRoot) walk(node.shadowRoot);
      for (const child of node.children || []) {
        if (visited >= 5000) { truncated = true; break; }
        walk(child);
      }
    };
    walk(document.documentElement);
    const fingerprints = await Promise.all(styles.map(async ({node, text}) => ({
      root_host: node.getRootNode().host?.id || null,
      characters: text.length,
      sha256: Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))))
        .map(byte => byte.toString(16).padStart(2, "0")).join(""),
      attached_sheet: node.sheet !== null,
      annotation_selectors: text.includes(".annotation-selection-cursor") && text.includes(".interaction-layer")
    })));
    return {styles: fingerprints, truncated};
  };
  window.chartCSPResearch = {
    violations,
    overflow() { return overflow; },
    setPhase(value) { phase = value; },
    fingerprintStyles,
    async environment() {
      let fullVersionList = null;
      try {
        fullVersionList = (await navigator.userAgentData?.getHighEntropyValues(["fullVersionList"]))?.fullVersionList || null;
      } catch (_) { /* Unsupported hints remain explicit null, never a guessed version. */ }
      return {user_agent: navigator.userAgent, full_version_list: fullVersionList,
        device_pixel_ratio: devicePixelRatio, viewport: {width: innerWidth, height: innerHeight}};
    }
  };
})();

// SPDX-License-Identifier: BSD-3-Clause
// Evaluate only on the signed-in TestAuthenticatedTrafficBrowser fixture.
// One tab at a time. The synthetic backend alternates pinned 503 and 200.
(async () => {
  "use strict";
  const by = id => document.getElementById(id);
  const count = selector => document.querySelectorAll(selector).length;
  const pin = by("reload-view")?.getAttribute("hx-get");
  if (location.hostname !== "127.0.0.1" || location.pathname !== "/traffic" ||
      location.search !== "?interface=flap0" || !pin?.includes("generation=") ||
      count("canvas") !== 1 || count("#traffic-sources tbody tr") !== 360) {
    throw Error("Start on the maximum flap0 fixture with one canvas");
  }
  const controller = new AbortController();
  const options = {signal: controller.signal};
  let requests = 0, unavailable = 0, recovered = 0, violations = 0;
  document.addEventListener("securitypolicyviolation", () => violations++, options);
  document.addEventListener("htmx:beforeSend", () => requests++, options);
  document.addEventListener("htmx:afterSwap", event => {
    if (event.detail.xhr.status === 503) unavailable++;
    if (event.detail.xhr.status === 200) recovered++;
  }, options);
  try {
    for (let i = 1; i <= 100; i++) {
      function check(ok, label) {
        if (!ok) throw Error("Reload " + i + " failed " + label);
      }
      const previous = by("workspace"), canvas = previous.querySelector("canvas");
      const link = by("reload-view");
      link.focus({preventScroll: true});
      await new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(Error("Reload timed out at " + i)), 5000);
        document.addEventListener("htmx:afterSettle", () => {
          requestAnimationFrame(() => requestAnimationFrame(() => {
            clearTimeout(timeout);
            resolve();
          }));
        }, {once: true, signal: controller.signal});
        link.click();
        link.click();
      });
      const live = i % 2 === 0;
      check(requests === i, "duplicate suppression");
      check(unavailable === Math.ceil(i / 2) && recovered === Math.floor(i / 2), "status sequence");
      check(!previous.isConnected && !previous.hasChildNodes(), "workspace disposal");
      check(!canvas || (!canvas.width && !canvas.height), "canvas disposal");
      check(count("canvas") === Number(live) && count("#traffic-chart-data") === Number(live) &&
        count("#traffic-sources tbody tr") === (live ? 360 : 0), "visible evidence");
      check(!by("workspace").hasAttribute("aria-busy"), "busy state");
      check(document.activeElement === by("reload-view"), "focus");
      check(by("reload-view").getAttribute("hx-get") === pin, "generation pin");
      check(!violations, "content security policy");
    }
    return {requests, unavailable, recovered, violations};
  } finally {
    controller.abort();
  }
})()

// SPDX-License-Identifier: BSD-3-Clause
// Preview only. Exact observations and ordinary links always belong to the HTML.
(function () {
  "use strict";
  const fallback = "Interactive chart unavailable. Use the static chart and source table below.";
  const hint = "Point to an interval for its rates or select it to inspect the source. Gaps have no estimate.";
  let active;
  let suspended = false;

  function readData(workspace) {
    const raw = workspace.querySelector("#traffic-chart-data").content.textContent;
    if (new TextEncoder().encode(raw).length > 256 * 1024) throw new Error("Chart data limit");
    const data = JSON.parse(raw);
    if (data.version !== 1 || !Number.isFinite(data.span) || data.span <= 0 || data.span > 3600 ||
        !Array.isArray(data.intervals) || !data.intervals.length || data.intervals.length > 359)
      throw new Error("Unsupported chart data");
    const links = new Map();
    for (const link of workspace.querySelectorAll("a[data-traffic-generation]"))
      links.set(link.dataset.trafficGeneration, link);
    for (const p of data.intervals) {
      if (![p.x1, p.x2, p.receive_y, p.send_y].every(Number.isFinite) ||
          p.x1 < 0 || p.x1 >= p.x2 || p.x2 > data.span || p.receive_y < 0 || p.send_y < 0 ||
          !links.has(p.right_generation)) throw new Error("Unsupported interval");
    }
    return {data, links};
  }

  // A separate subpath per estimate. Never connect touching means or span gaps.
  function segments(intervals, key) {
    return plot => {
      const stroke = new Path2D();
      for (const p of intervals) {
        const y = plot.valToPos(p[key], "y", true);
        stroke.moveTo(plot.valToPos(p.x1, "x", true), y);
        stroke.lineTo(plot.valToPos(p.x2, "x", true), y);
      }
      return {stroke};
    };
  }

  function createPlot(host, data, width) {
    const style = getComputedStyle(host);
    // Do not capture a live CSSStyleDeclaration in uPlot callbacks. It owns
    // the host and can keep the entire replaced workspace reachable.
    const rule = style.getPropertyValue("--rule").trim();
    const muted = style.getPropertyValue("--muted").trim();
    const receive = style.getPropertyValue("--receive").trim();
    const send = style.getPropertyValue("--send").trim();
    const {intervals, span} = data;
    const endpoints = [...new Set(intervals.flatMap(p => [p.x1, p.x2]))].sort((a, b) => a - b);
    const maximum = Math.max(1, ...intervals.flatMap(p => [p.receive_y, p.send_y]));
    const tick = {stroke: rule};
    const axis = {stroke: muted, grid: tick, ticks: tick};
    const points = {show: false};
    // UTC tick labels are approximate. Source timestamps never round-trip via Date.
    const origin = Date.parse(data.origin);
    if (!Number.isFinite(origin)) throw new Error("Missing time origin");
    const options = {
      width, height: 280, padding: [16, 36, 0, 0],
      cursor: {show: false}, select: {show: false}, legend: {show: false},
      scales: {x: {time: false, range: () => [0, span]}, y: {range: () => [0, maximum * 1.05]}},
      axes: [
        {...axis, space: 82, label: "Time (UTC)", values: (_, ticks) =>
          ticks.map(t => new Date(origin + t * 1000).toISOString().slice(11, span < 10 ? 23 : 19))},
        {...axis, size: 74, values: (_, ticks) => ticks.map(v => v >= 1e6 ? v.toExponential(1) : String(v))}
      ],
      series: [{},
        {stroke: receive, width: 3, points, paths: segments(intervals, "receive_y")},
        {stroke: send, width: 2, dash: [6, 4], points, paths: segments(intervals, "send_y")}
      ]
    };
    // uPlot uses aligned arrays for its axes. Only custom paths draw observations.
    const empty = endpoints.map(() => null);
    return new uPlot(options, [endpoints, empty, empty], host);
  }

  function attach(workspace, host, feedback) {
    const {data, links} = readData(workspace);
    const dark = matchMedia("(prefers-color-scheme: dark)");
    const listeners = new AbortController();
    const options = {signal: listeners.signal};
    let plot, frame;
    function reset() {
      cancelAnimationFrame(frame);
      frame = 0;
      workspace.classList.remove("traffic-live");
      feedback.textContent = fallback;
      if (plot) {
        const canvas = plot.ctx.canvas;
        plot.destroy();
        // A browser can retain a disposed library instance after DOM removal.
        // Release the backing store without waiting for garbage collection.
        canvas.width = canvas.height = 0;
      }
      plot = null;
      host.replaceChildren();
    }
    function supportedRatio() {
      return devicePixelRatio > 0 && devicePixelRatio <= 2 &&
        window.uPlot && uPlot.pxRatio === devicePixelRatio;
    }
    function draw() {
      frame = 0;
      if (listeners.signal.aborted) return;
      const width = Math.min(1440, host.clientWidth);
      if (width < 240 || !supportedRatio()) return reset();
      try {
        if (!plot) plot = createPlot(host, data, width);
        else if (plot.width !== width) plot.setSize({width, height: 280});
        const canvas = host.querySelector("canvas");
        if (!canvas || canvas.width > 2880 || canvas.height > 640 ||
            getComputedStyle(plot.over).position !== "absolute") return reset();
        workspace.classList.add("traffic-live");
        feedback.textContent = hint;
      } catch (_) { reset(); }
    }
    function schedule() {
      if (!listeners.signal.aborted && !frame) frame = requestAnimationFrame(draw);
    }
    function rebuild() {
      reset();
      schedule();
    }
    function inspect(event) {
      if (!plot) return;
      // A display change can arrive without resize or dppxchange. Do not
      // select a source through a canvas whose scale we cannot verify.
      if (!supportedRatio()) return reset();
      const rect = plot.over.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const y = event.clientY - rect.top;
      if (x < 0 || x >= rect.width || y < 0 || y >= rect.height) {
        feedback.textContent = hint;
        return;
      }
      // Wall-clock overlap after a discontinuity has no unique source.
      const at = plot.posToVal(x, "x");
      const hits = data.intervals.filter(p => p.x1 <= at && at < p.x2);
      if (hits.length !== 1) {
        feedback.textContent = hits.length ? "Overlapping intervals. Inspect the source rows below." : "No estimate covers this time.";
        return;
      }
      const p = hits[0];
      feedback.textContent = p.left_completed + " – " + p.right_completed + " · Receive " +
        p.receive_rate + " B/s · Send " + p.send_rate + " B/s" + (p.included ? "" : " · Partial interval");
      if (event.type === "click") links.get(p.right_generation).click();
    }
    const observer = new ResizeObserver(schedule);
    observer.observe(host);
    dark.addEventListener("change", rebuild, options);
    // Withdraw the old canvas before the library resizes it for a new DPR.
    window.addEventListener("dppxchange", rebuild, {...options, capture: true});
    host.addEventListener("mousemove", inspect, options);
    host.addEventListener("click", inspect, options);
    host.addEventListener("mouseleave", () => { feedback.textContent = hint; }, options);
    schedule();
    return () => {
      observer.disconnect();
      listeners.abort();
      reset();
      links.clear();
      data.intervals.length = 0;
    };
  }

  function destroy() {
    if (active) active.dispose();
    active = null;
  }
  function mount() {
    if (suspended) return;
    const workspace = document.getElementById("workspace");
    if (active && active.workspace === workspace) return;
    destroy();
    const host = workspace?.querySelector("#traffic-plot");
    if (!host) return;
    const feedback = workspace.querySelector("#traffic-feedback");
    try { active = {workspace, dispose: attach(workspace, host, feedback)}; }
    catch (_) { feedback.textContent = fallback; }
  }
  document.addEventListener("htmx:beforeCleanupElement", event => {
    if (event.detail.elt === active?.workspace) destroy();
  });
  document.addEventListener("htmx:afterSettle", mount);
  function suspend() {
    suspended = true;
    destroy();
  }
  document.addEventListener("submit", event => {
    if (event.target.matches('form[action="/logout"]') && !event.defaultPrevented) suspend();
  });
  window.addEventListener("pagehide", suspend);
  window.addEventListener("pageshow", () => {
    suspended = false;
    mount();
  });
  mount();
})();

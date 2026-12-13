// SPDX-License-Identifier: BSD-3-Clause
// Loaded only by TestTrafficQualification. Never served by the Console binary.
(() => {
  "use strict";
  if (!["#qualify", "#controlled"].includes(location.hash)) return;
  const result = {swaps: 0, violations: [], failures: []};
  const by = id => document.getElementById(id);
  const frames = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  const check = (ok, label) => { if (!ok) throw new Error(label); };
  const timing = {initialize: [], resize: [], selection: []};
  const retired = {canvas: [], wrapper: [], workspace: []};
  let observers = 0, handlers = 0, plots = 0, sent = 0, mounting;
  document.addEventListener("htmx:beforeSend", () => sent++);
  function markMount() {
    if (by("traffic-plot")) mounting = performance.mark("mount");
  }
  document.addEventListener("htmx:afterSettle", markMount, true);
  window.addEventListener("pageshow", markMount, true);
  document.addEventListener("securitypolicyviolation", e => {
    result.violations.push([e.effectiveDirective, e.blockedURI, e.sourceFile, e.lineNumber]);
  });
  window.addEventListener("error", () => result.failures.push("script error"));

  // Count actual adapter ownership, independently of DOM root counts. The
  // observer and listener hooks are restricted to the explicit test page.
  const add = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (name, listener, options) {
    const value = add.call(this, name, listener, options);
    if (options?.signal && (this.id === "traffic-plot" || name === "change" || name === "dppxchange")) {
      handlers++;
      add.call(options.signal, "abort", () => handlers--, {once: true});
    }
    return value;
  };
  const NativeObserver = window.ResizeObserver;
  window.ResizeObserver = class extends NativeObserver {
    observe(node, options) {
      super.observe(node, options);
      if (node.id === "traffic-plot" && !this.tracked) {
        this.tracked = true;
        observers++;
      }
    }
    disconnect() {
      if (this.tracked) observers--;
      this.tracked = false;
      super.disconnect();
    }
  };
  function ownership(expected) {
    check(plots === expected && observers === expected && handlers === expected * 5, "ownership");
    check(document.querySelectorAll(".uplot").length === expected, "chart roots");
    check(!!by("traffic-chart-data") === !!expected, "stale data");
    check(document.querySelectorAll("tbody tr").length === expected * 360, "table");
  }
  function measure(key, begin) {
    const elapsed = performance.measure(key, {start: begin.startTime}).duration;
    timing[key].push(elapsed);
    performance.clearMeasures(key);
    performance.clearMarks(begin.name);
  }
  function instrumentPlots() {
    window.uPlot = new Proxy(window.uPlot, {
      construct(target, args) {
        const begin = mounting;
        let resize;
        args[0].hooks = {
          ready: [() => { plots++; measure("initialize", begin); }],
          draw: [() => { if (resize) { measure("resize", resize); resize = null; } }],
          destroy: [() => plots--]
        };
        const plot = Reflect.construct(target, args);
        const size = plot.setSize;
        plot.setSize = opts => {
          resize = performance.mark("size");
          size(opts);
        };
        return plot;
      }
    });
  }
  async function swap(expire) {
    const old = by("workspace"), canvas = old.querySelector("canvas"), link = by("reload-view");
    if (location.hash === "#controlled") {
      retired.workspace.push(new WeakRef(old));
      if (canvas) {
        retired.canvas.push(new WeakRef(canvas));
        retired.wrapper.push(new WeakRef(old.querySelector(".u-wrap")));
      }
    }
    link.setAttribute("hx-get", "/traffic?interface=" + (expire ? "expired" : "em0"));
    htmx.process(link);
    const done = new Promise((resolve, reject) => {
      const deadline = setTimeout(() => reject(new Error("reload timeout")), 10000);
      document.addEventListener("htmx:afterSettle", () => {
        clearTimeout(deadline);
        resolve();
      }, {once: true});
    });
    link.focus({preventScroll: true});
    link.click();
    link.click();
    await done;
    check(sent === result.swaps + 1, "duplicate request");
    await frames();
    check(!old.isConnected && !old.hasChildNodes(), "stale root");
    if (canvas) check(!canvas.width && !canvas.height, "retired backing store");
    check(document.activeElement === by("reload-view") && !by("workspace").hasAttribute("aria-busy"), "focus/busy");
    ownership(expire ? 0 : 1);
    result.swaps++;
  }
  async function interact() {
    const host = by("traffic-plot");
    host.style.maxWidth = Math.floor(host.clientWidth * 0.9) + "px";
    await frames();
    await frames();
    const over = host.querySelector(".u-over"), box = over.getBoundingClientRect();
    const event = new MouseEvent("mousemove", {bubbles: true, clientX: Math.ceil(box.left), clientY: box.top + 10});
    const begin = performance.mark("point");
    over.dispatchEvent(event);
    measure("selection", begin);
    check(by("traffic-feedback").textContent.includes("0.00 B/s"), "zero selection");
  }
  async function start() {
    // Start the instrumented series after all deferred assets have loaded.
    await frames();
    dispatchEvent(new PageTransitionEvent("pagehide", {persisted: true}));
    instrumentPlots();
    dispatchEvent(new PageTransitionEvent("pageshow", {persisted: true}));
    await frames();
    ownership(1);
  }
  async function exercise() {
    await start();
    const link = by("reload-view");
    link.addEventListener("htmx:beforeRequest", e => e.preventDefault(), {once: true});
    link.click();
    await frames();
    check(!by("workspace").hasAttribute("aria-busy"), "cancelled request");
    ownership(1);
    const canvas = document.querySelector("canvas");
    check(canvas.width <= 2880 && canvas.height <= 640, "canvas limit");
    result.backing = [canvas.width, canvas.height];
    result.viewport = [innerWidth, innerHeight, devicePixelRatio];
    result.jsonBytes = new TextEncoder().encode(by("traffic-chart-data").content.textContent).length;
    check(JSON.parse(by("traffic-chart-data").content.textContent).intervals.length === 359, "maximum intervals");
    for (let i = 0; i < 50; i++) {
      await swap(true);
      await swap(false);
      await interact();
    }
    Object.assign(result, {observers, handlers, plots});
    for (const [key, times] of Object.entries(timing)) {
      times.sort((a, b) => a - b);
      result[key] = {samples: times.length, p95: times[Math.ceil(times.length * 0.95) - 1], max: times.at(-1)};
      check(times.length >= 50 && result[key].p95 < (key === "selection" ? 50 : 100), key + " budget");
    }
  }
  // In a controlled run, collect garbage externally between identical states.
  if (location.hash === "#controlled") {
    window.retiredWrapper = () => retired.wrapper.find(ref => ref.deref())?.deref();
    window.retiredTraffic = () => Object.fromEntries(Object.entries(retired).map(
      ([key, refs]) => [key, refs.filter(ref => ref.deref()).length]));
    window.qualify = async pairs => {
      if (!plots) await start();
      for (let i = 0; i < pairs; i++) {
        await swap(true);
        await swap(false);
      }
      return {swaps: result.swaps, observers, handlers, plots};
    };
    return;
  }
  window.addEventListener("load", async () => {
    try { await exercise(); } catch (err) { result.failures.push(err.message); }
    result.passed = result.swaps === 100 && !result.violations.length && !result.failures.length;
    const output = document.createElement("pre");
    output.id = "qualification";
    output.textContent = JSON.stringify(result, null, 2);
    by("workspace").prepend(output);
  }, {once: true});
})();

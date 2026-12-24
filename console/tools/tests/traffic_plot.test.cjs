// SPDX-License-Identifier: BSD-3-Clause
// Adapter path/interaction regression. Real-browser gates remain separate.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {test} = require("node:test");

function preview(intervals) {
  const document = new EventTarget(), window = new EventTarget();
  const workspace = new EventTarget(), host = new EventTarget(), feedback = {};
  let frame, observer, resize, theme = new EventTarget();
  const state = {created: 0, destroyed: 0, clicks: [], paths: []};
  const links = intervals.map(p => ({dataset: {trafficGeneration: p.right_generation},
    click() { state.clicks.push(p.right_generation); }}));
  const data = {version: 1, origin: "2026-10-08T00:00:00Z", span: 50, intervals};
  const nodes = {"#traffic-chart-data": {content: {textContent: JSON.stringify(data)}},
    "#traffic-plot": host, "#traffic-feedback": feedback};
  document.getElementById = () => workspace;
  workspace.querySelector = selector => nodes[selector];
  workspace.querySelectorAll = () => links;
  workspace.classList = {add() {}, remove() {}};
  host.clientWidth = 500;
  host.querySelector = () => state.canvas;
  host.replaceChildren = () => {};
  class Path2D {
    constructor() { this.commands = []; }
    moveTo(x, y) { this.commands.push(["move", x, y]); }
    lineTo(x, y) { this.commands.push(["line", x, y]); }
  }
  class Plot {
    static pxRatio = 1;
    constructor(opts) {
      state.created++;
      this.ctx = {canvas: {width: 500, height: 280}};
      state.canvas = this.ctx.canvas;
      this.over = {getBoundingClientRect: () => ({left: 0, top: 0, width: 50, height: 100})};
      for (const s of opts.series.slice(1)) state.paths.push(s.paths(this).stroke.commands);
    }
    destroy() { state.destroyed++; }
    valToPos(v) { return v; }
    posToVal(v) { return v; }
  }
  window.uPlot = Plot;
  const context = {window, document, uPlot: Plot, TextEncoder, AbortController, Path2D,
    devicePixelRatio: 1, matchMedia: () => theme,
    getComputedStyle: () => ({getPropertyValue: () => "#000", position: "absolute"}),
    requestAnimationFrame: fn => { frame = fn; return 1; }, cancelAnimationFrame: () => { frame = null; },
    ResizeObserver: class {
      constructor(callback) { resize = callback; }
      observe() { observer = true; }
      disconnect() { observer = false; }
    }};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../../internal/console/assets/traffic.js"), "utf8"), context);
  if (frame) frame();
  return {state, click(x) { host.dispatchEvent(Object.assign(new Event("click"), {clientX: x, clientY: 1})); },
    ratio(device, library) { context.devicePixelRatio = device; Plot.pxRatio = library; },
    hide() { window.dispatchEvent(new Event("pagehide")); },
    settle() { document.dispatchEvent(new Event("htmx:afterSettle")); },
    lateResize() { resize(); },
    flush() { if (frame) frame(); },
    pending() { return !!frame; },
    restore() { window.dispatchEvent(new Event("pageshow")); },
    replace() {
      theme.dispatchEvent(new Event("change"));
      document.dispatchEvent(Object.assign(new Event("htmx:beforeCleanupElement"), {detail: {elt: workspace}}));
      assert.equal(observer, false);
      assert.equal(frame, null);
    }};
}

const interval = (x1, x2, id, value) => ({x1, x2, right_generation: id, receive_y: value, send_y: 5});
test("late resize and settle cannot resurrect a hidden workspace", () => {
  const p = preview([interval(0, 10, "a", 0)]);
  p.hide();
  p.lateResize();
  p.settle();
  assert.equal(p.pending(), false);
  p.restore();
  p.restore();
  p.flush();
  assert.equal(p.state.created, 2);
  assert.equal(p.state.destroyed, 1);
  p.click(5);
  assert.deepEqual(p.state.clicks, ["a"]);
});
test("separate paths and half-open selection preserve zero, touching edges and gaps", () => {
  const p = preview([interval(0, 10, "a", 0), interval(10, 20, "b", 7), interval(30, 40, "c", 1)]);
  assert.deepEqual(p.state.paths[0], [["move", 0, 0], ["line", 10, 0], ["move", 10, 7],
    ["line", 20, 7], ["move", 30, 1], ["line", 40, 1]]);
  assert.equal(p.state.paths[1].length, 6);
  for (const x of [0, 10, 20, 25, 30, 40]) p.click(x);
  assert.deepEqual(p.state.clicks, ["a", "b", "c"]);
  p.restore();
  assert.equal(p.state.created, 1);
  p.replace();
  p.click(10);
  assert.equal(p.state.clicks.length, 3);
  assert.equal(p.state.destroyed, 1);
  assert.deepEqual(p.state.canvas, {width: 0, height: 0});
});
test("ambiguous, collapsed and excessive intervals cannot select guessed evidence", () => {
  const p = preview([interval(0, 15, "a", 2), interval(10, 20, "b", 3)]);
  p.click(12);
  assert.deepEqual(p.state.clicks, []);
  assert.equal(preview([interval(10, 10, "a", 2)]).state.created, 0);
  assert.equal(preview(Array(360).fill(interval(0, 1, "a", 2))).state.created, 0);
});

test("a missed display change cannot select evidence through stale pixels", () => {
  for (const [device, library] of [[3, 1], [3, 3], [2, 1]]) {
    const p = preview([interval(0, 10, "a", 0)]);
    p.ratio(device, library);
    p.click(5);
    assert.deepEqual(p.state.clicks, []);
    assert.equal(p.state.destroyed, 1);
    assert.deepEqual(p.state.canvas, {width: 0, height: 0});
    p.ratio(1, 1);
    p.lateResize();
    p.flush();
    p.click(5);
    assert.deepEqual(p.state.clicks, ["a"]);
  }
});

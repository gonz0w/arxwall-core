// SPDX-License-Identifier: BSD-3-Clause
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const probe = fs.readFileSync(path.resolve(__dirname, "../../internal/console/testdata/traffic-browser.js"), "utf8");

function simulate(hash) {
  const window = new EventTarget(), document = new EventTarget();
  const button = {}, panel = {append() {}}, output = {dataset: {}};
  const snapshots = [];
  document.createElement = tag => tag === "button" ? button : tag === "pre" ? output : panel;
  document.body = {prepend() {}};
  document.getElementById = () => null;
  document.querySelectorAll = () => [];
  window.ResizeObserver = class {};
  if (hash === "#resources-svg" || hash === "#resources-repeat") window.uPlot = class {};
  const context = {
    window, document, location: {hash}, EventTarget: class extends EventTarget {},
    requestAnimationFrame: queueMicrotask, PageTransitionEvent: Event,
    dispatchEvent: event => window.dispatchEvent(event),
    console: {takeHeapSnapshot: label => snapshots.push(label)}
  };
  const original = context.EventTarget.prototype.addEventListener;
  vm.runInNewContext(probe, context);
  window.dispatchEvent(new Event("load"));
  return {button, output, snapshots, instrumented: original !== context.EventTarget.prototype.addEventListener};
}

test("ordinary traffic pages never install resource probes", () => {
  for (const hash of ["", "#traffic-sources", "#traffic-end-of-table"]) {
    assert.equal(simulate(hash).instrumented, false);
  }
});

test("resource page waits for the operator before measuring", () => {
  const {button, instrumented} = simulate("#resources");
  assert.ok(instrumented);
  assert.match(button.textContent, /Start/);
});

test("failed initialization stops before any snapshot request", async () => {
  const {button, output, snapshots} = simulate("#resources");
  await button.onclick();
  assert.equal(output.dataset.stage, "failed");
  assert.ok(button.disabled);
  assert.deepEqual(snapshots, []);
});

test("repeat and SVG comparisons are explicit and reject the wrong fixture", async () => {
  for (const hash of ["#resources-repeat", "#resources-svg"]) {
    const {button, snapshots, output} = simulate(hash);
    assert.match(button.textContent, /Start/);
    await button.onclick();
    assert.equal(output.dataset.stage, "failed");
    assert.match(output.textContent, hash === "#resources-svg" ? /expected SVG only/ : /ownership/);
    assert.deepEqual(snapshots, []);
  }
});

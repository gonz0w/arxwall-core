// SPDX-License-Identifier: BSD-3-Clause
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

test("only the current sent reload owns the workspace across navigation", () => {
  const window = new EventTarget(), document = new EventTarget();
  const workspace = {
    setAttribute(key, value) { this[key] = value; },
    removeAttribute(key) { delete this[key]; }
  };
  let cleared = 0;
  const retired = {isConnected: true, replaceChildren() { cleared++; }};
  const status = {}, link = {id: "reload-view", closest: () => retired};
  document.activeElement = link;
  document.getElementById = id => ({"reload-view": link, workspace, "reload-status": status})[id];
  vm.runInNewContext(fs.readFileSync(path.resolve(__dirname, "../../internal/console/assets/console.js"), "utf8"),
    {window, document});
  function fire(name, xhr) {
    const event = new Event("htmx:" + name, {cancelable: true});
    event.detail = {requestConfig: {elt: link}, xhr, target: workspace};
    document.dispatchEvent(event);
    return event;
  }
  const first = {status: 200, getResponseHeader: () => "workspace"};
  const second = {...first, status: 410};
  fire("beforeRequest", first);
  assert.equal(workspace["aria-busy"], undefined);
  fire("beforeSend", first);
  assert.equal(workspace["aria-busy"], "true");
  window.dispatchEvent(new Event("pagehide"));
  assert.equal(workspace["aria-busy"], undefined);
  assert.match(status.textContent, /interrupted/);
  fire("beforeSend", second);
  assert.ok(fire("beforeSwap", first).defaultPrevented);
  fire("afterRequest", first);
  assert.equal(workspace["aria-busy"], "true");
  assert.ok(fire("beforeSwap", second).detail.shouldSwap);
  retired.isConnected = false;
  fire("afterSwap", second);
  assert.equal(cleared, 1);
  fire("afterRequest", second);
  assert.match(status.textContent, /unavailable/);
  retired.isConnected = true;
  fire("beforeSend", first);
  fire("afterSwap", first);
  fire("afterRequest", first);
  assert.equal(cleared, 1);
  assert.equal(workspace["aria-busy"], undefined);
});

// SPDX-License-Identifier: BSD-3-Clause
// Optional host research checks. These do not execute or qualify a browser.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const vm = require("node:vm");
const crypto = require("node:crypto");
const {once} = require("node:events");
const {test} = require("node:test");
const {createResearchServer} = require("./server.cjs");
const assetDirectory = process.env.ARXWALL_CHART_ASSETS;
if (!assetDirectory) throw new Error("Set ARXWALL_CHART_ASSETS to the ignored pinned directory");
const policy = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const request = (port, url, method = "GET") => new Promise((resolve, reject) => {
  http.request({hostname: "127.0.0.1", port, path: url, method}, response => {
    let body = "";
    response.setEncoding("utf8");
    response.on("data", data => body += data);
    response.on("end", () => resolve({status: response.statusCode, headers: response.headers, body}));
  }).on("error", reject).end();
});
test("research route boundary and early capture preserve exact strict policy", async t => {
  const server = createResearchServer(assetDirectory);
  t.after(() => new Promise(resolve => server.close(resolve)));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  for (const url of ["/", "/baseline"]) {
    const page = await request(port, url);
    assert.equal(page.status, 200);
    assert.equal(page.headers["content-security-policy"], policy);
    assert.equal(page.headers["cache-control"], "no-store");
    assert.equal(page.headers["x-content-type-options"], "nosniff");
    assert.equal(page.body.match(/<script[^>]*>/g)[0], '<script src="/capture.js">');
    assert.doesNotMatch(page.body, /<style| style=|unsafe-inline|unsafe-eval/);
    if (url === "/baseline") assert.doesNotMatch(page.body, /uPlot\.|probe\.js/);
  }
  for (const url of ["/capture.js", "/baseline.js", "/probe.js", "/uPlot.iife.min.js", "/uPlot.min.css"]) {
    const asset = await request(port, url);
    assert.equal(asset.status, 200);
    assert.equal(asset.headers["content-security-policy"], policy);
  }
  for (const [url, method] of [["/?alias=1", "GET"], ["/baseline?alias=1", "GET"],
    ["/../LICENSE", "GET"], ["/LICENSE", "GET"], ["/", "POST"], ["/capture.js", "HEAD"]]) {
    const refused = await request(port, url, method);
    assert.equal(refused.status, 404);
    assert.equal(refused.body, "");
    assert.equal(refused.headers["content-security-policy"], policy);
  }
});
test("chart reloads use the Console HTMX pin and strict settings with inert fragments", async t => {
  const server = createResearchServer(assetDirectory);
  t.after(() => new Promise(resolve => server.close(resolve)));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  const page = await request(port, "/");
  const consoleRoot = path.resolve(__dirname, "../../console");
  const template = fs.readFileSync(path.join(consoleRoot, "internal/console/templates/console.html"), "utf8");
  const config = /<meta name="htmx-config" content='([^']+)'/;
  assert.equal(page.body.match(config)?.[1], template.match(config)[1]);
  const htmx = await request(port, "/assets/htmx.min.js");
  const integrity = "sha384-" + crypto.createHash("sha384").update(htmx.body).digest("base64");
  assert.ok(page.body.includes(`src="/assets/htmx.min.js" integrity="${integrity}"`));
  assert.ok(template.includes(`src="/assets/htmx.min.js" integrity="${integrity}"`));
  assert.doesNotMatch((await request(port, "/baseline")).body, /htmx/);
  for (const n of [0, 1]) {
    const fragment = await request(port, "/fragment/" + n);
    assert.equal(fragment.status, 200);
    assert.equal(fragment.headers["content-security-policy"], policy);
    assert.doesNotMatch(fragment.body, /<script|<style| style=|hx-on|onload=/i);
    assert.match(fragment.body, /hx-target="#workspace" hx-swap="outerHTML"/);
    assert.ok(fragment.body.includes('hx-get="/fragment/' + (1 - n) + '"'));
    const data = JSON.parse(fragment.body.match(/<template id="chart-data">([^<]+)<\/template>/)[1]);
    assert.equal(data.receive[1], n ? 200 : 100);
    assert.ok(data.marker.startsWith("</template>"));
  }
  assert.equal((await request(port, "/fragment/2")).status, 404);
});
test("tampered and symlinked upstream bytes cannot open a research server", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "arxwall-chart-pins-"));
  t.after(() => fs.rmSync(root, {recursive: true, force: true}));
  for (const name of ["uPlot.iife.min.js", "uPlot.min.css", "LICENSE"])
    fs.copyFileSync(path.join(assetDirectory, name), path.join(root, name));
  const file = path.join(root, "uPlot.iife.min.js");
  const original = fs.readFileSync(file);
  const changed = Buffer.from(original);
  changed[0] ^= 1;
  fs.writeFileSync(file, changed);
  assert.throws(() => createResearchServer(root), /pin mismatch/);
  fs.unlinkSync(file);
  fs.symlinkSync(path.join(path.resolve(assetDirectory), "uPlot.iife.min.js"), file);
  assert.throws(() => createResearchServer(root), /Regular pinned asset required/);
});
test("capture retains early events, detects overflow and fingerprints open shadow styles", async () => {
  let listener;
  const shadow = {host: {id: "synthetic-annotation-root"}, children: []};
  const text = ".annotation-selection-cursor{}.interaction-layer{}";
  shadow.children.push({nodeType: 1, tagName: "STYLE", textContent: text,
    sheet: null, getRootNode: () => shadow});
  const document = {documentElement: {children: [{shadowRoot: shadow}]},
    addEventListener: (type, callback) => { assert.equal(type, "securitypolicyviolation"); listener = callback; }};
  const window = {};
  const context = {document, window, Node: {ELEMENT_NODE: 1}, crypto: crypto.webcrypto,
    TextEncoder, Uint8Array, location: {origin: "http://127.0.0.1:1234"},
    navigator: {userAgent: "synthetic-unit-context"}, devicePixelRatio: 1, innerWidth: 640, innerHeight: 480};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "capture.js"), "utf8"), context);
  const capture = window.chartCSPResearch;
  const event = {effectiveDirective: "style-src-elem", blockedURI: "inline", sourceFile: "",
    lineNumber: 1, columnNumber: 2, disposition: "enforce"};
  listener(event);
  // A shadow style matching a known fingerprint must never exempt its event.
  let baseline;
  context.setTimeout = callback => { baseline = callback; };
  const output = {};
  document.getElementById = () => output;
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "baseline.js"), "utf8"), context);
  await baseline();
  const result = JSON.parse(output.textContent);
  assert.equal(result.passed, false);
  assert.equal(result.violations[0].directive, "style-src-elem");
  assert.equal(result.style_diagnostics.styles[0].annotation_selectors, true);
  capture.setPhase("chart");
  listener(event);
  assert.equal(capture.violations[0].phase, "bootstrap");
  assert.equal(capture.violations[1].phase, "chart");
  listener({...event, sourceFile: null});
  assert.equal(capture.violations[2].source, "");
  for (let i = 0; i < 300; i++) listener(event);
  assert.equal(capture.violations.length, 256);
  assert.equal(capture.overflow(), 47);
  const diagnostic = await capture.fingerprintStyles();
  assert.equal(diagnostic.truncated, false);
  assert.equal(diagnostic.styles.length, 1);
  assert.equal(diagnostic.styles[0].root_host, "synthetic-annotation-root");
  assert.equal(diagnostic.styles[0].sha256, crypto.createHash("sha256").update(text).digest("hex"));
  assert.equal(diagnostic.styles[0].attached_sheet, false);
  assert.equal(diagnostic.styles[0].annotation_selectors, true);
  assert.equal((await capture.environment()).full_version_list, null);
  shadow.children[0].textContent = "x".repeat(32769);
  const oversized = await capture.fingerprintStyles();
  assert.equal(oversized.truncated, true);
  assert.equal(oversized.styles.length, 0);
});

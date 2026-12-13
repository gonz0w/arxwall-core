// SPDX-License-Identifier: BSD-3-Clause
// Research only: synthetic, ephemeral loopback HTTP; no management authority.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const crypto = require("node:crypto");
const csp = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
function workspace(index) {
  const data = {x: [0, 10, 20], receive: [0, index ? 200 : 100, 0], send: [50, 0, 50],
    marker: '</template><span id="escaped-probe">unexpected</span>'};
  const inert = JSON.stringify(data).replaceAll("<", "\\u003c").replaceAll(">", "\\u003e");
  return `<main id="workspace">
    <button type="button" id="reload-view" hx-get="/fragment/${1 - index}" hx-target="#workspace" hx-swap="outerHTML" hx-sync="this:drop">Reload view</button>
    <div id="chart"></div><template id="chart-data">${inert}</template>
  </main>`;
}
function createResearchServer(assetDirectory) {
  const root = path.resolve(assetDirectory);
  const pins = JSON.parse(fs.readFileSync(path.join(__dirname, "pins.json")));
  const routes = new Map();
  for (const [name, pin] of Object.entries(pins.assets)) {
    const file = path.join(root, name);
    if (!fs.lstatSync(file).isFile()) throw new Error("Regular pinned asset required");
    const data = fs.readFileSync(file);
    if (data.length !== pin.bytes || crypto.createHash("sha256").update(data).digest("hex") !== pin.sha256)
      throw new Error("Upstream asset pin mismatch");
    if (name !== "LICENSE") routes.set("/" + name, [name.endsWith(".js") ? "text/javascript" : "text/css", data]);
  }
  for (const name of ["capture.js", "probe.js", "baseline.js"])
    routes.set("/" + name, ["text/javascript", fs.readFileSync(path.join(__dirname, name))]);
  const consoleRoot = path.resolve(__dirname, "../../console");
  const pin = JSON.parse(fs.readFileSync(path.join(consoleRoot, "third_party/htmx.json")));
  const file = path.join(consoleRoot, "internal/console/assets/htmx.min.js");
  if (!fs.lstatSync(file).isFile()) throw new Error("Regular pinned asset required");
  const htmx = fs.readFileSync(file);
  if (crypto.createHash("sha256").update(htmx).digest("hex") !== pin.asset_sha256)
    throw new Error("Console HTMX asset pin mismatch");
  routes.set("/assets/htmx.min.js", ["text/javascript", htmx]);
  for (const index of [0, 1])
    routes.set("/fragment/" + index, ["text/html; charset=utf-8", Buffer.from(workspace(index))]);
  routes.set("/", ["text/html; charset=utf-8", Buffer.from(`<!doctype html>
  <html lang="en"><head><meta charset="utf-8"><title>Synthetic chart CSP probe</title>
  <script src="/capture.js"></script>
  <meta name="htmx-config" content='{"selfRequestsOnly":true,"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"historyCacheSize":0,"historyRestoreAsHxRequest":false,"timeout":8000}'>
  <script src="/assets/htmx.min.js" integrity="${pin.asset_integrity}" defer></script>
  <link rel="stylesheet" href="/uPlot.min.css"><script src="/uPlot.iife.min.js" defer></script>
  <script src="/probe.js" defer></script></head><body>
  <h1>Synthetic chart CSP probe</h1><p>Research only. No firewall or native observations.</p>
  <p id="status" role="status">Waiting for probe</p>${workspace(0)}
  <pre id="result"></pre></body></html>`)]);
  routes.set("/baseline", ["text/html; charset=utf-8", Buffer.from(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Synthetic CSP baseline</title><script src="/capture.js"></script><script src="/baseline.js" defer></script></head><body><h1>Synthetic CSP baseline</h1><p>No uPlot or chart code.</p><pre id="result">Waiting for baseline</pre></body></html>`)]);
  return http.createServer((req, res) => {
    res.setHeader("Content-Security-Policy", csp);
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    const route = req.method === "GET" && routes.get(req.url);
    if (!route) { res.writeHead(404); res.end(); return; }
    res.setHeader("Content-Type", route[0]);
    res.end(route[1]);
  });
}
module.exports = {createResearchServer, csp};
if (require.main === module) {
  if (process.argv.length !== 3) throw new Error("Supply the ignored upstream asset directory");
  const server = createResearchServer(process.argv[2]);
  server.listen(0, "127.0.0.1", () => console.log("Synthetic probe: http://127.0.0.1:" + server.address().port));
  for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => server.close());
}

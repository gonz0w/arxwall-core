// SPDX-License-Identifier: BSD-3-Clause
// Research only: synthetic, ephemeral loopback HTTP; no management authority.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const crypto = require("node:crypto");
if (process.argv.length !== 3) throw new Error("Supply the ignored upstream asset directory");
const root = path.resolve(process.argv[2]);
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
routes.set("/probe.js", ["text/javascript", fs.readFileSync(path.join(__dirname, "probe.js"))]);
routes.set("/", ["text/html; charset=utf-8", Buffer.from(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Synthetic chart CSP probe</title>
<link rel="stylesheet" href="/uPlot.min.css"><script src="/uPlot.iife.min.js" defer></script>
<script src="/probe.js" defer></script></head><body>
<h1>Synthetic chart CSP probe</h1><p>Research only. No firewall or native observations.</p>
<p id="status" role="status">Waiting for probe</p><div id="chart"></div>
<template id="chart-data">{"x":[0,10,20],"receive":[0,100,0],"send":[50,0,50]}</template>
<pre id="result"></pre></body></html>`)]);
routes.set("/baseline.js", ["text/javascript", Buffer.from(`const events = [];
document.addEventListener('securitypolicyviolation', e => events.push({directive:e.effectiveDirective,blocked:e.blockedURI,source:e.sourceFile,line:e.lineNumber}));
setTimeout(() => {document.getElementById('result').textContent = JSON.stringify({baseline_violations:events},null,2)},500);`)]);
routes.set("/baseline", ["text/html; charset=utf-8", Buffer.from(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Synthetic CSP baseline</title><script src="/baseline.js" defer></script></head><body><h1>Synthetic CSP baseline</h1><p>No uPlot or chart code.</p><pre id="result">Waiting for baseline</pre></body></html>`)]);
const csp = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const server = http.createServer((req, res) => {
  res.setHeader("Content-Security-Policy", csp);
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  const route = req.method === "GET" && routes.get(req.url);
  if (!route) { res.writeHead(404); res.end(); return; }
  res.setHeader("Content-Type", route[0]);
  res.end(route[1]);
});
server.listen(0, "127.0.0.1", () => console.log("Synthetic probe: http://127.0.0.1:" + server.address().port));
for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => server.close());

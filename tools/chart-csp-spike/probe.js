// SPDX-License-Identifier: BSD-3-Clause
// Deliberate negative CSP controls below are research only, never product code.
(async function () {
  "use strict";
  const capture = window.chartCSPResearch;
  const result = {...await capture.environment(), kind: "synthetic-chart-csp",
    checks: {}, violations: capture.violations};
  const settled = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  try {
    capture.setPhase("chart");
    const data = JSON.parse(document.getElementById("chart-data").content.textContent);
    result.checks.non_executable_data = data.x.length === 3 && data.receive[1] === 100;
    const root = document.getElementById("chart");
    const options = {width: 640, height: 280, scales: {x: {time: false}},
      series: [{}, {label: "Receive B/s", stroke: "blue"}, {label: "Send B/s", stroke: "teal", dash: [6, 4]}]};
    let plot = new uPlot(options, [data.x, data.receive, data.send], root);
    await settled();
    let canvas = root.querySelector("canvas");
    result.checks.initialization = root.querySelectorAll(".uplot").length === 1 && canvas.width > 0;
    result.checks.canvas_painted = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height).data.some(x => x !== 0);
    plot.setSize({width: 320, height: 220});
    await settled();
    result.checks.resize = plot.width === 320 && plot.height === 220 && plot.root.getBoundingClientRect().width === 320;
    plot.destroy();
    result.checks.destruction = root.children.length === 0;
    for (let i = 0; i < 100; i++) {
      plot = new uPlot(options, [data.x, data.receive, data.send], root);
      plot.destroy();
      if (root.children.length !== 0) throw new Error("Detached root remains");
    }
    result.checks.repeated_root_cleanup = true;
    await settled();
    result.checks.no_pre_control_csp_violation = result.violations.length === 0;
    // Prove the policy is enforced, rather than trusting only the header.
    capture.setPhase("negative-controls");
    let evalBlocked = false;
    try { new Function("return 1")(); } catch (_) { evalBlocked = true; }
    const inline = document.createElement("script");
    inline.textContent = "document.documentElement.dataset.inlineProbe = 'executed'";
    document.body.append(inline);
    const styled = document.createElement("div");
    document.body.append(styled);
    styled.setAttribute("style", "position:fixed");
    await new Promise(resolve => setTimeout(resolve, 200));
    result.checks.eval_blocked = evalBlocked;
    result.checks.inline_script_blocked = !document.documentElement.dataset.inlineProbe;
    result.checks.style_attribute_blocked = getComputedStyle(styled).position !== "fixed";
    const expectedControls = new Map([["script-src", "eval"], ["script-src-elem", "inline"], ["style-src-attr", "inline"]]);
    const controls = result.violations.filter(v => v.phase === "negative-controls" &&
      expectedControls.get(v.directive) === v.blocked && v.source === "loopback/probe.js" && v.disposition === "enforce");
    result.checks.negative_control_events = controls.length === 3 && expectedControls.size === new Set(controls.map(v => v.directive)).size;
    // Matching an environment event never turns a strict-policy failure into PASS.
    capture.setPhase("diagnostics");
    result.style_diagnostics = await capture.fingerprintStyles();
    await settled();
    result.capture_overflow = capture.overflow();
    result.checks.complete_capture = result.capture_overflow === 0 && !result.style_diagnostics.truncated;
    result.checks.no_unexpected_csp_violation = result.violations.length === controls.length;
    result.passed = Object.values(result.checks).every(value => value === true);
  } catch (_) { result.passed = false; result.failure = "synthetic CSP probe failed"; }
  document.getElementById("status").textContent = result.passed ? "PASS: scoped CSP research checks" : "FAIL: scoped CSP research checks";
  document.getElementById("result").textContent = JSON.stringify(result, null, 2);
})();

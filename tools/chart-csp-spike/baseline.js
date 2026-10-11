// SPDX-License-Identifier: BSD-3-Clause
// Chart-free strict-policy control; preserve every event, including environment.
setTimeout(async () => {
  const capture = window.chartCSPResearch;
  const result = {...await capture.environment(), kind: "chart-free-baseline",
    style_diagnostics: await capture.fingerprintStyles(), violations: capture.violations};
  result.capture_overflow = capture.overflow();
  result.passed = result.violations.length === 0 && result.capture_overflow === 0 && !result.style_diagnostics.truncated;
  document.getElementById("result").textContent = JSON.stringify(result, null, 2);
}, 500);

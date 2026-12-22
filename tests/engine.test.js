"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const context = { window: {}, URL };
const engineSource = fs.readFileSync(path.join(__dirname, "..", "engine.js"), "utf8");
vm.runInNewContext(engineSource, context);
const engine = context.window.PhishyEngine;

function hasFinding(report, code) {
  return report.findings.some((item) => item.code === code);
}

test("does not mistake an at-sign in a URL path for embedded credentials", () => {
  const report = engine.analyzeUrl("https://example.com/@support");
  assert.equal(hasFinding(report, "URL-006"), false);
});

test("flags embedded URL credentials and public IP hosts", () => {
  assert.equal(hasFinding(engine.analyzeUrl("https://user:pass@example.com/login"), "URL-006"), true);
  assert.equal(hasFinding(engine.analyzeUrl("https://8.8.8.8/login"), "URL-001"), true);
  assert.equal(hasFinding(engine.analyzeUrl("https://[2001:4860:4860::8888]/"), "URL-001"), true);
});

test("does not scan private IPv4 or IPv6 addresses", () => {
  for (const url of ["http://192.168.1.1/", "http://[::1]/", "http://[fd00::1]/", "http://[::ffff:7f00:1]/"]) {
    const report = engine.analyzeUrl(url);
    assert.equal(report.verdict, "UNKNOWN", url);
    assert.match(report.checks[0].reason, /private, local, and reserved/i, url);
  }
});

test("recognizes brand-like subdomains without treating simple substrings as brands", () => {
  assert.equal(hasFinding(engine.analyzeUrl("https://secure-paypal-login.example/verify"), "URL-002"), true);
  assert.equal(hasFinding(engine.analyzeUrl("https://paypal.com/login"), "URL-002"), false);
  assert.equal(hasFinding(engine.analyzeUrl("https://notpaypal.example/"), "URL-002"), false);
});

test("reports multiple email authentication failures once and marks the check completed", () => {
  const report = engine.analyzeEmail("From: Support <help@example.com>\nAuthentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail");
  const failures = report.findings.filter((item) => item.code === "MAIL-002");
  assert.equal(failures.length, 1);
  assert.match(failures[0].detail, /SPF, DKIM, DMARC/);
  assert.equal(report.checks.find((item) => item.name === "SPF / DKIM / DMARC").status, "completed");
});

test("compares email addresses rather than display names and honors passing auth results", () => {
  const report = engine.analyzeEmail("From: Help Desk <support@example.com>\nReply-To: Support <SUPPORT@example.com>\nAuthentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass");
  assert.equal(hasFinding(report, "MAIL-001"), false);
  assert.equal(hasFinding(report, "MAIL-002"), false);
  assert.equal(report.checks.find((item) => item.name === "SPF / DKIM / DMARC").status, "completed");
});

test("flags a credential request as dangerous but not advice against sharing credentials", () => {
  const request = engine.analyzeMessage("Please send us your password and one-time code to unlock your account.");
  const advice = engine.analyzeMessage("Never share your password or one-time code with anyone; contact your bank.");
  assert.equal(hasFinding(request, "MSG-002"), true);
  assert.equal(request.verdict, "DANGEROUS");
  assert.equal(hasFinding(advice, "MSG-002"), false);
});

test("detects payment requests without flagging a past payment mention", () => {
  const request = engine.analyzeMessage("Pay the $10 fee now to restore your account.");
  const benign = engine.analyzeMessage("I paid the invoice yesterday; the receipt is in my email.");
  assert.equal(hasFinding(request, "MSG-003"), true);
  assert.equal(hasFinding(benign, "MSG-003"), false);
});

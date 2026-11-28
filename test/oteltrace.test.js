'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const {
  parseOtelTrace,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/oteltrace');
const { OtelTraceViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses OTLP JSON with error span, slow span, orphan span, N+1 calls, secret and local path', () => {
  const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'checkout.otlp.json'));
  const parsed = parseOtelTrace(sample, 'checkout.otlp.json');
  assert.equal(parsed.meta.format, 'OpenTelemetry OTLP JSON');
  assert.ok(parsed.stats.findingErrors >= 3);
  assert.ok(parsed.findings.some((f) => f.rule === 'error-span'));
  assert.ok(parsed.findings.some((f) => f.rule === 'slow-span'));
  assert.ok(parsed.findings.some((f) => f.rule === 'orphan-span'));
  assert.ok(parsed.findings.some((f) => f.rule === 'n-plus-one-span'));
  assert.ok(parsed.findings.some((f) => f.rule === 'embedded-secret'));
  assert.ok(parsed.findings.some((f) => f.rule === 'local-path-leak'));
});

test('parses Jaeger JSON cleanly with zero errors', () => {
  const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'orders.jaeger.json'));
  const parsed = parseOtelTrace(sample, 'orders.jaeger.json');
  assert.equal(parsed.meta.format, 'Jaeger JSON');
  assert.equal(parsed.stats.hotspotCount, 1);
  assert.equal(parsed.stats.findingErrors, 0);
});

test('view model filters by text, kind and findings and returns detail', () => {
  const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'checkout.otlp.json'));
  const parsed = parseOtelTrace(sample, 'checkout.otlp.json');
  const vm = new OtelTraceViewModel(parsed, 'checkout.otlp.json', sample.length);
  assert.ok(vm.totalCount() >= 6);
  const fCount = vm.setFilter({ kind: 'findings' });
  assert.ok(fCount >= 2);
  const qCount = vm.setFilter({ text: 'checkout' });
  assert.ok(qCount >= 1);
  const detail = vm.detail(vm.rows(0, 10)[0].index);
  assert.ok(detail && detail.attrs && detail.raw);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const leftBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'checkout.otlp.json'));
  const rightBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'orders.jaeger.json'));
  const left = parseOtelTrace(leftBuf, 'checkout.otlp.json');
  const right = parseOtelTrace(rightBuf, 'orders.jaeger.json');
  const audit = buildAuditMarkdown([{ fileName: 'checkout.otlp.json', parsed: left }]);
  assert.match(audit, /OpenTelemetry & Jaeger Trace Offline Audit/);
  assert.match(audit, /embedded-secret/);
  const diff = buildDiffMarkdown('checkout.otlp.json', left, 'orders.jaeger.json', right);
  assert.match(diff, /OpenTelemetry Trace Comparison/);
  const invMd = buildInventoryMarkdown(left, 'checkout.otlp.json');
  assert.match(invMd, /OTel Trace Inventory/);
  const invCsv = buildInventoryCsv(left);
  assert.match(invCsv, /^badge,name,scope,value,share,risk,errors,warnings/);
});

test('html CSP locks down scripts and styles with nonce', () => {
  const policy = csp('vscode-webview://test', 'abc123');
  assert.match(policy, /default-src 'none'/);
  assert.match(policy, /script-src 'nonce-abc123'/);
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'test.otlp.json', nonce: 'abc123' });
  assert.match(html, /nonce="abc123"/);
});

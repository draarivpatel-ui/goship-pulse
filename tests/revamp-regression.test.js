'use strict';
const test = require('node:test');
const assert = require('node:assert');
const Analysis = require('../analysis.js');
const Lab = require('../slo-lab.js');

test('audit verification rejects an added __proto__ property', () => {
  const bundle = Lab.auditBundle({ profile: 'healthy-edge', width: 25, sloBasis: 'p95', budgetMs: 250, factor: 1.5 }, null);
  const text = JSON.stringify(bundle.payload);
  const tampered = '{"__proto__":{"injected":true},' + text.slice(1);
  assert.equal(Lab.verifyAuditText(tampered).ok, false);
});

test('csv export neutralizes whitespace smuggled formula cells', () => {
  assert.equal(Lab.csvCell(' =1+1'), "\' =1+1");
  assert.equal(Lab.csvCell('\n=1+1'), '"\'\n=1+1"');
});

test('empty or unchanged report comparisons are not improvements in JS', () => {
  assert.equal(Analysis.compareReports({}, {}).improved, false);
  const same = { p50_ms: 100, p95_ms: 200, p99_ms: 300 };
  assert.equal(Analysis.compareReports(same, same).improved, false);
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const A = require('../analysis.js');
const L = require('../slo-lab.js');

const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const goMain = fs.readFileSync(path.join(root, 'main.go'), 'utf8');
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');

const approx = (a, b, eps = 1e-6, msg = '') => assert.ok(Math.abs(a - b) <= eps, `${msg} expected ${b} got ${a}`);

/* ---------- module surface ---------- */

test('SL mod 01: module exports the full lab API', () => {
  for (const name of ['VERSION', 'DASHBOARD_ID', 'PROFILES', 'PROFILE_ORDER', 'PROFILE_LIST', 'DEFAULT_STATE',
    'engine', 'round6', 'percentile', 'utf8Bytes', 'sha256Hex', 'canonicalize',
    'normalizeState', 'encodeHash', 'decodeHash', 'stateKey', 'profileReport', 'sortedTotals',
    'anomalyCounts', 'computeFleet', 'comparator', 'empiricalCdf', 'waterfallModel',
    'auditBundle', 'exportJson', 'exportCsv', 'exportMarkdown', 'csvCell',
    'verifyAudit', 'verifyAuditText', 'tamperDemo', 'selfTests']) {
    assert.ok(L[name] !== undefined, name + ' must be exported');
  }
});

test('SL mod 02: the dashboard sentinel id is distinct from every fixture id', () => {
  assert.equal(L.DASHBOARD_ID, 'dashboard');
  for (const id of L.PROFILE_ORDER) assert.notEqual(id, L.DASHBOARD_ID);
});

test('SL mod 03: profile order matches registry keys in stable sequence', () => {
  assert.equal(L.PROFILE_ORDER.length, 5);
  assert.deepEqual(L.PROFILE_ORDER, ['healthy-edge', 'dns-resolver-spike', 'tls-handshake-stall', 'ttfb-origin-degradation', 'cert-expiry-error-burst']);
  L.PROFILE_ORDER.forEach((id) => assert.ok(L.PROFILES[id], id + ' missing from registry'));
});

test('SL mod 04: default state matches documented controls', () => {
  assert.deepEqual(L.DEFAULT_STATE, { profile: 'healthy-edge', width: 25, sloBasis: 'p99', budgetMs: 300, factor: 1.5 });
});

test('SL mod 05: engine resolves to the shared analytics module', () => {
  const e = L.engine();
  assert.equal(e, A, 'slo-lab must drive the same analysis.js the page loads');
});

/* ---------- SHA-256 known answers ---------- */

const SHA_KATS = [
  ['', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
  ['abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
  ['The quick brown fox jumps over the lazy dog', 'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592'],
  ['abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'],
  ['The quick brown fox jumps over the lazy dog.', 'ef537f25c895bfa782526529a9b63d97aa631564d5d789c2b765448c8635fb6c'],
];
SHA_KATS.forEach(([input, want], i) => {
  test('SL sha KAT ' + (i + 1) + ': digest of ' + JSON.stringify(input.slice(0, 24)), () => {
    assert.equal(L.sha256Hex(input), want);
  });
});

/* ---------- SHA-256 parity against node:crypto on hostile inputs ---------- */

const SHA_PARITY_INPUTS = [
  'x', 'xx', 'x'.repeat(55), 'x'.repeat(56), 'x'.repeat(57), 'x'.repeat(63),
  'x'.repeat(64), 'x'.repeat(65), 'x'.repeat(127), 'x'.repeat(128), 'x'.repeat(129),
  'a'.repeat(1000), 'b'.repeat(4096), '\u0000', '\u0000\u0001\u0002\u0003',
  'multi\nline\ntext', 'héllo wörld', 'café', '日本語のテキスト', 'a\u{1F600}b',
  'tab\there', 'ends with space ', '  leading space', '42', '0', '-1.5',
  'goship-pulse slo audit', 'p=healthy-edge&w=25', '{"a":1,"b":[2,3]}',
  'digest probe ' + 'z'.repeat(300),
];
SHA_PARITY_INPUTS.forEach((input, i) => {
  test('SL sha parity ' + (i + 1) + ': matches reference digest', () => {
    const want = crypto.createHash('sha256').update(input, 'utf8').digest('hex');
    assert.equal(L.sha256Hex(input), want);
  });
});

test('SL sha edge 01: output is 64 lowercase hex chars', () => {
  assert.match(L.sha256Hex('anything'), /^[0-9a-f]{64}$/);
});

test('SL sha edge 02: numbers stringify before hashing', () => {
  assert.equal(L.sha256Hex(42), L.sha256Hex('42'));
});

test('SL sha edge 03: a lone surrogate encodes as the replacement rune', () => {
  const want = crypto.createHash('sha256').update('\uFFFD', 'utf8').digest('hex');
  assert.equal(L.sha256Hex('\uD800'), want);
  assert.equal(L.sha256Hex('\uDC00'), want);
});

test('SL sha edge 04: determinism on a long repeated message', () => {
  const s = 'q'.repeat(100000);
  assert.equal(L.sha256Hex(s), crypto.createHash('sha256').update(s, 'utf8').digest('hex'));
});

/* ---------- utf8 encoder ---------- */

test('SL utf8 01: ascii round trips', () => {
  assert.deepEqual(L.utf8Bytes('abc'), [97, 98, 99]);
});
test('SL utf8 02: two-byte rune encodes correctly', () => {
  assert.deepEqual(L.utf8Bytes('é'), [0xc3, 0xa9]);
});
test('SL utf8 03: three-byte rune encodes correctly', () => {
  assert.deepEqual(L.utf8Bytes('✓'), [0xe2, 0x9c, 0x93]);
});
test('SL utf8 04: surrogate pair encodes as four bytes', () => {
  assert.deepEqual(L.utf8Bytes('\u{1F600}'), [0xf0, 0x9f, 0x98, 0x80]);
});
test('SL utf8 05: lone surrogates become U+FFFD', () => {
  assert.deepEqual(L.utf8Bytes('\uD800'), [0xef, 0xbf, 0xbd]);
  assert.deepEqual(L.utf8Bytes('\uDC00'), [0xef, 0xbf, 0xbd]);
  assert.deepEqual(L.utf8Bytes('a\uD800b'), [97, 0xef, 0xbf, 0xbd, 98]);
});

/* ---------- canonicalize ---------- */

test('SL canon 01: object keys sort deterministically', () => {
  assert.equal(L.canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
});
test('SL canon 02: nested objects sort at every depth', () => {
  assert.equal(L.canonicalize({ z: { y: 1, x: 2 }, a: [3, { b: 4, a: 5 }] }), '{"a":[3,{"a":5,"b":4}],"z":{"x":2,"y":1}}');
});
test('SL canon 03: nonfinite numbers serialize as null like JSON', () => {
  assert.equal(L.canonicalize({ v: NaN }), '{"v":null}');
  assert.equal(L.canonicalize({ v: Infinity }), '{"v":null}');
  assert.equal(L.canonicalize({ v: -Infinity }), '{"v":null}');
});
test('SL canon 04: undefined and functions drop like JSON', () => {
  assert.equal(L.canonicalize({ a: undefined, b: () => 1, c: 2 }), '{"c":2}');
});
test('SL canon 05: forbidden key names fail closed', () => {
  assert.equal(L.canonicalize(JSON.parse('{"__proto__":{"x":1}}')), null);
  const o = { constructor: 1 };
  assert.equal(L.canonicalize(o), null);
});
test('SL canon 06: strings escape like JSON', () => {
  assert.equal(L.canonicalize('a"b\nc'), JSON.stringify('a"b\nc'));
});
test('SL canon 07: identical objects digest identically regardless of key order', () => {
  const s1 = L.canonicalize({ profile: 'a', width: 25, sloBasis: 'p99' });
  const s2 = L.canonicalize({ width: 25, sloBasis: 'p99', profile: 'a' });
  assert.equal(s1, s2);
  assert.equal(L.sha256Hex(s1), L.sha256Hex(s2));
});
test('SL canon 08: null, booleans and arrays serialize exactly', () => {
  assert.equal(L.canonicalize(null), 'null');
  assert.equal(L.canonicalize(true), 'true');
  assert.equal(L.canonicalize(false), 'false');
  assert.equal(L.canonicalize([1, 'two', null]), '[1,"two",null]');
});

/* ---------- normalizeState ---------- */

test('SL norm 01: default state normalizes to itself', () => {
  assert.deepEqual(L.normalizeState(L.DEFAULT_STATE), L.DEFAULT_STATE);
});
test('SL norm 02: empty object fills every default', () => {
  assert.deepEqual(L.normalizeState({}), L.DEFAULT_STATE);
});
const NORM_BAD = [
  [null, 'null'], [undefined, 'undefined'], [42, 'number'], ['x', 'string'], [[], 'array'], [true, 'bool'],
];
NORM_BAD.forEach(([v, kind], i) => {
  test('SL norm bad ' + (i + 1) + ': ' + kind + ' input fails closed', () => {
    assert.equal(L.normalizeState(v), null);
  });
});
test('SL norm 03: unknown profile ids are rejected', () => {
  assert.equal(L.normalizeState({ profile: 'bogus' }), null);
});
test('SL norm 04: non-string profiles are rejected', () => {
  assert.equal(L.normalizeState({ profile: 42 }), null);
  assert.equal(L.normalizeState({ profile: null }), null);
});
test('SL norm 05: every fixture profile id normalizes', () => {
  for (const id of L.PROFILE_ORDER) {
    const s = L.normalizeState({ profile: id });
    assert.ok(s && s.profile === id, id);
  }
});
test('SL norm 06: dashboard id is a valid profile', () => {
  const s = L.normalizeState({ profile: 'dashboard' });
  assert.equal(s.profile, 'dashboard');
});
test('SL norm 07: zero, negative and nonfinite widths fail', () => {
  for (const w of [0, -1, NaN, Infinity, -Infinity, 'x', null]) {
    assert.equal(L.normalizeState({ width: w }), null, 'width ' + String(w));
  }
});
test('SL norm 08: zero, negative and nonfinite budgets fail', () => {
  for (const m of [0, -5, NaN, Infinity, '300', null]) {
    assert.equal(L.normalizeState({ budgetMs: m }), null, 'budget ' + String(m));
  }
});
test('SL norm 09: zero, negative and nonfinite factors fail', () => {
  for (const f of [0, -0.5, NaN, Infinity, '1.5', null]) {
    assert.equal(L.normalizeState({ factor: f }), null, 'factor ' + String(f));
  }
});
test('SL norm 10: slo basis only accepts p95 or p99', () => {
  assert.equal(L.normalizeState({ sloBasis: 'p95' }).sloBasis, 'p95');
  assert.equal(L.normalizeState({ sloBasis: 'p99' }).sloBasis, 'p99');
  for (const b of ['p50', 'p90', 'mean', '', 99, null]) assert.equal(L.normalizeState({ sloBasis: b }), null, 'basis ' + String(b));
});
test('SL norm 11: prototype polluting keys fail closed', () => {
  assert.equal(L.normalizeState(JSON.parse('{"__proto__":{"x":1}}')), null);
  assert.equal(L.normalizeState({ constructor: {} }), null);
  assert.equal(L.normalizeState({ prototype: {} }), null);
});
test('SL norm 12: unknown own keys fail closed', () => {
  assert.equal(L.normalizeState({ wat: 1 }), null);
  assert.equal(L.normalizeState({ profile: 'healthy-edge', extra: 'field' }), null);
});
test('SL norm 13: numeric fields round to six decimals', () => {
  const s = L.normalizeState({ width: 25.123456789, budgetMs: 300.9999999999 });
  assert.equal(s.width, 25.123457);
  assert.equal(s.budgetMs, 301);
});
test('SL norm 14: huge out-of-range values fail', () => {
  assert.equal(L.normalizeState({ width: 1e30 }), null);
  assert.equal(L.normalizeState({ budgetMs: 1e30 }), null);
  assert.equal(L.normalizeState({ factor: 1e30 }), null);
});
test('SL norm 15: -0 width fails like zero', () => {
  assert.equal(L.normalizeState({ width: -0 }), null);
});

/* ---------- #gsp= hash codec ---------- */

test('SL gsp 01: encode emits all five fields in fixed order', () => {
  const h = L.encodeHash(L.DEFAULT_STATE);
  assert.equal(h, '#gsp=p=healthy-edge&w=25&b=p99&m=300&f=1.5');
});
test('SL gsp 02: round trip restores a full custom state', () => {
  const s = { profile: 'tls-handshake-stall', width: 42.5, sloBasis: 'p95', budgetMs: 640, factor: 2.25 };
  assert.deepEqual(L.decodeHash(L.encodeHash(s)), s);
});
for (const id of L.PROFILE_ORDER) {
  test('SL gsp rt ' + id + ': profile survives the hash', () => {
    const s = { profile: id, width: 10, sloBasis: 'p99', budgetMs: 500, factor: 1.5 };
    const back = L.decodeHash(L.encodeHash(s));
    assert.equal(back.profile, id);
  });
}
test('SL gsp 03: dashboard id survives the hash', () => {
  const s = { profile: 'dashboard', width: 25, sloBasis: 'p99', budgetMs: 300, factor: 1.5 };
  assert.equal(L.decodeHash(L.encodeHash(s)).profile, 'dashboard');
});
test('SL gsp 04: a bare gsp= prefix without hash also decodes', () => {
  const s = L.decodeHash('gsp=p=healthy-edge&w=25&b=p99&m=300&f=1.5');
  assert.deepEqual(s, L.DEFAULT_STATE);
});
test('SL gsp 05: a full URL with the fragment decodes', () => {
  const s = L.decodeHash('https://example.test/path?x=1#gsp=p=dns-resolver-spike&w=40&b=p95&m=250&f=2');
  assert.deepEqual(s, { profile: 'dns-resolver-spike', width: 40, sloBasis: 'p95', budgetMs: 250, factor: 2 });
});
const GSP_BAD = [
  '', '#gsp=', 'gsp=', '#other=1', 'random text', '#gsp', '#gsp?x',
  '#gsp=p=bogus-profile', '#gsp=p=', '#gsp=p=42',
  '#gsp=w=0', '#gsp=w=-5', '#gsp=w=abc', '#gsp=w=NaN', '#gsp=w=Infinity', '#gsp=w=',
  '#gsp=b=p50', '#gsp=b=mean', '#gsp=b=', '#gsp=b=p999',
  '#gsp=m=0', '#gsp=m=-300', '#gsp=m=NaN', '#gsp=m=abc', '#gsp=m=',
  '#gsp=f=0', '#gsp=f=-1', '#gsp=f=NaN', '#gsp=f=abc', '#gsp=f=',
  '#gsp=x=1', '#gsp=wat=a', '#gsp=v=2', '#gsp=v=',
  '#gsp=p=healthy-edge&p=dns-resolver-spike', '#gsp=w=25&w=50',
  '#gsp=p', '#gsp==', '#gsp==x', '#gsp=%', '#gsp=%E0%A4%A', '#gsp=p=%FF',
  '#gsp=__proto__=x', '#gsp=constructor=1', '#gsp=prototype=1',
  '#gsp=p=healthy-edge;w=25', '#gsp=p=healthy-edge&', '#gsp=&p=healthy-edge',
  '#gsp=p =healthy-edge', '#gsp=%26%3D', '#gsp=a=b=c',
];
GSP_BAD.forEach((h, i) => {
  test('SL gsp bad ' + (i + 1) + ': ' + JSON.stringify(h) + ' fails closed', () => {
    assert.equal(L.decodeHash(h), null);
  });
});
test('SL gsp 06: missing fields fall back to defaults', () => {
  const s = L.decodeHash('#gsp=p=dns-resolver-spike');
  assert.equal(s.profile, 'dns-resolver-spike');
  assert.equal(s.width, L.DEFAULT_STATE.width);
  assert.equal(s.sloBasis, L.DEFAULT_STATE.sloBasis);
});
test('SL gsp 07: version marker accepted when it is 1', () => {
  const s = L.decodeHash('#gsp=v=1&p=healthy-edge');
  assert.equal(s.profile, 'healthy-edge');
});
test('SL gsp 08: decimal and exponent numbers decode', () => {
  const s = L.decodeHash('#gsp=w=42.5&m=6.4e2&f=2.25');
  assert.equal(s.width, 42.5);
  assert.equal(s.budgetMs, 640);
  assert.equal(s.factor, 2.25);
});
test('SL gsp 09: decode does not mutate Object.prototype', () => {
  L.decodeHash('#gsp=__proto__=x&p=healthy-edge');
  assert.equal({}.polluted, undefined);
});
test('SL gsp 10: a second # inside the body fails', () => {
  assert.equal(L.decodeHash('#gsp=p=healthy-edge#x'), null);
});

/* ---------- incident fixtures ---------- */

L.PROFILE_LIST.forEach((p) => {
  test('SL fx ' + p.id + ' 01: report carries probes and sorted totals', () => {
    const r = p.report;
    assert.ok(r.probes.length >= 15, p.id + ' probe count');
    assert.equal(r.count, r.probes.length);
    const totals = r.totals_ms;
    assert.ok(totals.length >= 10);
    for (let i = 1; i < totals.length; i++) assert.ok(totals[i] >= totals[i - 1], 'totals sorted');
  });
  test('SL fx ' + p.id + ' 02: totals exclude every errored probe', () => {
    const r = p.report;
    const errored = r.probes.filter((x) => x.error).length;
    assert.equal(r.totals_ms.length, r.count - errored);
  });
  test('SL fx ' + p.id + ' 03: stamped percentiles match recomputation', () => {
    const t = r => r.totals_ms;
    const rep = p.report;
    approx(rep.p50_ms, A.percentile(t(rep), 0.5));
    approx(rep.p95_ms, A.percentile(t(rep), 0.95));
    approx(rep.p99_ms, A.percentile(t(rep), 0.99));
    approx(rep.min_ms, t(rep)[0]);
    approx(rep.max_ms, t(rep)[t(rep).length - 1]);
  });
  test('SL fx ' + p.id + ' 04: healthy count is exact', () => {
    const r = p.report;
    assert.equal(r.healthy, r.probes.filter((x) => x.healthy).length);
    assert.ok(r.healthy <= r.count);
  });
  test('SL fx ' + p.id + ' 05: generated_at is a parseable stamp', () => {
    assert.ok(Number.isFinite(Date.parse(p.report.generated_at)));
  });
});

test('SL fx edge: dns profile carries failed lookups', () => {
  const errs = L.PROFILES['dns-resolver-spike'].report.probes.filter((p) => p.error);
  assert.ok(errs.length >= 2);
  assert.ok(errs.every((p) => /dns/i.test(p.error)));
});
test('SL fx edge: tls profile keeps TLS 1.2 handshakes over half of totals', () => {
  const r = L.PROFILES['tls-handshake-stall'].report;
  const ok = r.probes.filter((p) => !p.error);
  const dominant = ok.filter((p) => p.tls_handshake_ms / p.total_ms > 0.5).length;
  assert.ok(dominant >= 14, dominant + ' tls dominant probes');
  assert.ok(ok.every((p) => p.tls_version === 'TLS 1.2'));
});
test('SL fx edge: ttfb profile has a single extreme tail', () => {
  const t = L.PROFILES['ttfb-origin-degradation'].report.totals_ms;
  assert.ok(t[t.length - 1] > 2.3 * t[t.length - 2], 'max must exceed p99 x 1.5 mechanism');
});
test('SL fx edge: burst profile preserves an expired leaf as minimum', () => {
  const r = L.PROFILES['cert-expiry-error-burst'].report;
  const days = r.probes.filter((p) => !p.error && p.chain && p.chain.length).map((p) => p.cert_days_left);
  assert.equal(Math.min(...days), -6);
  assert.ok(r.probes.filter((p) => p.error).length >= 6);
});
test('SL fx edge: profileReport returns a defensive clone', () => {
  const c1 = L.profileReport('healthy-edge');
  c1.probes[0].total_ms = -9999;
  const c2 = L.profileReport('healthy-edge');
  assert.notEqual(c2.probes[0].total_ms, -9999);
});
test('SL fx edge: profileReport on a bogus id returns null', () => {
  assert.equal(L.profileReport('nope'), null);
  assert.equal(L.profileReport('__proto__'), null);
});

/* ---------- computeFleet ---------- */

L.PROFILE_LIST.concat([{ id: 'dashboard-fixture-sim', report: null }]).forEach((p) => {
  if (!p.report) return;
  test('SL fleet ' + p.id + ' 01: percentile readouts recompute exactly', () => {
    const f = L.computeFleet(p.report, L.DEFAULT_STATE);
    const t = L.sortedTotals(p.report);
    approx(f.p50_ms, A.percentile(t, 0.5));
    approx(f.p95_ms, A.percentile(t, 0.95));
    approx(f.p99_ms, A.percentile(t, 0.99));
    assert.ok(f.p50_ms <= f.p95_ms && f.p95_ms <= f.p99_ms, 'percentile ordering');
  });
  test('SL fleet ' + p.id + ' 02: healthy share matches engine', () => {
    const f = L.computeFleet(p.report, L.DEFAULT_STATE);
    const h = A.healthSummary(p.report.probes);
    approx(f.healthyPct, h.successRate * 100, 0.05);
    assert.equal(f.probes, h.total);
    assert.equal(f.errors, h.errors);
  });
  test('SL fleet ' + p.id + ' 03: phase shares sum toward one with remainder', () => {
    const f = L.computeFleet(p.report, L.DEFAULT_STATE);
    const s = f.phase.shares;
    const sum = s.dns + s.tcp + s.tls + s.wait + s.unattributed;
    approx(sum, 1, 1e-4, 'share conservation');
  });
  test('SL fleet ' + p.id + ' 04: anomaly counts match engine flags at factor', () => {
    const f = L.computeFleet(p.report, Object.assign({}, L.DEFAULT_STATE, { factor: 2 }));
    const flags = A.anomalyFlags(p.report, 2);
    assert.equal(f.anomalies.total, flags.length);
    assert.equal(f.anomalies.transport_error, flags.filter((x) => x.kind === 'transport_error').length);
    assert.equal(f.anomalies.latency_outlier, flags.filter((x) => x.kind === 'latency_outlier').length);
    assert.equal(f.anomalies.tls_dominant, flags.filter((x) => x.kind === 'tls_dominant').length);
    assert.equal(f.anomalies.cert_expiring, flags.filter((x) => x.kind === 'cert_expiring').length);
  });
  test('SL fleet ' + p.id + ' 05: certificate minimum matches engine', () => {
    const f = L.computeFleet(p.report, L.DEFAULT_STATE);
    const h = A.healthSummary(p.report.probes);
    assert.equal(f.cert.minDays, h.minCertDays);
    assert.equal(f.cert.expiring, h.expiring);
    assert.equal(f.cert.observed, h.certificatesObserved);
  });
  test('SL fleet ' + p.id + ' 06: SLO verdict compares basis value to budget', () => {
    const f = L.computeFleet(p.report, { width: 25, factor: 1.5, sloBasis: 'p99', budgetMs: 1 });
    assert.equal(f.slo.pass, false);
    assert.ok(f.slo.headroom_ms < 0);
    const f2 = L.computeFleet(p.report, { width: 25, factor: 1.5, sloBasis: 'p95', budgetMs: 1e6 });
    assert.equal(f2.slo.pass, true);
    assert.equal(f2.slo.basis, 'p95');
  });
  test('SL fleet ' + p.id + ' 07: jitter CV per target is stddev over mean', () => {
    const f = L.computeFleet(p.report, L.DEFAULT_STATE);
    const jit = A.jitterByTarget(p.report.probes);
    assert.equal(f.jitter.perTarget.length, jit.length);
    f.jitter.perTarget.forEach((x, i) => {
      const j = jit[i];
      const want = j.mean_ms > 0 ? j.stddev_ms / j.mean_ms : 0;
      approx(x.cv, want, 1e-6, 'cv ' + x.target);
    });
  });
  test('SL fleet ' + p.id + ' 08: dominant phase matches engine readout', () => {
    const f = L.computeFleet(p.report, L.DEFAULT_STATE);
    assert.equal(f.phase.dominant, A.phaseBreakdown(p.report.probes).dominant);
  });
});

test('SL fleet edge 01: null and junk reports return null', () => {
  assert.equal(L.computeFleet(null, L.DEFAULT_STATE), null);
  assert.equal(L.computeFleet({}, L.DEFAULT_STATE) === null, false); // {} is a valid empty report shape
});
test('SL fleet edge 02: invalid options fall back to defaults', () => {
  const rep = L.PROFILES['healthy-edge'].report;
  const f = L.computeFleet(rep, { width: NaN, factor: -1, sloBasis: 'x', budgetMs: -1 });
  assert.equal(f.slo.basis, 'p99');
  assert.equal(f.slo.budget_ms, 300);
});
test('SL fleet edge 03: empty report shape computes a zeroed row', () => {
  const f = L.computeFleet({ probes: [], totals_ms: [], p99_ms: 0 }, L.DEFAULT_STATE);
  assert.equal(f.probes, 0);
  assert.equal(f.slo.value_ms, 0);
});

/* ---------- comparator ---------- */

test('SL cmp 01: comparator returns one row per fixture profile', () => {
  const rows = L.comparator(L.DEFAULT_STATE, null);
  assert.equal(rows.length, 5);
  assert.deepEqual(rows.map((r) => r.id), L.PROFILE_ORDER);
});
test('SL cmp 02: dashboard report appends a labeled row', () => {
  const dash = { generated_at: '2026-11-20T00:00:00Z', count: 2, healthy: 2, probes: [{ target: 'a', total_ms: 10, healthy: true }, { target: 'a', total_ms: 20, healthy: true }] };
  const rows = L.comparator(L.DEFAULT_STATE, dash);
  assert.equal(rows.length, 6);
  assert.equal(rows[5].id, 'dashboard');
  assert.equal(rows[5].label, 'Dashboard fixture');
});
test('SL cmp 03: null dashboard report appends nothing', () => {
  assert.equal(L.comparator(L.DEFAULT_STATE, null).length, 5);
});
test('SL cmp 04: hostile state still compares all fixtures', () => {
  const rows = L.comparator({ profile: '__proto__', width: -1 }, null);
  assert.equal(rows.length, 5);
});
test('SL cmp 05: comparator rows carry every comparator field', () => {
  const r = L.comparator(L.DEFAULT_STATE, null)[0];
  for (const k of ['id', 'label', 'incident', 'probes', 'healthyPct', 'p50_ms', 'p95_ms', 'p99_ms', 'phase', 'jitter', 'anomalies', 'cert', 'slo']) {
    assert.ok(k in r, 'row missing ' + k);
  }
});

/* ---------- empirical CDF ---------- */

test('SL cdf 01: step points end at 1 and stay monotone', () => {
  const c = L.empiricalCdf([5, 1, 3, 1, 9, 3], 4);
  assert.equal(c.n, 6);
  let last = 0;
  for (const p of c.points) {
    assert.ok(p.y > last, 'monotone');
    last = p.y;
  }
  assert.equal(c.points[c.points.length - 1].y, 1);
});
test('SL cdf 02: repeated samples collapse into one step', () => {
  const c = L.empiricalCdf([2, 2, 2, 2], 10);
  assert.equal(c.points.length, 1);
  assert.equal(c.points[0].x, 2);
  assert.equal(c.points[0].y, 1);
});
test('SL cdf 03: slo crossing reports the fraction at or below budget', () => {
  const c = L.empiricalCdf([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 5);
  assert.equal(c.slo.y, 0.5);
  assert.equal(c.slo.x, 5);
});
test('SL cdf 04: budget under the minimum gives zero coverage', () => {
  const c = L.empiricalCdf([10, 20, 30], 5);
  assert.equal(c.slo.y, 0);
});
test('SL cdf 05: budget over the maximum gives full coverage', () => {
  const c = L.empiricalCdf([10, 20, 30], 100);
  assert.equal(c.slo.y, 1);
});
test('SL cdf 06: no budget means no slo marker', () => {
  const c = L.empiricalCdf([1, 2, 3], 0);
  assert.equal(c.slo, null);
  assert.equal(L.empiricalCdf([1, 2, 3], NaN).slo, null);
  assert.equal(L.empiricalCdf([1, 2, 3], -5).slo, null);
});
test('SL cdf 07: markers carry x and cumulative share', () => {
  const c = L.empiricalCdf([1, 2, 3, 4], 2.5);
  assert.equal(c.markers.length, 3);
  assert.deepEqual(c.markers.map((m) => m.name), ['p50', 'p95', 'p99']);
  assert.ok(c.markers.every((m) => m.y > 0 && m.y <= 1));
});
test('SL cdf 08: empty input yields an empty model', () => {
  assert.deepEqual(L.empiricalCdf([], 10), { n: 0, points: [], markers: [], slo: null });
  assert.equal(L.empiricalCdf(null, 10).n, 0);
});
test('SL cdf 09: nonfinite and negative samples are excluded', () => {
  const c = L.empiricalCdf([NaN, Infinity, -1, 5, 10], 4);
  assert.equal(c.n, 2);
});
test('SL cdf 10: marker x values match engine percentiles', () => {
  const t = L.sortedTotals(L.PROFILES['ttfb-origin-degradation'].report);
  const c = L.empiricalCdf(t, 800);
  approx(c.markers[0].x, A.percentile(t, 0.5));
  approx(c.markers[2].x, A.percentile(t, 0.99));
});
L.PROFILE_LIST.forEach((p) => {
  test('SL cdf fx ' + p.id + ': fixture CDF closes at 1 with markers', () => {
    const c = L.empiricalCdf(L.sortedTotals(p.report), 300);
    assert.equal(c.n, p.report.totals_ms.length);
    assert.equal(c.points[c.points.length - 1].y, 1);
    assert.equal(c.markers.length, 3);
    assert.ok(c.slo && c.slo.y >= 0 && c.slo.y <= 1);
  });
});

/* ---------- waterfall model ---------- */

test('SL wf 01: rows appear in first-seen target order', () => {
  const m = L.waterfallModel(L.PROFILES['healthy-edge'].report);
  assert.deepEqual(m.rows.map((r) => r.label), ['edge-iad.example.com', 'edge-sfo.example.com', 'edge-fra.example.com', 'edge-sin.example.com', 'edge-tyo.example.com']);
});
test('SL wf 02: median representative is the lower median', () => {
  const m = L.waterfallModel({
    probes: [10, 30, 20].map((t, i) => ({ target: 'a', total_ms: t, dns_ms: 1, sample: i + 1 }))
  });
  assert.equal(m.rows[0].total_ms, 20);
});
test('SL wf 03: all-failed targets keep their first error probe', () => {
  const m = L.waterfallModel({ probes: [{ target: 'x', error: 'boom', total_ms: 9 }, { target: 'x', error: 'boom2', total_ms: 8 }] });
  assert.equal(m.rows[0].error, 'boom');
  assert.equal(m.rows[0].status, 'ERR');
});
test('SL wf 04: segments run contiguously and conserve totals', () => {
  for (const p of L.PROFILE_LIST) {
    const m = L.waterfallModel(p.report);
    for (const r of m.rows) {
      if (r.error) continue;
      const sum = r.segments.reduce((s, x) => s + x.ms, 0);
      assert.ok(Math.abs(sum + r.other_ms - r.total_ms) < 0.01, p.id + ' / ' + r.label);
      let cursor = 0;
      for (const s of r.segments) {
        approx(s.start_ms, cursor, 1e-6);
        approx(s.end_ms - s.start_ms, s.ms, 1e-6);
        cursor = s.end_ms;
      }
    }
  }
});
test('SL wf 05: errored rows carry no segments', () => {
  const m = L.waterfallModel({ probes: [
    { target: 'x', error: 'dial refused', total_ms: 9, sample: 1 },
    { target: 'x', error: 'dial refused', total_ms: 11, sample: 2 },
    { target: 'y', total_ms: 40, dns_ms: 5, tcp_connect_ms: 10, tls_handshake_ms: 12, server_wait_ms: 13, sample: 1 },
  ] });
  const err = m.rows.find((r) => r.error);
  assert.ok(err, 'an all-failed target must keep an error row');
  assert.equal(err.segments.length, 0);
  assert.equal(err.other_ms, 0);
});
test('SL wf 06: maxTotal is the largest median row total', () => {
  const m = L.waterfallModel(L.PROFILES['ttfb-origin-degradation'].report);
  assert.equal(m.maxTotal, Math.max(...m.rows.map((r) => r.total_ms)));
  assert.ok(m.maxTotal >= 300, 'median rows carry real totals');
  const err = L.waterfallModel(L.PROFILES['cert-expiry-error-burst'].report);
  assert.ok(err.rows.some((r) => r.samples.startsWith('1 of 4') || r.samples.startsWith('3 of 4') || r.samples.startsWith('2 of 4')), 'partial-failure targets report sample coverage');
});
test('SL wf 07: empty and junk reports produce empty models', () => {
  assert.deepEqual(L.waterfallModel(null), { rows: [], maxTotal: 0 });
  assert.equal(L.waterfallModel({ probes: [] }).rows.length, 0);
});
test('SL wf 08: nonfinite phase fields render as zero-length, never NaN', () => {
  const m = L.waterfallModel({ probes: [{ target: 'a', total_ms: 50, dns_ms: NaN, tcp_connect_ms: 10, tls_handshake_ms: Infinity, server_wait_ms: 10 }] });
  const keys = m.rows[0].segments.map((s) => s.key);
  assert.deepEqual(keys, ['tcp', 'ttfb']);
  assert.ok(m.rows[0].segments.every((s) => Number.isFinite(s.ms)));
});
test('SL wf 09: negative phase fields are skipped like nonfinite ones', () => {
  const m = L.waterfallModel({ probes: [{ target: 'a', total_ms: 30, dns_ms: -5, tcp_connect_ms: 10, tls_handshake_ms: 5, server_wait_ms: 15 }] });
  assert.deepEqual(m.rows[0].segments.map((s) => s.key), ['tcp', 'tls', 'ttfb']);
});
test('SL wf 10: unattributed remainder never goes below zero', () => {
  const m = L.waterfallModel({ probes: [{ target: 'a', total_ms: 10, dns_ms: 20, tcp_connect_ms: 20, tls_handshake_ms: 20, server_wait_ms: 20 }] });
  assert.equal(m.rows[0].other_ms, 0);
});

/* ---------- audit bundle, exports, verify ---------- */

test('SL audit 01: bundle caches one digest per state key', () => {
  const b1 = L.auditBundle(L.DEFAULT_STATE, null);
  const b2 = L.auditBundle({ profile: 'healthy-edge', width: 25, sloBasis: 'p99', budgetMs: 300, factor: 1.5 }, null);
  assert.equal(b1.digest, b2.digest);
  assert.equal(b1, b2, 'cached object must be the same instance');
});
test('SL audit 02: different states give different digests', () => {
  const a = L.auditBundle({ width: 25 }, null).digest;
  const b = L.auditBundle({ width: 50 }, null).digest;
  assert.notEqual(a, b);
});
test('SL audit 03: digest is stable across process runs', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  assert.match(b.digest, /^[0-9a-f]{64}$/);
  const recomputed = L.sha256Hex(L.canonicalize({
    schema: 'goship-pulse/slo-audit@1', kind: 'offline-replay',
    note: 'synthetic incident fixtures and the bundled dashboard fixture; no live probes',
    state: L.DEFAULT_STATE, profiles: b.payload.profiles
  }));
  assert.equal(b.digest, recomputed);
});
test('SL audit 04: payload shape carries schema, kind, state, profiles, sha256', () => {
  const p = L.auditBundle(L.DEFAULT_STATE, null).payload;
  assert.equal(p.schema, 'goship-pulse/slo-audit@1');
  assert.equal(p.kind, 'offline-replay');
  assert.deepEqual(p.state, L.DEFAULT_STATE);
  assert.equal(p.profiles.length, 5);
  assert.match(p.sha256, /^[0-9a-f]{64}$/);
});
test('SL audit 05: dashboard fingerprint distinguishes report changes', () => {
  const d1 = { generated_at: 'a', count: 1, totals_ms: [1], probes: [{}] };
  const d2 = { generated_at: 'b', count: 1, totals_ms: [1, 2], probes: [{}] };
  const b1 = L.auditBundle(L.DEFAULT_STATE, d1);
  const b2 = L.auditBundle(L.DEFAULT_STATE, d2);
  const b3 = L.auditBundle(L.DEFAULT_STATE, d1);
  assert.notEqual(b1.digest, b2.digest);
  assert.equal(b1, b3);
});
test('SL audit 06: verify passes on an untouched payload', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  const check = L.verifyAudit(b.payload);
  assert.equal(check.ok, true);
  assert.equal(check.expected, b.digest);
});
test('SL audit 07: verify fails on a mutated field', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  const tampered = JSON.parse(JSON.stringify(b.payload));
  tampered.profiles[0].p99_ms += 1;
  assert.equal(L.verifyAudit(tampered).ok, false);
});
test('SL audit 08: verify fails on a forged digest', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  const tampered = JSON.parse(JSON.stringify(b.payload));
  tampered.sha256 = 'f'.repeat(64);
  assert.equal(L.verifyAudit(tampered).ok, false);
});
test('SL audit 09: verifyAuditText parses and checks JSON', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  assert.equal(L.verifyAuditText(L.exportJson(L.DEFAULT_STATE, null)).ok, true);
  assert.equal(L.verifyAuditText('{not json').ok, false);
});
test('SL audit 10: verifyAuditText fails closed on junk', () => {
  for (const bad of ['', 'null', '[]', '"x"', '{"sha256":"abc"}']) {
    assert.equal(L.verifyAuditText(bad).ok, false, bad);
  }
});
test('SL audit 11: tamperDemo reports a real mismatch', () => {
  const d = L.tamperDemo(L.DEFAULT_STATE, null);
  assert.equal(d.match, false);
  assert.notEqual(d.expected, d.recorded);
  assert.equal(d.recorded, d.original);
  assert.equal(d.field, 'state.budgetMs');
});

const CSV_BAD = [
  ['=CMD()', "'=CMD()"], ['+SUM(1)', "'+SUM(1)"], ['-9', "'-9"], ['@x', "'@x"],
  ['\ttab', "'\ttab"], ['\rret', '"\'\rret"'],
  ['safe', 'safe'], ['42', '42'], ['1.5', '1.5'],
];
CSV_BAD.forEach(([input, want], i) => {
  test('SL csv esc ' + (i + 1) + ': ' + JSON.stringify(input) + ' -> ' + JSON.stringify(want), () => {
    assert.equal(L.csvCell(input), want);
  });
});
test('SL csv 01: commas and quotes get RFC quoting', () => {
  assert.equal(L.csvCell('a,b'), '"a,b"');
  assert.equal(L.csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(L.csvCell('a\nb'), '"a\nb"');
});
test('SL csv 02: formula escape happens before quoting', () => {
  const v = L.csvCell('=2,3');
  assert.ok(v.startsWith('"\''), 'escaped quote: ' + v);
});
test('SL csv 03: export carries the digest in its provenance header', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  const csv = L.exportCsv(L.DEFAULT_STATE, null);
  assert.ok(csv.includes('# sha256:' + b.digest));
  assert.ok(csv.split('\n').length > 8);
});
test('SL csv 04: one data row per fixture profile', () => {
  const csv = L.exportCsv(L.DEFAULT_STATE, null);
  const rows = csv.trim().split('\n').filter((l) => !l.startsWith('#'));
  assert.equal(rows.length, 1 + 5);
});
test('SL csv 05: state key is embedded for replay', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  assert.ok(L.exportCsv(L.DEFAULT_STATE, null).includes('# state:' + b.key));
});

test('SL exp 01: JSON export parses and re-verifies', () => {
  const text = L.exportJson(L.DEFAULT_STATE, null);
  const parsed = JSON.parse(text);
  assert.equal(parsed.schema, 'goship-pulse/slo-audit@1');
  assert.equal(L.verifyAudit(parsed).ok, true);
});
test('SL exp 02: markdown export carries the same digest', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  const md = L.exportMarkdown(L.DEFAULT_STATE, null);
  assert.ok(md.includes('`' + b.digest + '`'));
  assert.ok(md.includes('SLO basis p99 budget 300 ms'));
});
test('SL exp 03: all three exporters agree on one digest', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, null);
  for (const out of [L.exportJson(L.DEFAULT_STATE, null), L.exportCsv(L.DEFAULT_STATE, null), L.exportMarkdown(L.DEFAULT_STATE, null)]) {
    assert.ok(out.includes(b.digest), 'missing digest in export');
  }
});
test('SL exp 04: dashboard report extends every export with a sixth row', () => {
  const dash = { generated_at: '2026-11-20T00:00:00Z', count: 1, healthy: 1, totals_ms: [5], probes: [{ target: 'a', total_ms: 5, healthy: true }] };
  const csv = L.exportCsv(L.DEFAULT_STATE, dash);
  assert.ok(csv.includes('dashboard'));
  const md = L.exportMarkdown(L.DEFAULT_STATE, dash);
  assert.ok(md.includes('Dashboard fixture'));
});

/* ---------- sortedTotals ---------- */

test('SL tot 01: totals come back sorted ascending', () => {
  const t = L.sortedTotals({ totals_ms: [9, 1, 5] });
  assert.deepEqual(t, [1, 5, 9]);
});
test('SL tot 02: falls back to probe totals when the list is absent', () => {
  const t = L.sortedTotals({ probes: [{ total_ms: 30 }, { total_ms: 10 }, { error: 'x', total_ms: 99 }] });
  assert.deepEqual(t, [10, 30]);
});
test('SL tot 03: negative and nonfinite values are dropped', () => {
  const t = L.sortedTotals({ totals_ms: [NaN, Infinity, -3, 5, -0.001, 7] });
  assert.deepEqual(t, [5, 7]);
});
test('SL tot 04: junk input returns an empty list', () => {
  assert.deepEqual(L.sortedTotals(null), []);
  assert.deepEqual(L.sortedTotals({}), []);
  assert.deepEqual(L.sortedTotals('x'), []);
});

/* ---------- anomalyCounts ---------- */

test('SL an 01: counts bucket every engine flag kind', () => {
  const rep = { p99_ms: 100, probes: [
    { target: 'a', total_ms: 500, sample: 1 },
    { target: 'b', error: 'dial boom', sample: 1 },
    { target: 'c', total_ms: 10, tls_handshake_ms: 8, sample: 1 },
    { target: 'd', total_ms: 10, cert_days_left: 3, chain: [{}], sample: 1 },
  ] };
  const c = L.anomalyCounts(rep, 1.5);
  assert.equal(c.transport_error, 1);
  assert.equal(c.latency_outlier, 1);
  assert.equal(c.tls_dominant, 1);
  assert.equal(c.cert_expiring, 1);
  assert.equal(c.total, 4);
});
test('SL an 02: factor zero clamps to engine default', () => {
  const rep = { p99_ms: 100, probes: [{ target: 'a', total_ms: 160 }] };
  assert.equal(L.anomalyCounts(rep, 0).latency_outlier, 1);
});
test('SL an 03: NaN factor clamps to engine default', () => {
  const rep = { p99_ms: 100, probes: [{ target: 'a', total_ms: 160 }] };
  assert.equal(L.anomalyCounts(rep, NaN).latency_outlier, 1);
});

/* ---------- jitter CV ---------- */

test('SL jit 01: worst CV identifies the spiked target', () => {
  const f = L.computeFleet(L.PROFILES['ttfb-origin-degradation'].report, L.DEFAULT_STATE);
  const worst = f.jitter.perTarget.reduce((m, x) => (x.cv > m.cv ? x : m));
  assert.equal(worst.target, 'https://origin-east.example.com');
});
test('SL jit 02: zero-mean target reports zero CV', () => {
  const f = L.computeFleet({ probes: [{ target: 'a', total_ms: 0 }], totals_ms: [0] }, L.DEFAULT_STATE);
  assert.equal(f.jitter.worst, 0);
});

/* ---------- self tests (in-page suite must be 16+ all passing) ---------- */

const results = L.selfTests();
test('SL self 00: in-page suite exists with at least 16 checks', () => {
  assert.ok(Array.isArray(results));
  assert.ok(results.length >= 16, results.length + ' self tests');
});
test('SL self 00b: every in-page self test passes', () => {
  const failing = results.filter((t) => !t.pass);
  assert.deepEqual(failing.map((t) => t.name), [], 'failing self tests');
});
test('SL self 00c: self test names are unique', () => {
  const names = results.map((t) => t.name);
  assert.equal(new Set(names).size, names.length);
});
results.forEach((t) => {
  test('SL self ' + t.name, () => {
    assert.equal(t.pass, true, t.detail || 'failed');
  });
});

/* ---------- hostile inputs ---------- */

test('SL host 01: computeFleet survives a report with NaN totals', () => {
  const f = L.computeFleet({ totals_ms: [NaN, 50], probes: [{ target: 'a', total_ms: NaN }, { target: 'a', total_ms: 50 }] }, L.DEFAULT_STATE);
  assert.ok(f);
  assert.ok(Number.isFinite(f.p50_ms));
});
test('SL host 02: computeFleet survives __proto__ targets', () => {
  const f = L.computeFleet({ totals_ms: [10, 20], probes: [{ target: '__proto__', total_ms: 10 }, { target: 'constructor', total_ms: 20 }] }, L.DEFAULT_STATE);
  assert.ok(f);
  assert.equal(f.uniqueTargets, 2);
});
test('SL host 03: encodeHash on a hostile object emits the default', () => {
  const h = L.encodeHash({ profile: '__proto__' });
  assert.equal(h, '#gsp=p=healthy-edge&w=25&b=p99&m=300&f=1.5');
});
test('SL host 04: exports survive a hostile state without throwing', () => {
  const s = { profile: 'bogus', width: -1 };
  assert.doesNotThrow(() => L.exportJson(s, null));
  assert.doesNotThrow(() => L.exportCsv(s, null));
  assert.doesNotThrow(() => L.exportMarkdown(s, null));
});
test('SL host 05: tamperDemo on missing dashboard still proves mutation', () => {
  const d = L.tamperDemo({ width: 77 }, null);
  assert.equal(d.match, false);
});
test('SL host 06: audit of an empty dashboard still verifies', () => {
  const b = L.auditBundle(L.DEFAULT_STATE, { probes: [], totals_ms: [] });
  assert.equal(L.verifyAudit(b.payload).ok, true);
});
test('SL host 07: csvCell handles nulls and objects', () => {
  assert.equal(L.csvCell(null), '');
  assert.equal(L.csvCell(undefined), '');
  assert.equal(L.csvCell(0), '0');
  assert.equal(L.csvCell(false), 'false');
});
test('SL host 08: sha256Hex accepts arbitrary input without throwing', () => {
  assert.match(L.sha256Hex(undefined), /^[0-9a-f]{64}$/);
  assert.match(L.sha256Hex(null), /^[0-9a-f]{64}$/);
});
test('SL host 09: comparator tolerates a cyclic dashboard object', () => {
  const cyc = { probes: [], totals_ms: [] };
  cyc.self = cyc;
  const rows = L.comparator(L.DEFAULT_STATE, cyc);
  assert.equal(rows.length, 6);
});
test('SL host 10: decodeHash never throws on binary-ish strings', () => {
  for (const h of ['#gsp=\u0000', '#gsp=p=\u0000x', '#gsp=' + 'x'.repeat(5000)]) {
    assert.doesNotThrow(() => L.decodeHash(h));
  }
});

/* ---------- HTML integration ---------- */

test('SL html 01: lab section exists with required ids', () => {
  for (const id of ['sloLab', 'slTitle', 'slMeta', 'slProfiles', 'slWidth', 'slWidthOut', 'slBasis', 'slBudget', 'slFactor', 'slCompare', 'slWfMount', 'slCdfMount', 'slDigest', 'slJson', 'slCsv', 'slMd', 'slLink', 'slVerify', 'slTamper', 'slExportStatus', 'slTestRun', 'slTestMeta', 'slTestList', 'slProfileLabel', 'slSloHead']) {
    assert.ok(html.includes('id="' + id + '"'), 'Missing lab id ' + id);
  }
});
test('SL html 02: slo-lab.js loads after analysis.js', () => {
  const iA = html.indexOf('<script src="analysis.js"></script>');
  const iL = html.indexOf('<script src="slo-lab.js"></script>');
  assert.ok(iA > 0 && iL > iA, 'script order');
});
test('SL html 03: lab section starts hidden until the module proves present', () => {
  assert.match(html, /<section class="panel" id="sloLab"[^>]*hidden/);
  assert.match(html, /\$\("#sloLab"\)\.hidden = false/);
});
test('SL html 04: lab drives the shared engine module', () => {
  assert.match(html, /window\.GoshipSloLab/);
  assert.match(html, /LAB\.comparator\(labState, state\.report\)/);
  assert.match(html, /LAB\.auditBundle\(labState, state\.report\)/);
});
test('SL html 05: hash restore and share link use the strict codec', () => {
  assert.match(html, /LAB\.decodeHash\(location\.hash\)/);
  assert.match(html, /LAB\.encodeHash\(labState\)/);
  assert.match(html, /history\.replaceState/);
});
test('SL html 06: CDF markers and waterfall rows are keyboard focusable', () => {
  assert.match(html, /class: "cdf-mark", tabindex: 0/);
  assert.match(html, /class: "wf-row", tabindex: 0/);
  assert.match(html, /cdf-mark:focus-visible/);
  assert.match(html, /wf-row:focus-visible/);
});
test('SL html 07: export bar wires all six actions', () => {
  for (const id of ['slJson', 'slCsv', 'slMd', 'slLink', 'slVerify', 'slTamper']) {
    assert.match(html, new RegExp('\\$\\("#' + id + '"\\)\\.addEventListener\\("click"'), id + ' not wired');
  }
});
test('SL html 08: self-test runner is wired and auto-run', () => {
  assert.match(html, /\$\("#slTestRun"\)\.addEventListener\("click", runLabSelfTests\)/);
  assert.match(html, /runLabSelfTests\(\);/);
});
test('SL html 09: comparator table has a polite caption and header row', () => {
  assert.match(html, /<table class="fleet-table lab-table" id="slCompare">/);
  assert.match(html, /<caption class="sr-only">Incident profile comparator/);
  assert.match(html, /id="slSloHead"/);
});
test('SL html 10: lab re-renders on every applied report', () => {
  assert.match(html, /renderFleetAnalysis\(\); renderSloLab\(\)/);
});

/* ---------- Go integration ---------- */

test('SL go 01: server embeds and serves slo-lab.js', () => {
  assert.match(goMain, /\/\/go:embed slo-lab\.js/);
  assert.match(goMain, /mux\.HandleFunc\("\/slo-lab\.js"/);
});
test('SL go 02: dashboard html still embeds', () => {
  assert.match(goMain, /\/\/go:embed index\.html/);
});

/* ---------- README honesty ---------- */

test('SL doc 01: README documents the lab and its routes', () => {
  assert.match(readme, /slo-lab\.js/);
  assert.match(readme, /incident/i);
});

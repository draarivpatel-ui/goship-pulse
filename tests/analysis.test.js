'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const A = require('../analysis.js');

const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const goMain = fs.readFileSync(path.join(root, 'main.go'), 'utf8');
const goAnalysis = fs.readFileSync(path.join(root, 'analysis.go'), 'utf8');
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');

const approx = (a, b, eps = 1e-6, msg = '') => assert.ok(Math.abs(a - b) <= eps, `${msg} expected ${b} got ${a}`);

function probe(overrides) {
  return Object.assign({
    target: 'https://a.example', sample: 1, total_ms: 100,
    dns_ms: 10, tcp_connect_ms: 20, tls_handshake_ms: 30, server_wait_ms: 40,
    healthy: true, status_code: 200, tls_version: 'TLS 1.3'
  }, overrides || {});
}

/* ---------- unit: percentile and round6 ---------- */

test('WA 01: percentile matches linear interpolation and boundary values', () => {
  const s = [1, 2, 3, 4];
  approx(A.percentile(s, 0), 1);
  approx(A.percentile(s, 1), 4);
  approx(A.percentile(s, 0.5), 2.5);
  approx(A.percentile([], 0.5), 0);
  approx(A.percentile([7], 0.9), 7);
  approx(A.round6(1.23456789), 1.234568);
});

/* ---------- unit: phase breakdown ---------- */

test('WA 02: phaseBreakdown averages phases and names the dominant one', () => {
  // Two probes whose phases sum to their totals, so shares stay within one.
  const a = A.phaseBreakdown([
    probe({ total_ms: 100, dns_ms: 10, tcp_connect_ms: 20, tls_handshake_ms: 30, server_wait_ms: 40 }),
    probe({ total_ms: 200, dns_ms: 20, tcp_connect_ms: 40, tls_handshake_ms: 60, server_wait_ms: 80 })
  ]);
  assert.equal(a.count, 2);
  approx(a.dns_ms, 15); approx(a.tcp_ms, 30); approx(a.tls_ms, 45); approx(a.wait_ms, 60);
  approx(a.total_ms, 150);
  assert.equal(a.dominant, 'Server wait');
  const shareSum = a.shares.reduce((s, x) => s + x.share, 0);
  approx(shareSum, 1, 1e-5);
});

test('WA 03: phaseBreakdown skips errored probes and handles empty input', () => {
  const a = A.phaseBreakdown([probe({ total_ms: 100 }), probe({ error: 'timeout', total_ms: 9999 })]);
  assert.equal(a.count, 1);
  approx(a.total_ms, 100);
  const e = A.phaseBreakdown([]);
  assert.equal(e.count, 0);
  assert.equal(e.dominant, 'none');
});

/* ---------- unit: latency buckets ---------- */

test('WA 04: latencyBuckets reconstructs counts and shares', () => {
  const b = A.latencyBuckets([5, 15, 25, 25], 10);
  assert.equal(b.reduce((s, x) => s + x.count, 0), 4);
  approx(b.reduce((s, x) => s + x.share, 0), 1);
  b.forEach((x) => assert.ok(x.end_ms > x.start_ms));
});

test('WA 05: latencyBuckets derives a width and ignores bad values', () => {
  assert.deepEqual(A.latencyBuckets([], 10), []);
  assert.ok(A.latencyBuckets([0, 100], 0).length > 0);
  assert.ok(A.latencyBuckets([1, 2, 3], -5).length > 0);
  const b = A.latencyBuckets([NaN, Infinity, -1, 10, 20], 10);
  assert.equal(b.reduce((s, x) => s + x.count, 0), 2);
});

/* ---------- unit: jitter ---------- */

test('WA 06: jitterByTarget computes population stddev and range', () => {
  const j = A.jitterByTarget([
    probe({ target: 'a', total_ms: 10 }), probe({ target: 'a', total_ms: 20 }), probe({ target: 'a', total_ms: 30 }),
    probe({ target: 'b', total_ms: 5 })
  ]);
  assert.equal(j.length, 2);
  assert.equal(j[0].target, 'a');
  assert.equal(j[0].samples, 3);
  approx(j[0].mean_ms, 20);
  approx(j[0].stddev_ms, 8.164966, 1e-4);
  approx(j[0].range_ms, 20);
  approx(j[0].jitter_rate, 1);
});

test('WA 07: jitter skips errors, preserves order, zero spread for single sample', () => {
  const j = A.jitterByTarget([
    probe({ target: 'z', total_ms: 1 }), probe({ target: 'z', error: 'x', total_ms: 999 }),
    probe({ target: 'a', total_ms: 2 })
  ]);
  assert.equal(j[0].target, 'z');
  assert.equal(j[0].samples, 1);
  approx(A.jitterByTarget([probe({ total_ms: 42 })])[0].stddev_ms, 0);
});

/* ---------- unit: health summary ---------- */

test('WA 08: healthSummary counts health, TLS, certs and plain HTTP', () => {
  const chain = (d) => [{ days_left: d }];
  const h = A.healthSummary([
    probe({ target: 'a', healthy: true, cert_days_left: 3, chain: chain(3) }),
    probe({ target: 'a', healthy: true, cert_days_left: 100, chain: chain(100) }),
    probe({ target: 'b', healthy: false, tls_version: 'Plain HTTP', cert_days_left: 10, chain: chain(10) }),
    probe({ target: 'c', healthy: false, error: 'dial timeout' })
  ]);
  assert.equal(h.total, 4);
  assert.equal(h.healthy, 2);
  assert.equal(h.errors, 1);
  approx(h.successRate, 0.5);
  assert.equal(h.uniqueTargets, 3);
  assert.equal(h.tls['TLS 1.3'], 2);
  assert.equal(h.plain, true);
  assert.equal(h.expiring, 2);
  assert.equal(h.minCertDays, 3);
});

test('WA 09: healthSummary empty and no-chain cases', () => {
  const e = A.healthSummary([]);
  assert.equal(e.total, 0);
  approx(e.successRate, 0);
  assert.equal(e.minCertDays, -1);
  const noCert = A.healthSummary([probe({ cert_days_left: 0 })]);
  assert.equal(noCert.expiring, 0, 'a zero cert value with no chain is not a certificate');
});

/* ---------- unit: anomalies and comparison ---------- */

test('WA 10: anomalyFlags detects each kind and sorts by kind', () => {
  const report = {
    p99_ms: 100,
    probes: [
      probe({ total_ms: 200 }),                                             // outlier
      probe({ total_ms: 10, tls_handshake_ms: 8 }),                       // tls dominant
      probe({ total_ms: 10, cert_days_left: 5, chain: [{ days_left: 5 }] }), // cert
      probe({ error: 'timeout' }),                                         // transport
      probe({ total_ms: 10 })                                              // clean
    ]
  };
  const flags = A.anomalyFlags(report, 1.5);
  const kinds = new Set(flags.map((f) => f.kind));
  for (const k of ['latency_outlier', 'tls_dominant', 'cert_expiring', 'transport_error']) {
    assert.ok(kinds.has(k), 'missing ' + k);
  }
  for (let i = 1; i < flags.length; i++) assert.ok(flags[i].kind >= flags[i - 1].kind);
});

test('WA 11: anomalyFlags clamps a non positive factor', () => {
  const below = { p99_ms: 100, probes: [probe({ total_ms: 120 })] };
  const above = { p99_ms: 100, probes: [probe({ total_ms: 160 })] };
  assert.equal(A.anomalyFlags(below, 0).length, 0);
  assert.equal(A.anomalyFlags(above, 0).length, 1);
  assert.equal(A.anomalyFlags(above, 2).length, 0);
});

test('WA 12: compareReports reports deltas and improvement', () => {
  const d = A.compareReports({ p50_ms: 100, p95_ms: 200, p99_ms: 300 }, { p50_ms: 80, p95_ms: 190, p99_ms: 310 });
  approx(d.delta_p50, -20); approx(d.delta_p95, -10); approx(d.delta_p99, 10);
  assert.equal(d.improved, true);
  assert.equal(A.compareReports({ p50_ms: 100, p95_ms: 200 }, { p50_ms: 110, p95_ms: 210 }).improved, false);
});

/* ---------- invariant: bundle reconstruction and determinism ---------- */

test('WA 13: analyzeReport bundles every readout and is deterministic', () => {
  const report = {
    p50_ms: 20, p95_ms: 90, p99_ms: 100,
    totals_ms: [10, 20, 30, 40, 200],
    probes: [10, 20, 30, 40, 200].map((v, i) => probe({ target: i % 2 ? 'b' : 'a', total_ms: v, sample: i }))
  };
  const a = A.analyzeReport(report, 25);
  assert.equal(a.phase.count, 5);
  assert.ok(a.buckets.length > 0);
  assert.ok(a.jitter.length > 0);
  assert.equal(a.health.total, 5);
  assert.equal(a.width, 25);
  assert.deepEqual(A.analyzeReport(report, 25), a);
});

test('WA 14: all pure analytics functions are exported', () => {
  for (const name of ['percentile', 'round6', 'phaseBreakdown', 'latencyBuckets', 'jitterByTarget', 'healthSummary', 'anomalyFlags', 'compareReports', 'analyzeReport']) {
    assert.equal(typeof A[name], 'function', name + ' must be a function');
  }
});

/* ---------- regression: Go and web parity ---------- */

test('WA 15: Go analysis.go mirrors the web analytics function set', () => {
  for (const name of ['phaseBreakdown', 'latencyBuckets', 'jitterByTarget', 'healthSummary', 'anomalyFlags', 'compareReports', 'analyzeFleet', 'dominantPhaseLabel']) {
    assert.ok(goAnalysis.includes('func ' + name), 'Go must define ' + name);
  }
});

test('WA 16: Go server embeds and serves analysis.js', () => {
  assert.match(goMain, /\/\/go:embed analysis\.js/);
  assert.match(goMain, /mux\.HandleFunc\("\/analysis\.js"/);
  assert.match(goMain, /\/api\/analysis/);
  assert.match(goMain, /analysisOut/);
});

/* ---------- UI / DOM: fleet analysis deck ---------- */

test('WA 17: index.html loads analysis.js before the main script', () => {
  assert.ok(html.indexOf('<script src="analysis.js"></script>') < html.indexOf('"use strict";'));
  assert.ok(html.indexOf('id="snapshot"') < html.indexOf('<script src="analysis.js"></script>'));
});

test('WA 18: index.html declares the fleet analysis deck, controls and cards', () => {
  for (const id of ['faTitle', 'faMeta', 'faBucket', 'faBucketOut', 'faRerun', 'faPhase', 'faDominant', 'faBuckets', 'faBucketNote', 'faJitter', 'faHealth', 'faAnomalies']) {
    assert.ok(html.includes('id="' + id + '"'), 'Missing fleet id ' + id);
  }
  assert.match(html, /aria-labelledby="faTitle"/);
  assert.match(html, /type="range" id="faBucket"/);
  assert.match(html, /<h3>Phase share<\/h3>/);
  assert.match(html, /<h3>Jitter by endpoint<\/h3>/);
});

test('WA 19: index.html defines the responsive fleet grid CSS', () => {
  assert.match(html, /\.fleet-grid\s*\{/);
  assert.match(html, /grid-template-columns:\s*repeat\(4, minmax\(0, 1fr\)\)/);
  assert.match(html, /\.bucket-bar\s*\{/);
  assert.match(html, /\.fleet-table\s*\{/);
  assert.match(html, /\.main, \.deck, \.fleet-grid/);
});

test('WA 20: the controller renders and recomputes the fleet deck', () => {
  assert.match(html, /function renderFleetAnalysis/);
  assert.match(html, /A\.analyzeReport\(r, state\.bucketWidth\)/);
  assert.match(html, /renderFleetAnalysis\(\);/);
  assert.match(html, /\$\("#faBucket"\)\.addEventListener\("input"/);
  assert.match(html, /\$\("#faRerun"\)\.addEventListener\("click", renderFleetAnalysis\)/);
  assert.match(html, /bucketWidth:\s*50/);
});

test('WA 21: the fleet deck is applied on every report and at boot', () => {
  assert.match(html, /renderReadouts\(\); renderWaterfall\(\); renderHistogram\(\); renderInspector\(\); renderExport\(\); renderFleetAnalysis\(\)/);
  assert.match(html, /applyReport\(snap, DEFAULT_TARGETS\)/);
});

test('WA 23: round6 rounds halves away from zero like Go math.Round', () => {
  approx(A.round6(-1.2345675), -1.234568);
  approx(A.round6(-0.0000005), -0.000001);
  approx(A.round6(-0.1234565), -0.123457);
  approx(A.round6(1.2345675), 1.234568);
  assert.ok(Number.isNaN(A.round6(NaN)));
  assert.equal(A.round6(Infinity), Infinity);
});

test('WA 24: phaseBreakdown emits zero shares when mean total is not positive', () => {
  const a = A.phaseBreakdown([probe({ total_ms: 0, dns_ms: 5 })]);
  assert.deepEqual(a.shares.map((s) => s.share), [0, 0, 0, 0]);
  const neg = A.phaseBreakdown([probe({ total_ms: -10, dns_ms: -5 })]);
  assert.deepEqual(neg.shares.map((s) => s.share), [0, 0, 0, 0]);
});

test('WA 25: NaN telemetry propagates like the Go engine instead of coercing to zero', () => {
  const p = A.phaseBreakdown([probe({ total_ms: 100, dns_ms: NaN })]);
  assert.ok(Number.isNaN(p.dns_ms));
  assert.ok(Number.isNaN(p.unattributed_ms));
  const j = A.jitterByTarget([probe({ target: 'a', total_ms: NaN })]);
  assert.ok(Number.isNaN(j[0].mean_ms) && Number.isNaN(j[0].range_ms));
  const d = A.compareReports({ p50_ms: 100 }, { p50_ms: NaN });
  assert.ok(Number.isNaN(d.delta_p50));
});

test('WA 26: a populated chain with a missing day count reads as zero like Go', () => {
  const h = A.healthSummary([probe({ target: 'a', chain: [{}] })]);
  assert.equal(h.certificatesObserved, 1);
  assert.equal(h.minCertDays, 0);
  assert.equal(h.expiring, 1);
  assert.equal(A.formatCertificateMinimum(h), '0');
  const flags = A.anomalyFlags({ p99_ms: 100, probes: [probe({ target: 'a', chain: [{}] })] }, 1.5);
  const cert = flags.find((f) => f.kind === 'cert_expiring');
  assert.ok(cert, 'missing cert_days_left on a chain flags expiry like the Go zero value');
  assert.equal(cert.value, 0);
});

test('WA 27: anomaly flags carry the same fields as the Go anomaly shape', () => {
  const flags = A.anomalyFlags({
    p99_ms: 100,
    probes: [probe({ total_ms: 160.1234567891 }), probe({ error: 'dial boom' })]
  }, 1.5);
  const outlier = flags.find((f) => f.kind === 'latency_outlier');
  const transport = flags.find((f) => f.kind === 'transport_error');
  approx(outlier.value, 160.123457);
  assert.equal(outlier.detail, 'total exceeds p99 times factor');
  assert.equal(transport.value, 0);
  assert.equal(transport.detail, 'dial boom');
  for (const f of flags) {
    assert.ok('value' in f && 'detail' in f, f.kind + ' must carry value and detail');
  }
  assert.equal(A.formatAnomalyValue(transport), '', 'transport errors display no numeric value');
});

test('WA 28: shell exports quote every endpoint and cert view tolerates malformed fields', () => {
  assert.match(html, /const shellQuote = \(s\) =>/);
  const quoted = html.match(/shellQuote\(bareHost\(t\)\)/g) || [];
  assert.ok(quoted.length >= 2, 'cli and curl exports must both quote targets');
  assert.ok(!/targets\.map\(bareHost\)/.test(html), 'no unquoted target join remains');
  assert.match(html, /Array\.isArray\(c\.sans\)/);
  assert.match(html, /String\(c\.sha256 \|\| ""\)\.match/);
  assert.match(html, /String\(c\.not_before \|\| ""\)\.slice/);
});

test('WA 22: repository text files contain no em-dashes, en-dashes, or disclosure phrases', () => {
  const emDash = String.fromCharCode(0x2014);
  const enDash = String.fromCharCode(0x2013);
  for (const [name, text] of [['index.html', html], ['main.go', goMain], ['analysis.go', goAnalysis], ['README.md', readme]]) {
    assert.ok(!text.includes(emDash), name + ' has an em dash');
    assert.ok(!text.includes(enDash), name + ' has an en dash');
  }
  const intensityValue = String.fromCharCode(97, 105);
  const disclosure = new RegExp([intensityValue + '[- ](generated|assisted|written)', 'as an ' + intensityValue].join('|'), 'i');
  assert.ok(!disclosure.test(html + readme), 'no authorship disclosure');
});

test('Capped histograms still represent the highest observation in its bin', () => {
  const values = [0, 1000000];
  const bins = A.latencyBuckets(values, 0.1);
  assert.ok(bins.length <= 512);
  assert.equal(bins.reduce((n, b) => n + b.count, 0), values.length);
  assert.ok(bins[bins.length - 1].end_ms >= values[1]);
});

test('Expired certificates remain the minimum when a valid certificate follows', () => {
  const h = A.healthSummary([
    { target: 'a', chain: [{}], cert_days_left: -8 },
    { target: 'b', chain: [{}], cert_days_left: 90 }
  ]);
  assert.equal(h.minCertDays, -8);
  assert.equal(h.expiring, 1);
});

test('Imported target names cannot collide with object prototype properties', () => {
  const probes = [{ target: '__proto__', total_ms: 10 }, { target: 'constructor', total_ms: 20 }];
  assert.equal(A.jitterByTarget(probes).length, 2);
  assert.equal(A.healthSummary(probes).uniqueTargets, 2);
});

test('Measured phases report their unattributed remainder', () => {
  const phase = A.phaseBreakdown([{ total_ms: 100, dns_ms: 10, tcp_connect_ms: 20, tls_handshake_ms: 30 }]);
  assert.equal(phase.unattributed_ms, 40);
  assert.ok(Math.abs(phase.shares.reduce((s, p) => s + p.share, 0) + phase.unattributed_ms / phase.total_ms - 1) < 1e-6);
});

test('Extreme finite histogram inputs conserve samples without nonfinite bounds', () => {
  for (const totals of [[0, 1e300], [1e300, 1e300], [Number.MIN_VALUE]]) {
    const bins = A.latencyBuckets(totals, 1e-100);
    assert.ok(bins.length <= 512);
    assert.equal(bins.reduce((sum, bin) => sum + bin.count, 0), totals.length);
    assert.ok(bins.every((bin) => Number.isFinite(bin.start_ms) && Number.isFinite(bin.end_ms)));
  }
  const report = A.analyzeReport({ totals_ms: [0, 1000000], probes: [] }, 0.1);
  assert.ok(report.width > 0.1);
  assert.equal(report.requestedWidth, 0.1);
});

test('Certificate readouts preserve expired minima and distinguish missing chains', () => {
  const expired = A.healthSummary([{ target: 'a', chain: [{}], cert_days_left: -1 }]);
  assert.equal(expired.certificatesObserved, 1);
  assert.equal(A.formatCertificateMinimum(expired), '-1');
  assert.equal(A.formatCertificateMinimum(A.healthSummary([])), 'n/a');
});

test('Histogram captions report effective width and real sample reconstruction', () => {
  const analysis = A.analyzeReport({ totals_ms: [0, 1000000], probes: [] }, 0.1);
  assert.match(A.formatBucketNote(analysis), /effective width/);
  assert.ok(A.formatBucketNote(analysis).includes(String(analysis.width)));
  assert.match(A.formatBucketNote(analysis), /accounting for 2 samples/);
  assert.equal(A.formatBucketNote(A.analyzeReport({ totals_ms: [], probes: [] }, 50)), 'No valid latency samples.');
});

test('Anomaly values use actual ratio, certificate-day and latency units', () => {
  assert.equal(A.formatAnomalyValue({ kind: 'tls_dominant', value: 0.6 }), '60.0%');
  assert.equal(A.formatAnomalyValue({ kind: 'cert_expiring', value: -8 }), '-8 days');
  assert.equal(A.formatAnomalyValue({ kind: 'latency_outlier', value: 125 }), '125 ms');
});

test('The fleet controller uses tested formatters and does not fabricate zero phase widths', () => {
  assert.match(html, /A\.formatBucketNote\(a\)/);
  assert.match(html, /A\.formatCertificateMinimum\(a\.health\)/);
  assert.match(html, /A\.formatAnomalyValue\(an\)/);
  assert.ok(!html.includes('Math.max(1, s.share * 100)'));
});

/*
 * Goship Pulse web analytics. Pure, deterministic, dependency free.
 * Exposed as window.GoshipAnalysis in the browser and module.exports in Node,
 * so the page and the test suite compute from exactly the same code.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.GoshipAnalysis = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function percentile(sorted, q) {
    var n = sorted.length;
    if (!n) return 0;
    if (n === 1 || q <= 0) return sorted[0];
    if (q >= 1) return sorted[n - 1];
    var rank = q * (n - 1), lo = Math.floor(rank), hi = Math.min(lo + 1, n - 1);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo);
  }

  /* Field reader matching the Go zero value: absent fields read as 0 while
   * real numbers (including NaN) pass through untouched, so the engines
   * propagate non-numeric input identically. */
  function num(v) { return typeof v === "number" ? v : 0; }

  /* Go's math.Round halves away from zero, so mirror that exactly instead of
   * Math.round, which rounds halves toward positive infinity. */
  function round6(v) {
    var scaled = v * 1e6;
    if (!Number.isFinite(scaled)) return v;
    return Math.sign(scaled) * Math.round(Math.abs(scaled)) / 1e6;
  }

  /* Mean of the four phases across successful probes, with each phase's share. */
  function phaseBreakdown(probes) {
    var s = { dns: 0, tcp: 0, tls: 0, wait: 0, total: 0 }, n = 0;
    (probes || []).forEach(function (p) {
      if (p.error) return;
      n++;
      s.dns += num(p.dns_ms);
      s.tcp += num(p.tcp_connect_ms);
      s.tls += num(p.tls_handshake_ms);
      s.wait += num(p.server_wait_ms);
      s.total += num(p.total_ms);
    });
    if (!n) return { count: 0, dns_ms: 0, tcp_ms: 0, tls_ms: 0, wait_ms: 0, total_ms: 0, unattributed_ms: 0, shares: [], dominant: "none" };
    var avg = {
      dns_ms: round6(s.dns / n), tcp_ms: round6(s.tcp / n), tls_ms: round6(s.tls / n),
      wait_ms: round6(s.wait / n), total_ms: round6(s.total / n), count: n
    };
    var t = avg.total_ms;
    avg.shares = [
      { key: "dns", label: "DNS", ms: avg.dns_ms, share: t > 0 ? round6(avg.dns_ms / t) : 0 },
      { key: "tcp", label: "TCP", ms: avg.tcp_ms, share: t > 0 ? round6(avg.tcp_ms / t) : 0 },
      { key: "tls", label: "TLS", ms: avg.tls_ms, share: t > 0 ? round6(avg.tls_ms / t) : 0 },
      { key: "wait", label: "Server wait", ms: avg.wait_ms, share: t > 0 ? round6(avg.wait_ms / t) : 0 }
    ];
    avg.unattributed_ms = round6(Math.max(0, avg.total_ms - avg.shares.reduce(function (sum, p) { return sum + p.ms; }, 0)));
    var best = avg.shares[0];
    avg.shares.forEach(function (x) { if (x.ms > best.ms) best = x; });
    avg.dominant = best.label;
    return avg;
  }

  /* Fixed width histogram bins over total latencies. Non positive width is
   * derived from the range so the result is always finite. */
  function latencyBuckets(totals, width) {
    var vals = (totals || []).filter(function (v) { return Number.isFinite(v) && v >= 0; });
    if (!vals.length) return [];
    var min = vals.reduce(function (a, b) { return Math.min(a, b); }, vals[0]);
    var max = vals.reduce(function (a, b) { return Math.max(a, b); }, vals[0]);
    var w = width;
    if (!Number.isFinite(w) || w <= 0) w = Math.max(Number.MIN_VALUE, (max - min || 1) / 8);
    var start = Math.floor(min / w) * w;
    if (!Number.isFinite(start) || start > min) start = min;
    var desired = Math.ceil((max - start) / w) + 1;
    if (desired > 512) w = (max - start) / 511;
    var nb = Math.max(1, Math.min(512, Math.ceil((max - start) / w) + 1));
    var counts = new Array(nb).fill(0);
    vals.forEach(function (v) {
      var i = Math.floor((v - start) / w);
      if (i < 0) i = 0;
      if (i >= nb) i = nb - 1;
      counts[i]++;
    });
    return counts.map(function (c, i) {
      return { start_ms: round6(Math.min(Number.MAX_VALUE, start + i * w)), end_ms: round6(Math.min(Number.MAX_VALUE, start + (i + 1) * w)), count: c, share: round6(c / vals.length) };
    });
  }

  /* Per target latency spread in first-seen order. */
  function jitterByTarget(probes) {
    var order = [], groups = Object.create(null);
    (probes || []).forEach(function (p) {
      if (p.error) return;
      if (!groups[p.target]) { groups[p.target] = []; order.push(p.target); }
      groups[p.target].push(num(p.total_ms));
    });
    return order.map(function (t) {
      var v = groups[t], min = Math.min.apply(null, v), max = Math.max.apply(null, v);
      var sum = v.reduce(function (a, b) { return a + b; }, 0), mean = sum / v.length;
      var ss = v.reduce(function (a, b) { return a + (b - mean) * (b - mean); }, 0);
      return {
        target: t, samples: v.length, min_ms: round6(min), max_ms: round6(max),
        mean_ms: round6(mean), stddev_ms: round6(Math.sqrt(ss / v.length)),
        range_ms: round6(max - min), jitter_rate: mean > 0 ? round6((max - min) / mean) : 0
      };
    });
  }

  /* Fleet wide health facts. A populated chain is the only cert signal. */
  function healthSummary(probes) {
    var out = { total: 0, healthy: 0, errors: 0, targets: Object.create(null), tls: Object.create(null), expiring: 0, minCertDays: -1, certificatesObserved: 0, plain: false };
    var seenCert = false;
    (probes || []).forEach(function (p) {
      out.total++;
      if (p.healthy) out.healthy++;
      if (p.error) out.errors++;
      out.targets[p.target] = true;
      if (!p.error) {
        var v = p.tls_version || "unknown";
        out.tls[v] = (out.tls[v] || 0) + 1;
        if (v === "Plain HTTP") out.plain = true;
        if (p.chain && p.chain.length) {
          out.certificatesObserved++;
          var d = num(p.cert_days_left);
          if (!seenCert || d < out.minCertDays) out.minCertDays = d;
          seenCert = true;
          if (d <= 14) out.expiring++;
        }
      }
    });
    out.uniqueTargets = Object.keys(out.targets).length;
    out.successRate = out.total ? round6(out.healthy / out.total) : 0;
    return out;
  }

  /* Anomaly flags derived from the report percentiles, never absolute ms. */
  function anomalyFlags(report, factor) {
    var f = Number.isFinite(factor) && factor > 0 ? factor : 1.5;
    var p99 = num(report.p99_ms);
    var cutoff = p99 * f;
    var out = [];
    (report.probes || []).forEach(function (p) {
      if (p.error) {
        out.push({ kind: "transport_error", target: p.target, sample: p.sample, value: 0, detail: p.error, severity: "high" });
        return;
      }
      if (p99 > 0 && num(p.total_ms) > cutoff) {
        out.push({ kind: "latency_outlier", target: p.target, sample: p.sample, value: round6(num(p.total_ms)), detail: "total exceeds p99 times factor", severity: "medium" });
      }
      if (p.total_ms > 0 && num(p.tls_handshake_ms) / p.total_ms > 0.5) {
        out.push({ kind: "tls_dominant", target: p.target, sample: p.sample, value: round6(p.tls_handshake_ms / p.total_ms), detail: "TLS handshake is over half of total", severity: "low" });
      }
      if (p.chain && p.chain.length && num(p.cert_days_left) <= 14) {
        out.push({ kind: "cert_expiring", target: p.target, sample: p.sample, value: num(p.cert_days_left), detail: "leaf certificate expires within 14 days", severity: "medium" });
      }
    });
    out.sort(function (a, b) { return a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0; });
    return out;
  }

  /* Percentile delta between two runs. */
  function compareReports(before, after) {
    var d = {
      delta_p50: round6(num(after.p50_ms) - num(before.p50_ms)),
      delta_p95: round6(num(after.p95_ms) - num(before.p95_ms)),
      delta_p99: round6(num(after.p99_ms) - num(before.p99_ms))
    };
    d.improved = d.delta_p50 <= 0 && d.delta_p95 <= 0 &&
      (d.delta_p50 < 0 || d.delta_p95 < 0);
    return d;
  }

  function analyzeReport(report, width) {
    var buckets = latencyBuckets(report.totals_ms, width);
    return {
      phase: phaseBreakdown(report.probes),
      buckets: buckets,
      jitter: jitterByTarget(report.probes),
      health: healthSummary(report.probes),
      anomalies: anomalyFlags(report, 1.5),
      width: buckets.length ? round6(buckets[0].end_ms - buckets[0].start_ms) : 0,
      requestedWidth: Number.isFinite(width) ? width : null
    };
  }

  function formatBucketNote(analysis) {
    if (!analysis.buckets.length) return "No valid latency samples.";
    var count = analysis.buckets.reduce(function (sum, bin) { return sum + bin.count; }, 0);
    return analysis.buckets.length + " buckets, effective width " + analysis.width +
      " ms (requested " + analysis.requestedWidth + " ms), accounting for " + count + " samples.";
  }

  function formatCertificateMinimum(health) {
    return health.certificatesObserved > 0 ? String(health.minCertDays) : "n/a";
  }

  function formatAnomalyValue(anomaly) {
    if (anomaly.kind === "transport_error") return "";
    if (!Number.isFinite(anomaly.value)) return "";
    if (anomaly.kind === "tls_dominant") return (anomaly.value * 100).toFixed(1) + "%";
    if (anomaly.kind === "cert_expiring") return String(anomaly.value) + " days";
    if (anomaly.kind === "latency_outlier") return String(round6(anomaly.value)) + " ms";
    return String(anomaly.value);
  }

  return {
    percentile: percentile, round6: round6, phaseBreakdown: phaseBreakdown,
    latencyBuckets: latencyBuckets, jitterByTarget: jitterByTarget, healthSummary: healthSummary,
    anomalyFlags: anomalyFlags, compareReports: compareReports, analyzeReport: analyzeReport,
    formatBucketNote: formatBucketNote, formatCertificateMinimum: formatCertificateMinimum,
    formatAnomalyValue: formatAnomalyValue
  };
});

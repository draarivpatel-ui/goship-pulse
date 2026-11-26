/*
 * Goship Pulse SLO lab. Deterministic incident replay through the shared
 * GoshipAnalysis engine, empirical CDF and transport phase waterfall models,
 * FIPS 180-4 SHA-256 audited exports and a strict #gsp= bookmark codec.
 * Every fixture below is bundled offline replay data, never a live probe.
 * Exposed as window.GoshipSloLab in the browser and module.exports in Node.
 */
(function (root, factory) {
  var api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.GoshipSloLab = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  var VERSION = "1.0.0";
  var DASHBOARD_ID = "dashboard";

  /* ---------- shared engine (analysis.js drives every numeric readout) ---------- */

  var _engine;
  function engine() {
    if (_engine) return _engine;
    if (typeof module === "object" && module.exports) {
      try { _engine = require("./analysis.js"); return _engine; } catch (e) {}
    }
    if (root && root.GoshipAnalysis) { _engine = root.GoshipAnalysis; return _engine; }
    return null;
  }

  function round6(v) {
    var scaled = v * 1e6;
    if (!Number.isFinite(scaled)) return v;
    return Math.sign(scaled) * Math.round(Math.abs(scaled)) / 1e6;
  }

  function percentile(sorted, q) {
    var A = engine();
    if (A && A.percentile) return A.percentile(sorted, q);
    var n = sorted.length;
    if (!n) return 0;
    if (n === 1 || q <= 0) return sorted[0];
    if (q >= 1) return sorted[n - 1];
    var rank = q * (n - 1), lo = Math.floor(rank), hi = Math.min(lo + 1, n - 1);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo);
  }

  /* ---------- FIPS 180-4 SHA-256 (pure JS, no dependencies) ---------- */

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  var SHA256_H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  /* UTF-8 encode a JS string, replacing lone surrogates with U+FFFD. */
  function utf8Bytes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      } else if (c >= 0xd800 && c <= 0xdbff) {
        var d = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
        if (d >= 0xdc00 && d <= 0xdfff) {
          c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
          i++;
          out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
        } else {
          out.push(0xef, 0xbf, 0xbd);
        }
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        out.push(0xef, 0xbf, 0xbd);
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return out;
  }

  function sha256Bytes(msg) {
    var H = SHA256_H0.slice();
    var len = msg.length;
    var bitLo = (len * 8) >>> 0;
    var bitHi = Math.floor(len / 0x20000000) >>> 0;
    var padded = len + 1;
    padded += (56 - (padded % 64) + 64) % 64;
    var bytes = new Array(padded + 8).fill(0);
    for (var i = 0; i < len; i++) bytes[i] = msg[i] & 0xff;
    bytes[len] = 0x80;
    bytes[padded + 0] = (bitHi >>> 24) & 0xff;
    bytes[padded + 1] = (bitHi >>> 16) & 0xff;
    bytes[padded + 2] = (bitHi >>> 8) & 0xff;
    bytes[padded + 3] = bitHi & 0xff;
    bytes[padded + 4] = (bitLo >>> 24) & 0xff;
    bytes[padded + 5] = (bitLo >>> 16) & 0xff;
    bytes[padded + 6] = (bitLo >>> 8) & 0xff;
    bytes[padded + 7] = bitLo & 0xff;

    var w = new Array(64);
    for (var off = 0; off < bytes.length; off += 64) {
      for (var t = 0; t < 16; t++) {
        var j = off + t * 4;
        w[t] = ((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) >>> 0;
      }
      for (t = 16; t < 64; t++) {
        var s0 = (rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3)) >>> 0;
        var s1 = (rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10)) >>> 0;
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (t = 0; t < 64; t++) {
        var S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
        var ch = ((e & f) ^ (~e & g)) >>> 0;
        var t1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        var S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
        var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return H;
  }

  function toHex(words) {
    var s = "";
    for (var i = 0; i < words.length; i++) {
      var v = words[i] >>> 0;
      s += ("00000000" + v.toString(16)).slice(-8);
    }
    return s;
  }

  function sha256Hex(text) {
    return toHex(sha256Bytes(utf8Bytes(safeStr(text))));
  }

  /* ---------- canonical JSON for tamper-evident digests ---------- */

  /* A literal "__proto__" key would silently set the prototype instead of
   * becoming an own property, so build the blocklist on a null-prototype map. */
  var FORBIDDEN_KEYS = Object.create(null);
  FORBIDDEN_KEYS["__proto__"] = true;
  FORBIDDEN_KEYS["constructor"] = true;
  FORBIDDEN_KEYS["prototype"] = true;

  function hasOwn(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }

  /* String() throws on objects without prototypes, so every coercion of
   * caller supplied data goes through a guarded helper. */
  function safeStr(v) {
    if (v === null || v === undefined) return "";
    try { return String(v); } catch (e) { return ""; }
  }

  /* Deterministic stringify: sorted object keys, own enumerable only. Any
   * forbidden key name (for example "__proto__") or a cyclic reference makes
   * serialization fail closed, so audit payloads stay unambiguous. */
  function canonicalize(value) { return canon(value, []); }

  function canon(value, seen) {
    if (value === null) return "null";
    var t = typeof value;
    if (t === "number") return Number.isFinite(value) ? String(value) : "null";
    if (t === "string") return JSON.stringify(value);
    if (t === "boolean") return value ? "true" : "false";
    if (t !== "object") return null;
    if (seen.indexOf(value) !== -1) return null;
    seen.push(value);
    var res;
    if (Array.isArray(value)) {
      var parts = [], badArr = false;
      for (var i = 0; i < value.length; i++) {
        var cv = canon(value[i], seen);
        if (cv === null) { badArr = true; break; }
        parts.push(cv);
      }
      res = badArr ? null : "[" + parts.join(",") + "]";
    } else {
      var keys = Object.keys(value).sort();
      var out = [], bad = false;
      for (var k = 0; k < keys.length; k++) {
        var key = keys[k];
        if (!hasOwn(value, key) || hasOwn(FORBIDDEN_KEYS, key)) { bad = true; break; }
        var v = value[key];
        if (v === undefined || typeof v === "function") continue;
        var enc = canon(v, seen);
        if (enc === null) { bad = true; break; }
        out.push(JSON.stringify(key) + ":" + enc);
      }
      res = bad ? null : "{" + out.join(",") + "}";
    }
    seen.pop();
    return res;
  }

  /* ---------- incident replay fixtures (offline data, never live probes) ---------- */

  function chainFor(subject, days) {
    return [
      { subject: subject, issuer: "GSP Test CA", days_left: days, sig_alg: "ECDSA-SHA256", key_alg: "ECDSA P-256", is_ca: false, san_count: 1, sans: [subject] },
      { subject: "GSP Test CA", issuer: "GSP Test Root", days_left: days + 700, sig_alg: "SHA256-RSA", key_alg: "RSA 2048", is_ca: true, san_count: 0 }
    ];
  }

  function hostOf(target) { return safeStr(target).replace(/^https?:\/\//, "").replace(/\/$/, ""); }

  /* row = [total, dns, tcp, tls, wait] or {err:"message"}; certDays applies to
   * every completed sample for the target. */
  function buildProbes(target, certDays, tlsVersion, rows) {
    var host = hostOf(target);
    return rows.map(function (row, i) {
      var p = {
        target: target, sample: i + 1, status_code: 200, protocol: "HTTP/2.0",
        remote_addr: "10.20.30." + (i + 1) + ":443", healthy: true, alpn: "h2"
      };
      if (typeof row === "object" && row && row.err) {
        p.error = row.err;
        p.status_code = 0;
        p.healthy = false;
        return p;
      }
      p.total_ms = row[0]; p.dns_ms = row[1]; p.tcp_connect_ms = row[2];
      p.tls_handshake_ms = row[3]; p.server_wait_ms = row[4];
      p.tls_version = tlsVersion;
      p.cipher_suite = tlsVersion === "TLS 1.3" ? "TLS_AES_128_GCM_SHA256" : "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
      p.cert_days_left = certDays;
      p.chain = chainFor(host, certDays);
      return p;
    });
  }

  /* Seal a fixture like computeReport: sorted totals and interpolated
   * percentiles come only from probes that completed without transport error. */
  function sealReport(generatedAt, probes, samplesPerTarget) {
    var totals = [], healthy = 0;
    probes.forEach(function (p) {
      if (p.healthy) healthy++;
      if (!p.error && Number.isFinite(p.total_ms)) totals.push(p.total_ms);
    });
    totals.sort(function (a, b) { return a - b; });
    var r = {
      generated_at: generatedAt, count: probes.length, healthy: healthy,
      samples_per_target: samplesPerTarget, totals_ms: totals, probes: probes
    };
    if (totals.length) {
      r.min_ms = totals[0];
      r.max_ms = totals[totals.length - 1];
      r.p50_ms = percentile(totals, 0.50);
      r.p90_ms = percentile(totals, 0.90);
      r.p95_ms = percentile(totals, 0.95);
      r.p99_ms = percentile(totals, 0.99);
    } else {
      r.min_ms = r.max_ms = r.p50_ms = r.p90_ms = r.p95_ms = r.p99_ms = 0;
    }
    return r;
  }

  function buildProfiles() {
    var list = [];

    /* healthy-edge: a calm edge fleet, tight totals, no anomalies. */
    var healthy = [].concat(
      buildProbes("https://edge-iad.example.com", 285, "TLS 1.3", [
        [72, 8, 15, 24, 25], [66, 7, 14, 22, 23], [81, 9, 17, 26, 29], [75, 8, 15, 25, 27]
      ]),
      buildProbes("https://edge-sfo.example.com", 262, "TLS 1.3", [
        [61, 6, 13, 20, 22], [58, 7, 12, 19, 20], [64, 7, 13, 21, 23], [70, 8, 14, 22, 26]
      ]),
      buildProbes("https://edge-fra.example.com", 240, "TLS 1.3", [
        [88, 11, 18, 28, 31], [92, 12, 19, 29, 32], [84, 10, 17, 27, 30], [79, 10, 16, 26, 27]
      ]),
      buildProbes("https://edge-sin.example.com", 298, "TLS 1.3", [
        [54, 6, 11, 18, 19], [52, 6, 11, 17, 18], [57, 6, 12, 19, 20], [49, 6, 10, 16, 17]
      ]),
      buildProbes("https://edge-tyo.example.com", 233, "TLS 1.3", [
        [78, 9, 16, 25, 28], [73, 9, 15, 24, 25], [83, 10, 17, 26, 30], [69, 8, 15, 23, 23]
      ])
    );
    list.push({
      id: "healthy-edge", label: "Healthy edge fleet",
      incident: "baseline replay, all five edges inside budget",
      report: sealReport("2026-11-01T14:20:00Z", healthy, 4)
    });

    /* dns-resolver-spike: resolver latency dominates, two lookups failed. */
    var dns = [].concat(
      buildProbes("https://resolver-ord.example.com", 170, "TLS 1.3", [
        [214, 132, 18, 30, 34], [198, 118, 17, 29, 34], [246, 161, 19, 31, 35], [221, 136, 18, 31, 36]
      ]),
      buildProbes("https://resolver-dfw.example.com", 155, "TLS 1.3", [
        [187, 105, 17, 29, 36], { err: "dns lookup failed: no such host" },
        [203, 121, 17, 30, 35], [176, 96, 16, 28, 36]
      ]),
      buildProbes("https://resolver-lhr.example.com", 189, "TLS 1.3", [
        [242, 158, 18, 30, 36], [231, 147, 18, 30, 36],
        { err: "dns lookup failed: server misbehaving" }, [252, 167, 19, 31, 35]
      ]),
      buildProbes("https://resolver-gru.example.com", 164, "TLS 1.3", [
        [169, 91, 16, 28, 34], [183, 104, 17, 29, 33], [172, 94, 16, 28, 34], [191, 112, 17, 29, 33]
      ])
    );
    list.push({
      id: "dns-resolver-spike", label: "DNS resolver spike",
      incident: "resolver latency dominates, intermittent lookup failures",
      report: sealReport("2026-11-03T09:40:00Z", dns, 4)
    });

    /* tls-handshake-stall: handshakes stall past half of every total. */
    var tls = [].concat(
      buildProbes("https://vault-chi.example.com", 131, "TLS 1.2", [
        [296, 12, 22, 188, 74], [281, 12, 21, 176, 72], [318, 13, 23, 204, 78], [289, 12, 21, 181, 75]
      ]),
      buildProbes("https://vault-atl.example.com", 118, "TLS 1.2", [
        [252, 11, 20, 152, 69], [244, 11, 19, 147, 67], [267, 12, 21, 162, 72], [258, 11, 20, 156, 71]
      ]),
      buildProbes("https://vault-lon.example.com", 142, "TLS 1.2", [
        [331, 13, 24, 212, 82], { err: "remote error: tls handshake failure" },
        [342, 14, 24, 219, 85], [325, 13, 23, 208, 81]
      ]),
      buildProbes("https://vault-syd.example.com", 126, "TLS 1.2", [
        [274, 12, 21, 168, 73], [265, 12, 20, 163, 70],
        { err: "remote error: tls handshake failure" }, [282, 12, 22, 172, 76]
      ])
    );
    list.push({
      id: "tls-handshake-stall", label: "TLS handshake stall",
      incident: "handshakes on TLS 1.2 vaults exceed half of total latency",
      report: sealReport("2026-11-05T22:10:00Z", tls, 4)
    });

    /* ttfb-origin-degradation: server wait dominates, one extreme tail spike. */
    var ttfb = [].concat(
      buildProbes("https://origin-east.example.com", 96, "TLS 1.3", [
        [168, 9, 15, 26, 118], [175, 9, 16, 27, 123], [171, 9, 15, 26, 121], [182, 10, 16, 28, 128],
        [166, 9, 15, 25, 117], [174, 9, 16, 27, 122], [169, 9, 15, 26, 119], [178, 9, 16, 27, 126],
        [172, 9, 15, 26, 122], [1380, 12, 18, 31, 1319]
      ]),
      buildProbes("https://origin-west.example.com", 104, "TLS 1.3", [
        [152, 9, 14, 24, 105], [148, 8, 14, 24, 102], [158, 9, 15, 25, 109], [146, 8, 14, 23, 101],
        [155, 9, 15, 25, 106], [161, 9, 15, 26, 111], [149, 8, 14, 24, 103], [157, 9, 15, 25, 108],
        [153, 9, 14, 25, 105], [160, 9, 15, 26, 110]
      ]),
      buildProbes("https://origin-eu.example.com", 88, "TLS 1.3", [
        [226, 11, 17, 29, 169], [238, 12, 18, 30, 178], [219, 11, 17, 28, 163], [244, 12, 18, 31, 183],
        [231, 11, 18, 30, 172], [235, 12, 18, 30, 175], [222, 11, 17, 29, 165], [248, 12, 19, 31, 186],
        [228, 11, 17, 29, 171], [240, 12, 18, 30, 180]
      ]),
      buildProbes("https://origin-asia.example.com", 112, "TLS 1.3", [
        [282, 13, 20, 34, 215], [296, 13, 21, 35, 227], [274, 13, 20, 33, 208], [305, 14, 22, 36, 233],
        [288, 13, 20, 35, 220], [301, 14, 21, 36, 230], [277, 13, 20, 34, 210], [312, 14, 22, 37, 239],
        [291, 13, 21, 35, 222], [298, 14, 21, 36, 227]
      ]),
      buildProbes("https://origin-au.example.com", 99, "TLS 1.3", [
        [336, 14, 23, 38, 261], [352, 15, 24, 40, 273], [324, 14, 22, 37, 251], [361, 15, 24, 40, 282],
        [344, 14, 23, 39, 268], [358, 15, 24, 40, 279], [330, 14, 22, 37, 257], [368, 15, 25, 41, 287],
        [349, 15, 23, 39, 272], [341, 14, 23, 38, 266]
      ]),
      buildProbes("https://origin-sa.example.com", 121, "TLS 1.3", [
        [205, 10, 17, 28, 150], [214, 11, 17, 29, 157], [198, 10, 16, 27, 145], [219, 11, 18, 30, 160],
        [208, 10, 17, 28, 153], [216, 11, 17, 29, 159], [202, 10, 16, 28, 148], [222, 11, 18, 30, 163],
        [211, 10, 17, 29, 155], [217, 11, 18, 30, 158]
      ])
    );
    list.push({
      id: "ttfb-origin-degradation", label: "TTFB origin degradation",
      incident: "origin wait inflates, single tail spike beyond p99 x factor",
      report: sealReport("2026-11-08T03:25:00Z", ttfb, 10)
    });

    /* cert-expiry-error-burst: expired and near-expiry certs, transport errors. */
    var burst = [].concat(
      buildProbes("https://store-nyc.example.com", 9, "TLS 1.3", [
        [134, 14, 22, 44, 54], [141, 15, 23, 46, 57], [128, 13, 21, 42, 52], [138, 14, 22, 45, 57]
      ]),
      buildProbes("https://store-ssa.example.com", -6, "TLS 1.3", [
        { err: "x509: certificate has expired or is not yet valid" },
        { err: "x509: certificate has expired or is not yet valid" },
        { err: "x509: certificate has expired or is not yet valid" },
        [129, 14, 22, 45, 48]
      ]),
      buildProbes("https://store-ber.example.com", 4, "TLS 1.3", [
        [152, 16, 25, 49, 62], { err: "context deadline exceeded" },
        [147, 15, 24, 48, 60], { err: "context deadline exceeded" }
      ]),
      buildProbes("https://store-hkg.example.com", 88, "TLS 1.3", [
        [143, 15, 24, 47, 57], [137, 14, 23, 45, 55], [149, 15, 24, 48, 62], [134, 14, 22, 44, 54]
      ]),
      buildProbes("https://store-osa.example.com", 12, "TLS 1.3", [
        { err: "dial tcp: connection refused" }, [161, 16, 26, 51, 68],
        [156, 16, 25, 50, 65], { err: "dial tcp: connection refused" }
      ])
    );
    list.push({
      id: "cert-expiry-error-burst", label: "Certificate expiry and error burst",
      incident: "expired and near-expiry leaves with a transport error burst",
      report: sealReport("2026-11-11T17:55:00Z", burst, 4)
    });

    return list;
  }

  var PROFILE_LIST = buildProfiles();
  var PROFILES = {};
  PROFILE_LIST.forEach(function (p) { PROFILES[p.id] = p; });
  var PROFILE_ORDER = PROFILE_LIST.map(function (p) { return p.id; });

  function profileReport(id) {
    /* Inherited members like __proto__ must never resolve to a profile. */
    if (typeof id !== "string" || !hasOwn(PROFILES, id)) return null;
    return JSON.parse(JSON.stringify(PROFILES[id].report));
  }

  /* ---------- lab state + strict #gsp= codec ---------- */

  var DEFAULT_STATE = { profile: "healthy-edge", width: 25, sloBasis: "p99", budgetMs: 300, factor: 1.5 };
  var HASH_FIELDS = { p: "profile", w: "width", b: "sloBasis", m: "budgetMs", f: "factor" };
  var STATE_FIELDS = { profile: "p", width: "w", sloBasis: "b", budgetMs: "m", factor: "f" };

  function validProfile(id) { return id === DASHBOARD_ID || hasOwn(PROFILES, id); }

  function validNumber(v, lo, hi) { return typeof v === "number" && Number.isFinite(v) && v > lo && v <= hi; }

  /* Fail closed: any present-but-invalid field, any unknown key, or any
   * prototype-polluting key name rejects the whole candidate state. */
  function normalizeState(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) return null;
    var out = {
      profile: DEFAULT_STATE.profile, width: DEFAULT_STATE.width,
      sloBasis: DEFAULT_STATE.sloBasis, budgetMs: DEFAULT_STATE.budgetMs,
      factor: DEFAULT_STATE.factor
    };
    for (var key in input) {
      if (!hasOwn(input, key)) continue;
      if (hasOwn(FORBIDDEN_KEYS, key)) return null;
      if (!hasOwn(STATE_FIELDS, key)) return null;
      var v = input[key];
      if (key === "profile") {
        if (typeof v !== "string" || !validProfile(v)) return null;
        out.profile = v;
      } else if (key === "sloBasis") {
        if (v !== "p95" && v !== "p99") return null;
        out.sloBasis = v;
      } else if (key === "width") {
        if (!validNumber(v, 0, 1e6)) return null;
        v = round6(v);
        if (!validNumber(v, 0, 1e6)) return null;
        out.width = v;
      } else if (key === "budgetMs") {
        if (!validNumber(v, 0, 1e9)) return null;
        v = round6(v);
        if (!validNumber(v, 0, 1e9)) return null;
        out.budgetMs = v;
      } else if (key === "factor") {
        if (!validNumber(v, 0, 1e4)) return null;
        v = round6(v);
        if (!validNumber(v, 0, 1e4)) return null;
        out.factor = v;
      }
    }
    return out;
  }

  function numTok(v) {
    if (!Number.isFinite(v)) return null;
    var s = String(round6(v));
    return /^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(s) ? s : null;
  }

  function encodeHash(state) {
    var s = normalizeState(state);
    if (!s) s = normalizeState(DEFAULT_STATE);
    var order = ["p", "w", "b", "m", "f"];
    var vals = { p: s.profile, w: numTok(s.width), b: s.sloBasis, m: numTok(s.budgetMs), f: numTok(s.factor) };
    if (vals.w === null || vals.m === null || vals.f === null) return "#gsp=";
    return "#gsp=" + order.map(function (k) { return k + "=" + encodeURIComponent(vals[k]); }).join("&");
  }

  /* Parse "#gsp=p=..&w=..&b=..&m=..&f=.." strictly. Malformed or hostile input
   * (bad keys, duplicates, prototype names, out-of-range values) returns null. */
  function decodeHash(raw) {
    if (typeof raw !== "string" || !raw.length) return null;
    var body;
    var tagged = raw.indexOf("#gsp=");
    if (tagged >= 0) body = raw.slice(tagged + 5);
    else if (raw.slice(0, 4) === "gsp=") body = raw.slice(4);
    else return null;
    if (!body.length || body.indexOf("#") >= 0) return null;
    var pairs = body.split("&");
    var seen = {}, candidate = {};
    for (var i = 0; i < pairs.length; i++) {
      var pair = pairs[i];
      var eq = pair.indexOf("=");
      if (eq <= 0) return null;
      var k = pair.slice(0, eq);
      var v;
      try { v = decodeURIComponent(pair.slice(eq + 1)); } catch (e) { return null; }
      if (hasOwn(seen, k) || hasOwn(FORBIDDEN_KEYS, k)) return null;
      if (k === "v") { seen[k] = true; if (v !== "1") return null; continue; }
      if (!hasOwn(HASH_FIELDS, k)) return null;
      seen[k] = true;
      candidate[HASH_FIELDS[k]] = v;
    }
    var shaped = {};
    for (var field in candidate) {
      if (!hasOwn(candidate, field)) continue;
      var val = candidate[field];
      if (field === "profile" || field === "sloBasis") shaped[field] = val;
      else {
        if (!/^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(val)) return null;
        shaped[field] = Number(val);
      }
    }
    return normalizeState(shaped);
  }

  function stateKey(state) {
    var s = normalizeState(state) || normalizeState(DEFAULT_STATE);
    return canonicalize(s);
  }

  /* ---------- fleet analytics ---------- */

  /* Normalize a caller supplied report's probe list: only object probes
   * survive and every target is a real string before it is ever used as an
   * object key (a "__proto__" or non string target can not corrupt grouping). */
  function probeList(report) {
    if (!report || typeof report !== "object" || !Array.isArray(report.probes)) return [];
    return report.probes.map(function (p) {
      if (!p || typeof p !== "object") return null;
      if (typeof p.target === "string") return p;
      var copy = {};
      for (var k in p) { if (hasOwn(p, k)) copy[k] = p[k]; }
      copy.target = safeStr(p.target);
      return copy;
    }).filter(Boolean);
  }

  /* Copy a report for engine calls with guaranteed array shaped fields so a
   * truthy non array probes or totals_ms can not reach a .forEach call. */
  function reportForEngine(report) {
    var nr = {};
    if (report && typeof report === "object") {
      for (var k in report) { if (hasOwn(report, k)) nr[k] = report[k]; }
    }
    nr.probes = probeList(report);
    if (!Array.isArray(nr.totals_ms)) nr.totals_ms = [];
    return nr;
  }

  function sortedTotals(report) {
    var totals = report && Array.isArray(report.totals_ms)
      ? report.totals_ms.slice()
      : probeList(report).filter(function (p) { return !p.error; }).map(function (p) { return p.total_ms; });
    totals = totals.filter(function (v) { return Number.isFinite(v) && v >= 0; });
    totals.sort(function (a, b) { return a - b; });
    return totals;
  }

  function anomalyCounts(report, factor) {
    var A = engine();
    var flags = A && A.anomalyFlags ? A.anomalyFlags(reportForEngine(report), factor) : [];
    var counts = { transport_error: 0, latency_outlier: 0, tls_dominant: 0, cert_expiring: 0, other: 0, total: 0 };
    (flags || []).forEach(function (f) {
      if (hasOwn(counts, f.kind)) counts[f.kind]++;
      else counts.other++;
      counts.total++;
    });
    return counts;
  }

  function jitterCv(analysis) {
    var per = [], worst = 0, sum = 0, n = 0;
    (analysis && analysis.jitter || []).forEach(function (j) {
      var cv = j.mean_ms > 0 ? j.stddev_ms / j.mean_ms : 0;
      per.push({ target: j.target, cv: round6(cv) });
      sum += cv; n++;
      if (cv > worst) worst = cv;
    });
    return { perTarget: per, worst: round6(worst), mean: round6(n ? sum / n : 0) };
  }

  /* computeFleet drives analysis.js for one report under the given controls. */
  function computeFleet(report, opts) {
    var A = engine();
    if (!A || !A.analyzeReport || !report || typeof report !== "object") return null;
    var width = validNumber(opts && opts.width, 0, 1e6) ? opts.width : DEFAULT_STATE.width;
    var factor = validNumber(opts && opts.factor, 0, 1e4) ? opts.factor : DEFAULT_STATE.factor;
    var basis = opts && opts.sloBasis === "p95" ? "p95" : "p99";
    var budget = validNumber(opts && opts.budgetMs, 0, 1e9) ? opts.budgetMs : DEFAULT_STATE.budgetMs;

    var nr = reportForEngine(report);
    var a = A.analyzeReport(nr, width);
    var totals = sortedTotals(nr);
    var p50 = percentile(totals, 0.50), p95 = percentile(totals, 0.95), p99 = percentile(totals, 0.99);
    var sloValue = basis === "p95" ? p95 : p99;
    var counts = anomalyCounts(nr, factor);
    var phase = a.phase || { count: 0, total_ms: 0, dns_ms: 0, tcp_ms: 0, tls_ms: 0, wait_ms: 0, unattributed_ms: 0, shares: [], dominant: "none" };
    var shares = { dns: 0, tcp: 0, tls: 0, wait: 0, unattributed: 0 };
    (phase.shares || []).forEach(function (s) { if (hasOwn(shares, s.key)) shares[s.key] = s.share; });
    shares.unattributed = phase.total_ms > 0 ? round6(Math.max(0, phase.unattributed_ms / phase.total_ms)) : 0;

    return {
      probes: a.health ? a.health.total : 0,
      healthy: a.health ? a.health.healthy : 0,
      errors: a.health ? a.health.errors : 0,
      healthyPct: a.health ? round6(a.health.successRate * 1000) / 10 : 0,
      uniqueTargets: a.health ? a.health.uniqueTargets : 0,
      min_ms: totals.length ? round6(totals[0]) : 0,
      p50_ms: round6(p50), p95_ms: round6(p95), p99_ms: round6(p99),
      max_ms: totals.length ? round6(totals[totals.length - 1]) : 0,
      phase: {
        dns_ms: phase.dns_ms, tcp_ms: phase.tcp_ms, tls_ms: phase.tls_ms,
        wait_ms: phase.wait_ms, total_ms: phase.total_ms,
        unattributed_ms: phase.unattributed_ms, dominant: phase.dominant, shares: shares
      },
      jitter: jitterCv(a),
      anomalies: counts,
      cert: {
        observed: a.health ? a.health.certificatesObserved : 0,
        minDays: a.health ? a.health.minCertDays : -1,
        expiring: a.health ? a.health.expiring : 0
      },
      slo: {
        basis: basis, budget_ms: budget, value_ms: round6(sloValue),
        pass: sloValue <= budget, headroom_ms: round6(budget - sloValue)
      },
      buckets: a.buckets ? a.buckets.length : 0,
      effectiveWidth: a.width || 0
    };
  }

  /* ---------- comparator ---------- */

  function dashboardFingerprint(report) {
    if (!report || typeof report !== "object") return null;
    var totals = Array.isArray(report.totals_ms) ? report.totals_ms.length : 0;
    var probes = Array.isArray(report.probes) ? report.probes.length : 0;
    return { generated_at: safeStr(report.generated_at), count: report.count || 0, totals: totals, probes: probes };
  }

  function comparator(state, dashboardReport) {
    var s = normalizeState(state) || normalizeState(DEFAULT_STATE);
    var rows = PROFILE_LIST.map(function (p) {
      var f = computeFleet(p.report, s);
      return f && Object.assign({ id: p.id, label: p.label, incident: p.incident, generated_at: p.report.generated_at }, f);
    }).filter(Boolean);
    if (dashboardReport) {
      var d = computeFleet(dashboardReport, s);
      if (d) rows.push(Object.assign({
        id: DASHBOARD_ID, label: "Dashboard fixture",
        incident: "the report the dashboard is currently showing",
        generated_at: dashboardReport.generated_at || ""
      }, d));
    }
    return rows;
  }

  /* ---------- empirical CDF model ---------- */

  function empiricalCdf(totals, budgetMs) {
    var vals = (Array.isArray(totals) ? totals : []).filter(function (v) { return Number.isFinite(v) && v >= 0; });
    vals.sort(function (a, b) { return a - b; });
    var n = vals.length;
    if (!n) return { n: 0, points: [], markers: [], slo: null };
    var points = [];
    for (var i = 0; i < n; i++) {
      if (i === n - 1 || vals[i + 1] !== vals[i]) points.push({ x: vals[i], y: (i + 1) / n });
    }
    function cdfAt(x) {
      var c = 0;
      for (var i = 0; i < n; i++) { if (vals[i] <= x) c++; else break; }
      return c / n;
    }
    var p50 = percentile(vals, 0.50), p95 = percentile(vals, 0.95), p99 = percentile(vals, 0.99);
    var markers = [
      { name: "p50", x: round6(p50), y: round6(cdfAt(p50)) },
      { name: "p95", x: round6(p95), y: round6(cdfAt(p95)) },
      { name: "p99", x: round6(p99), y: round6(cdfAt(p99)) }
    ];
    var slo = null;
    if (Number.isFinite(budgetMs) && budgetMs > 0) {
      slo = { x: round6(budgetMs), y: round6(cdfAt(budgetMs)) };
    }
    return { n: n, points: points, markers: markers, slo: slo, min: vals[0], max: vals[n - 1] };
  }

  /* ---------- transport phase waterfall model ---------- */

  var PHASE_SPEC = [
    { key: "dns", field: "dns_ms", label: "DNS" },
    { key: "tcp", field: "tcp_connect_ms", label: "TCP" },
    { key: "tls", field: "tls_handshake_ms", label: "TLS" },
    { key: "ttfb", field: "server_wait_ms", label: "TTFB" }
  ];

  function medianPerTarget(probes) {
    var order = [], groups = Object.create(null);
    (Array.isArray(probes) ? probes : []).forEach(function (p) {
      if (!p || typeof p !== "object") return;
      var t = typeof p.target === "string" ? p.target : safeStr(p.target);
      if (!hasOwn(groups, t)) { groups[t] = []; order.push(t); }
      groups[t].push(p);
    });
    return order.map(function (t) {
      var all = groups[t];
      var ok = all.filter(function (p) { return !p.error; }).sort(function (a, b) { return a.total_ms - b.total_ms; });
      var rep = ok.length ? ok[Math.floor((ok.length - 1) / 2)] : all[0];
      return { target: t, rep: rep, ok: ok.length, total: all.length };
    });
  }

  function waterfallModel(report) {
    var reps = medianPerTarget(probeList(report));
    var maxTotal = 0;
    var rows = reps.map(function (g) {
      var p = g.rep;
      var total = Number.isFinite(p.total_ms) ? p.total_ms : 0;
      if (total > maxTotal) maxTotal = total;
      var cur = 0, segments = [], sum = 0;
      if (!p.error) {
        PHASE_SPEC.forEach(function (ph) {
          var ms = Number.isFinite(p[ph.field]) ? p[ph.field] : 0;
          if (ms <= 0) return;
          segments.push({ key: ph.key, label: ph.label, ms: round6(ms), start_ms: round6(cur), end_ms: round6(cur + ms) });
          cur += ms; sum += ms;
        });
      }
      return {
        target: g.target, label: hostOf(g.target),
        error: p.error ? (typeof p.error === "string" ? p.error : "transport error") : "",
        status: p.error ? "ERR" : safeStr(p.status_code), total_ms: round6(total),
        samples: g.ok + " of " + g.total, segments: segments,
        other_ms: p.error ? 0 : round6(Math.max(0, total - sum))
      };
    });
    return { rows: rows, maxTotal: round6(maxTotal) };
  }

  /* ---------- audited export bundle (one digest per state key) ---------- */

  var auditCache = Object.create(null);

  function auditBundle(state, dashboardReport) {
    var s = normalizeState(state) || normalizeState(DEFAULT_STATE);
    var fp = dashboardFingerprint(dashboardReport);
    var key = canonicalize({ s: s, d: fp });
    if (hasOwn(auditCache, key)) return auditCache[key];

    var rows = comparator(s, dashboardReport);
    var signed = {
      schema: "goship-pulse/slo-audit@1",
      kind: "offline-replay",
      note: "synthetic incident fixtures and the bundled dashboard fixture; no live probes",
      state: s,
      profiles: rows
    };
    var canon = canonicalize(signed);
    var digest = canon === null ? "" : sha256Hex(canon);
    var payload = {
      schema: signed.schema, kind: signed.kind, note: signed.note,
      state: signed.state, profiles: signed.profiles, sha256: digest
    };
    var bundle = { key: key, payload: payload, digest: digest };
    auditCache[key] = bundle;
    return bundle;
  }

  /* ---------- exporters ---------- */

  function csvCell(v) {
    var s = v === null || v === undefined ? "" : safeStr(v);
    var lead = (/^[\s\p{Cf}\p{Cc}]*/u.exec(s) || [""])[0];
    var first = s.charAt(lead.length);
    var plainNumber = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(s.slice(lead.length));
    if (lead.length > 0 || (first !== "" && "=+-@".indexOf(first) !== -1 && !(first === "-" && plainNumber))) s = "'" + s;
    if (/[",\n\r]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function exportJson(state, dashboardReport) {
    var b = auditBundle(state, dashboardReport);
    return JSON.stringify(b.payload, null, 2) + "\n";
  }

  var CSV_COLUMNS = [
    "profile", "probes", "healthy_pct", "p50_ms", "p95_ms", "p99_ms",
    "dominant_phase", "jitter_cv_worst", "jitter_cv_mean",
    "transport_errors", "latency_outliers", "tls_dominant", "cert_expiring",
    "min_cert_days", "slo_basis", "slo_budget_ms", "slo_value_ms", "slo_pass", "anomalies_total"
  ];

  function exportCsv(state, dashboardReport) {
    var b = auditBundle(state, dashboardReport);
    var lines = [
      "# goship-pulse slo audit, offline replay fixtures",
      "# sha256:" + b.digest,
      "# state:" + b.key
    ];
    lines.push(CSV_COLUMNS.join(","));
    b.payload.profiles.forEach(function (r) {
      lines.push([
        r.id, r.probes, r.healthyPct, r.p50_ms, r.p95_ms, r.p99_ms,
        r.phase.dominant, r.jitter.worst, r.jitter.mean,
        r.anomalies.transport_error, r.anomalies.latency_outlier, r.anomalies.tls_dominant,
        r.anomalies.cert_expiring, r.cert.minDays,
        r.slo.basis, r.slo.budget_ms, r.slo.value_ms, r.slo.pass ? "pass" : "fail", r.anomalies.total
      ].map(csvCell).join(","));
    });
    return lines.join("\n") + "\n";
  }

  function exportMarkdown(state, dashboardReport) {
    var b = auditBundle(state, dashboardReport);
    var s = b.payload.state;
    var lines = [
      "## Goship Pulse SLO audit",
      "",
      "Offline replay fixtures, never live probes. SLO basis " + s.sloBasis + " budget " + s.budgetMs + " ms, anomaly factor " + s.factor + ", histogram width " + s.width + " ms.",
      "",
      "| Profile | Probes | Healthy | p50 ms | p95 ms | p99 ms | Dominant | Jitter CV | Anomalies | SLO |",
      "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    ];
    b.payload.profiles.forEach(function (r) {
      lines.push("| " + r.label + " | " + r.probes + " | " + r.healthyPct + "% | " + r.p50_ms + " | " + r.p95_ms +
        " | " + r.p99_ms + " | " + r.phase.dominant + " | " + r.jitter.worst + " | " + r.anomalies.total +
        " | " + (r.slo.pass ? "pass" : "fail") + " |");
    });
    lines.push("", "Digest (sha256) `" + b.digest + "`", "");
    return lines.join("\n");
  }

  /* ---------- verify + tamper demo ---------- */

  function verifyAudit(payload) {
    if (!payload || typeof payload !== "object") return { ok: false, expected: "", actual: "" };
    var copy = {};
    for (var k in payload) {
      if (!hasOwn(payload, k)) continue;
      if (k === "sha256") continue;
      Object.defineProperty(copy, k, {
        value: payload[k], enumerable: true, writable: true, configurable: true
      });
    }
    var canon = canonicalize(copy);
    var expected = canon === null ? "" : sha256Hex(canon);
    var actual = typeof payload.sha256 === "string" ? payload.sha256 : "";
    return { ok: expected === actual && expected.length === 64, expected: expected, actual: actual };
  }

  function verifyAuditText(text) {
    var parsed;
    try { parsed = JSON.parse(String(text)); } catch (e) { return { ok: false, expected: "", actual: "" }; }
    return verifyAudit(parsed);
  }

  function clone(v) { return JSON.parse(JSON.stringify(v)); }

  /* Recompute the digest after mutating one field so the demo shows a real
   * mismatch instead of a canned message. */
  function tamperDemo(state, dashboardReport) {
    var b = auditBundle(state, dashboardReport);
    var tampered = clone(b.payload);
    tampered.state.budgetMs = tampered.state.budgetMs + 1;
    var check = verifyAudit(tampered);
    return {
      original: b.digest,
      field: "state.budgetMs",
      expected: check.expected,
      recorded: check.actual,
      match: check.ok
    };
  }

  /* ---------- deterministic in-page self tests ---------- */

  function selfTests() {
    var T = [];
    function t(name, fn) {
      var pass = false, detail = "";
      try { var r = fn(); pass = r === true || (r && r.pass === true); detail = r && r.detail ? r.detail : ""; }
      catch (e) { pass = false; detail = String(e && e.message || e); }
      T.push({ name: name, pass: pass, detail: detail });
    }
    var A = engine();

    t("sha256 empty string KAT", function () {
      return sha256Hex("") === "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    });
    t("sha256 abc KAT", function () {
      return sha256Hex("abc") === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    });
    t("sha256 quick brown fox KAT", function () {
      return sha256Hex("The quick brown fox jumps over the lazy dog") === "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592";
    });
    t("sha256 two-block boundary KAT", function () {
      return sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") === "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    });
    t("sha256 multibyte UTF-8 KAT", function () {
      return sha256Hex("héllo wörld ✓") === "c2a59c71097b678dc5af2eb1f98ddc575b63948b0fa6740071a945673aaada4d";
    });
    t("analysis engine resolved for every readout", function () {
      return !!(A && A.analyzeReport && A.anomalyFlags && A.percentile);
    });
    t("histogram stays within the 512 bin bound", function () {
      var b = A.latencyBuckets([0, 1000000], 0.001);
      return b.length <= 512 && b.reduce(function (s, x) { return s + x.count; }, 0) === 2;
    });
    t("histogram bins hold finite bounds on extreme totals", function () {
      var b = A.latencyBuckets([0, 1e300], 1e-100);
      return b.length <= 512 && b.every(function (x) { return Number.isFinite(x.start_ms) && Number.isFinite(x.end_ms); });
    });
    t("phase shares conserve to one across profiles", function () {
      return PROFILE_LIST.every(function (p) {
        var a = A.analyzeReport(p.report, 25);
        var sum = a.phase.shares.reduce(function (s, x) { return s + x.share; }, 0) + a.phase.unattributed_ms / (a.phase.total_ms || 1);
        return Math.abs(sum - 1) < 1e-4;
      });
    });
    t("expired certificates remain the minimum", function () {
      var h = A.healthSummary([
        { target: "a", chain: [{}], cert_days_left: -6 },
        { target: "b", chain: [{}], cert_days_left: 90 }
      ]);
      return h.minCertDays === -6 && h.expiring === 1;
    });
    t("percentiles order p50 <= p95 <= p99 on every fixture", function () {
      var reports = PROFILE_LIST.map(function (p) { return p.report.totals_ms; });
      return reports.every(function (totals) {
        var s = totals.slice().sort(function (a, b) { return a - b; });
        return A.percentile(s, 0.5) <= A.percentile(s, 0.95) && A.percentile(s, 0.95) <= A.percentile(s, 0.99);
      });
    });
    t("anomaly kinds fire on the incident fixtures", function () {
      var tlsRep = PROFILES["tls-handshake-stall"].report;
      var burstRep = PROFILES["cert-expiry-error-burst"].report;
      var ttfbRep = PROFILES["ttfb-origin-degradation"].report;
      var kinds = function (r) { return A.anomalyFlags(r, 1.5).map(function (f) { return f.kind; }); };
      var tlsK = kinds(tlsRep), burstK = kinds(burstRep), ttfbK = kinds(ttfbRep);
      return tlsK.indexOf("tls_dominant") >= 0 &&
        burstK.indexOf("transport_error") >= 0 && burstK.indexOf("cert_expiring") >= 0 &&
        ttfbK.indexOf("latency_outlier") >= 0;
    });
    t("CSV cells escape formula injection", function () {
      return csvCell("=CMD()") === "'=CMD()" && csvCell("+SUM(1)") === "'+SUM(1)" &&
        csvCell("@x") === "'@x" && csvCell("-9") === "-9" && csvCell("\t1") === "'\t1";
    });
    t("audit digest detects a tampered field", function () {
      var d = tamperDemo(DEFAULT_STATE, null);
      return d.match === false && d.original !== d.expected && d.original.length === 64;
    });
    t("gsp hash round-trips every field", function () {
      var s = { profile: "ttfb-origin-degradation", width: 42.5, sloBasis: "p95", budgetMs: 640, factor: 2.25 };
      var back = decodeHash(encodeHash(s));
      return !!back && back.profile === s.profile && back.width === 42.5 && back.sloBasis === "p95" &&
        back.budgetMs === 640 && back.factor === 2.25;
    });
    t("gsp hash rejects hostile and malformed input", function () {
      var bad = ["#gsp=__proto__=x", "#gsp=constructor=1", "#gsp=p=bogus", "#gsp=w=-4", "#gsp=p=healthy-edge&p=dns-resolver-spike", "#gsp=%E0%A4%A", "#gsp=", "#gsp=x=1"];
      return bad.every(function (h) { return decodeHash(h) === null; });
    });
    t("empirical CDF is monotonic and closes at one", function () {
      var c = empiricalCdf([3, 1, 2, 2, 5], 4);
      if (c.n !== 5 || !c.points.length) return false;
      var last = 0, ok = true;
      c.points.forEach(function (p) { if (p.y < last || p.y > 1) ok = false; last = p.y; });
      return ok && c.points[c.points.length - 1].y === 1 && c.slo.y === 0.8;
    });
    t("waterfall segments conserve each row total", function () {
      return PROFILE_LIST.every(function (p) {
        var m = waterfallModel(p.report);
        return m.rows.every(function (r) {
          if (r.error) return r.segments.length === 0 && r.other_ms === 0;
          var sum = r.segments.reduce(function (s, x) { return s + x.ms; }, 0);
          var ordered = r.segments.every(function (x, i) { return i === 0 || x.start_ms >= r.segments[i - 1].end_ms - 1e-9; });
          return ordered && Math.abs(sum + r.other_ms - r.total_ms) < 0.01;
        });
      });
    });
    t("SLO boundary semantics: equal passes, over fails", function () {
      var report = PROFILES["healthy-edge"].report;
      var totals = sortedTotals(report);
      var p99 = percentile(totals, 0.99);
      var atBudget = computeFleet(report, { width: 25, factor: 1.5, sloBasis: "p99", budgetMs: p99 });
      var under = computeFleet(report, { width: 25, factor: 1.5, sloBasis: "p99", budgetMs: p99 - 0.001 });
      return atBudget.slo.pass === true && under.slo.pass === false && under.slo.headroom_ms < 0;
    });
    t("exports carry one identical digest", function () {
      var st = normalizeState(DEFAULT_STATE);
      var b = auditBundle(st, null);
      var json = exportJson(st, null), csv = exportCsv(st, null), md = exportMarkdown(st, null);
      return json.indexOf(b.digest) >= 0 && csv.indexOf("# sha256:" + b.digest) >= 0 &&
        md.indexOf(b.digest) >= 0 && b.digest.length === 64;
    });
    t("canonicalize is stable and blocks forbidden keys", function () {
      var a = canonicalize({ b: 1, a: { d: 2, c: 3 } });
      if (a !== '{"a":{"c":3,"d":2},"b":1}') return false;
      var hostile = JSON.parse('{"__proto__":{"x":1}}');
      return canonicalize(hostile) === null;
    });
    t("jitter CV matches stddev over mean", function () {
      var f = computeFleet(PROFILES["ttfb-origin-degradation"].report, normalizeState(DEFAULT_STATE));
      var worst = f.jitter.perTarget.reduce(function (m, x) { return x.cv > m.cv ? x : m; }, f.jitter.perTarget[0]);
      return worst.target.indexOf("origin-east") >= 0 && worst.cv > 1;
    });

    return T;
  }

  return {
    VERSION: VERSION,
    DASHBOARD_ID: DASHBOARD_ID,
    PROFILES: PROFILES,
    PROFILE_ORDER: PROFILE_ORDER,
    PROFILE_LIST: PROFILE_LIST,
    DEFAULT_STATE: DEFAULT_STATE,
    engine: engine,
    round6: round6,
    percentile: percentile,
    utf8Bytes: utf8Bytes,
    sha256Hex: sha256Hex,
    canonicalize: canonicalize,
    normalizeState: normalizeState,
    encodeHash: encodeHash,
    decodeHash: decodeHash,
    stateKey: stateKey,
    profileReport: profileReport,
    sortedTotals: sortedTotals,
    anomalyCounts: anomalyCounts,
    computeFleet: computeFleet,
    comparator: comparator,
    empiricalCdf: empiricalCdf,
    waterfallModel: waterfallModel,
    auditBundle: auditBundle,
    exportJson: exportJson,
    exportCsv: exportCsv,
    exportMarkdown: exportMarkdown,
    csvCell: csvCell,
    verifyAudit: verifyAudit,
    verifyAuditText: verifyAuditText,
    tamperDemo: tamperDemo,
    selfTests: selfTests
  };
});

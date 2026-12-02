package main

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

/* ---------- unit: phase breakdown ---------- */

func TestPhaseBreakdownAveragesAndShares(t *testing.T) {
	probes := []HopTrace{
		{Target: "a", TotalMs: 100, DNSMs: 10, TCPConnectMs: 20, TLSHandshake: 30, ServerWaitMs: 40, Healthy: true},
		{Target: "b", TotalMs: 200, DNSMs: 20, TCPConnectMs: 40, TLSHandshake: 60, ServerWaitMs: 80, Healthy: true},
	}
	a := phaseBreakdown(probes)
	if a.Count != 2 {
		t.Fatalf("count = %d, want 2", a.Count)
	}
	if !approx(a.DNSMs, 15) || !approx(a.TCPConnectMs, 30) || !approx(a.TLSHandshakeMs, 45) || !approx(a.ServerWaitMs, 60) {
		t.Fatalf("averages wrong: %+v", a)
	}
	if !approx(a.TotalMs, 150) {
		t.Fatalf("total = %v, want 150", a.TotalMs)
	}
	sum := a.ShareDNS + a.ShareTCP + a.ShareTLS + a.ShareServer
	if math.Abs(sum-1) > 1e-5 {
		t.Fatalf("shares sum to %v, want 1", sum)
	}
	if !approx(a.UnattributedMs, 0) {
		t.Fatalf("unattributed = %v, want 0", a.UnattributedMs)
	}
}

func TestPhaseBreakdownSkipsTransportErrors(t *testing.T) {
	probes := []HopTrace{
		{Target: "a", TotalMs: 100, DNSMs: 10, TCPConnectMs: 20, TLSHandshake: 30, ServerWaitMs: 40, Healthy: true},
		{Target: "a", TotalMs: 9999, Error: "dial timeout", Healthy: false},
	}
	a := phaseBreakdown(probes)
	if a.Count != 1 || !approx(a.TotalMs, 100) {
		t.Fatalf("errors must be excluded: %+v", a)
	}
}

func TestPhaseBreakdownEmpty(t *testing.T) {
	a := phaseBreakdown(nil)
	if a.Count != 0 || a.TotalMs != 0 || a.ShareDNS != 0 {
		t.Fatalf("empty breakdown should be zeroed: %+v", a)
	}
}

func TestPhaseBreakdownUnattributed(t *testing.T) {
	// Phases sum to 60 but total is 100, so 40 ms is unattributed.
	a := phaseBreakdown([]HopTrace{{TotalMs: 100, DNSMs: 10, TCPConnectMs: 20, TLSHandshake: 30, ServerWaitMs: 0}})
	if !approx(a.UnattributedMs, 40) {
		t.Fatalf("unattributed = %v, want 40", a.UnattributedMs)
	}
}

/* ---------- unit: latency buckets ---------- */

func TestLatencyBucketsCountsAndShares(t *testing.T) {
	b := latencyBuckets([]float64{5, 15, 25, 25}, 10)
	total := 0
	for _, bucket := range b {
		total += bucket.Count
		if bucket.EndMs <= bucket.StartMs {
			t.Fatalf("bucket not increasing: %+v", bucket)
		}
	}
	if total != 4 {
		t.Fatalf("counts sum to %d, want 4", total)
	}
	share := 0.0
	for _, bucket := range b {
		share += bucket.Share
	}
	if math.Abs(share-1) > 1e-5 {
		t.Fatalf("shares sum to %v, want 1", share)
	}
}

func TestLatencyBucketsEmptyAndInvalidWidth(t *testing.T) {
	if len(latencyBuckets(nil, 10)) != 0 {
		t.Fatal("empty totals must give no buckets")
	}
	// Non positive width derives one from the range, so the result stays finite.
	b := latencyBuckets([]float64{0, 100}, 0)
	if len(b) == 0 || b[0].Count == 0 {
		t.Fatalf("derived width failed: %+v", b)
	}
	b2 := latencyBuckets([]float64{1, 2, 3}, -5)
	if len(b2) == 0 {
		t.Fatal("negative width must still produce buckets")
	}
}

func TestLatencyBucketsIgnoresNaNInfAndNegative(t *testing.T) {
	b := latencyBuckets([]float64{math.NaN(), math.Inf(1), -3, 10, 20}, 10)
	total := 0
	for _, bucket := range b {
		total += bucket.Count
	}
	if total != 2 {
		t.Fatalf("only finite non negative values should count, got %d", total)
	}
}

/* ---------- unit: jitter ---------- */

func TestJitterByTargetMath(t *testing.T) {
	probes := []HopTrace{
		{Target: "a", TotalMs: 10}, {Target: "a", TotalMs: 20}, {Target: "a", TotalMs: 30},
		{Target: "b", TotalMs: 5},
	}
	j := jitterByTarget(probes)
	if len(j) != 2 {
		t.Fatalf("want 2 targets, got %d", len(j))
	}
	a := j[0]
	if a.Target != "a" || a.Samples != 3 {
		t.Fatalf("first group wrong: %+v", a)
	}
	if !approx(a.MinMs, 10) || !approx(a.MaxMs, 30) || !approx(a.MeanMs, 20) {
		t.Fatalf("min/max/mean wrong: %+v", a)
	}
	// Population stddev of 10,20,30 is sqrt(200/3) = 8.1649658.
	if math.Abs(a.StdDevMs-8.164966) > 1e-4 {
		t.Fatalf("stddev = %v", a.StdDevMs)
	}
	if !approx(a.RangeMs, 20) {
		t.Fatalf("range = %v", a.RangeMs)
	}
	if math.Abs(a.JitterRate-1) > 1e-5 {
		t.Fatalf("jitter rate = %v", a.JitterRate)
	}
}

func TestJitterSkipsErrorsAndPreservesOrder(t *testing.T) {
	probes := []HopTrace{
		{Target: "z", TotalMs: 1}, {Target: "z", TotalMs: 999, Error: "x"},
		{Target: "a", TotalMs: 2},
	}
	j := jitterByTarget(probes)
	if len(j) != 2 || j[0].Target != "z" || j[1].Target != "a" {
		t.Fatalf("first-seen order or error skip failed: %+v", j)
	}
	if j[0].Samples != 1 {
		t.Fatalf("error sample counted: %+v", j[0])
	}
}

func TestJitterSingleSampleHasZeroSpread(t *testing.T) {
	j := jitterByTarget([]HopTrace{{Target: "a", TotalMs: 42}})
	if !approx(j[0].StdDevMs, 0) || !approx(j[0].RangeMs, 0) || !approx(j[0].JitterRate, 0) {
		t.Fatalf("single sample spread should be zero: %+v", j[0])
	}
}

/* ---------- unit: health summary ---------- */

func TestHealthSummaryCounts(t *testing.T) {
	chain := func(days int) []CertInfo { return []CertInfo{{DaysLeft: days}} }
	r := FleetReport{Probes: []HopTrace{
		{Target: "a", Healthy: true, TLSVersion: "TLS 1.3", CertDaysLeft: 3, Chain: chain(3)},
		{Target: "a", Healthy: true, TLSVersion: "TLS 1.3", CertDaysLeft: 100, Chain: chain(100)},
		{Target: "b", Healthy: false, TLSVersion: "Plain HTTP", CertDaysLeft: 10, Chain: chain(10), Error: ""},
		{Target: "c", Healthy: false, Error: "dial timeout"},
	}}
	h := healthSummary(r)
	if h.TotalProbes != 4 || h.HealthyProbes != 2 || h.ErrorCount != 1 {
		t.Fatalf("counts wrong: %+v", h)
	}
	if !approx(h.SuccessRate, 0.5) {
		t.Fatalf("success rate = %v", h.SuccessRate)
	}
	if h.UniqueTargets != 3 {
		t.Fatalf("unique targets = %d", h.UniqueTargets)
	}
	if h.TLSVersions["TLS 1.3"] != 2 {
		t.Fatalf("tls counts wrong: %+v", h.TLSVersions)
	}
	if !h.HasPlainHTTP {
		t.Fatal("plain HTTP not detected")
	}
	if h.CertExpiringSoon != 2 {
		t.Fatalf("expiring count = %d, want 2", h.CertExpiringSoon)
	}
	if h.MinCertDaysLeft != 3 {
		t.Fatalf("min cert days = %d, want 3", h.MinCertDaysLeft)
	}
}

func TestHealthSummaryEmptyAndNoCerts(t *testing.T) {
	h := healthSummary(FleetReport{})
	if h.TotalProbes != 0 || !approx(h.SuccessRate, 0) || h.MinCertDaysLeft != -1 {
		t.Fatalf("empty health wrong: %+v", h)
	}
}

/* ---------- unit: anomalies ---------- */

func TestAnomalyFlagsKinds(t *testing.T) {
	r := FleetReport{P99Ms: 100, Probes: []HopTrace{
		{Target: "a", Sample: 1, TotalMs: 200, Healthy: true},                                    // outlier
		{Target: "a", Sample: 2, TotalMs: 10, TLSHandshake: 8},                                   // tls dominant
		{Target: "b", Sample: 3, TotalMs: 10, CertDaysLeft: 5, Chain: []CertInfo{{DaysLeft: 5}}}, // cert expiring
		{Target: "c", Sample: 4, Error: "timeout"},                                               // transport error
		{Target: "d", Sample: 5, TotalMs: 10},                                                    // clean
	}}
	flags := anomalyFlags(r, 1.5)
	kinds := map[string]bool{}
	for _, f := range flags {
		kinds[f.Kind] = true
	}
	for _, want := range []string{"latency_outlier", "tls_dominant", "cert_expiring", "transport_error"} {
		if !kinds[want] {
			t.Fatalf("missing anomaly %s in %+v", want, flags)
		}
	}
	if kinds["clean"] {
		t.Fatal("clean probe must not be flagged")
	}
	// Sorted by kind for deterministic output.
	for i := 1; i < len(flags); i++ {
		if flags[i].Kind < flags[i-1].Kind {
			t.Fatal("anomalies not sorted")
		}
	}
}

func TestAnomalyFlagsFactorClamp(t *testing.T) {
	// A zero factor clamps to the default 1.5, so the cutoff is 150 ms.
	below := FleetReport{P99Ms: 100, Probes: []HopTrace{{TotalMs: 120}}}
	if len(anomalyFlags(below, 0)) != 0 {
		t.Fatal("120 ms should not exceed the 150 ms cutoff")
	}
	above := FleetReport{P99Ms: 100, Probes: []HopTrace{{TotalMs: 160}}}
	if len(anomalyFlags(above, 0)) != 1 {
		t.Fatal("160 ms should exceed the clamped cutoff")
	}
	// A larger explicit factor raises the cutoff.
	if len(anomalyFlags(above, 2)) != 0 {
		t.Fatal("160 ms should be under a 200 ms cutoff")
	}
}

/* ---------- unit: compare and analysis bundle ---------- */

func TestCompareReports(t *testing.T) {
	before := FleetReport{P50Ms: 100, P95Ms: 200, P99Ms: 300}
	after := FleetReport{P50Ms: 80, P95Ms: 190, P99Ms: 310}
	d := compareReports(before, after)
	if !approx(d.DeltaP50Ms, -20) || !approx(d.DeltaP95Ms, -10) || !approx(d.DeltaP99Ms, 10) {
		t.Fatalf("deltas wrong: %+v", d)
	}
	if !d.Improved {
		t.Fatal("p50 and p95 improved, so Improved must be true")
	}
	worse := compareReports(before, FleetReport{P50Ms: 110, P95Ms: 210})
	if worse.Improved {
		t.Fatal("worse report must not be Improved")
	}
}

func TestAnalyzeFleetBundle(t *testing.T) {
	r := computeReport(probesWithTotals(10, 20, 30, 40, 200))
	for i := range r.Probes {
		r.Probes[i].TLSVersion = "TLS 1.3"
		r.Probes[i].CertDaysLeft = 30
	}
	a := analyzeFleet(r, 25)
	if a.Phase.Count != 5 {
		t.Fatalf("phase count = %d", a.Phase.Count)
	}
	if len(a.Buckets) == 0 || len(a.Jitter) == 0 {
		t.Fatal("buckets and jitter must be populated")
	}
	if !approx(a.BucketWidth, 25) {
		t.Fatalf("bucket width = %v", a.BucketWidth)
	}
	if a.Health.TotalProbes != 5 {
		t.Fatalf("health total = %d", a.Health.TotalProbes)
	}
	if got := dominantPhaseLabel(PhaseAverage{ServerWaitMs: 5, DNSMs: 9, Count: 2}); got != "DNS" {
		t.Fatalf("dominant phase label should pick the largest phase, got %q", got)
	}
}

/* ---------- invariant: shares and counts reconstruct ---------- */

func TestInvariantBucketAndShareReconstruction(t *testing.T) {
	for _, totals := range [][]float64{
		{1, 2, 3, 4, 5},
		{0, 0, 0},
		{100, 250, 250, 500, 999},
	} {
		b := latencyBuckets(totals, 50)
		count, share := 0, 0.0
		for _, bucket := range b {
			count += bucket.Count
			share += bucket.Share
		}
		if count != len(totals) {
			t.Fatalf("counts %d != %d", count, len(totals))
		}
		if math.Abs(share-1) > 1e-5 {
			t.Fatalf("share %v != 1", share)
		}
	}
}

func TestInvariantHealthAndAnomalyDeterminism(t *testing.T) {
	r := computeReport(probesWithTotals(5, 10, 15, 300))
	a1 := analyzeFleet(r, 20)
	a2 := analyzeFleet(r, 20)
	j1, _ := json.Marshal(a1)
	j2, _ := json.Marshal(a2)
	if string(j1) != string(j2) {
		t.Fatal("analysis must be deterministic")
	}
}

func TestInvariantAnalysisJSONRoundTrip(t *testing.T) {
	r := computeReport(probesWithTotals(10, 20, 30))
	a := analyzeFleet(r, 10)
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var decoded FleetAnalysis
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Phase.Count != 3 || len(decoded.Buckets) != len(a.Buckets) {
		t.Fatalf("round trip mismatch: %+v", decoded)
	}
}

/* ---------- regression: API analysis endpoint ---------- */

func TestAPIAnalysisHandlerShape(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	mux := newMuxWithProbe([]string{server.URL}, time.Second, probeEndpoint)
	req := httptest.NewRequest("GET", "/api/analysis?targets="+server.URL+"&samples=1&bucket=25", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var a FleetAnalysis
	if err := json.NewDecoder(rec.Body).Decode(&a); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !approx(a.BucketWidth, 25) {
		t.Fatalf("bucket width = %v", a.BucketWidth)
	}
	if a.Health.TotalProbes == 0 {
		t.Fatal("analysis must include the probe")
	}
}

func TestDefaultMuxAnalysisBlocksLoopbackTarget(t *testing.T) {
	var hits int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	mux := newMux(nil, time.Second)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/analysis?targets="+url.QueryEscape(backend.URL)+"&samples=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body FleetAnalysis
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Health.TotalProbes != 1 || body.Health.HealthyProbes != 0 || len(body.Anomalies) == 0 {
		t.Fatalf("expected one blocked probe anomaly, got %+v", body)
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("analysis probe reached the loopback server %d times", got)
	}
}

func TestAPIAnalysisRejectsBadBucketAndMethod(t *testing.T) {
	mux := newMux([]string{"https://example.invalid"}, 50)
	bad := httptest.NewRecorder()
	mux.ServeHTTP(bad, httptest.NewRequest("GET", "/api/analysis?bucket=abc", nil))
	if bad.Code != 400 {
		t.Fatalf("bad bucket status = %d", bad.Code)
	}
	post := httptest.NewRecorder()
	mux.ServeHTTP(post, httptest.NewRequest("POST", "/api/analysis", nil))
	if post.Code != 405 {
		t.Fatalf("POST status = %d", post.Code)
	}
	noTargets := httptest.NewRecorder()
	mux.ServeHTTP(noTargets, httptest.NewRequest("GET", "/api/analysis?targets=,", nil))
	if noTargets.Code != 400 {
		t.Fatalf("empty targets status = %d", noTargets.Code)
	}
}

func TestAPIAnalysisSamplesBounds(t *testing.T) {
	mux := newMux([]string{}, 50)
	tooMany := httptest.NewRecorder()
	mux.ServeHTTP(tooMany, httptest.NewRequest("GET", "/api/analysis?targets=https://example.invalid&samples=99", nil))
	if tooMany.Code != 400 {
		t.Fatalf("samples=99 status = %d", tooMany.Code)
	}
}

/* ---------- regression: dominant phase label ---------- */

func TestDominantPhaseLabelPicksLargest(t *testing.T) {
	cases := []struct {
		in   PhaseAverage
		want string
	}{
		{PhaseAverage{ServerWaitMs: 9, TLSHandshakeMs: 2, TCPConnectMs: 1, DNSMs: 0, Count: 1}, "server wait"},
		{PhaseAverage{TLSHandshakeMs: 9, TCPConnectMs: 1, Count: 1}, "TLS handshake"},
		{PhaseAverage{TCPConnectMs: 9, DNSMs: 1, Count: 1}, "TCP connect"},
		{PhaseAverage{DNSMs: 9, Count: 1}, "DNS"},
		{PhaseAverage{}, "none"},
		{PhaseAverage{DNSMs: 10, TCPConnectMs: 10, TLSHandshakeMs: 10, ServerWaitMs: 10, Count: 1}, "DNS"},
	}
	for _, c := range cases {
		if got := dominantPhaseLabel(c.in); got != c.want {
			t.Fatalf("dominantPhaseLabel(%+v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCappedHistogramCoversObservedRange(t *testing.T) {
	bins := latencyBuckets([]float64{0, 1000000}, 0.1)
	if len(bins) > 512 || bins[len(bins)-1].EndMs < 1000000 {
		t.Fatal("capped histogram lost its observed range")
	}
	count := 0
	for _, b := range bins {
		count += b.Count
	}
	if count != 2 {
		t.Fatal("capped histogram lost samples")
	}
}

func TestHistogramExtremeFiniteInputsAndEffectiveWidth(t *testing.T) {
	for _, totals := range [][]float64{{0, 1e300}, {1e300, 1e300}, {math.SmallestNonzeroFloat64}} {
		bins := latencyBuckets(totals, 1e-100)
		count := 0
		for _, bin := range bins {
			count += bin.Count
			if math.IsInf(bin.StartMs, 0) || math.IsNaN(bin.StartMs) || math.IsInf(bin.EndMs, 0) || math.IsNaN(bin.EndMs) {
				t.Fatal("histogram emitted nonfinite bounds")
			}
		}
		if count != len(totals) || len(bins) > 512 {
			t.Fatal("histogram lost extreme samples")
		}
	}
	a := analyzeFleet(FleetReport{TotalsMs: []float64{0, 1000000}}, 0.1)
	if a.BucketWidth <= 0.1 || a.RequestedBucketWidth != 0.1 {
		t.Fatal("analysis did not expose its adjusted width")
	}
}

func TestAPIAnalysisRejectsNonfiniteBuckets(t *testing.T) {
	mux := newMux([]string{"https://example.invalid"}, 1)
	for _, value := range []string{"NaN", "Inf", "-Inf", "0", "-1"} {
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, httptest.NewRequest("GET", "/api/analysis?bucket="+value, nil))
		if r.Code != 400 {
			t.Fatalf("nonfinite bucket status = %d", r.Code)
		}
	}
}

func TestBrowserAnalyticsNumericalParity(t *testing.T) {
	// Both implementations consume the same fixture. This checks real outputs.
	const script = `const a=require('./analysis.js');const p=[
{target:'a',total_ms:100,dns_ms:10,tcp_connect_ms:20,tls_handshake_ms:30,server_wait_ms:20,healthy:true,chain:[{}],cert_days_left:-8},
{target:'a',total_ms:200,dns_ms:20,tcp_connect_ms:40,tls_handshake_ms:60,server_wait_ms:40,healthy:true,chain:[{}],cert_days_left:90},
{target:'b',total_ms:900,error:'timeout'}];
const phase=a.phaseBreakdown(p),j=a.jitterByTarget(p),h=a.healthSummary(p);
process.stdout.write(JSON.stringify({phase,jitter:j,health:h,buckets:a.latencyBuckets([100,200],50)}));`
	data, err := exec.Command("node", "-e", script).Output()
	if err != nil {
		t.Fatalf("browser analytics execution: %v", err)
	}
	var result struct {
		Phase struct {
			Total        float64 `json:"total_ms"`
			Unattributed float64 `json:"unattributed_ms"`
			Shares       []struct {
				Share float64 `json:"share"`
			} `json:"shares"`
		} `json:"phase"`
		Jitter []TargetJitter `json:"jitter"`
		Health struct {
			SuccessRate float64 `json:"successRate"`
			MinCertDays int     `json:"minCertDays"`
		} `json:"health"`
		Buckets []LatencyBucket `json:"buckets"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	probes := []HopTrace{
		{Target: "a", TotalMs: 100, DNSMs: 10, TCPConnectMs: 20, TLSHandshake: 30, ServerWaitMs: 20, Healthy: true, Chain: []CertInfo{{}}, CertDaysLeft: -8},
		{Target: "a", TotalMs: 200, DNSMs: 20, TCPConnectMs: 40, TLSHandshake: 60, ServerWaitMs: 40, Healthy: true, Chain: []CertInfo{{}}, CertDaysLeft: 90},
		{Target: "b", TotalMs: 900, Error: "timeout"},
	}
	phase := phaseBreakdown(probes)
	if !approx(phase.TotalMs, result.Phase.Total) || !approx(phase.UnattributedMs, result.Phase.Unattributed) {
		t.Fatal("phase parity mismatch")
	}
	shares := []float64{phase.ShareDNS, phase.ShareTCP, phase.ShareTLS, phase.ShareServer}
	for i, share := range shares {
		if !approx(share, result.Phase.Shares[i].Share) {
			t.Fatal("phase share parity mismatch")
		}
	}
	goJitter := jitterByTarget(probes)
	if len(goJitter) != len(result.Jitter) || !approx(goJitter[0].StdDevMs, result.Jitter[0].StdDevMs) {
		t.Fatal("jitter parity mismatch")
	}
	goHealth := healthSummary(FleetReport{Probes: probes})
	if !approx(goHealth.SuccessRate, result.Health.SuccessRate) || goHealth.MinCertDaysLeft != result.Health.MinCertDays {
		t.Fatal("health parity mismatch")
	}
	goBins := latencyBuckets([]float64{100, 200}, 50)
	if len(goBins) != len(result.Buckets) {
		t.Fatal("histogram parity mismatch")
	}
	for i, b := range goBins {
		if b.Count != result.Buckets[i].Count || !approx(b.StartMs, result.Buckets[i].StartMs) || !approx(b.EndMs, result.Buckets[i].EndMs) {
			t.Fatal("histogram bin parity mismatch")
		}
	}
}

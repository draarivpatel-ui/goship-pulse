package main

import (
	"math"
	"sort"
	"strings"
)

// PhaseAverage reports mean phase timings and each phase's share of total
// latency across probes that completed without a transport error. Shares are
// fractions of the mean total. Unattributed time accounts for any remainder.
type PhaseAverage struct {
	Count          int     `json:"count"`
	DNSMs          float64 `json:"dns_ms"`
	TCPConnectMs   float64 `json:"tcp_connect_ms"`
	TLSHandshakeMs float64 `json:"tls_handshake_ms"`
	ServerWaitMs   float64 `json:"server_wait_ms"`
	TotalMs        float64 `json:"total_ms"`
	ShareDNS       float64 `json:"share_dns"`
	ShareTCP       float64 `json:"share_tcp"`
	ShareTLS       float64 `json:"share_tls"`
	ShareServer    float64 `json:"share_server"`
	UnattributedMs float64 `json:"unattributed_ms"`
}

func round6(v float64) float64 {
	scaled := v * 1e6
	if math.IsInf(scaled, 0) {
		return v
	}
	return math.Round(scaled) / 1e6
}

// phaseBreakdown averages the four measured phases over successful probes.
func phaseBreakdown(probes []HopTrace) PhaseAverage {
	var sumDNS, sumTCP, sumTLS, sumServer, sumTotal float64
	n := 0
	for _, p := range probes {
		if p.Error != "" {
			continue
		}
		n++
		sumDNS += p.DNSMs
		sumTCP += p.TCPConnectMs
		sumTLS += p.TLSHandshake
		sumServer += p.ServerWaitMs
		sumTotal += p.TotalMs
	}
	if n == 0 {
		return PhaseAverage{}
	}
	fn := float64(n)
	avg := PhaseAverage{
		Count:          n,
		DNSMs:          round6(sumDNS / fn),
		TCPConnectMs:   round6(sumTCP / fn),
		TLSHandshakeMs: round6(sumTLS / fn),
		ServerWaitMs:   round6(sumServer / fn),
		TotalMs:        round6(sumTotal / fn),
	}
	phases := avg.DNSMs + avg.TCPConnectMs + avg.TLSHandshakeMs + avg.ServerWaitMs
	avg.UnattributedMs = round6(math.Max(0, avg.TotalMs-phases))
	if avg.TotalMs > 0 {
		avg.ShareDNS = round6(avg.DNSMs / avg.TotalMs)
		avg.ShareTCP = round6(avg.TCPConnectMs / avg.TotalMs)
		avg.ShareTLS = round6(avg.TLSHandshakeMs / avg.TotalMs)
		avg.ShareServer = round6(avg.ServerWaitMs / avg.TotalMs)
	}
	return avg
}

// LatencyBucket is one histogram bin over total latencies.
type LatencyBucket struct {
	StartMs float64 `json:"start_ms"`
	EndMs   float64 `json:"end_ms"`
	Count   int     `json:"count"`
	Share   float64 `json:"share"`
}

// latencyBuckets bins total latencies into fixed width buckets starting at
// floor(min/bucketMs)*bucketMs. A non positive bucket width falls back to a
// width derived from the range so the result is always finite.
func latencyBuckets(totals []float64, bucketMs float64) []LatencyBucket {
	valid := make([]float64, 0, len(totals))
	for _, v := range totals {
		if !math.IsInf(v, 0) && !math.IsNaN(v) && v >= 0 {
			valid = append(valid, v)
		}
	}
	if len(valid) == 0 {
		return []LatencyBucket{}
	}
	minV, maxV := valid[0], valid[0]
	for _, v := range valid {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
	}
	w := bucketMs
	if math.IsInf(w, 0) || math.IsNaN(w) || w <= 0 {
		span := maxV - minV
		if span <= 0 {
			span = 1
		}
		w = math.Max(math.SmallestNonzeroFloat64, span/8)
	}
	start := math.Floor(minV/w) * w
	if math.IsInf(start, 0) || math.IsNaN(start) || start > minV {
		start = minV
	}
	if (maxV-start)/w >= 511 {
		w = (maxV - start) / 511
	}
	nb := int(math.Ceil((maxV-start)/w)) + 1
	if nb < 1 {
		nb = 1
	}
	if nb > 512 {
		nb = 512
	}
	counts := make([]int, nb)
	for _, v := range valid {
		idx := int(math.Floor((v - start) / w))
		if idx < 0 {
			idx = 0
		}
		if idx >= nb {
			idx = nb - 1
		}
		counts[idx]++
	}
	out := make([]LatencyBucket, 0, nb)
	total := float64(len(valid))
	for i, c := range counts {
		out = append(out, LatencyBucket{
			StartMs: round6(math.Min(math.MaxFloat64, start+float64(i)*w)),
			EndMs:   round6(math.Min(math.MaxFloat64, start+float64(i+1)*w)),
			Count:   c,
			Share:   round6(float64(c) / total),
		})
	}
	return out
}

// TargetJitter summarizes latency spread for one endpoint.
type TargetJitter struct {
	Target     string  `json:"target"`
	Samples    int     `json:"samples"`
	MinMs      float64 `json:"min_ms"`
	MaxMs      float64 `json:"max_ms"`
	MeanMs     float64 `json:"mean_ms"`
	StdDevMs   float64 `json:"stddev_ms"`
	RangeMs    float64 `json:"range_ms"`
	JitterRate float64 `json:"jitter_rate"`
}

// jitterByTarget groups successful probes per target in first-seen order and
// computes min, max, mean, population standard deviation and range/mean.
func jitterByTarget(probes []HopTrace) []TargetJitter {
	order := []string{}
	groups := map[string][]float64{}
	for _, p := range probes {
		if p.Error != "" {
			continue
		}
		if _, ok := groups[p.Target]; !ok {
			order = append(order, p.Target)
		}
		groups[p.Target] = append(groups[p.Target], p.TotalMs)
	}
	out := make([]TargetJitter, 0, len(order))
	for _, t := range order {
		vals := groups[t]
		minV, maxV, sum := vals[0], vals[0], 0.0
		for _, v := range vals {
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
			sum += v
		}
		mean := sum / float64(len(vals))
		var ss float64
		for _, v := range vals {
			ss += (v - mean) * (v - mean)
		}
		std := math.Sqrt(ss / float64(len(vals)))
		rng := maxV - minV
		rate := 0.0
		if mean > 0 {
			rate = round6(rng / mean)
		}
		out = append(out, TargetJitter{
			Target: t, Samples: len(vals),
			MinMs: round6(minV), MaxMs: round6(maxV), MeanMs: round6(mean),
			StdDevMs: round6(std), RangeMs: round6(rng), JitterRate: rate,
		})
	}
	return out
}

// HealthSummary is a compact fleet-wide status readout.
type HealthSummary struct {
	TotalProbes          int            `json:"total_probes"`
	HealthyProbes        int            `json:"healthy_probes"`
	SuccessRate          float64        `json:"success_rate"`
	UniqueTargets        int            `json:"unique_targets"`
	TLSVersions          map[string]int `json:"tls_versions"`
	CertExpiringSoon     int            `json:"cert_expiring_soon"`
	CertificatesObserved int            `json:"certificates_observed"`
	MinCertDaysLeft      int            `json:"min_cert_days_left"`
	HasPlainHTTP         bool           `json:"has_plain_http"`
	ErrorCount           int            `json:"error_count"`
}

// healthSummary counts health, protocol and certificate facts. A certificate
// is "expiring soon" when its leaf has at most 14 days remaining.
func healthSummary(r FleetReport) HealthSummary {
	h := HealthSummary{TLSVersions: map[string]int{}}
	targets := map[string]bool{}
	minDays := math.MaxInt32
	seenCert := false
	for _, p := range r.Probes {
		h.TotalProbes++
		if p.Healthy {
			h.HealthyProbes++
		}
		if p.Error != "" {
			h.ErrorCount++
		}
		targets[p.Target] = true
		if p.Error == "" {
			ver := p.TLSVersion
			if ver == "" {
				ver = "unknown"
			}
			h.TLSVersions[ver]++
			if ver == "Plain HTTP" {
				h.HasPlainHTTP = true
			}
			// A populated chain is the only reliable signal that a certificate
			// was presented; a zero value alone also means "no chain".
			if len(p.Chain) > 0 {
				h.CertificatesObserved++
				seenCert = true
				if p.CertDaysLeft < minDays {
					minDays = p.CertDaysLeft
				}
				if p.CertDaysLeft <= 14 {
					h.CertExpiringSoon++
				}
			}
		}
	}
	h.UniqueTargets = len(targets)
	if h.TotalProbes > 0 {
		h.SuccessRate = round6(float64(h.HealthyProbes) / float64(h.TotalProbes))
	}
	if seenCert {
		h.MinCertDaysLeft = minDays
	} else {
		h.MinCertDaysLeft = -1
	}
	return h
}

// Anomaly flags one probe or target that deserves attention.
type Anomaly struct {
	Kind     string  `json:"kind"`
	Target   string  `json:"target"`
	Sample   int     `json:"sample"`
	Value    float64 `json:"value"`
	Detail   string  `json:"detail"`
	Severity string  `json:"severity"`
}

// anomalyFlags detects latency outliers (total above p99 times a factor), a
// TLS handshake that dominates a probe, expiring certificates and transport
// errors. The outlier threshold is derived from the report, never hardcoded to
// an absolute millisecond value.
func anomalyFlags(r FleetReport, outlierFactor float64) []Anomaly {
	if math.IsNaN(outlierFactor) || math.IsInf(outlierFactor, 0) || outlierFactor <= 0 {
		outlierFactor = 1.5
	}
	var out []Anomaly
	cutoff := r.P99Ms * outlierFactor
	for _, p := range r.Probes {
		if p.Error != "" {
			out = append(out, Anomaly{Kind: "transport_error", Target: p.Target, Sample: p.Sample,
				Detail: p.Error, Severity: "high"})
			continue
		}
		if r.P99Ms > 0 && p.TotalMs > cutoff {
			out = append(out, Anomaly{Kind: "latency_outlier", Target: p.Target, Sample: p.Sample,
				Value: round6(p.TotalMs), Detail: "total exceeds p99 times factor", Severity: "medium"})
		}
		if p.TotalMs > 0 && p.TLSHandshake/p.TotalMs > 0.5 {
			out = append(out, Anomaly{Kind: "tls_dominant", Target: p.Target, Sample: p.Sample,
				Value: round6(p.TLSHandshake / p.TotalMs), Detail: "TLS handshake is over half of total", Severity: "low"})
		}
		if len(p.Chain) > 0 && p.CertDaysLeft <= 14 {
			out = append(out, Anomaly{Kind: "cert_expiring", Target: p.Target, Sample: p.Sample,
				Value: float64(p.CertDaysLeft), Detail: "leaf certificate expires within 14 days", Severity: "medium"})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// ReportDelta compares two reports percentile by percentile.
type ReportDelta struct {
	BeforeP50Ms float64 `json:"before_p50_ms"`
	AfterP50Ms  float64 `json:"after_p50_ms"`
	DeltaP50Ms  float64 `json:"delta_p50_ms"`
	DeltaP95Ms  float64 `json:"delta_p95_ms"`
	DeltaP99Ms  float64 `json:"delta_p99_ms"`
	Improved    bool    `json:"improved"`
}

func compareReports(before, after FleetReport) ReportDelta {
	d := ReportDelta{
		BeforeP50Ms: before.P50Ms, AfterP50Ms: after.P50Ms,
		DeltaP50Ms: round6(after.P50Ms - before.P50Ms),
		DeltaP95Ms: round6(after.P95Ms - before.P95Ms),
		DeltaP99Ms: round6(after.P99Ms - before.P99Ms),
	}
	d.Improved = d.DeltaP50Ms <= 0 && d.DeltaP95Ms <= 0 &&
		(d.DeltaP50Ms < 0 || d.DeltaP95Ms < 0)
	return d
}

// FleetAnalysis bundles every derived readout into one JSON friendly object.
type FleetAnalysis struct {
	Phase                PhaseAverage    `json:"phase"`
	Buckets              []LatencyBucket `json:"buckets"`
	Jitter               []TargetJitter  `json:"jitter"`
	Health               HealthSummary   `json:"health"`
	Anomalies            []Anomaly       `json:"anomalies"`
	BucketWidth          float64         `json:"bucket_width_ms"`
	RequestedBucketWidth float64         `json:"requested_bucket_width_ms"`
}

// analyzeFleet derives every readout from a report with one bucket width.
func analyzeFleet(r FleetReport, bucketMs float64) FleetAnalysis {
	buckets := latencyBuckets(r.TotalsMs, bucketMs)
	effectiveWidth := 0.0
	if len(buckets) > 0 {
		effectiveWidth = round6(buckets[0].EndMs - buckets[0].StartMs)
	}
	requestedWidth := bucketMs
	if math.IsNaN(requestedWidth) || math.IsInf(requestedWidth, 0) {
		requestedWidth = 0
	}
	return FleetAnalysis{
		Phase:                phaseBreakdown(r.Probes),
		Buckets:              buckets,
		Jitter:               jitterByTarget(r.Probes),
		Health:               healthSummary(r),
		Anomalies:            anomalyFlags(r, 1.5),
		BucketWidth:          effectiveWidth,
		RequestedBucketWidth: requestedWidth,
	}
}

// dominantPhaseLabel returns a human readable name for the largest average
// phase, used by the CLI and the web badge. Candidates are checked in the
// web engine's order (DNS first) so both engines break ties the same way.
func dominantPhaseLabel(a PhaseAverage) string {
	if a.Count == 0 {
		return "none"
	}
	type pair struct {
		name  string
		value float64
	}
	pairs := []pair{
		{"DNS", a.DNSMs},
		{"TCP connect", a.TCPConnectMs},
		{"TLS handshake", a.TLSHandshakeMs},
		{"server wait", a.ServerWaitMs},
	}
	best := pairs[0]
	for _, p := range pairs[1:] {
		if p.value > best.value {
			best = p
		}
	}
	return strings.TrimSpace(best.name)
}

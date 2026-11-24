package main

import (
	"strings"
	"testing"
)

func TestRevampNormalizeTargetErrorRedactsUserinfo(t *testing.T) {
	_, err := normalizeTarget("https://user:secret-token@exa mple.com")
	if err == nil {
		t.Fatal("malformed host must return an error")
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "user:") {
		t.Fatalf("target validation error leaks credentials: %q", err.Error())
	}
}

func TestRevampCompareReportsEmptyOrUnchangedIsNotImprovement(t *testing.T) {
	if compareReports(FleetReport{}, FleetReport{}).Improved {
		t.Fatal("two empty reports carry no improvement evidence")
	}
	same := FleetReport{P50Ms: 100, P95Ms: 200, P99Ms: 300}
	if compareReports(same, same).Improved {
		t.Fatal("unchanged latency must not be labeled an improvement")
	}
}

package main

import (
	"testing"
	"time"

	"servermail.es/servermail/internal/rbl"
)

func TestRBLMonitorConfigAndStaleness(t *testing.T) {
	def := defaultRBLMonitorConfig()
	if !def.DailyEnabled || def.IntervalHours != 24 || !def.CheckOnOpen {
		t.Fatalf("unexpected default RBL monitor config: %+v", def)
	}

	norm := normalizeRBLMonitorConfig(rblMonitorConfig{DailyEnabled: true, IntervalHours: 99, CheckOnOpen: false})
	if norm.IntervalHours != 24 {
		t.Fatalf("expected invalid interval to normalize to 24, got %d", norm.IntervalHours)
	}

	now := time.Now().UTC()
	if !isRBLReportStale(nil, "1.2.3.4", 24, now) {
		t.Fatal("nil report should be stale")
	}
	fresh := &rblStoredReport{
		Report:    &rbl.Report{IP: "1.2.3.4", Clean: true},
		CheckedAt: now.Add(-2 * time.Hour),
	}
	if isRBLReportStale(fresh, "1.2.3.4", 24, now) {
		t.Fatal("2h old report should not be stale for 24h interval")
	}
	if !isRBLReportStale(fresh, "5.6.7.8", 24, now) {
		t.Fatal("report for different IP should be stale")
	}
	old := &rblStoredReport{
		Report:    &rbl.Report{IP: "1.2.3.4", Clean: true},
		CheckedAt: now.Add(-25 * time.Hour),
	}
	if !isRBLReportStale(old, "1.2.3.4", 24, now) {
		t.Fatal("25h old report should be stale for 24h interval")
	}
}

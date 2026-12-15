package rbl

import "testing"

func TestReverseIPv4(t *testing.T) {
	got, err := ReverseIPv4("198.51.100.10")
	if err != nil {
		t.Fatalf("ReverseIPv4 failed: %v", err)
	}
	if got != "10.100.51.198" {
		t.Fatalf("expected 10.100.51.198, got %s", got)
	}
	if _, err := ReverseIPv4("not-an-ip"); err == nil {
		t.Fatalf("expected error for invalid IP")
	}
}

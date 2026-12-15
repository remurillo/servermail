package shield

import (
	"strings"
	"testing"
)

func TestValidateAndRenderNFT(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PanelRestrictEnabled = true
	cfg.PanelAllowedIPs = []string{"203.0.113.10", "10.8.0.0/24"}
	cfg.FirewallEnabled = true
	cfg.BlockedIPs = []string{"203.0.113.55"}
	for i := range cfg.Ports {
		if cfg.Ports[i].Port == 22 {
			cfg.Ports[i].Mode = ModeAllowIPs
			cfg.Ports[i].AllowedIPs = []string{"203.0.113.10"}
		}
	}

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if !IsIPAllowed("203.0.113.10", cfg.PanelAllowedIPs) {
		t.Fatalf("expected 203.0.113.10 to be allowed")
	}
	if !IsIPAllowed("10.8.0.42", cfg.PanelAllowedIPs) {
		t.Fatalf("expected 10.8.0.42 in CIDR to be allowed")
	}
	if IsIPAllowed("1.2.3.4", cfg.PanelAllowedIPs) {
		t.Fatalf("expected 1.2.3.4 to be denied")
	}
	if err := EnsureClientAllowed("1.2.3.4", cfg); err == nil {
		t.Fatalf("expected anti-lockout error for unlisted client IP")
	}

	nft := RenderNFT(cfg)
	if !strings.Contains(nft, "ip saddr { 203.0.113.10 } tcp dport 22 accept") ||
		!strings.Contains(nft, "tcp dport 22 drop") ||
		!strings.Contains(nft, "ip saddr { 203.0.113.55 } drop") ||
		!strings.Contains(nft, "tcp dport 110 drop") {
		t.Fatalf("unexpected nft output:\n%s", nft)
	}
}

package modules

import (
	"strings"
	"testing"
)

func TestValidateAndRenderLogwatch(t *testing.T) {
	cfg := DefaultConfig().Logwatch
	cfg.Enabled = true
	cfg.Frequency = "weekly"
	cfg.MailTo = "admin@example.com, ops@example.com"
	cfg.MailFrom = "noreply@example.com"
	cfg.Detail = "high"
	cfg.Format = "html"
	cfg.Services = []string{"postfix", "dovecot", "fail2ban"}

	if err := ValidateLogwatchConfig(&cfg); err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if cfg.Detail != "High" {
		t.Fatalf("expected Detail=High, got %q", cfg.Detail)
	}

	rendered := RenderLogwatchConfig(cfg)
	for _, want := range []string{
		"Output = mail",
		"Format = html",
		"MailTo = admin@example.com, ops@example.com",
		"MailFrom = noreply@example.com",
		"Detail = High",
		"Service =\n",
		"Service = postfix",
		"Service = dovecot",
		"Service = fail2ban",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered logwatch.conf missing %q:\n%s", want, rendered)
		}
	}

	// Reject shell injection in MailTo
	bad := cfg
	bad.MailTo = "admin@example.com; rm -rf /"
	if err := ValidateLogwatchConfig(&bad); err == nil {
		t.Fatalf("expected error for shell characters in MailTo")
	}

	// Reject unknown service
	badSvc := cfg
	badSvc.Services = []string{"postfix", "../etc/passwd"}
	if err := ValidateLogwatchConfig(&badSvc); err == nil {
		t.Fatalf("expected error for invalid logwatch service")
	}
}

func TestValidateAndRenderNetdata(t *testing.T) {
	cfg := DefaultConfig().Netdata
	cfg.Enabled = true
	cfg.MemoryMode = "light"
	cfg.UpdateEvery = 2
	cfg.RestrictByIP = true
	cfg.AllowedIPs = []string{"203.0.113.10", "10.8.0.0/24"}

	if err := ValidateNetdataConfig(&cfg); err != nil {
		t.Fatalf("expected valid netdata config, got %v", err)
	}

	rendered := RenderNetdataConfig(cfg)
	for _, want := range []string{
		"update every = 2",
		"db = ram",
		"bind to = 127.0.0.1:19999",
		"allow connections from = localhost 127.0.0.1 ::1",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered netdata.conf missing %q:\n%s", want, rendered)
		}
	}

	cfg.MemoryMode = "standard"
	cfg.HistoryMB = 256
	renderedStd := RenderNetdataConfig(cfg)
	if !strings.Contains(renderedStd, "db = dbengine") || !strings.Contains(renderedStd, "dbengine multihost disk space MB = 256") {
		t.Fatalf("expected dbengine standard profile:\n%s", renderedStd)
	}

	if !IPAllowed("127.0.0.1", cfg.AllowedIPs) {
		t.Fatal("loopback must always be allowed")
	}
	if !IPAllowed("203.0.113.10", cfg.AllowedIPs) || !IPAllowed("10.8.0.42", cfg.AllowedIPs) {
		t.Fatal("configured IP/CIDR should be allowed")
	}
	if IPAllowed("1.2.3.4", cfg.AllowedIPs) {
		t.Fatal("unlisted IP must be denied")
	}

	bad := cfg
	bad.RestrictByIP = true
	bad.AllowedIPs = nil
	if err := ValidateNetdataConfig(&bad); err == nil {
		t.Fatal("expected error when RestrictByIP=true with empty AllowedIPs")
	}
}

func TestValidateAndRenderFail2Ban(t *testing.T) {
	cfg := DefaultConfig().Fail2Ban
	cfg.MaxRetry = 3
	cfg.FindTime = "15m"
	cfg.BanTime = "24h"
	cfg.IgnoreIPs = []string{"203.0.113.10", "10.8.0.0/24"}
	cfg.JailNginx = false

	if err := ValidateFail2BanConfig(&cfg); err != nil {
		t.Fatalf("expected valid fail2ban config, got error: %v", err)
	}
	rendered := RenderFail2BanJailLocal(cfg)
	for _, want := range []string{
		"ignoreip = 127.0.0.1/8 ::1 203.0.113.10 10.8.0.0/24",
		"maxretry = 3",
		"findtime = 15m",
		"bantime = 24h",
		"[sshd]\nenabled = true",
		"[postfix]\nenabled = true",
		"[dovecot]\nenabled = true",
		"[nginx-http-auth]\nenabled = false\nlogencoding = iso-8859-1",
		"[servermail]\nenabled = true",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered servermail.local missing %q:\n%s", want, rendered)
		}
	}

	bad := cfg
	bad.BanTime = "1h; rm -rf /"
	if err := ValidateFail2BanConfig(&bad); err == nil {
		t.Fatal("expected error for invalid bantime")
	}
	badIP := cfg
	badIP.IgnoreIPs = []string{"not-an-ip"}
	if err := ValidateFail2BanConfig(&badIP); err == nil {
		t.Fatal("expected error for invalid ignoreip")
	}
}

func TestValidateAndRenderUnbound(t *testing.T) {
	cfg := DefaultConfig().Unbound
	cfg.Enabled = true
	if err := ValidateUnboundConfig(&cfg); err != nil {
		t.Fatalf("expected valid unbound config, got %v", err)
	}

	renderedDeb := RenderUnboundConfig(cfg, true)
	for _, want := range []string{
		"interface: 127.0.0.1",
		"port: 53",
		"access-control: 127.0.0.0/8 allow",
		"access-control: 0.0.0.0/0 refuse",
		"do-ip4: yes",
		"do-ip6: no",
		"do-udp: yes",
		"do-tcp: yes",
		"qname-minimisation: yes",
		"prefetch: yes",
	} {
		if !strings.Contains(renderedDeb, want) {
			t.Fatalf("rendered unbound.conf (deb) missing %q:\n%s", want, renderedDeb)
		}
	}

	renderedRPM := RenderUnboundConfig(cfg, false)
	if strings.Contains(renderedRPM, "interface: 127.0.0.1") {
		t.Fatalf("rendered unbound.conf (rpm) should not duplicate interface:\n%s", renderedRPM)
	}
	if !strings.Contains(renderedRPM, "harden-dnssec-stripped: yes") {
		t.Fatalf("rendered unbound.conf (rpm) missing hardening:\n%s", renderedRPM)
	}

	rspamdOpts := RenderRspamdDNSOptions()
	if !strings.Contains(rspamdOpts, `nameserver = ["127.0.0.1:53:10"];`) {
		t.Fatalf("unexpected rspamd options.inc:\n%s", rspamdOpts)
	}
}

func TestValidateAndRenderClamAV(t *testing.T) {
	cfg := DefaultConfig().ClamAV
	cfg.Enabled = true
	cfg.Action = "reject"
	cfg.MaxSizeMB = 30
	if err := ValidateClamAVConfig(&cfg); err != nil {
		t.Fatalf("ValidateClamAVConfig: %v", err)
	}
	conf := RenderRspamdAntivirusConf(cfg, "/run/clamav/clamd.ctl")
	for _, want := range []string{
		`action = "reject";`,
		`servers = "/run/clamav/clamd.ctl";`,
		`symbol = "CLAM_VIRUS";`,
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q in antivirus.conf:\n%s", want, conf)
		}
	}
	bad := cfg
	bad.Action = "explode"
	if err := ValidateClamAVConfig(&bad); err == nil {
		t.Fatal("expected error for invalid clamav action")
	}
}

package fail2ban

import (
	"testing"
	"time"

	"servermail.es/servermail/internal/agentproto"
)

func TestBuildStatusDetectsUnbannedAndSlowAttackers(t *testing.T) {
	now := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)
	jails := []agentproto.Fail2BanJailStatus{
		{
			Name:            "dovecot",
			CurrentlyFailed: 2,
			TotalFailed:     12,
			CurrentlyBanned: 1,
			TotalBanned:     3,
			BannedIPs:       []string{"1.1.1.1"},
		},
	}
	history := []string{
		"2026-12-09 10:10:00,100 fail2ban.filter [100]: INFO [dovecot] Found 1.1.1.1 - 2026-12-09 10:10:00",
		"2026-12-09 10:20:00,100 fail2ban.filter [100]: INFO [dovecot] Found 203.0.113.45 - 2026-12-09 10:20:00",
		"2026-12-09 10:25:00,100 fail2ban.filter [100]: INFO [dovecot] Found 203.0.113.45 - 2026-12-09 10:25:00",
		"2026-12-09 10:30:00,100 fail2ban.filter [100]: INFO [dovecot] Found 203.0.113.45 - 2026-12-09 10:30:00",
		"2026-12-09 10:40:00,100 fail2ban.filter [100]: INFO [dovecot] Found 203.0.113.45 - 2026-12-09 10:40:00",
		"2026-12-09 10:50:00,100 fail2ban.filter [100]: INFO [dovecot] Found 203.0.113.45 - 2026-12-09 10:50:00",
		"2026-12-09 09:00:00,100 fail2ban.filter [100]: INFO [postfix] Found 198.51.100.9 - 2026-12-09 09:00:00",
		"2026-12-09 09:05:00,100 fail2ban.actions [100]: NOTICE [postfix] Ban 198.51.100.9",
		"2026-12-09 09:15:00,100 fail2ban.actions [100]: NOTICE [postfix] Unban 198.51.100.9",
	}

	st := BuildStatus(true, jails, history, history, now)
	if st.TotalCurrentlyBanned != 1 {
		t.Fatalf("expected 1 banned, got %d", st.TotalCurrentlyBanned)
	}
	if len(st.UnbannedAttackers) != 1 {
		t.Fatalf("expected 1 unbanned attacker (203.0.113.45), got %+v", st.UnbannedAttackers)
	}
	a := st.UnbannedAttackers[0]
	if a.IP != "203.0.113.45" || a.Attempts != 5 || a.RecentHourAttempts != 5 || a.IPv4Slash24 != "203.0.113.0/24" || a.Severity != "critical" {
		t.Fatalf("unexpected attacker details: %+v", a)
	}
}

func TestValidateTargetAndJail(t *testing.T) {
	if err := ValidateTarget("198.51.100.12"); err != nil {
		t.Fatalf("valid ipv4 rejected: %v", err)
	}
	if err := ValidateTarget("198.51.100.0/24"); err != nil {
		t.Fatalf("valid cidr rejected: %v", err)
	}
	if err := ValidateTarget("1.2.3.4; rm -rf /"); err == nil {
		t.Fatalf("invalid target accepted")
	}
	if err := ValidateJail("postfix-sasl"); err != nil {
		t.Fatalf("valid jail rejected: %v", err)
	}
	if err := ValidateJail("../bad"); err == nil {
		t.Fatalf("invalid jail accepted")
	}
}

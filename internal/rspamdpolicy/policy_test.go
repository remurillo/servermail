package rspamdpolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servermail.es/servermail/internal/domain"
)

func TestWriteAllAndRender(t *testing.T) {
	dir := t.TempDir()
	paths := Paths{
		LocalDDir: filepath.Join(dir, "local.d"),
		MapsDir:   filepath.Join(dir, "maps"),
	}
	greyOff := false
	snap := PolicySnapshot{
		Global: domain.DefaultGlobalAntispamPolicy(),
		Domains: []DomainPolicyInput{
			{Domain: "ejemplo.com", GreylistingEnabled: false},
		},
		Mailboxes: []MailboxPolicyInput{
			{Email: "ana@ejemplo.com", Domain: "ejemplo.com", SpamPolicy: "strict", GreylistingOverride: &greyOff},
		},
		AccessLists: []domain.AccessListEntry{
			{Owner: "@global", ListType: "whitelist", Sender: "vip@socio.es"},
			{Owner: "@global", ListType: "blacklist", Sender: "@spammer.xyz"},
			{Owner: "@global", ListType: "blacklist", Sender: "198.51.100.22"},
			{Owner: "ana@ejemplo.com", ListType: "whitelist", Sender: "@cliente.com"},
		},
	}

	if err := WriteAll(paths, snap); err != nil {
		t.Fatalf("WriteAll failed: %v", err)
	}

	for _, f := range []string{"greylist.conf", "ratelimit.conf", "multimap.conf", "settings.conf"} {
		b, err := os.ReadFile(filepath.Join(paths.LocalDDir, f))
		if err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
		if len(b) == 0 {
			t.Fatalf("empty %s", f)
		}
	}

	settingsBytes, _ := os.ReadFile(filepath.Join(paths.LocalDDir, "settings.conf"))
	settings := string(settingsBytes)
	if !strings.Contains(settings, "skip_greylist") || !strings.Contains(settings, "ana@ejemplo.com") || !strings.Contains(settings, `cliente\.com`) {
		t.Fatalf("unexpected settings.conf:\n%s", settings)
	}

	blDom, _ := os.ReadFile(filepath.Join(paths.MapsDir, "blacklist_domain.map"))
	if !strings.Contains(string(blDom), "spammer.xyz") {
		t.Fatalf("expected spammer.xyz in blacklist_domain.map, got %q", string(blDom))
	}
}

func TestRenderVacationSieve(t *testing.T) {
	sieve := RenderVacationSieve(domain.VacationRule{
		Email:     "ana@ejemplo.com",
		Enabled:   true,
		Subject:   `Vacaciones "Agosto"`,
		Body:      "Volveré pronto.",
		StartDate: "2026-08-01",
		EndDate:   "2026-08-15",
	})
	if !strings.Contains(sieve, `require ["vacation", "date", "relational"];`) {
		t.Fatalf("missing date require: %s", sieve)
	}
	if !strings.Contains(sieve, `Vacaciones \"Agosto\"`) {
		t.Fatalf("subject not escaped: %s", sieve)
	}
	if !strings.Contains(sieve, `2026-08-01`) || !strings.Contains(sieve, `2026-08-15`) {
		t.Fatalf("missing dates: %s", sieve)
	}
}

func TestParseMailLogLines(t *testing.T) {
	lines := []string{
		`2026-12-09T10:00:01+0000 mail postfix/qmgr[123]: ABC12345: from=<ana@ejemplo.com>, size=4096, nrcpt=1 (queue active)`,
		`2026-12-09T10:00:02+0000 mail postfix/smtp[124]: ABC12345: to=<cliente@externo.org>, relay=mx.externo.org[1.2.3.4]:25, delay=0.9, status=sent (250 2.0.0 Ok)`,
		`2026-12-09T10:01:00+0000 mail postfix/qmgr[123]: DEF67890: from=<externo@remoto.net>, size=2048, nrcpt=1 (queue active)`,
		`2026-12-09T10:01:01+0000 mail postfix/lmtp[125]: DEF67890: to=<ana@ejemplo.com>, relay=dovecot, delay=0.1, status=sent (250 2.0.0 Saved)`,
	}
	logs := ParseMailLogLines(lines, map[string]bool{"ejemplo.com": true})
	if len(logs) != 2 {
		t.Fatalf("expected 2 logs, got %d", len(logs))
	}
	if logs[0].Direction != "outbound" || logs[0].Domain != "ejemplo.com" || logs[0].SizeBytes != 4096 {
		t.Fatalf("unexpected outbound log: %+v", logs[0])
	}
	if logs[1].Direction != "inbound" || logs[1].Domain != "ejemplo.com" || logs[1].Action != "delivered" {
		t.Fatalf("unexpected inbound log: %+v", logs[1])
	}
}

func TestBlockedExtensionsAndExpungeCron(t *testing.T) {
	exts := SanitizeBlockedExtensions([]string{".EXE", "bat, js", "../bad", "ps1", "exe"})
	if strings.Join(exts, ",") != "bat,exe,js,ps1" {
		t.Fatalf("unexpected sanitized exts: %v", exts)
	}
	mm := RenderMultimapConf("/var/lib/rspamd/servermail", true)
	if !strings.Contains(mm, "SERVERMAIL_BLOCKED_EXTENSIONS") || !strings.Contains(mm, "blocked_extensions.map") {
		t.Fatalf("expected SERVERMAIL_BLOCKED_EXTENSIONS in multimap:\n%s", mm)
	}
	if cron := RenderExpungeCron(0, 0); cron != "" {
		t.Fatalf("expected empty cron when retention disabled, got: %s", cron)
	}
	cron := RenderExpungeCron(30, 14)
	if !strings.Contains(cron, "mailbox Trash savedbefore 30d") || !strings.Contains(cron, "mailbox Junk savedbefore 14d") {
		t.Fatalf("unexpected expunge cron:\n%s", cron)
	}
}

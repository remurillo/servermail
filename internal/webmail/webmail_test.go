package webmail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveDomainEngineAndSnippets(t *testing.T) {
	srv := ServerConfig{
		DefaultEngine:     EngineRoundcube,
		RoundcubeEnabled:  true,
		SOGoEnabled:       true,
		SnappyMailEnabled: false,
		EnableFail2Ban:    true,
	}
	if err := ValidateServerConfig(&srv); err != nil {
		t.Fatalf("ValidateServerConfig: %v", err)
	}
	if got := ResolveDomainEngine(EngineInherit, srv); got != EngineRoundcube {
		t.Fatalf("expected inherit -> roundcube, got %s", got)
	}
	if got := ResolveDomainEngine(EngineSOGo, srv); got != EngineSOGo {
		t.Fatalf("expected sogo, got %s", got)
	}
	if got := ResolveDomainEngine(EngineSnappyMail, srv); got != EngineNone {
		t.Fatalf("expected disabled snappymail -> none, got %s", got)
	}
	if got := ResolveDomainEngine(EngineNone, srv); got != EngineNone {
		t.Fatalf("expected none, got %s", got)
	}

	dir := t.TempDir()
	p := Paths{
		SnippetsDir:      filepath.Join(dir, "snippets"),
		Fail2BanFilterD:  filepath.Join(dir, "f2b/filter.d"),
		Fail2BanJailD:    filepath.Join(dir, "f2b/jail.d"),
		RoundcubeRoot:    "/usr/share/roundcube",
		SOGoResourcesDir: "/usr/lib/GNUstep/SOGo/WebServerResources",
		SnappyMailRoot:   "/var/lib/snappymail",
	}
	if err := WriteAllNginxSnippets(p, "unix:/run/php/php8.4-fpm.sock", true, []string{"203.0.113.10", "10.8.0.0/24"}); err != nil {
		t.Fatalf("WriteAllNginxSnippets: %v", err)
	}
	for _, eng := range []string{EngineNone, EngineRoundcube, EngineSOGo, EngineSnappyMail} {
		b, err := os.ReadFile(filepath.Join(p.SnippetsDir, SnippetFilename(eng)))
		if err != nil || len(b) == 0 {
			t.Fatalf("missing snippet for %s: %v", eng, err)
		}
	}
	sogoNginx, _ := os.ReadFile(filepath.Join(p.SnippetsDir, SnippetFilename(EngineSOGo)))
	if !strings.Contains(string(sogoNginx), "127.0.0.1:20000") ||
		!strings.Contains(string(sogoNginx), "/Microsoft-Server-ActiveSync") ||
		!strings.Contains(string(sogoNginx), "location = /principals") ||
		!strings.Contains(string(sogoNginx), "proxy_read_timeout 3600;") ||
		!strings.Contains(string(sogoNginx), "allow 203.0.113.10;") ||
		!strings.Contains(string(sogoNginx), "deny all;") {
		t.Fatalf("unexpected sogo snippet:\n%s", string(sogoNginx))
	}
	sogoConf := RenderSOGoConfig("servermail", "secret123", "servermail")
	if !strings.Contains(sogoConf, "sogo_view") ||
		!strings.Contains(sogoConf, "ssha512") ||
		!strings.Contains(sogoConf, "OCSCacheFolderURL") ||
		!strings.Contains(sogoConf, "SOGoPasswordChangeEnabled = NO;") ||
		!strings.Contains(sogoConf, "SOGoMailAuxiliaryUserAccountsEnabled = YES;") ||
		!strings.Contains(sogoConf, `SOGoSMTPServer = "127.0.0.1";`) ||
		!strings.Contains(sogoConf, "SOGoIMAPAclStyle = rfc4314;") ||
		!strings.Contains(sogoConf, "SOGoIMAPAclConformsToIMAPExt = YES;") ||
		!strings.Contains(sogoConf, "WOWorkersCount = 15;") ||
		!strings.Contains(sogoConf, "SOGoMaximumPingInterval = 3540;") {
		t.Fatalf("unexpected sogo.conf:\n%s", sogoConf)
	}
	if env := RenderSOGoEnvFile(SOGoDefaultWorkers); !strings.Contains(env, "PREFORK=15") {
		t.Fatalf("unexpected sogo env:\n%s", env)
	}
	if cron := RenderSOGoCron(); !strings.Contains(cron, "expire-sessions") || !strings.Contains(cron, "sogo-ealarms-notify") {
		t.Fatalf("unexpected sogo cron:\n%s", cron)
	}
	if iso := RenderSOGoConfigWithOptions("servermail", "secret123", "servermail", true); !strings.Contains(iso, "isAddressBook = NO;") {
		t.Fatalf("expected isolated SOGo address book:\n%s", iso)
	}
	if err := WriteFail2BanConfigs(p, srv); err != nil {
		t.Fatalf("WriteFail2BanConfigs: %v", err)
	}
}

package syshealth

import "testing"

func TestParseMemInfoAndDFAndApt(t *testing.T) {
	memRaw := `MemTotal:        4000000 kB
MemFree:          500000 kB
MemAvailable:    2000000 kB
SwapTotal:       1024000 kB
SwapFree:         768000 kB
`
	var m SystemMetrics
	ParseMemInfo(memRaw, &m)
	if m.MemTotalMB != 3906 || m.MemUsedPercent < 49 || m.MemUsedPercent > 51 {
		t.Fatalf("unexpected mem parse: %+v", m)
	}
	if m.SwapTotalMB != 1000 || m.SwapUsedMB != 250 || m.SwapUsedPercent != 25.0 {
		t.Fatalf("unexpected swap parse: %+v", m)
	}

	dfRaw := `Filesystem     Size  Used Avail Capacity Mounted on
tmpfs          384M  1.2M  383M       1% /run
/dev/sda1       38G   11G   26G      29% /
/dev/sdb1      100G   42G   58G      42% /var/vmail
`
	disks := ParseDFOutput(dfRaw)
	if len(disks) != 2 || disks[0].MountPoint != "/" || disks[0].UsedPercent != 29 || disks[1].MountPoint != "/var/vmail" {
		t.Fatalf("unexpected disks: %+v", disks)
	}

	aptRaw := `Listing...
openssl/stable-security 3.0.15 amd64 [upgradable from: 3.0.14]
postfix/stable-updates 3.9.1 amd64 [upgradable from: 3.9.0]
`
	tot, sec, pkgs := ParseAptUpgradable(aptRaw)
	if tot != 2 || sec != 1 || len(pkgs) != 2 || pkgs[0] != "openssl" {
		t.Fatalf("unexpected apt parse: tot=%d sec=%d pkgs=%v", tot, sec, pkgs)
	}

	if got := FormatUptime(90061); got != "1d 1h 1m" {
		t.Fatalf("unexpected uptime: %s", got)
	}

	dnfRaw := `Last metadata expiration check: 0:12:00 ago.
openssl.x86_64                1:3.5.0-2.fc45            updates
postfix.x86_64                2:3.10.1-1.fc45           updates
`
	dtot, _, dpkgs := ParseDNFCheckUpdate(dnfRaw)
	if dtot != 2 || len(dpkgs) != 2 || dpkgs[0] != "openssl" || dpkgs[1] != "postfix" {
		t.Fatalf("unexpected dnf parse: tot=%d pkgs=%v", dtot, dpkgs)
	}
}

func TestStackVersionParsersAndCriticalPackages(t *testing.T) {
	if got := ParseDovecotVersion("2.4.1-4 (7d8c0e5759)\n"); got != "2.4.1-4" {
		t.Fatalf("ParseDovecotVersion: got %q", got)
	}
	if got := ParseRspamdVersion("Rspamd daemon version 3.11.1\n"); got != "3.11.1" {
		t.Fatalf("ParseRspamdVersion: got %q", got)
	}
	if got := ParseNginxVersion("nginx version: nginx/1.26.3\n"); got != "1.26.3" {
		t.Fatalf("ParseNginxVersion: got %q", got)
	}
	if got := ParseMariaDBVersion("mariadb from 11.8.2-MariaDB, client 15.2 for debian-linux-gnu"); got != "11.8.2" {
		t.Fatalf("ParseMariaDBVersion (mariadb): got %q", got)
	}
	if got := ParseMariaDBVersion("mysql  Ver 15.1 Distrib 10.11.11-MariaDB, for debian-linux-gnu"); got != "10.11.11" {
		t.Fatalf("ParseMariaDBVersion (mysql): got %q", got)
	}
	if got := ParseFail2BanVersion("Fail2Ban v1.1.0\n"); got != "1.1.0" {
		t.Fatalf("ParseFail2BanVersion: got %q", got)
	}

	if !IsMailStackPackage("dovecot-core") || !IsMailStackPackage("postfix") || !IsMailStackPackage("rspamd") || !IsMailStackPackage("python3-certbot-nginx") {
		t.Fatal("expected mail stack packages to be recognized as critical")
	}
	if IsMailStackPackage("curl") || IsMailStackPackage("vim") {
		t.Fatal("did not expect non-mail packages to be flagged as critical")
	}

	aptRaw := `Listing...
curl/stable 8.5.0 amd64 [upgradable from: 8.4.0]
dovecot-core/stable-security 1:2.4.1-4 amd64 [upgradable from: 1:2.4.1-3]
postfix/stable-updates 3.10.1 amd64 [upgradable from: 3.10.0]
`
	_, _, _, crit := parseAptUpgradableFull(aptRaw)
	if len(crit) != 2 || crit[0] != "dovecot-core" || crit[1] != "postfix" {
		t.Fatalf("unexpected critical apt updates: %v", crit)
	}
}

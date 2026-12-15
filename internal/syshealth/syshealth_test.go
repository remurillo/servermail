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

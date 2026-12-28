package distro

import "testing"

func TestParseOSRelease(t *testing.T) {
	fedora45 := `NAME="Fedora Linux"
VERSION="45 (Server Edition)"
ID=fedora
VERSION_ID=45
`
	f := ParseOSRelease(fedora45)
	if !f.IsRPM() || f.ID != "fedora" || f.VersionID != "45" {
		t.Fatalf("unexpected fedora parse: %+v", f)
	}
	if got := f.NetdataRPMRepoURL(); got != "https://repo.netdata.cloud/repos/stable/fedora/$releasever/$basearch/" {
		t.Fatalf("unexpected fedora netdata repo URL: %s", got)
	}

	rocky := `NAME="Rocky Linux"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.5"
`
	r := ParseOSRelease(rocky)
	if !r.IsRPM() || r.ID != "rocky" {
		t.Fatalf("unexpected rocky parse: %+v", r)
	}
	if got := r.NetdataRPMRepoURL(); got != "https://repo.netdata.cloud/repos/stable/el/$releasever/$basearch/" {
		t.Fatalf("unexpected rocky netdata repo URL: %s", got)
	}

	deb13 := `PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
ID=debian
VERSION_ID="13"
VERSION_CODENAME=trixie
`
	d := ParseOSRelease(deb13)
	if d.IsRPM() || d.ID != "debian" || d.Codename != "trixie" {
		t.Fatalf("unexpected debian parse: %+v", d)
	}

	alma9 := `NAME="AlmaLinux"
ID="almalinux"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.9"
`
	a := ParseOSRelease(alma9)
	if !a.IsRPM() || a.ID != "almalinux" || a.VersionID != "9.9" {
		t.Fatalf("unexpected almalinux parse: %+v", a)
	}
	if got := a.NetdataRPMRepoURL(); got != "https://repo.netdata.cloud/repos/stable/el/$releasever/$basearch/" {
		t.Fatalf("unexpected almalinux netdata repo URL: %s", got)
	}
}

func TestParsePHPFPMUser(t *testing.T) {
	conf := `; Start a new pool named 'www'.
[www]
; user = nobody
user = apache
group = apache
listen = /run/php-fpm/www.sock
`
	if got := ParsePHPFPMUser(conf); got != "apache" {
		t.Fatalf("expected apache, got %q", got)
	}
	if got := ParsePHPFPMUser("; only comments\n"); got != "" {
		t.Fatalf("expected empty user, got %q", got)
	}
}

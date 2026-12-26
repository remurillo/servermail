package sysconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestModularSNIAndNginxGeneration(t *testing.T) {
	tmp := t.TempDir()
	paths := Paths{
		PostfixSNIMap:   filepath.Join(tmp, "postfix", "vmail_ssl.map"),
		DovecotSNIDir:   filepath.Join(tmp, "dovecot", "servermail.d"),
		NginxAvailDir:   filepath.Join(tmp, "nginx", "sites-available"),
		NginxEnabledDir: filepath.Join(tmp, "nginx", "sites-enabled"),
		RspamdDKIMDir:   filepath.Join(tmp, "rspamd", "dkim"),
		LetsEncryptLive: "/etc/letsencrypt/live",
	}

	if err := ValidateHostname("mail.example.com"); err != nil {
		t.Fatalf("expected valid hostname: %v", err)
	}
	if err := ValidateHostname("bad;rm -rf /"); err == nil {
		t.Fatalf("expected invalid hostname to be rejected")
	}

	if _, err := WriteDovecotSNI(paths, "mail.example.com"); err != nil {
		t.Fatalf("WriteDovecotSNI: %v", err)
	}
	if _, err := WriteDovecotSNI(paths, "mail.example.net"); err != nil {
		t.Fatalf("WriteDovecotSNI 2: %v", err)
	}

	hosts, err := ListConfiguredSNIHostnames(paths)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("expected 2 SNI hostnames, got %v (err=%v)", hosts, err)
	}

	if err := RebuildPostfixSNIMap(paths, hosts); err != nil {
		t.Fatalf("RebuildPostfixSNIMap: %v", err)
	}
	mapBytes, err := os.ReadFile(paths.PostfixSNIMap)
	if err != nil {
		t.Fatalf("read vmail_ssl.map: %v", err)
	}
	if !strings.Contains(string(mapBytes), "mail.example.com /etc/letsencrypt/live/mail.example.com/privkey.pem") {
		t.Fatalf("unexpected vmail_ssl.map content:\n%s", string(mapBytes))
	}

	vhostPath, err := WriteNginxDomainVhost(paths, "example.com", "mail.example.com", true)
	if err != nil {
		t.Fatalf("WriteNginxDomainVhost: %v", err)
	}
	vhostBytes, _ := os.ReadFile(vhostPath)
	if !strings.Contains(string(vhostBytes), "location = /mail/config-v1.1.xml") ||
		!strings.Contains(string(vhostBytes), "autoconfig.example.com autodiscover.example.com") {
		t.Fatalf("expected autoconfig/autodiscover routes in nginx vhost:\n%s", string(vhostBytes))
	}
	if _, err := os.Lstat(filepath.Join(paths.NginxEnabledDir, "servermail-mail.example.com.conf")); err != nil {
		t.Fatalf("expected nginx enabled symlink: %v", err)
	}

	if err := RemoveDovecotSNI(paths, "mail.example.net"); err != nil {
		t.Fatalf("RemoveDovecotSNI: %v", err)
	}
	if err := RemoveNginxDomainVhost(paths, "mail.example.com"); err != nil {
		t.Fatalf("RemoveNginxDomainVhost: %v", err)
	}
}

func makeSelfSignedPEM(t *testing.T, dnsNames []string, issuerCN string, notAfter time.Time) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		Issuer:       pkix.Name{CommonName: issuerCN},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     dnsNames,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func TestCustomCertValidationAndResolution(t *testing.T) {
	tmp := t.TempDir()
	paths := Paths{
		PostfixSNIMap:   filepath.Join(tmp, "postfix", "vmail_ssl.map"),
		DovecotSNIDir:   filepath.Join(tmp, "dovecot", "servermail.d"),
		NginxAvailDir:   filepath.Join(tmp, "nginx", "sites-available"),
		NginxEnabledDir: filepath.Join(tmp, "nginx", "sites-enabled"),
		LetsEncryptLive: filepath.Join(tmp, "le", "live"),
		CustomCertsDir:  filepath.Join(tmp, "custom-certs"),
	}

	// Wildcard válido para mail.empresa.es
	certPEM, keyPEM := makeSelfSignedPEM(t, []string{"*.empresa.es", "empresa.es"}, "Sectigo Test CA", time.Now().Add(180*24*time.Hour))
	full, key, meta, err := ValidateAndAssembleCustomCert("mail.empresa.es", certPEM, "", keyPEM)
	if err != nil {
		t.Fatalf("expected valid wildcard cert: %v", err)
	}
	if meta.Issuer == "" || meta.ExpiresAt.Before(time.Now()) {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	// Hostname distinto debe fallar
	if _, _, _, err := ValidateAndAssembleCustomCert("mail.otro.es", certPEM, "", keyPEM); err == nil {
		t.Fatal("expected hostname mismatch error")
	}

	// Certificado caducado debe fallar
	expCert, expKey := makeSelfSignedPEM(t, []string{"mail.empresa.es"}, "Expired CA", time.Now().Add(-24*time.Hour))
	if _, _, _, err := ValidateAndAssembleCustomCert("mail.empresa.es", expCert, "", expKey); err == nil {
		t.Fatal("expected expired cert error")
	}

	// Guardar custom cert y verificar que ResolveCertFiles y Postfix/Dovecot/Nginx lo priorizan
	if err := WriteCustomCert(paths, "mail.empresa.es", full, key); err != nil {
		t.Fatalf("WriteCustomCert: %v", err)
	}
	cFull, cKey, prov := ResolveCertFiles(paths, "mail.empresa.es")
	if prov != "custom" || !strings.Contains(cFull, "custom-certs") || !strings.Contains(cKey, "custom-certs") {
		t.Fatalf("expected custom cert resolution, got prov=%s full=%s key=%s", prov, cFull, cKey)
	}
	if err := RebuildPostfixSNIMap(paths, []string{"mail.empresa.es"}); err != nil {
		t.Fatalf("RebuildPostfixSNIMap: %v", err)
	}
	b, _ := os.ReadFile(paths.PostfixSNIMap)
	if !strings.Contains(string(b), "custom-certs/mail.empresa.es/privkey.pem") {
		t.Fatalf("expected custom cert in Postfix SNI map:\n%s", string(b))
	}
}

func TestUpdateDovecotDefaultCert(t *testing.T) {
	tmp := t.TempDir()
	conf24 := filepath.Join(tmp, "99-servermail-24.conf")
	orig24 := "ssl = required\nssl_server_cert_file = /etc/ssl/certs/ssl-cert-snakeoil.pem\nssl_server_key_file = /etc/ssl/private/ssl-cert-snakeoil.key\n"
	if err := os.WriteFile(conf24, []byte(orig24), 0o640); err != nil {
		t.Fatalf("write conf24: %v", err)
	}
	p24 := Paths{DovecotMainConf: conf24}

	changed, err := UpdateDovecotDefaultCert(p24, "/etc/letsencrypt/live/mail.njal.es/fullchain.pem", "/etc/letsencrypt/live/mail.njal.es/privkey.pem", true)
	if err != nil || !changed {
		t.Fatalf("expected snakeoil to be promoted, changed=%v err=%v", changed, err)
	}
	if !DovecotDefaultCertPointsTo(p24, "mail.njal.es") {
		t.Fatalf("expected DovecotDefaultCertPointsTo(mail.njal.es) == true")
	}

	// Second call with onlyIfSnakeoil=true must NOT overwrite an already-promoted real cert
	changed2, err := UpdateDovecotDefaultCert(p24, "/etc/letsencrypt/live/mail.other.es/fullchain.pem", "/etc/letsencrypt/live/mail.other.es/privkey.pem", true)
	if err != nil || changed2 {
		t.Fatalf("expected no overwrite when onlyIfSnakeoil=true, changed=%v err=%v", changed2, err)
	}
	if !DovecotDefaultCertPointsTo(p24, "mail.njal.es") {
		t.Fatalf("expected cert to still point to mail.njal.es")
	}

	// Forced reassignment (e.g. after deleting mail.njal.es SSL)
	changed3, err := UpdateDovecotDefaultCert(p24, "/etc/letsencrypt/live/mail.other.es/fullchain.pem", "/etc/letsencrypt/live/mail.other.es/privkey.pem", false)
	if err != nil || !changed3 || !DovecotDefaultCertPointsTo(p24, "mail.other.es") {
		t.Fatalf("expected forced reassignment to mail.other.es, changed=%v err=%v", changed3, err)
	}

	// Also verify Dovecot 2.3 syntax (ssl_cert = <...)
	conf23 := filepath.Join(tmp, "99-servermail-23.conf")
	orig23 := "ssl = required\nssl_cert = </etc/ssl/certs/ssl-cert-snakeoil.pem\nssl_key = </etc/ssl/private/ssl-cert-snakeoil.key\n"
	if err := os.WriteFile(conf23, []byte(orig23), 0o640); err != nil {
		t.Fatalf("write conf23: %v", err)
	}
	p23 := Paths{DovecotMainConf: conf23}
	changed23, err := UpdateDovecotDefaultCert(p23, "/etc/letsencrypt/live/mail.njal.es/fullchain.pem", "/etc/letsencrypt/live/mail.njal.es/privkey.pem", true)
	if err != nil || !changed23 {
		t.Fatalf("expected dovecot 2.3 update, changed=%v err=%v", changed23, err)
	}
	out23, _ := os.ReadFile(conf23)
	if !strings.Contains(string(out23), "ssl_cert = </etc/letsencrypt/live/mail.njal.es/fullchain.pem") {
		t.Fatalf("unexpected dovecot 2.3 output:\n%s", string(out23))
	}
}

func TestNginxHTTP2DetectionAndRender(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"nginx version: nginx/1.22.1", false},              // Debian 12 Bookworm
		{"nginx version: nginx/1.24.0 (Ubuntu)", false},     // Ubuntu 24.04 Noble
		{"nginx version: nginx/1.25.0", false},              // Pre-directive
		{"nginx version: nginx/1.25.1", true},               // First release with http2 on;
		{"nginx version: nginx/1.26.3", true},               // Debian 13 Trixie
		{"nginx version: nginx/1.28.0", true},               // Fedora / future
		{"nginx version: nginx/2.0.0", true},                // Future major
		{"", false},                                         // Unknown fallback
	}
	for _, tc := range cases {
		if got := ParseNginxSupportsHTTP2Directive(tc.out); got != tc.want {
			t.Fatalf("ParseNginxSupportsHTTP2Directive(%q) = %v, want %v", tc.out, got, tc.want)
		}
	}
	if !strings.Contains(RenderNginxSSLListen(true), "http2 on;") {
		t.Fatalf("expected modern http2 directive, got %q", RenderNginxSSLListen(true))
	}
	if !strings.Contains(RenderNginxSSLListen(false), "listen 443 ssl http2;") {
		t.Fatalf("expected legacy http2 directive, got %q", RenderNginxSSLListen(false))
	}
}

func TestSelectPostfixMapType(t *testing.T) {
	// Debian 12/13 sin postfix-lmdb -> hash
	if got := SelectPostfixMapType("btree\nhash\nmysql\nproxy\nregexp\n", "hash", ""); got != "hash" {
		t.Fatalf("expected hash on debian without lmdb, got %s", got)
	}
	// Fedora/RHEL sin Berkeley DB (solo lmdb) -> migra incluso si antes ponía hash:
	if got := SelectPostfixMapType("cidr\nlmdb\nmysql\nproxy\nregexp\n", "lmdb", "hash:/etc/postfix/vmail_ssl.map"); got != "lmdb" {
		t.Fatalf("expected lmdb when hash unsupported, got %s", got)
	}
	// Sistema con ambos soportados respeta configuración existente hash:
	if got := SelectPostfixMapType("hash\nlmdb\nmysql\n", "lmdb", "hash:/etc/postfix/vmail_ssl.map"); got != "hash" {
		t.Fatalf("expected existing hash to be preserved when supported, got %s", got)
	}
	// Instalación nueva en sistema con default_database_type=lmdb -> lmdb
	if got := SelectPostfixMapType("hash\nlmdb\nmysql\n", "lmdb", ""); got != "lmdb" {
		t.Fatalf("expected lmdb when default_database_type=lmdb, got %s", got)
	}
	if got := PostfixMapSpec("lmdb", "/etc/postfix/vmail_ssl.map"); got != "lmdb:/etc/postfix/vmail_ssl.map" {
		t.Fatalf("unexpected PostfixMapSpec: %s", got)
	}
	if got := PostfixMapArtifactPath("lmdb", "/etc/postfix/sasl_passwd"); got != "/etc/postfix/sasl_passwd.lmdb" {
		t.Fatalf("unexpected PostfixMapArtifactPath lmdb: %s", got)
	}
	if got := PostfixMapArtifactPath("hash", "/etc/postfix/sasl_passwd"); got != "/etc/postfix/sasl_passwd.db" {
		t.Fatalf("unexpected PostfixMapArtifactPath hash: %s", got)
	}
}

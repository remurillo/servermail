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

	if _, err := WriteNginxDomainVhost(paths, "example.com", "mail.example.com", true); err != nil {
		t.Fatalf("WriteNginxDomainVhost: %v", err)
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

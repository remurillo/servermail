package sysconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/distro"
)

var (
	domainRe       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	nginxVersionRe = regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`)
)

// ValidateHostname valida estrictamente un nombre de dominio/hostname para evitar inyecciones en rutas o ficheros.
func ValidateHostname(h string) error {
	h = strings.ToLower(strings.TrimSpace(h))
	if len(h) == 0 || len(h) > 253 || !domainRe.MatchString(h) {
		return fmt.Errorf("invalid domain/hostname: %q", h)
	}
	return nil
}

// Paths permite parametrizar las rutas del sistema (útil para tests unitarios sin tocar /etc).
type Paths struct {
	PostfixSNIMap   string
	DovecotSNIDir   string
	DovecotMainConf string
	NginxAvailDir   string
	NginxEnabledDir string
	RspamdDKIMDir   string
	LetsEncryptLive string
	CustomCertsDir  string
}

// DefaultPaths devuelve las rutas estándar adaptadas a Debian/Ubuntu o Fedora/RHEL.
func DefaultPaths() Paths {
	nginxAvail, nginxEnabled := distro.NginxDirs()
	return Paths{
		PostfixSNIMap:   "/etc/postfix/vmail_ssl.map",
		DovecotSNIDir:   "/etc/dovecot/servermail.d",
		DovecotMainConf: "/etc/dovecot/conf.d/99-servermail.conf",
		NginxAvailDir:   nginxAvail,
		NginxEnabledDir: nginxEnabled,
		RspamdDKIMDir:   "/var/lib/rspamd/dkim",
		LetsEncryptLive: "/etc/letsencrypt/live",
		CustomCertsDir:  "/etc/servermail/certs",
	}
}

// CertMetadata contiene los datos extraídos de un certificado X.509 validado.
type CertMetadata struct {
	Issuer    string
	ExpiresAt time.Time
	DNSNames  []string
}

// ResolveCertFiles devuelve las rutas (fullchain, privkey, provider) activas para mailHostname.
// Prioriza certificados personalizados (/etc/servermail/certs/<host>/) sobre Let's Encrypt.
func ResolveCertFiles(p Paths, mailHostname string) (fullchain, privkey, provider string) {
	if p.CustomCertsDir != "" {
		cFull := filepath.Join(p.CustomCertsDir, mailHostname, "fullchain.pem")
		cKey := filepath.Join(p.CustomCertsDir, mailHostname, "privkey.pem")
		if _, err1 := os.Stat(cFull); err1 == nil {
			if _, err2 := os.Stat(cKey); err2 == nil {
				return cFull, cKey, "custom"
			}
		}
	}
	return filepath.Join(p.LetsEncryptLive, mailHostname, "fullchain.pem"),
		filepath.Join(p.LetsEncryptLive, mailHostname, "privkey.pem"),
		"letsencrypt"
}

// ValidateAndAssembleCustomCert valida criptográficamente un certificado PEM (+ cadena CA opcional)
// y su clave privada, verifica que cubre mailHostname y que no está caducado.
func ValidateAndAssembleCustomCert(mailHostname, certPEM, chainPEM, keyPEM string) (string, string, CertMetadata, error) {
	if err := ValidateHostname(mailHostname); err != nil {
		return "", "", CertMetadata{}, err
	}
	certClean := strings.TrimSpace(certPEM)
	chainClean := strings.TrimSpace(chainPEM)
	keyClean := strings.TrimSpace(keyPEM)
	if certClean == "" {
		return "", "", CertMetadata{}, fmt.Errorf("el certificado (PEM/CRT) es obligatorio")
	}
	if keyClean == "" {
		return "", "", CertMetadata{}, fmt.Errorf("la clave privada (KEY) es obligatoria")
	}

	fullchain := certClean + "\n"
	if chainClean != "" {
		fullchain += chainClean + "\n"
	}
	privkey := keyClean + "\n"

	pair, err := tls.X509KeyPair([]byte(fullchain), []byte(privkey))
	if err != nil {
		return "", "", CertMetadata{}, fmt.Errorf("el certificado y la clave privada no son válidos o no coinciden: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return "", "", CertMetadata{}, fmt.Errorf("el fichero PEM no contiene ningún certificado")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", "", CertMetadata{}, fmt.Errorf("certificado X.509 inválido: %w", err)
	}
	now := time.Now().UTC()
	if now.After(leaf.NotAfter) {
		return "", "", CertMetadata{}, fmt.Errorf("el certificado ya está caducado (expiró el %s)", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	if err := leaf.VerifyHostname(mailHostname); err != nil {
		return "", "", CertMetadata{}, fmt.Errorf("el certificado no cubre el hostname %q (SANs: %s): %w", mailHostname, strings.Join(leaf.DNSNames, ", "), err)
	}
	issuer := strings.TrimSpace(leaf.Issuer.CommonName)
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = strings.TrimSpace(leaf.Issuer.Organization[0])
	}
	if issuer == "" {
		issuer = "CA externa"
	}
	meta := CertMetadata{
		Issuer:    issuer,
		ExpiresAt: leaf.NotAfter.UTC(),
		DNSNames:  leaf.DNSNames,
	}
	return fullchain, privkey, meta, nil
}

// WriteCustomCert guarda un certificado personalizado en CustomCertsDir/<mailHostname>/ con permisos seguros.
func WriteCustomCert(p Paths, mailHostname, fullchainPEM, privkeyPEM string) error {
	if err := ValidateHostname(mailHostname); err != nil {
		return err
	}
	dir := filepath.Join(p.CustomCertsDir, mailHostname)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), []byte(fullchainPEM), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), []byte(privkeyPEM), 0o600); err != nil {
		return err
	}
	return nil
}

// RemoveCustomCert elimina el directorio de certificado personalizado de mailHostname si existe.
func RemoveCustomCert(p Paths, mailHostname string) error {
	if err := ValidateHostname(mailHostname); err != nil {
		return err
	}
	if p.CustomCertsDir == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(p.CustomCertsDir, mailHostname))
}

// SNIEntry representa una entrada SNI con certificados Let's Encrypt para un mail_hostname.
type SNIEntry struct {
	MailHostname string
	Domain       string
}

// WriteDovecotSNI crea el fichero modular /etc/dovecot/servermail.d/<mailHostname>.conf.
// Soporta automáticamente sintaxis Dovecot 2.3 (ssl_cert = <...) y Dovecot 2.4+ (ssl_server_cert_file = ...).
func WriteDovecotSNI(p Paths, mailHostname string) (string, error) {
	if err := ValidateHostname(mailHostname); err != nil {
		return "", err
	}
	if err := os.MkdirAll(p.DovecotSNIDir, 0o755); err != nil {
		return "", err
	}
	fullchain, privkey, _ := ResolveCertFiles(p, mailHostname)
	var content string
	if isDovecot24OrNewer() {
		content = fmt.Sprintf(`# Gestionado automáticamente por ServerMail (Dovecot 2.4+)
local_name %s {
  ssl_server_cert_file = %s
  ssl_server_key_file = %s
}
`, mailHostname, fullchain, privkey)
	} else {
		content = fmt.Sprintf(`# Gestionado automáticamente por ServerMail (Dovecot 2.3)
local_name %s {
  ssl_cert = <%s
  ssl_key = <%s
}
`, mailHostname, fullchain, privkey)
	}

	dst := filepath.Join(p.DovecotSNIDir, mailHostname+".conf")
	return dst, os.WriteFile(dst, []byte(content), 0o644)
}

func isDovecot24OrNewer() bool {
	out, err := exec.Command("dovecot", "--version").Output()
	if err != nil {
		return false
	}
	ver := strings.TrimSpace(string(out))
	return strings.HasPrefix(ver, "2.4") || strings.HasPrefix(ver, "2.5") || strings.HasPrefix(ver, "3.")
}

// RemoveDovecotSNI elimina el fichero modular SNI de Dovecot para un dominio.
func RemoveDovecotSNI(p Paths, mailHostname string) error {
	if err := ValidateHostname(mailHostname); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(p.DovecotSNIDir, mailHostname+".conf"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// UpdateDovecotDefaultCert actualiza el certificado TLS global por defecto en 99-servermail.conf
// (compatible con Dovecot 2.3 y 2.4+). Si onlyIfSnakeoil es true, solo sustituye cuando todavía
// apunta al certificado autofirmado ssl-cert-snakeoil.pem.
func UpdateDovecotDefaultCert(p Paths, fullchain, privkey string, onlyIfSnakeoil bool) (bool, error) {
	confPath := p.DovecotMainConf
	if confPath == "" {
		confPath = "/etc/dovecot/conf.d/99-servermail.conf"
	}
	info, err := os.Stat(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	raw, err := os.ReadFile(confPath)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(raw), "\n")
	if onlyIfSnakeoil {
		hasSnakeoil := false
		for _, ln := range lines {
			t := strings.TrimSpace(ln)
			if (strings.HasPrefix(t, "ssl_server_cert_file") || strings.HasPrefix(t, "ssl_cert")) && strings.Contains(t, "ssl-cert-snakeoil") {
				hasSnakeoil = true
				break
			}
		}
		if !hasSnakeoil {
			return false, nil
		}
	}

	changed := false
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(t, "ssl_server_cert_file ") || strings.HasPrefix(t, "ssl_server_cert_file="):
			nl := "ssl_server_cert_file = " + fullchain
			if ln != nl {
				lines[i] = nl
				changed = true
			}
		case strings.HasPrefix(t, "ssl_server_key_file ") || strings.HasPrefix(t, "ssl_server_key_file="):
			nl := "ssl_server_key_file = " + privkey
			if ln != nl {
				lines[i] = nl
				changed = true
			}
		case strings.HasPrefix(t, "ssl_cert ") || strings.HasPrefix(t, "ssl_cert="):
			nl := "ssl_cert = <" + fullchain
			if ln != nl {
				lines[i] = nl
				changed = true
			}
		case strings.HasPrefix(t, "ssl_key ") || strings.HasPrefix(t, "ssl_key="):
			nl := "ssl_key = <" + privkey
			if ln != nl {
				lines[i] = nl
				changed = true
			}
		}
	}
	if !changed {
		return false, nil
	}
	return true, os.WriteFile(confPath, []byte(strings.Join(lines, "\n")), info.Mode().Perm())
}

// DovecotDefaultCertPointsTo indica si el certificado global por defecto de Dovecot apunta a mailHostname.
func DovecotDefaultCertPointsTo(p Paths, mailHostname string) bool {
	confPath := p.DovecotMainConf
	if confPath == "" {
		confPath = "/etc/dovecot/conf.d/99-servermail.conf"
	}
	raw, err := os.ReadFile(confPath)
	if err != nil {
		return false
	}
	needle := "/" + mailHostname + "/"
	for _, ln := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(ln)
		if (strings.HasPrefix(t, "ssl_server_cert_file") || strings.HasPrefix(t, "ssl_cert")) && strings.Contains(t, needle) {
			return true
		}
	}
	return false
}

// SelectPostfixMapType elige el tipo de mapa local de Postfix ("hash" o "lmdb")
// respetando la configuración actual si sigue soportada y evitando fallos en distros
// que retiran Berkeley DB (hash) en favor de LMDB (Fedora/RHEL y futuras Debian/Ubuntu).
func SelectPostfixMapType(supportedTypesOutput, defaultDBType, currentParamValue string) string {
	supported := make(map[string]bool)
	for _, line := range strings.Split(supportedTypesOutput, "\n") {
		if t := strings.ToLower(strings.TrimSpace(line)); t != "" {
			supported[t] = true
		}
	}
	cur := strings.ToLower(strings.TrimSpace(currentParamValue))
	if strings.HasPrefix(cur, "lmdb:") && (len(supported) == 0 || supported["lmdb"]) {
		return "lmdb"
	}
	if strings.HasPrefix(cur, "hash:") && (len(supported) == 0 || supported["hash"]) {
		return "hash"
	}
	def := strings.ToLower(strings.TrimSpace(defaultDBType))
	if (def == "lmdb" || def == "hash") && (len(supported) == 0 || supported[def]) {
		return def
	}
	if supported["lmdb"] && !supported["hash"] {
		return "lmdb"
	}
	if supported["hash"] {
		return "hash"
	}
	if supported["lmdb"] {
		return "lmdb"
	}
	return "hash"
}

// DetectPostfixMapType consulta postconf en el host actual para elegir "hash" o "lmdb".
func DetectPostfixMapType(paramName string) string {
	supportedOut, _ := exec.Command("postconf", "-m").Output()
	defOut, _ := exec.Command("postconf", "-h", "default_database_type").Output()
	var curOut []byte
	if strings.TrimSpace(paramName) != "" {
		curOut, _ = exec.Command("postconf", "-h", paramName).Output()
	}
	return SelectPostfixMapType(string(supportedOut), string(defOut), string(curOut))
}

// PostfixMapSpec devuelve la especificación "<tipo>:<ruta>" para postmap y postconf.
func PostfixMapSpec(mapType, path string) string {
	t := strings.ToLower(strings.TrimSpace(mapType))
	if t != "lmdb" && t != "hash" {
		t = "hash"
	}
	return t + ":" + path
}

// PostfixMapArtifactPath devuelve la ruta del fichero compilado generado por postmap (.db o .lmdb).
func PostfixMapArtifactPath(mapType, path string) string {
	if strings.ToLower(strings.TrimSpace(mapType)) == "lmdb" {
		return path + ".lmdb"
	}
	return path + ".db"
}

// ParseNginxSupportsHTTP2Directive devuelve true si la versión de Nginx es >= 1.25.1,
// donde "listen 443 ssl http2;" está deprecado en favor de "listen 443 ssl; http2 on;".
func ParseNginxSupportsHTTP2Directive(versionOutput string) bool {
	m := nginxVersionRe.FindStringSubmatch(versionOutput)
	if len(m) != 4 {
		return false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if maj != 1 {
		return maj > 1
	}
	if min != 25 {
		return min > 25
	}
	return pat >= 1
}

func nginxSupportsHTTP2Directive() bool {
	out, err := exec.Command("nginx", "-v").CombinedOutput()
	if err != nil && len(out) == 0 {
		return false
	}
	return ParseNginxSupportsHTTP2Directive(string(out))
}

// RenderNginxSSLListen devuelve el bloque listen 443 adaptado a Nginx < 1.25.1 o >= 1.25.1.
func RenderNginxSSLListen(modernHTTP2 bool) string {
	if modernHTTP2 {
		return "    listen 443 ssl;\n    http2 on;"
	}
	return "    listen 443 ssl http2;"
}

// RebuildPostfixSNIMap regenera /etc/postfix/vmail_ssl.map de forma idempotente
// leyendo todos los ficheros presentes en DovecotSNIDir (o las entradas dadas).
func RebuildPostfixSNIMap(p Paths, mailHostnames []string) error {
	seen := make(map[string]struct{}, len(mailHostnames))
	sorted := make([]string, 0, len(mailHostnames))
	for _, h := range mailHostnames {
		h = strings.ToLower(strings.TrimSpace(h))
		if err := ValidateHostname(h); err != nil {
			return err
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			sorted = append(sorted, h)
		}
	}
	sort.Strings(sorted)

	var sb strings.Builder
	sb.WriteString("# Gestionado automáticamente por ServerMail (ejecutar postmap -F tras cambios)\n")
	for _, h := range sorted {
		fullchain, privkey, _ := ResolveCertFiles(p, h)
		sb.WriteString(fmt.Sprintf("%s %s %s\n", h, privkey, fullchain))
	}
	if err := os.MkdirAll(filepath.Dir(p.PostfixSNIMap), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p.PostfixSNIMap, []byte(sb.String()), 0o644)
}

// ListConfiguredSNIHostnames obtiene los mail_hostnames actualmente activos en DovecotSNIDir.
func ListConfiguredSNIHostnames(p Paths) ([]string, error) {
	entries, err := os.ReadDir(p.DovecotSNIDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		h := strings.TrimSuffix(e.Name(), ".conf")
		if ValidateHostname(h) == nil {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out, nil
}

// WriteNginxDomainVhost genera el vhost Nginx para mail.<dominio> (sin webmail).
func WriteNginxDomainVhost(p Paths, domainName, mailHostname string, hasSSL bool) (string, error) {
	return WriteNginxDomainVhostWithWebmail(p, domainName, mailHostname, hasSSL, "none")
}

// WriteNginxDomainVhostWithWebmail genera el vhost Nginx para mail.<dominio> con el motor webmail elegido
// ("none", "roundcube", "sogo" o "snappymail").
func WriteNginxDomainVhostWithWebmail(p Paths, domainName, mailHostname string, hasSSL bool, webmailEngine string) (string, error) {
	if err := ValidateHostname(domainName); err != nil {
		return "", err
	}
	if err := ValidateHostname(mailHostname); err != nil {
		return "", err
	}
	if err := os.MkdirAll(p.NginxAvailDir, 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(p.NginxEnabledDir, 0o755); err != nil {
		return "", err
	}

	fullchain, privkey, _ := ResolveCertFiles(p, mailHostname)

	webmailInclude := ""
	switch strings.ToLower(strings.TrimSpace(webmailEngine)) {
	case "roundcube":
		webmailInclude = "\n    include /etc/nginx/snippets/servermail-webmail-roundcube.conf;\n"
	case "sogo":
		webmailInclude = "\n    include /etc/nginx/snippets/servermail-webmail-sogo.conf;\n"
	case "snappymail":
		webmailInclude = "\n    include /etc/nginx/snippets/servermail-webmail-snappymail.conf;\n"
	}

	var content string
	if hasSSL {
		sslListen := RenderNginxSSLListen(nginxSupportsHTTP2Directive())
		content = fmt.Sprintf(`# Gestionado automáticamente por ServerMail (%s)
server {
%s
    server_name %s autoconfig.%s autodiscover.%s;

    ssl_certificate %s;
    ssl_certificate_key %s;

    location /servermail {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location /api/v1/ {
        proxy_pass http://127.0.0.1:8440;
        proxy_read_timeout 480s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }

    location /.well-known/autoconfig/mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }

    location ~* ^/autodiscover/autodiscover\.xml$ {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }%s}

server {
    listen 80;
    server_name %s autoconfig.%s autodiscover.%s;

    location /.well-known/acme-challenge/ {
        root /var/www/html;
    }

    location = /mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }

    location /.well-known/autoconfig/mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}
`, domainName, sslListen, mailHostname, domainName, domainName, fullchain, privkey, webmailInclude, mailHostname, domainName, domainName)
	} else {
		content = fmt.Sprintf(`# Gestionado automáticamente por ServerMail (%s - pendiente SSL)
server {
    listen 80;
    server_name %s autoconfig.%s autodiscover.%s;

    location /.well-known/acme-challenge/ {
        root /var/www/html;
    }

    location = /mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }

    location /.well-known/autoconfig/mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }

    location ~* ^/autodiscover/autodiscover\.xml$ {
        proxy_pass http://127.0.0.1:8440;
        proxy_set_header Host $host;
    }%s}
`, domainName, mailHostname, domainName, domainName, webmailInclude)
	}

	fname := fmt.Sprintf("servermail-%s.conf", mailHostname)
	availPath := filepath.Join(p.NginxAvailDir, fname)
	enabledPath := filepath.Join(p.NginxEnabledDir, fname)

	if err := os.WriteFile(availPath, []byte(content), 0o644); err != nil {
		return "", err
	}
	if filepath.Clean(availPath) != filepath.Clean(enabledPath) {
		_ = os.Remove(enabledPath)
		if err := os.Symlink(availPath, enabledPath); err != nil {
			return "", err
		}
	}
	return availPath, nil
}

// RemoveNginxDomainVhost elimina el vhost Nginx y su symlink.
func RemoveNginxDomainVhost(p Paths, mailHostname string) error {
	if err := ValidateHostname(mailHostname); err != nil {
		return err
	}
	fname := fmt.Sprintf("servermail-%s.conf", mailHostname)
	enabledPath := filepath.Join(p.NginxEnabledDir, fname)
	availPath := filepath.Join(p.NginxAvailDir, fname)
	if filepath.Clean(enabledPath) != filepath.Clean(availPath) {
		_ = os.Remove(enabledPath)
	}
	err := os.Remove(availPath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// ReadCertExpiry lee la fecha NotAfter de un certificado fullchain.pem.
func ReadCertExpiry(fullchainPath string) (time.Time, error) {
	meta, err := ReadCertMetadata(fullchainPath)
	if err != nil {
		return time.Time{}, err
	}
	return meta.ExpiresAt, nil
}

// ReadCertMetadata lee emisor y expiración del primer certificado de un fullchain.pem.
func ReadCertMetadata(fullchainPath string) (CertMetadata, error) {
	b, err := os.ReadFile(fullchainPath)
	if err != nil {
		return CertMetadata{}, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return CertMetadata{}, fmt.Errorf("invalid cert PEM: %s", fullchainPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CertMetadata{}, err
	}
	issuer := strings.TrimSpace(cert.Issuer.CommonName)
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = strings.TrimSpace(cert.Issuer.Organization[0])
	}
	return CertMetadata{
		Issuer:    issuer,
		ExpiresAt: cert.NotAfter.UTC(),
		DNSNames:  cert.DNSNames,
	}, nil
}

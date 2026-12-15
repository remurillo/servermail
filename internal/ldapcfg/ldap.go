package ldapcfg

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Config define la conexión a un directorio LDAP externo (OpenLDAP, FreeIPA, Active Directory).
type Config struct {
	ID           string   `json:"id,omitempty"`
	Name         string   `json:"name,omitempty"`
	Enabled      bool     `json:"enabled"`
	URL          string   `json:"url"`           // ldap://127.0.0.1:389 o ldaps://ldap.empresa.com:636
	BaseDN       string   `json:"base_dn"`       // dc=empresa,dc=com
	BindDN       string   `json:"bind_dn"`       // cn=readonly,dc=empresa,dc=com
	BindPassword string   `json:"bind_password,omitempty"`
	UserFilter   string   `json:"user_filter"`   // (&(objectClass=inetOrgPerson)(mail=%u))
	UseStartTLS  bool     `json:"use_starttls"`
	Domains      []string `json:"domains,omitempty"` // vacío = todos los dominios
}

// MultiConfig almacena uno o varios directorios LDAP externos simultáneos.
type MultiConfig struct {
	Directories []Config `json:"directories"`
}

// TestResult resume el resultado de una prueba real de conexión, Bind y búsqueda LDAPv3.
type TestResult struct {
	Message      string   `json:"message"`
	LatencyMS    int64    `json:"latency_ms"`
	MatchedCount int      `json:"matched_count"`
	SampleUsers  []string `json:"sample_users,omitempty"`
}

// LDAPUser representa una cuenta detectada en un directorio LDAP externo (solo lectura).
type LDAPUser struct {
	Email         string `json:"email"`
	DisplayName   string `json:"display_name"`
	UID           string `json:"uid,omitempty"`
	DN            string `json:"dn"`
	DirectoryID   string `json:"directory_id"`
	DirectoryName string `json:"directory_name"`
}

// DefaultConfig devuelve una plantilla base para configurar un directorio LDAP.
func DefaultConfig() Config {
	return Config{
		ID:         "ldap1",
		Name:       "Directorio LDAP principal",
		Enabled:    false,
		URL:        "ldap://127.0.0.1:389",
		BaseDN:     "dc=example,dc=com",
		BindDN:     "cn=readonly,dc=example,dc=com",
		UserFilter: "(&(objectClass=inetOrgPerson)(mail=%u))",
	}
}

// SanitizeID genera un identificador seguro (solo minúsculas, dígitos y guion bajo) para ficheros y bloques Dovecot.
func SanitizeID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else if r == '-' {
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "ldap1"
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// NormalizeDomains limpia, pasa a minúsculas y deduplica la lista de dominios asignados.
func NormalizeDomains(doms []string) []string {
	seen := make(map[string]struct{}, len(doms))
	var out []string
	for _, raw := range doms {
		for _, part := range strings.Split(raw, ",") {
			d := strings.ToLower(strings.TrimSpace(part))
			if d == "" {
				continue
			}
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

// ParseMultiConfig lee tanto el nuevo formato multi-directorio como el formato legado de 1 solo LDAP.
func ParseMultiConfig(raw string) MultiConfig {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return MultiConfig{}
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &probe); err != nil {
		return MultiConfig{}
	}
	if _, hasDirs := probe["directories"]; hasDirs {
		var mc MultiConfig
		if err := json.Unmarshal([]byte(raw), &mc); err == nil {
			normalizeMultiIDs(&mc)
			return mc
		}
		return MultiConfig{}
	}
	// Formato legado de 1 único objeto Config
	var single Config
	if err := json.Unmarshal([]byte(raw), &single); err != nil {
		return MultiConfig{}
	}
	if !single.Enabled && strings.TrimSpace(single.BaseDN) == "" && strings.TrimSpace(single.BindDN) == "" {
		return MultiConfig{}
	}
	if single.ID == "" {
		single.ID = "ldap1"
	}
	if single.Name == "" {
		single.Name = "Directorio LDAP principal"
	}
	mc := MultiConfig{Directories: []Config{single}}
	normalizeMultiIDs(&mc)
	return mc
}

func normalizeMultiIDs(mc *MultiConfig) {
	used := make(map[string]int)
	for i := range mc.Directories {
		d := &mc.Directories[i]
		base := SanitizeID(d.ID)
		if d.ID == "" {
			base = fmt.Sprintf("ldap%d", i+1)
		}
		id := base
		for used[id] > 0 {
			used[base]++
			id = fmt.Sprintf("%s_%d", base, used[base])
		}
		used[id] = 1
		d.ID = id
		if strings.TrimSpace(d.Name) == "" {
			d.Name = fmt.Sprintf("Directorio LDAP %d", i+1)
		}
		d.Domains = NormalizeDomains(d.Domains)
		if strings.TrimSpace(d.UserFilter) == "" {
			d.UserFilter = "(&(objectClass=inetOrgPerson)(mail=%u))"
		}
	}
}

// MatchesDomain indica si un directorio LDAP activo aplica al dominio indicado.
func MatchesDomain(cfg Config, domain string) bool {
	if !cfg.Enabled {
		return false
	}
	if len(cfg.Domains) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(domain))
	for _, d := range cfg.Domains {
		if strings.ToLower(strings.TrimSpace(d)) == target {
			return true
		}
	}
	return false
}

// Validate comprueba los campos obligatorios cuando LDAP está activado.
func Validate(cfg *Config) error {
	cfg.ID = SanitizeID(cfg.ID)
	cfg.Name = strings.TrimSpace(cfg.Name)
	cfg.URL = strings.TrimSpace(cfg.URL)
	cfg.BaseDN = strings.TrimSpace(cfg.BaseDN)
	cfg.BindDN = strings.TrimSpace(cfg.BindDN)
	cfg.UserFilter = strings.TrimSpace(cfg.UserFilter)
	cfg.Domains = NormalizeDomains(cfg.Domains)
	if cfg.UserFilter == "" {
		cfg.UserFilter = "(&(objectClass=inetOrgPerson)(mail=%u))"
	}
	for _, d := range cfg.Domains {
		if strings.ContainsAny(d, " \t\n\r,;@/") {
			return fmt.Errorf("dominio LDAP inválido: %q", d)
		}
	}
	if !cfg.Enabled {
		return nil
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return errors.New("URL LDAP inválida (usa ldap://host:389 o ldaps://host:636)")
	}
	if cfg.BaseDN == "" {
		return errors.New("Base DN es obligatorio")
	}
	for _, s := range []string{cfg.URL, cfg.BaseDN, cfg.BindDN, cfg.UserFilter} {
		if strings.ContainsAny(s, "\n\r") {
			return errors.New("los parámetros LDAP no pueden contener saltos de línea")
		}
	}
	return nil
}

// ValidateMulti valida todos los directorios y asegura IDs únicos.
func ValidateMulti(mc *MultiConfig) error {
	normalizeMultiIDs(mc)
	for i := range mc.Directories {
		if err := Validate(&mc.Directories[i]); err != nil {
			lbl := mc.Directories[i].Name
			if lbl == "" {
				lbl = mc.Directories[i].ID
			}
			return fmt.Errorf("[%s] %w", lbl, err)
		}
	}
	return nil
}

// TestConnection verifica TCP/TLS, realiza Bind LDAPv3 real y ejecuta una búsqueda de prueba en BaseDN.
func TestConnection(ctx context.Context, cfg Config) (string, error) {
	res, err := TestConnectionDetailed(ctx, cfg)
	if err != nil {
		return "", err
	}
	return res.Message, nil
}

// dialAndBind abre conexión TCP/LDAPS, negocia StartTLS si corresponde y realiza Simple Bind LDAPv3.
func dialAndBind(ctx context.Context, cfg Config) (net.Conn, int, string, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return nil, 0, "", errors.New("URL LDAP inválida (usa ldap://host:389 o ldaps://host:636)")
	}
	host := u.Host
	serverName := u.Hostname()
	if !strings.Contains(host, ":") {
		if u.Scheme == "ldaps" {
			host += ":636"
		} else {
			host += ":389"
		}
	}
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	var conn net.Conn
	if u.Scheme == "ldaps" {
		conn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
		})
		if err != nil {
			return nil, 0, "", fmt.Errorf("error TLS conectando a %s: %w", host, err)
		}
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
		if err != nil {
			return nil, 0, "", fmt.Errorf("error TCP conectando a %s: %w", host, err)
		}
	}

	deadline := time.Now().Add(8 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	msgID := 1
	mode := "LDAP"
	if u.Scheme == "ldaps" {
		mode = "LDAPS"
	} else if cfg.UseStartTLS {
		mode = "LDAP+StartTLS"
		if err := ldapStartTLS(conn, msgID); err != nil {
			_ = conn.Close()
			return nil, 0, "", fmt.Errorf("error negociando StartTLS en %s: %w", host, err)
		}
		msgID++
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, 0, "", fmt.Errorf("error handshake TLS (StartTLS) con %s: %w", host, err)
		}
		conn = tlsConn
	}

	if err := ldapSimpleBind(conn, msgID, strings.TrimSpace(cfg.BindDN), cfg.BindPassword); err != nil {
		_ = conn.Close()
		return nil, 0, "", err
	}
	msgID++
	return conn, msgID, mode, nil
}

// TestConnectionDetailed ejecuta TCP/TLS + StartTLS (si aplica) + Simple Bind LDAPv3 + Search de prueba.
func TestConnectionDetailed(ctx context.Context, cfg Config) (TestResult, error) {
	baseDN := strings.TrimSpace(cfg.BaseDN)
	if baseDN == "" {
		return TestResult{}, errors.New("Base DN es obligatorio para probar la búsqueda LDAP")
	}
	filter := strings.TrimSpace(cfg.UserFilter)
	if filter == "" {
		filter = "(&(objectClass=inetOrgPerson)(mail=%u))"
	}

	start := time.Now()
	conn, msgID, mode, err := dialAndBind(ctx, cfg)
	if err != nil {
		return TestResult{}, err
	}
	defer conn.Close()

	probeFilter := buildProbeFilter(filter, "*")
	entries, err := ldapSearchEntries(conn, msgID, baseDN, probeFilter, 25)
	if err != nil {
		return TestResult{}, err
	}
	msgID++
	_ = ldapUnbind(conn, msgID)

	var samples []string
	for _, e := range entries {
		lbl := e.Email
		if lbl == "" {
			lbl = e.DisplayName
		}
		if lbl == "" {
			lbl = e.DN
		}
		if lbl != "" {
			samples = append(samples, lbl)
		}
	}
	count := len(entries)
	ms := time.Since(start).Milliseconds()

	msg := fmt.Sprintf("Conexión y Bind %s OK (%dms) · %d usuario(s) encontrados en %s", mode, ms, count, baseDN)
	if len(samples) > 0 {
		shown := samples
		if len(shown) > 3 {
			shown = shown[:3]
		}
		msg += " (ej: " + strings.Join(shown, ", ") + ")"
	} else {
		msg += " — revisa Base DN o Filtro de usuarios si esperabas resultados"
	}
	return TestResult{
		Message:      msg,
		LatencyMS:    ms,
		MatchedCount: count,
		SampleUsers:  samples,
	}, nil
}

// ListUsersForDomain consulta en modo solo lectura los usuarios del directorio cuyo correo pertenece al dominio.
func ListUsersForDomain(ctx context.Context, cfg Config, domain string, limit int) ([]LDAPUser, error) {
	if limit <= 0 {
		limit = 200
	}
	baseDN := strings.TrimSpace(cfg.BaseDN)
	if baseDN == "" {
		return nil, errors.New("Base DN vacío")
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return nil, errors.New("dominio vacío")
	}
	filter := strings.TrimSpace(cfg.UserFilter)
	if filter == "" {
		filter = "(&(objectClass=inetOrgPerson)(mail=%u))"
	}

	conn, msgID, _, err := dialAndBind(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	domFilter := buildProbeFilter(filter, "*@"+dom)
	entries, err := ldapSearchEntries(conn, msgID, baseDN, domFilter, limit)
	if err != nil {
		return nil, err
	}
	msgID++
	_ = ldapUnbind(conn, msgID)

	suffix := "@" + dom
	dirName := strings.TrimSpace(cfg.Name)
	if dirName == "" {
		dirName = cfg.ID
	}
	var out []LDAPUser
	for _, e := range entries {
		email := strings.ToLower(strings.TrimSpace(e.Email))
		if email == "" || !strings.HasSuffix(email, suffix) {
			continue
		}
		e.Email = email
		e.DirectoryID = cfg.ID
		e.DirectoryName = dirName
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, nil
}

func buildProbeFilter(filter, replacement string) string {
	r := strings.NewReplacer(
		"%{user | lower}", replacement,
		"%{user}", replacement,
		"%Lu", replacement,
		"%u", replacement,
		"%s", replacement,
		"%Ln", "*",
		"%n", "*",
	)
	out := strings.TrimSpace(r.Replace(filter))
	if out == "" {
		return "(mail=" + replacement + ")"
	}
	return out
}

// scopeFilterToDomains añade restricción de dominios al filtro LDAP para userdb en Dovecot.
func scopeFilterToDomains(baseFilter string, domains []string) string {
	doms := NormalizeDomains(domains)
	if len(doms) == 0 {
		return baseFilter
	}
	if len(doms) == 1 {
		return fmt.Sprintf("(&%s(mail=*@%s))", baseFilter, doms[0])
	}
	var orParts strings.Builder
	orParts.WriteString("(|")
	for _, d := range doms {
		fmt.Fprintf(&orParts, "(mail=*@%s)", d)
	}
	orParts.WriteString(")")
	return fmt.Sprintf("(&%s%s)", baseFilter, orParts.String())
}

// ConvertFilterToDovecot24 traduce placeholders clásicos (%u, %n, %d) a la sintaxis de Dovecot 2.4.
func ConvertFilterToDovecot24(filter string) string {
	f := strings.TrimSpace(filter)
	if f == "" {
		f = "(&(objectClass=inetOrgPerson)(mail=%u))"
	}
	r := strings.NewReplacer(
		"%Lu", "%{user | lower}",
		"%u", "%{user | lower}",
		"%s", "%{user | lower}",
		"%Ln", "%{user | username | lower}",
		"%n", "%{user | username | lower}",
		"%Ld", "%{user | domain | lower}",
		"%d", "%{user | domain | lower}",
	)
	return r.Replace(f)
}

// ConvertFilterToPostfix traduce placeholders de Dovecot (%u, %{user}) al %s de Postfix.
func ConvertFilterToPostfix(filter string) string {
	f := strings.TrimSpace(filter)
	if f == "" {
		f = "(&(objectClass=inetOrgPerson)(mail=%u))"
	}
	r := strings.NewReplacer(
		"%{user | lower}", "%s",
		"%{user}", "%s",
		"%Lu", "%s",
		"%u", "%s",
	)
	return r.Replace(f)
}

// RenderDovecotLDAP genera /etc/dovecot/dovecot-ldap-<id>.conf.ext (para Dovecot 2.3).
func RenderDovecotLDAP(cfg Config) string {
	tlsOpt := "no"
	if cfg.UseStartTLS {
		tlsOpt = "yes"
	}
	filter := strings.TrimSpace(cfg.UserFilter)
	if filter == "" {
		filter = "(&(objectClass=inetOrgPerson)(mail=%u))"
	}
	userFilter := scopeFilterToDomains(filter, cfg.Domains)
	return fmt.Sprintf(`# Gestionado por ServerMail — Backend LDAP (%s) para Dovecot 2.3
uris = %s
tls = %s
auth_bind = yes
dn = %s
dnpass = %s
ldap_version = 3
base = %s
scope = subtree
pass_attrs = mail=user
pass_filter = %s
user_attrs = =uid=2000,=gid=2000,=home=/var/vmail/%%Ld/%%Ln
user_filter = %s
`, cfg.Name, cfg.URL, tlsOpt, cfg.BindDN, cfg.BindPassword, cfg.BaseDN, filter, userFilter)
}

// RenderDovecotInclude23Multi genera /etc/dovecot/servermail.d/90-ldap.conf con uno o varios directorios para Dovecot 2.3.
func RenderDovecotInclude23Multi(dirs []Config, extPaths map[string]string) string {
	var b strings.Builder
	b.WriteString("# Gestionado por ServerMail — Integración multi-LDAP activa para Dovecot 2.3\n")
	for _, cfg := range dirs {
		if !cfg.Enabled {
			continue
		}
		ext := extPaths[cfg.ID]
		uf := buildUsernameFilter(cfg.Domains)
		fmt.Fprintf(&b, "\n# Directorio: %s (%s)\n", cfg.Name, cfg.ID)
		b.WriteString("passdb {\n")
		b.WriteString("  driver = ldap\n")
		if uf != "" {
			fmt.Fprintf(&b, "  username_filter = %s\n", uf)
		}
		fmt.Fprintf(&b, "  args = %s\n", ext)
		b.WriteString("}\n\n")
		b.WriteString("userdb {\n")
		b.WriteString("  driver = ldap\n")
		fmt.Fprintf(&b, "  args = %s\n", ext)
		b.WriteString("}\n")
	}
	return b.String()
}

func buildUsernameFilter(domains []string) string {
	doms := NormalizeDomains(domains)
	if len(doms) == 0 {
		return ""
	}
	parts := make([]string, 0, len(doms))
	for _, d := range doms {
		parts = append(parts, "*@"+d)
	}
	return strings.Join(parts, " ")
}

// RenderDovecotLDAP24 genera un único bloque Dovecot 2.4+ (compatible con tests previos).
func RenderDovecotLDAP24(cfg Config) string {
	if cfg.ID == "" {
		cfg.ID = "ldap1"
	}
	return RenderDovecotLDAP24Multi([]Config{cfg})
}

// RenderDovecotLDAP24Multi genera /etc/dovecot/servermail.d/90-ldap.conf con sintaxis nativa multi-LDAP de Dovecot 2.4+.
func RenderDovecotLDAP24Multi(dirs []Config) string {
	var b strings.Builder
	b.WriteString("# Gestionado por ServerMail — Integración multi-LDAP nativa para Dovecot 2.4+\n")
	for _, cfg := range dirs {
		if !cfg.Enabled {
			continue
		}
		id := SanitizeID(cfg.ID)
		startTLS := "no"
		if cfg.UseStartTLS {
			startTLS = "yes"
		}
		f24 := ConvertFilterToDovecot24(cfg.UserFilter)
		uf24 := scopeFilterToDomains(f24, cfg.Domains)
		uFilter := buildUsernameFilter(cfg.Domains)
		blkName := "ldap_" + id

		fmt.Fprintf(&b, "\n# Directorio: %s (%s)\n", cfg.Name, id)
		fmt.Fprintf(&b, "passdb %s {\n", blkName)
		b.WriteString("  driver = ldap\n")
		if uFilter != "" {
			fmt.Fprintf(&b, "  username_filter = %s\n", uFilter)
		}
		fmt.Fprintf(&b, "  ldap_connection_group = %s\n", blkName)
		fmt.Fprintf(&b, "  ldap_uris = %s\n", cfg.URL)
		if strings.TrimSpace(cfg.BindDN) != "" {
			fmt.Fprintf(&b, "  ldap_auth_dn = %s\n", cfg.BindDN)
			fmt.Fprintf(&b, "  ldap_auth_dn_password = %s\n", cfg.BindPassword)
		}
		fmt.Fprintf(&b, "  ldap_base = %s\n", cfg.BaseDN)
		fmt.Fprintf(&b, "  ldap_starttls = %s\n", startTLS)
		b.WriteString("  ldap_scope = subtree\n")
		b.WriteString("  ldap_version = 3\n")
		fmt.Fprintf(&b, "  ldap_filter = %s\n", f24)
		b.WriteString("  ldap_bind = yes\n")
		b.WriteString("  fields {\n")
		b.WriteString("    user = %{ldap:mail}\n")
		b.WriteString("  }\n")
		b.WriteString("}\n\n")

		fmt.Fprintf(&b, "userdb %s {\n", blkName)
		b.WriteString("  driver = ldap\n")
		fmt.Fprintf(&b, "  ldap_connection_group = %s\n", blkName)
		fmt.Fprintf(&b, "  ldap_uris = %s\n", cfg.URL)
		if strings.TrimSpace(cfg.BindDN) != "" {
			fmt.Fprintf(&b, "  ldap_auth_dn = %s\n", cfg.BindDN)
			fmt.Fprintf(&b, "  ldap_auth_dn_password = %s\n", cfg.BindPassword)
		}
		fmt.Fprintf(&b, "  ldap_base = %s\n", cfg.BaseDN)
		fmt.Fprintf(&b, "  ldap_starttls = %s\n", startTLS)
		b.WriteString("  ldap_scope = subtree\n")
		b.WriteString("  ldap_version = 3\n")
		fmt.Fprintf(&b, "  ldap_filter = %s\n", uf24)
		b.WriteString("  fields {\n")
		b.WriteString("    home = /var/vmail/%{user | domain | lower}/%{user | username | lower}\n")
		b.WriteString("    uid = 2000\n")
		b.WriteString("    gid = 2000\n")
		b.WriteString("  }\n")
		b.WriteString("}\n")
	}
	return b.String()
}

// RenderPostfixLDAPMap genera /etc/postfix/ldap/ldap-<id>.cf con restricción nativa domain= si corresponde.
func RenderPostfixLDAPMap(cfg Config) string {
	pfFilter := ConvertFilterToPostfix(cfg.UserFilter)
	startTLS := "no"
	if cfg.UseStartTLS {
		startTLS = "yes"
	}
	bindMode := "no"
	if strings.TrimSpace(cfg.BindDN) != "" {
		bindMode = "yes"
	}
	doms := NormalizeDomains(cfg.Domains)
	var b strings.Builder
	fmt.Fprintf(&b, "# Gestionado por ServerMail — Mapa LDAP (%s) para Postfix\n", cfg.Name)
	fmt.Fprintf(&b, "server_host = %s\n", cfg.URL)
	fmt.Fprintf(&b, "search_base = %s\n", cfg.BaseDN)
	if len(doms) > 0 {
		fmt.Fprintf(&b, "domain = %s\n", strings.Join(doms, ", "))
	}
	fmt.Fprintf(&b, "bind = %s\n", bindMode)
	if bindMode == "yes" {
		fmt.Fprintf(&b, "bind_dn = %s\n", cfg.BindDN)
		fmt.Fprintf(&b, "bind_pw = %s\n", cfg.BindPassword)
	}
	fmt.Fprintf(&b, "start_tls = %s\n", startTLS)
	b.WriteString("version = 3\n")
	fmt.Fprintf(&b, "query_filter = %s\n", pfFilter)
	b.WriteString("result_attribute = mail\n")
	return b.String()
}

// WriteConfigs despliega un único directorio (compatibilidad con tests existentes).
func WriteConfigs(dovecotPath, postfixPath string, cfg Config) error {
	if err := Validate(&cfg); err != nil {
		return err
	}
	if !cfg.Enabled {
		_ = os.Remove(dovecotPath)
		_ = os.Remove(postfixPath)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dovecotPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dovecotPath, []byte(RenderDovecotLDAP(cfg)), 0o640); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(postfixPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(postfixPath, []byte(RenderPostfixLDAPMap(cfg)), 0o640)
}

// WriteMultiResult informa los ficheros creados para que el agente asigne permisos y recargue servicios.
type WriteMultiResult struct {
	DovecotIncludePath string
	DovecotExtPaths    []string
	PostfixMapPaths    []string
	ActiveCount        int
}

// WriteMultiConfigsWithVersion limpia ficheros LDAP obsoletos y escribe todos los directorios activos (Dovecot 2.3/2.4 + Postfix).
func WriteMultiConfigsWithVersion(dovecotDir, dovecotIncludePath, postfixDir string, mc MultiConfig, dovecot24 bool) (WriteMultiResult, error) {
	var res WriteMultiResult
	if err := ValidateMulti(&mc); err != nil {
		return res, err
	}

	// Limpiar ficheros anteriores gestionados por ServerMail
	_ = os.Remove(filepath.Join(dovecotDir, "dovecot-ldap.conf.ext"))
	if matches, err := filepath.Glob(filepath.Join(dovecotDir, "dovecot-ldap-*.conf.ext")); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	if matches, err := filepath.Glob(filepath.Join(postfixDir, "ldap-*.cf")); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}

	var active []Config
	for _, d := range mc.Directories {
		if d.Enabled {
			active = append(active, d)
		}
	}
	res.ActiveCount = len(active)
	if len(active) == 0 {
		if dovecotIncludePath != "" {
			_ = os.Remove(dovecotIncludePath)
		}
		return res, nil
	}

	if err := os.MkdirAll(filepath.Dir(dovecotIncludePath), 0o755); err != nil {
		return res, err
	}
	if err := os.MkdirAll(postfixDir, 0o755); err != nil {
		return res, err
	}

	if dovecot24 {
		if err := os.WriteFile(dovecotIncludePath, []byte(RenderDovecotLDAP24Multi(active)), 0o640); err != nil {
			return res, err
		}
		res.DovecotIncludePath = dovecotIncludePath
	} else {
		if err := os.MkdirAll(dovecotDir, 0o755); err != nil {
			return res, err
		}
		extPaths := make(map[string]string, len(active))
		for _, d := range active {
			p := filepath.Join(dovecotDir, "dovecot-ldap-"+d.ID+".conf.ext")
			if err := os.WriteFile(p, []byte(RenderDovecotLDAP(d)), 0o640); err != nil {
				return res, err
			}
			extPaths[d.ID] = p
			res.DovecotExtPaths = append(res.DovecotExtPaths, p)
		}
		if err := os.WriteFile(dovecotIncludePath, []byte(RenderDovecotInclude23Multi(active, extPaths)), 0o640); err != nil {
			return res, err
		}
		res.DovecotIncludePath = dovecotIncludePath
	}

	for _, d := range active {
		p := filepath.Join(postfixDir, "ldap-"+d.ID+".cf")
		if err := os.WriteFile(p, []byte(RenderPostfixLDAPMap(d)), 0o640); err != nil {
			return res, err
		}
		res.PostfixMapPaths = append(res.PostfixMapPaths, p)
	}
	return res, nil
}

// =============================================================================
// Cliente mínimo LDAPv3 (RFC 4511 / RFC 4515) sin dependencias externas
// Soporta StartTLS, Simple Bind, Subtree Search y Unbind.
// =============================================================================

func berEncodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp [8]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte(n & 0xff)
		n >>= 8
	}
	lenBytes := tmp[i:]
	out := make([]byte, 1+len(lenBytes))
	out[0] = byte(0x80 | len(lenBytes))
	copy(out[1:], lenBytes)
	return out
}

func berWrap(tag byte, payload []byte) []byte {
	l := berEncodeLength(len(payload))
	out := make([]byte, 1+len(l)+len(payload))
	out[0] = tag
	copy(out[1:], l)
	copy(out[1+len(l):], payload)
	return out
}

func berInt(v int) []byte {
	if v == 0 {
		return []byte{0x02, 0x01, 0x00}
	}
	var buf []byte
	x := v
	for x > 0 {
		buf = append([]byte{byte(x & 0xff)}, buf...)
		x >>= 8
	}
	if buf[0]&0x80 != 0 {
		buf = append([]byte{0x00}, buf...)
	}
	return berWrap(0x02, buf)
}

func berEnum(v int) []byte {
	return berWrap(0x0a, []byte{byte(v)})
}

func berBool(v bool) []byte {
	if v {
		return []byte{0x01, 0x01, 0xff}
	}
	return []byte{0x01, 0x01, 0x00}
}

func berOctetString(s string) []byte {
	return berWrap(0x04, []byte(s))
}

func berSeq(parts ...[]byte) []byte {
	var buf bytes.Buffer
	for _, p := range parts {
		buf.Write(p)
	}
	return berWrap(0x30, buf.Bytes())
}

func berLDAPMessage(msgID int, op []byte) []byte {
	return berSeq(berInt(msgID), op)
}

type berElem struct {
	tag  byte
	data []byte
}

func readSingleByte(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func berReadElement(r io.Reader) (berElem, error) {
	tag, err := readSingleByte(r)
	if err != nil {
		return berElem{}, err
	}
	lb, err := readSingleByte(r)
	if err != nil {
		return berElem{}, err
	}
	var length int
	if lb < 0x80 {
		length = int(lb)
	} else {
		numOctets := int(lb & 0x7f)
		if numOctets == 0 || numOctets > 4 {
			return berElem{}, errors.New("longitud BER no soportada en respuesta LDAP")
		}
		for i := 0; i < numOctets; i++ {
			b, err := readSingleByte(r)
			if err != nil {
				return berElem{}, err
			}
			length = (length << 8) | int(b)
		}
	}
	if length > 2*1024*1024 {
		return berElem{}, errors.New("paquete LDAP demasiado grande")
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return berElem{}, err
	}
	return berElem{tag: tag, data: data}, nil
}

func berSplitChildren(data []byte) ([]berElem, error) {
	br := bytes.NewReader(data)
	var out []berElem
	for br.Len() > 0 {
		el, err := berReadElement(br)
		if err != nil {
			return nil, err
		}
		out = append(out, el)
	}
	return out, nil
}

func berDecodeInt(data []byte) int {
	v := 0
	for _, b := range data {
		v = (v << 8) | int(b)
	}
	return v
}

func ldapResultCodeText(code int) string {
	switch code {
	case 0:
		return "Success"
	case 1:
		return "Operations Error"
	case 2:
		return "Protocol Error"
	case 3:
		return "Time Limit Exceeded"
	case 4:
		return "Size Limit Exceeded"
	case 7:
		return "Auth Method Not Supported"
	case 8:
		return "Stronger Auth Required"
	case 13:
		return "Confidentiality Required (activa StartTLS o usa ldaps://)"
	case 32:
		return "No Such Object (Base DN no existe)"
	case 34:
		return "Invalid DN Syntax (revisa Bind DN o Base DN)"
	case 48:
		return "Inappropriate Authentication"
	case 49:
		return "Invalid Credentials (Bind DN o contraseña incorrectos)"
	case 50:
		return "Insufficient Access Rights"
	case 53:
		return "Unwilling To Perform"
	default:
		return fmt.Sprintf("LDAP error %d", code)
	}
}

func parseLDAPResult(opData []byte) (code int, diag string, err error) {
	children, err := berSplitChildren(opData)
	if err != nil || len(children) < 3 {
		return -1, "", errors.New("respuesta LDAP malformada")
	}
	code = berDecodeInt(children[0].data)
	diag = strings.TrimSpace(string(children[2].data))
	return code, diag, nil
}

func ldapStartTLS(conn net.Conn, msgID int) error {
	req := berLDAPMessage(msgID, berWrap(0x77, berWrap(0x80, []byte("1.3.6.1.4.1.1466.20037"))))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	msg, err := berReadElement(conn)
	if err != nil {
		return err
	}
	parts, err := berSplitChildren(msg.data)
	if err != nil || len(parts) < 2 || parts[1].tag != 0x78 {
		return errors.New("respuesta StartTLS inesperada del servidor LDAP")
	}
	code, diag, err := parseLDAPResult(parts[1].data)
	if err != nil {
		return err
	}
	if code != 0 {
		if diag != "" {
			return fmt.Errorf("StartTLS rechazado (código %d: %s — %s)", code, ldapResultCodeText(code), diag)
		}
		return fmt.Errorf("StartTLS rechazado (código %d: %s)", code, ldapResultCodeText(code))
	}
	return nil
}

func ldapSimpleBind(conn net.Conn, msgID int, bindDN, bindPass string) error {
	var body bytes.Buffer
	body.Write(berInt(3))
	body.Write(berOctetString(bindDN))
	body.Write(berWrap(0x80, []byte(bindPass)))
	req := berLDAPMessage(msgID, berWrap(0x60, body.Bytes()))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("error enviando Bind LDAP: %w", err)
	}
	msg, err := berReadElement(conn)
	if err != nil {
		return fmt.Errorf("error leyendo respuesta Bind LDAP: %w", err)
	}
	parts, err := berSplitChildren(msg.data)
	if err != nil || len(parts) < 2 || parts[1].tag != 0x61 {
		return errors.New("respuesta Bind LDAP inválida")
	}
	code, diag, err := parseLDAPResult(parts[1].data)
	if err != nil {
		return err
	}
	if code != 0 {
		if diag != "" {
			return fmt.Errorf("Bind LDAP fallido (código %d: %s — %s)", code, ldapResultCodeText(code), diag)
		}
		return fmt.Errorf("Bind LDAP fallido (código %d: %s)", code, ldapResultCodeText(code))
	}
	return nil
}

func ldapUnbind(conn net.Conn, msgID int) error {
	req := berLDAPMessage(msgID, []byte{0x42, 0x00})
	_, err := conn.Write(req)
	return err
}

func ldapSearchEntries(conn net.Conn, msgID int, baseDN, filterStr string, sizeLimit int) ([]LDAPUser, error) {
	compiledFilter, err := encodeLDAPFilter(filterStr)
	if err != nil {
		return nil, fmt.Errorf("filtro LDAP inválido (%q): %w", filterStr, err)
	}
	attrs := berSeq(
		berOctetString("mail"),
		berOctetString("cn"),
		berOctetString("displayName"),
		berOctetString("uid"),
		berOctetString("sAMAccountName"),
	)
	var body bytes.Buffer
	body.Write(berOctetString(baseDN))
	body.Write(berEnum(2)) // wholeSubtree
	body.Write(berEnum(0)) // neverDerefAliases
	body.Write(berInt(sizeLimit))
	body.Write(berInt(5))
	body.Write(berBool(false))
	body.Write(compiledFilter)
	body.Write(attrs)

	req := berLDAPMessage(msgID, berWrap(0x63, body.Bytes()))
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("error enviando búsqueda LDAP: %w", err)
	}

	var out []LDAPUser
	for {
		msg, err := berReadElement(conn)
		if err != nil {
			return nil, fmt.Errorf("error leyendo resultado de búsqueda LDAP: %w", err)
		}
		parts, err := berSplitChildren(msg.data)
		if err != nil || len(parts) < 2 {
			return nil, errors.New("mensaje de búsqueda LDAP inválido")
		}
		op := parts[1]
		switch op.tag {
		case 0x64: // SearchResultEntry
			out = append(out, parseEntry(op.data))
		case 0x73: // SearchResultReference
			continue
		case 0x65: // SearchResultDone
			code, diag, err := parseLDAPResult(op.data)
			if err != nil {
				return nil, err
			}
			if code != 0 && code != 4 {
				if diag != "" {
					return nil, fmt.Errorf("búsqueda LDAP fallida en %s (código %d: %s — %s)", baseDN, code, ldapResultCodeText(code), diag)
				}
				return nil, fmt.Errorf("búsqueda LDAP fallida en %s (código %d: %s)", baseDN, code, ldapResultCodeText(code))
			}
			return out, nil
		default:
			return out, nil
		}
	}
}

func parseEntry(entryData []byte) LDAPUser {
	var u LDAPUser
	parts, err := berSplitChildren(entryData)
	if err != nil || len(parts) < 2 {
		return u
	}
	u.DN = strings.TrimSpace(string(parts[0].data))
	attrList, err := berSplitChildren(parts[1].data)
	if err != nil {
		return u
	}
	var cnVal, dispVal string
	for _, attrSeq := range attrList {
		kv, err := berSplitChildren(attrSeq.data)
		if err != nil || len(kv) < 2 {
			continue
		}
		attrName := strings.ToLower(strings.TrimSpace(string(kv[0].data)))
		vals, err := berSplitChildren(kv[1].data)
		if err != nil || len(vals) == 0 {
			continue
		}
		v := strings.TrimSpace(string(vals[0].data))
		switch attrName {
		case "mail":
			if v != "" && u.Email == "" {
				u.Email = v
			}
		case "displayname":
			if v != "" {
				dispVal = v
			}
		case "cn":
			if v != "" {
				cnVal = v
			}
		case "uid", "samaccountname":
			if v != "" && u.UID == "" {
				u.UID = v
			}
		}
	}
	if dispVal != "" {
		u.DisplayName = dispVal
	} else {
		u.DisplayName = cnVal
	}
	return u
}

// encodeLDAPFilter compila un filtro RFC 4515 (and/or/not/eq/present/substring/ge/le) a BER.
func encodeLDAPFilter(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("filtro vacío")
	}
	if !strings.HasPrefix(s, "(") {
		s = "(" + s + ")"
	}
	out, next, err := parseFilterAt(s, 0)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(s[next:]) != "" {
		return nil, fmt.Errorf("caracteres sobrantes tras filtro: %q", s[next:])
	}
	return out, nil
}

func parseFilterAt(s string, pos int) ([]byte, int, error) {
	for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
		pos++
	}
	if pos >= len(s) || s[pos] != '(' {
		return nil, pos, fmt.Errorf("se esperaba '(' en posición %d", pos)
	}
	pos++
	if pos >= len(s) {
		return nil, pos, errors.New("filtro truncado")
	}
	switch s[pos] {
	case '&', '|':
		opTag := byte(0xa0)
		if s[pos] == '|' {
			opTag = 0xa1
		}
		pos++
		var buf bytes.Buffer
		subCount := 0
		for {
			for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
				pos++
			}
			if pos >= len(s) {
				return nil, pos, errors.New("paréntesis sin cerrar")
			}
			if s[pos] == ')' {
				pos++
				break
			}
			child, nextPos, err := parseFilterAt(s, pos)
			if err != nil {
				return nil, nextPos, err
			}
			buf.Write(child)
			pos = nextPos
			subCount++
		}
		if subCount == 0 {
			return nil, pos, errors.New("grupo lógico vacío")
		}
		return berWrap(opTag, buf.Bytes()), pos, nil

	case '!':
		pos++
		child, nextPos, err := parseFilterAt(s, pos)
		if err != nil {
			return nil, nextPos, err
		}
		pos = nextPos
		for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
		if pos >= len(s) || s[pos] != ')' {
			return nil, pos, errors.New("se esperaba ')' tras negación")
		}
		return berWrap(0xa2, child), pos + 1, nil

	default:
		end := strings.IndexByte(s[pos:], ')')
		if end < 0 {
			return nil, pos, errors.New("paréntesis sin cerrar en condición")
		}
		expr := strings.TrimSpace(s[pos : pos+end])
		nextPos := pos + end + 1
		item, err := encodeSimpleFilterItem(expr)
		if err != nil {
			return nil, pos, err
		}
		return item, nextPos, nil
	}
}

func encodeSimpleFilterItem(expr string) ([]byte, error) {
	if idx := strings.Index(expr, ">="); idx > 0 {
		attr := strings.TrimSpace(expr[:idx])
		val := strings.TrimSpace(expr[idx+2:])
		var b bytes.Buffer
		b.Write(berOctetString(attr))
		b.Write(berOctetString(val))
		return berWrap(0xa5, b.Bytes()), nil
	}
	if idx := strings.Index(expr, "<="); idx > 0 {
		attr := strings.TrimSpace(expr[:idx])
		val := strings.TrimSpace(expr[idx+2:])
		var b bytes.Buffer
		b.Write(berOctetString(attr))
		b.Write(berOctetString(val))
		return berWrap(0xa6, b.Bytes()), nil
	}
	idx := strings.IndexByte(expr, '=')
	if idx <= 0 {
		return nil, fmt.Errorf("condición sin '=': %q", expr)
	}
	attr := strings.TrimSpace(expr[:idx])
	val := strings.TrimSpace(expr[idx+1:])
	if val == "*" {
		return berWrap(0x87, []byte(attr)), nil
	}
	if strings.Contains(val, "*") {
		parts := strings.Split(val, "*")
		var subs bytes.Buffer
		for i, p := range parts {
			if p == "" {
				continue
			}
			switch {
			case i == 0:
				subs.Write(berWrap(0x80, []byte(p)))
			case i == len(parts)-1:
				subs.Write(berWrap(0x82, []byte(p)))
			default:
				subs.Write(berWrap(0x81, []byte(p)))
			}
		}
		var b bytes.Buffer
		b.Write(berOctetString(attr))
		b.Write(berWrap(0x30, subs.Bytes()))
		return berWrap(0xa4, b.Bytes()), nil
	}
	var b bytes.Buffer
	b.Write(berOctetString(attr))
	b.Write(berOctetString(val))
	return berWrap(0xa3, b.Bytes()), nil
}

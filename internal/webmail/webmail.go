package webmail

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"servermail.es/servermail/internal/distro"
)

const (
	EngineInherit    = "inherit"
	EngineNone       = "none"
	EngineRoundcube  = "roundcube"
	EngineSOGo       = "sogo"
	EngineSnappyMail = "snappymail"
)

// ServerConfig define qué motores de webmail están habilitados globalmente y cuál se usa por defecto.
type ServerConfig struct {
	DefaultEngine     string   `json:"default_engine"` // none | roundcube | sogo | snappymail
	RoundcubeEnabled  bool     `json:"roundcube_enabled"`
	SOGoEnabled        bool     `json:"sogo_enabled"`
	SOGoIsolateDomains bool     `json:"sogo_isolate_domains,omitempty"`
	SnappyMailEnabled  bool     `json:"snappymail_enabled"`
	EnableFail2Ban    bool     `json:"enable_fail2ban"`
	RestrictByIP      bool     `json:"restrict_by_ip"`        // false por defecto (abierto a todo el mundo)
	AllowedIPs        []string `json:"allowed_ips,omitempty"` // IPs/CIDR permitidas si restrict_by_ip=true
	// Credenciales MariaDB (solo enviadas al agente para generar /etc/sogo/sogo.conf; nunca expuestas en API GET)
	DBUser string `json:"db_user,omitempty"`
	DBPass string `json:"db_pass,omitempty"`
	DBName string `json:"db_name,omitempty"`
}

// EngineStatus describe el estado individual de un motor webmail en el servidor.
type EngineStatus struct {
	Engine        string `json:"engine"`
	Installed     bool   `json:"installed"`
	Enabled       bool   `json:"enabled"`
	ServiceActive bool   `json:"service_active"`
	PathHint      string `json:"path_hint"`
}

// ServerStatus agrupa el estado de los 3 motores webmail soportados por ServerMail.
type ServerStatus struct {
	DefaultEngine      string       `json:"default_engine"`
	EnableFail2Ban     bool         `json:"enable_fail2ban"`
	SOGoIsolateDomains bool         `json:"sogo_isolate_domains"`
	RestrictByIP       bool         `json:"restrict_by_ip"`
	AllowedIPs         []string     `json:"allowed_ips"`
	PHPFPMDetected     string       `json:"php_fpm_socket,omitempty"`
	Roundcube          EngineStatus `json:"roundcube"`
	SOGo               EngineStatus `json:"sogo"`
	SnappyMail         EngineStatus `json:"snappymail"`
}

// Paths agrupa todas las rutas en disco para los 3 motores (parametrizable para tests).
type Paths struct {
	SnippetsDir      string
	Fail2BanFilterD  string
	Fail2BanJailD    string
	RoundcubeRoot    string
	RoundcubeConfDir string
	SOGoConfFile     string
	SOGoResourcesDir string
	SnappyMailRoot   string
}

// DetectSOGoResourcesDir detecta la ruta real de WebServerResources en Debian/Ubuntu/RHEL (multiarch).
func DetectSOGoResourcesDir() string {
	candidates := []string{
		"/usr/share/GNUstep/SOGo/WebServerResources",
		"/usr/lib/x86_64-linux-gnu/GNUstep/SOGo/WebServerResources",
		"/usr/lib/aarch64-linux-gnu/GNUstep/SOGo/WebServerResources",
		"/usr/lib64/GNUstep/SOGo/WebServerResources",
		"/usr/lib/GNUstep/SOGo/WebServerResources",
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return "/usr/share/GNUstep/SOGo/WebServerResources"
}

// DefaultPaths devuelve las rutas estándar en Debian/Ubuntu y Fedora/RHEL.
func DefaultPaths() Paths {
	rcRoot, rcConf := distro.RoundcubeDirs()
	return Paths{
		SnippetsDir:      "/etc/nginx/snippets",
		Fail2BanFilterD:  "/etc/fail2ban/filter.d",
		Fail2BanJailD:    "/etc/fail2ban/jail.d",
		RoundcubeRoot:    rcRoot,
		RoundcubeConfDir: rcConf,
		SOGoConfFile:     "/etc/sogo/sogo.conf",
		SOGoResourcesDir: DetectSOGoResourcesDir(),
		SnappyMailRoot:   "/var/lib/snappymail",
	}
}

// ValidateServerConfig valida y normaliza la configuración global de webmail.
func ValidateServerConfig(cfg *ServerConfig) error {
	cfg.DefaultEngine = strings.ToLower(strings.TrimSpace(cfg.DefaultEngine))
	if cfg.DefaultEngine == "" {
		cfg.DefaultEngine = EngineNone
	}
	switch cfg.DefaultEngine {
	case EngineNone, EngineRoundcube, EngineSOGo, EngineSnappyMail:
	default:
		return fmt.Errorf("default_engine inválido: %s (usa none, roundcube, sogo o snappymail)", cfg.DefaultEngine)
	}
	// Si se elige un motor por defecto, habilitarlo automáticamente
	switch cfg.DefaultEngine {
	case EngineRoundcube:
		cfg.RoundcubeEnabled = true
	case EngineSOGo:
		cfg.SOGoEnabled = true
	case EngineSnappyMail:
		cfg.SnappyMailEnabled = true
	}

	// Validar y normalizar lista blanca de IPs/CIDR del webmail
	cleaned := make([]string, 0, len(cfg.AllowedIPs))
	seen := make(map[string]bool)
	for _, raw := range cfg.AllowedIPs {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		if net.ParseIP(s) == nil {
			if _, _, err := net.ParseCIDR(s); err != nil {
				return fmt.Errorf("IP o subred CIDR inválida en lista blanca de webmail: %q", s)
			}
		}
		seen[s] = true
		cleaned = append(cleaned, s)
	}
	cfg.AllowedIPs = cleaned
	if cfg.RestrictByIP && len(cfg.AllowedIPs) == 0 {
		return fmt.Errorf("debes indicar al menos una IP o CIDR permitida si activas la restricción del webmail")
	}
	return nil
}

func renderIPAccessBlock(restrict bool, allowedIPs []string, indent string) string {
	if !restrict || len(allowedIPs) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s# Restricción opcional de acceso al webmail por IP/CIDR (ServerMail)\n", indent)
	fmt.Fprintf(&b, "%sallow 127.0.0.1;\n%sallow ::1;\n", indent, indent)
	for _, ip := range allowedIPs {
		fmt.Fprintf(&b, "%sallow %s;\n", indent, ip)
	}
	fmt.Fprintf(&b, "%sdeny all;\n", indent)
	return b.String()
}

// ValidateDomainEngine valida el selector de webmail de un dominio.
func ValidateDomainEngine(engine string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(engine))
	if e == "" {
		return EngineInherit, nil
	}
	switch e {
	case EngineInherit, EngineNone, EngineRoundcube, EngineSOGo, EngineSnappyMail:
		return e, nil
	default:
		return "", fmt.Errorf("webmail_engine inválido: %s (usa inherit, none, roundcube, sogo o snappymail)", engine)
	}
}

// ResolveDomainEngine calcula qué motor efectivo debe servirse para un dominio concreto.
func ResolveDomainEngine(domainEngine string, srv ServerConfig) string {
	e := strings.ToLower(strings.TrimSpace(domainEngine))
	if e == "" || e == EngineInherit {
		e = srv.DefaultEngine
	}
	switch e {
	case EngineRoundcube:
		if srv.RoundcubeEnabled {
			return EngineRoundcube
		}
	case EngineSOGo:
		if srv.SOGoEnabled {
			return EngineSOGo
		}
	case EngineSnappyMail:
		if srv.SnappyMailEnabled {
			return EngineSnappyMail
		}
	}
	return EngineNone
}

// SnippetFilename devuelve el nombre del fichero snippet Nginx para un motor dado.
func SnippetFilename(engine string) string {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case EngineRoundcube:
		return "servermail-webmail-roundcube.conf"
	case EngineSOGo:
		return "servermail-webmail-sogo.conf"
	case EngineSnappyMail:
		return "servermail-webmail-snappymail.conf"
	default:
		return "servermail-webmail-none.conf"
	}
}

// RenderRoundcubeNginx genera el snippet Nginx para Roundcube en /webmail.
func RenderRoundcubeNginx(roundcubeRoot, phpSock string, restrictByIP bool, allowedIPs []string) string {
	if phpSock == "" {
		phpSock = "unix:/run/php/php-fpm.sock"
	}
	ipBlock := renderIPAccessBlock(restrictByIP, allowedIPs, "    ")
	return fmt.Sprintf(`# Gestionado por ServerMail — Webmail Roundcube (/webmail)
client_max_body_size 50M;

location = /webmail {
%s    return 301 /webmail/;
}

location ^~ /webmail/ {
%s    alias %s/;
    index index.php;

    location ~ ^/webmail/(.+\.php)$ {
        alias %s/$1;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $request_filename;
        fastcgi_pass %s;
    }

    location ~ ^/webmail/(config|temp|logs)/ {
        deny all;
    }
    location ~ /\. {
        deny all;
    }
}
`, ipBlock, ipBlock, strings.TrimRight(roundcubeRoot, "/"), strings.TrimRight(roundcubeRoot, "/"), phpSock)
}

// RenderSOGoNginx genera el snippet Nginx para SOGo en /webmail, /SOGo, CalDAV/CardDAV y Exchange ActiveSync.
func RenderSOGoNginx(resourcesDir string, restrictByIP bool, allowedIPs []string) string {
	ipBlock := renderIPAccessBlock(restrictByIP, allowedIPs, "    ")
	resAccess := "    allow all;\n"
	if restrictByIP && len(allowedIPs) > 0 {
		resAccess = ipBlock
	}
	return fmt.Sprintf(`# Gestionado por ServerMail — Webmail + CalDAV/CardDAV + Exchange ActiveSync SOGo (/webmail -> /SOGo/)
client_max_body_size 50M;

location = /webmail {
%s    return 301 /SOGo/;
}
location = /webmail/ {
%s    return 301 /SOGo/;
}
location = /SOGo {
%s    return 301 /SOGo/;
}

location ^~ /SOGo {
%s    proxy_pass http://127.0.0.1:20000;
    proxy_redirect http://127.0.0.1:20000/ /;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Host $host;
    proxy_set_header x-webobjects-server-protocol $scheme;
    proxy_set_header x-webobjects-remote-host $remote_addr;
    proxy_set_header x-webobjects-server-name $server_name;
    proxy_set_header x-webobjects-server-url $scheme://$host;
    proxy_set_header x-webobjects-server-port $server_port;
    proxy_connect_timeout 90;
    proxy_send_timeout 90;
    proxy_read_timeout 90;
    proxy_buffer_size 64k;
    proxy_buffers 8 64k;
    proxy_busy_buffers_size 64k;
}

location ^~ /Microsoft-Server-ActiveSync {
%s    proxy_pass http://127.0.0.1:20000/SOGo/Microsoft-Server-ActiveSync;
    proxy_redirect http://127.0.0.1:20000/Microsoft-Server-ActiveSync /;
    proxy_redirect http://127.0.0.1:20000/ /;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Host $host;
    proxy_set_header x-webobjects-remote-host $remote_addr;
    proxy_set_header x-webobjects-server-protocol $scheme;
    proxy_set_header x-webobjects-server-name $server_name;
    proxy_set_header x-webobjects-server-url $scheme://$host;
    proxy_set_header x-webobjects-server-port $server_port;
    proxy_connect_timeout 75;
    proxy_send_timeout 3600;
    proxy_read_timeout 3600;
    proxy_buffer_size 64k;
    proxy_buffers 8 64k;
    proxy_busy_buffers_size 64k;
}

location ^~ /SOGo.woa/WebServerResources/ {
    alias %s/;
%s    expires max;
}

location ^~ /SOGo/WebServerResources/ {
    alias %s/;
%s    expires max;
}

location ^~ /.well-known/caldav {
%s    return 301 /SOGo/dav/;
}
location ^~ /.well-known/carddav {
%s    return 301 /SOGo/dav/;
}
location = /principals {
%s    return 301 /SOGo/dav/;
}
`, ipBlock, ipBlock, ipBlock, ipBlock, ipBlock, strings.TrimRight(resourcesDir, "/"), resAccess, strings.TrimRight(resourcesDir, "/"), resAccess, ipBlock, ipBlock, ipBlock)
}

// RenderSnappyMailNginx genera el snippet Nginx para SnappyMail en /webmail.
func RenderSnappyMailNginx(snappyRoot, phpSock string, restrictByIP bool, allowedIPs []string) string {
	if phpSock == "" {
		phpSock = "unix:/run/php/php-fpm.sock"
	}
	ipBlock := renderIPAccessBlock(restrictByIP, allowedIPs, "    ")
	return fmt.Sprintf(`# Gestionado por ServerMail — Webmail SnappyMail (/webmail)
client_max_body_size 50M;

location = /webmail {
%s    return 301 /webmail/;
}

location ^~ /webmail/ {
%s    alias %s/;
    index index.php;

    location ~ ^/webmail/(.+\.php)$ {
        alias %s/$1;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $request_filename;
        fastcgi_pass %s;
    }

    location ~ ^/webmail/(data|_data_)/ {
        deny all;
    }
    location ~ /\. {
        deny all;
    }
}
`, ipBlock, ipBlock, strings.TrimRight(snappyRoot, "/"), strings.TrimRight(snappyRoot, "/"), phpSock)
}

// RenderRoundcubeConfig genera el bloque de configuración PHP de ServerMail para Roundcube 1.6 (tema Elastic + ManageSieve).
func RenderRoundcubeConfig() string {
	return `<?php
// Gestionado por ServerMail — Configuración modular de Roundcube
$config['product_name'] = 'ServerMail Webmail';
$config['skin'] = 'elastic';
$config['default_charset'] = 'UTF-8';
$config['imap_host'] = 'tls://127.0.0.1:143';
$config['imap_conn_options'] = [
  'ssl' => [
    'verify_peer' => false,
    'verify_peer_name' => false,
    'allow_self_signed' => true,
  ],
];
$config['smtp_host'] = 'tls://127.0.0.1:587';
$config['smtp_user'] = '%u';
$config['smtp_pass'] = '%p';
$config['smtp_conn_options'] = [
  'ssl' => [
    'verify_peer' => false,
    'verify_peer_name' => false,
    'allow_self_signed' => true,
  ],
];
$config['managesieve_host'] = 'tls://127.0.0.1:4190';
$config['managesieve_conn_options'] = [
  'ssl' => [
    'verify_peer' => false,
    'verify_peer_name' => false,
    'allow_self_signed' => true,
  ],
];
$config['plugins'] = ['archive', 'zipdownload', 'managesieve'];
$config['enable_installer'] = false;
`
}

// SOGoDefaultWorkers es el número de workers SOGo recomendado para Webmail + CalDAV/CardDAV + ActiveSync.
const SOGoDefaultWorkers = 15

// RenderSOGoEnvFile genera /etc/default/sogo (Debian/Ubuntu) o /etc/sysconfig/sogo (RHEL/Fedora)
// para evitar que la unidad systemd sobreescriba WOWorkersCount con el valor por defecto PREFORK=3.
func RenderSOGoEnvFile(workers int) string {
	if workers < 3 {
		workers = SOGoDefaultWorkers
	}
	return fmt.Sprintf("# Gestionado por ServerMail — Workers SOGo para Webmail + Exchange ActiveSync\nPREFORK=%d\n", workers)
}

// RenderSOGoCron genera /etc/cron.d/servermail-sogo para expirar sesiones y enviar alarmas de calendario.
func RenderSOGoCron() string {
	return `# Gestionado por ServerMail — Mantenimiento SOGo (expiración de sesiones y alarmas por email)
* * * * * sogo /usr/sbin/sogo-tool expire-sessions 60 >/dev/null 2>&1
* * * * * sogo /usr/sbin/sogo-ealarms-notify >/dev/null 2>&1
`
}

// RenderSOGoConfig genera /etc/sogo/sogo.conf conectado a MariaDB sogo_view ({SSHA512}) y Dovecot/Postfix locales.
func RenderSOGoConfig(dbUser, dbPass, dbName string) string {
	return RenderSOGoConfigWithOptions(dbUser, dbPass, dbName, false)
}

// RenderSOGoConfigWithOptions genera /etc/sogo/sogo.conf con opción de aislar el directorio global
// entre dominios (isAddressBook = NO) sin alterar los UIDs (c_uid = email) de perfiles existentes.
func RenderSOGoConfigWithOptions(dbUser, dbPass, dbName string, isolateDomains bool) string {
	if dbName == "" {
		dbName = "servermail"
	}
	if dbUser == "" {
		dbUser = "servermail"
	}
	addrBook := "YES"
	if isolateDomains {
		addrBook = "NO"
	}
	baseDSN := fmt.Sprintf("mysql://%s:%s@127.0.0.1:3306/%s", dbUser, dbPass, dbName)
	return fmt.Sprintf(`/* Gestionado por ServerMail — Configuración SOGo integrada con MariaDB + Dovecot + Postfix */
{
  SOGoProfileURL = "%s/sogo_user_profile";
  OCSFolderInfoURL = "%s/sogo_folder_info";
  OCSSessionsFolderURL = "%s/sogo_sessions_folder";
  OCSEMailAlarmsFolderURL = "%s/sogo_alarms_folder";
  OCSAdminURL = "%s/sogo_admin";
  OCSCacheFolderURL = "%s/sogo_cache_folder";

  SOGoLanguage = SpanishSpain;
  SOGoTimeZone = Europe/Madrid;
  SOGoPageTitle = "ServerMail Webmail (SOGo)";
  SOGoMemcachedHost = "127.0.0.1";
  WOWorkersCount = %d;
  WOPort = 127.0.0.1:20000;
  WOWatchDogRequestTimeout = 60;
  SOGoTrustProxyAuthentication = NO;
  SOGoPasswordChangeEnabled = NO;
  SOGoEnableEMailAlarms = YES;

  /* Exchange ActiveSync (EAS) — Samsung Mail, Android, iOS, Outlook */
  /* No fijar SOGoMaximumSyncWindowSize ni SOGoMaximumSyncResponseSize:
     en Samsung Galaxy (One UI) provocan bucles SyncKey / contactos vacíos. */
  SOGoMaximumPingInterval = 3540;
  SOGoMaximumSyncInterval = 3540;
  SOGoInternalSyncInterval = 30;

  SOGoIMAPServer = "imaps://127.0.0.1:993/?tlsVerifyMode=allowInsecureLocalhost";
  SOGoIMAPAclStyle = rfc4314;
  SOGoIMAPAclConformsToIMAPExt = YES;
  SOGoSieveServer = "sieve://127.0.0.1:4190/?tls=YES&tlsVerifyMode=allowInsecureLocalhost";
  SOGoSieveScriptsEnabled = YES;
  SOGoVacationEnabled = YES;
  SOGoForwardEnabled = YES;

  SOGoMailingMechanism = smtp;
  /* Loopback 127.0.0.1:25 (permit_mynetworks + firma DKIM local Rspamd) para que funcionen
     tanto el envío desde webmail como los recordatorios por correo (sogo-ealarms-notify sin SASL). */
  SOGoSMTPServer = "127.0.0.1";
  WOSMTPTrustsUntrustedServer = YES;
  SOGoForceExternalLoginWithEmail = YES;
  SOGoMailAuxiliaryUserAccountsEnabled = YES;
  SOGoMailSpoolPath = "/var/spool/sogo";
  SOGoSentFolderName = Sent;
  SOGoTrashFolderName = Trash;
  SOGoDraftsFolderName = Drafts;
  SOGoJunkFolderName = Junk;

  SOGoUserSources = (
    {
      type = sql;
      id = servermail_users;
      viewURL = "%s/sogo_view";
      canAuthenticate = YES;
      isAddressBook = %s;
      displayName = "Directorio ServerMail";
      userPasswordAlgorithm = ssha512;
      prependPasswordScheme = YES;
      LoginFieldNames = (c_uid, mail);
    }
  );
}
`, baseDSN, baseDSN, baseDSN, baseDSN, baseDSN, baseDSN, SOGoDefaultWorkers, baseDSN, addrBook)
}

// WriteAllNginxSnippets escribe los 4 snippets Nginx (none, roundcube, sogo, snappymail) con control IP opcional.
func WriteAllNginxSnippets(p Paths, phpSock string, restrictByIP bool, allowedIPs []string) error {
	if err := os.MkdirAll(p.SnippetsDir, 0o755); err != nil {
		return err
	}
	files := map[string]string{
		SnippetFilename(EngineNone):       "# Webmail desactivado para este dominio (ServerMail)\n",
		SnippetFilename(EngineRoundcube):  RenderRoundcubeNginx(p.RoundcubeRoot, phpSock, restrictByIP, allowedIPs),
		SnippetFilename(EngineSOGo):       RenderSOGoNginx(p.SOGoResourcesDir, restrictByIP, allowedIPs),
		SnippetFilename(EngineSnappyMail): RenderSnappyMailNginx(p.SnappyMailRoot, phpSock, restrictByIP, allowedIPs),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(p.SnippetsDir, name), []byte(body), 0o644); err != nil {
			return fmt.Errorf("write snippet %s: %w", name, err)
		}
	}
	return nil
}

// WriteFail2BanConfigs escribe los filtros y jails Fail2Ban para los 3 motores webmail.
func WriteFail2BanConfigs(p Paths, cfg ServerConfig) error {
	_ = os.MkdirAll(p.Fail2BanFilterD, 0o755)
	_ = os.MkdirAll(p.Fail2BanJailD, 0o755)

	filters := map[string]string{
		"servermail-roundcube.conf": `[Definition]
failregex = ^.*IMAP Error: Login failed for .* against .* from <HOST>.*$
            ^.*Failed login for .* from <HOST> in session .*$
ignoreregex =
`,
		"servermail-sogo.conf": `[Definition]
failregex = ^.*SOGoRootPage Login from '<HOST>' for user .* might not have worked.*$
            ^.*SOGoRootPage Login for user .* might not have worked.*from '<HOST>'.*$
ignoreregex =
`,
		"servermail-snappymail.conf": `[Definition]
failregex = ^.*AUTH FAILED.*ip=<HOST>.*$
            ^.*Login failed for .* from <HOST>.*$
ignoreregex =
`,
	}
	for name, body := range filters {
		_ = os.WriteFile(filepath.Join(p.Fail2BanFilterD, name), []byte(body), 0o644)
	}

	var jb strings.Builder
	jb.WriteString("# Gestionado por ServerMail — Jails Fail2Ban de Webmail (Roundcube / SOGo / SnappyMail)\n")
	writeJail := func(name, filter, logPath string, enabled bool) {
		if enabled && fileExists(logPath) {
			fmt.Fprintf(&jb, "\n[%s]\nenabled = true\nport = http,https\nfilter = %s\nlogpath = %s\nmaxretry = 5\nfindtime = 600\nbantime = 3600\n",
				name, filter, logPath)
		} else {
			fmt.Fprintf(&jb, "\n[%s]\nenabled = false\n", name)
		}
	}
	writeJail("servermail-roundcube", "servermail-roundcube", "/var/log/roundcube/errors.log", cfg.EnableFail2Ban && cfg.RoundcubeEnabled)
	writeJail("servermail-sogo", "servermail-sogo", "/var/log/sogo/sogo.log", cfg.EnableFail2Ban && cfg.SOGoEnabled)
	writeJail("servermail-snappymail", "servermail-snappymail", "/var/lib/snappymail/data/_data_/_default_/logs/fail2ban.log", cfg.EnableFail2Ban && cfg.SnappyMailEnabled)

	return os.WriteFile(filepath.Join(p.Fail2BanJailD, "servermail-webmail.local"), []byte(jb.String()), 0o644)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

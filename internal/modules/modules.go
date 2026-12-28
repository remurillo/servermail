package modules

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

var f2bDurationRe = regexp.MustCompile(`^(-1|[1-9][0-9]*[smhdw]?)$`)

// AllowedLogwatchServices enumera los servicios seguros seleccionables en Logwatch.
var AllowedLogwatchServices = map[string]bool{
	"all":           true,
	"postfix":       true,
	"dovecot":       true,
	"sshd":          true,
	"fail2ban":      true,
	"zz-disk_space": true,
	"http":          true,
	"kernel":        true,
	"pam_unix":      true,
	"sudo":          true,
	"cron":          true,
}

// LogwatchConfig almacena la configuración del módulo opcional Logwatch.
type LogwatchConfig struct {
	Enabled   bool     `json:"enabled"`
	Frequency string   `json:"frequency"` // daily | weekly
	MailTo    string   `json:"mail_to"`
	MailFrom  string   `json:"mail_from"`
	Format    string   `json:"format"`   // html | text
	Detail    string   `json:"detail"`   // Low | Med | High
	Range     string   `json:"range"`    // yesterday | today | all
	Services  []string `json:"services"` // lista de AllowedLogwatchServices
}

// NetdataConfig almacena la configuración del módulo opcional Netdata.
type NetdataConfig struct {
	Enabled          bool     `json:"enabled"`
	MemoryMode       string   `json:"memory_mode"` // light | standard
	HistoryMB        int      `json:"history_mb"`  // solo usado en standard (32..2048)
	UpdateEvery      int      `json:"update_every"` // 1 | 2 | 5 segundos
	DisableCloud     bool     `json:"disable_cloud"`
	DisableTelemetry bool     `json:"disable_telemetry"`
	RestrictByIP     bool     `json:"restrict_by_ip"`
	AllowedIPs       []string `json:"allowed_ips"`
}

// Fail2BanConfig almacena la configuración del módulo opcional Fail2Ban.
type Fail2BanConfig struct {
	Enabled        bool     `json:"enabled"`
	MaxRetry       int      `json:"maxretry"`
	FindTime       string   `json:"findtime"`
	BanTime        string   `json:"bantime"`
	IgnoreIPs      []string `json:"ignore_ips"`
	JailPostfix    bool     `json:"jail_postfix"`
	JailDovecot    bool     `json:"jail_dovecot"`
	JailSSH        bool     `json:"jail_ssh"`
	JailServerMail bool     `json:"jail_servermail"`
	JailNginx      bool     `json:"jail_nginx"`
}

// UnboundConfig almacena la configuración del módulo opcional Unbound (resolver DNS recursivo local).
type UnboundConfig struct {
	Enabled         bool `json:"enabled"`
	IntegrateRspamd bool `json:"integrate_rspamd"`
	Prefetch        bool `json:"prefetch"`
	DoIPv6          bool `json:"do_ipv6"`
}

// ClamAVConfig almacena la configuración del módulo opcional ClamAV (antivirus de adjuntos con Rspamd).
type ClamAVConfig struct {
	Enabled         bool   `json:"enabled"`
	IntegrateRspamd bool   `json:"integrate_rspamd"`
	Action          string `json:"action"`      // reject | add_header
	MaxSizeMB       int    `json:"max_size_mb"` // 1..100 MB (por defecto 25)
}

// Config agrupa la configuración de todos los módulos opcionales de ServerMail.
type Config struct {
	Fail2Ban Fail2BanConfig `json:"fail2ban"`
	Logwatch LogwatchConfig `json:"logwatch"`
	Netdata  NetdataConfig  `json:"netdata"`
	Unbound  UnboundConfig  `json:"unbound"`
	ClamAV   ClamAVConfig   `json:"clamav"`
}

// Fail2BanStatus describe el estado en tiempo real de Fail2Ban en el servidor.
type Fail2BanStatus struct {
	Installed     bool           `json:"installed"`
	Enabled       bool           `json:"enabled"`
	ServiceActive bool           `json:"service_active"`
	ActiveJails   int            `json:"active_jails"`
	Version       string         `json:"version,omitempty"`
	Config        Fail2BanConfig `json:"config"`
}

// LogwatchStatus describe el estado en tiempo real de Logwatch en el servidor.
type LogwatchStatus struct {
	Installed  bool           `json:"installed"`
	Enabled    bool           `json:"enabled"`
	CronActive bool           `json:"cron_active"`
	Version    string         `json:"version,omitempty"`
	Config     LogwatchConfig `json:"config"`
}

// NetdataStatus describe el estado en tiempo real de Netdata en el servidor.
type NetdataStatus struct {
	Installed     bool          `json:"installed"`
	Enabled       bool          `json:"enabled"`
	ServiceActive bool          `json:"service_active"`
	MemoryRSSMB   float64       `json:"memory_rss_mb"`
	Version       string        `json:"version,omitempty"`
	URLPath       string        `json:"url_path"`
	Config        NetdataConfig `json:"config"`
}

// UnboundStatus describe el estado en tiempo real de Unbound en el servidor.
type UnboundStatus struct {
	Installed        bool          `json:"installed"`
	Enabled          bool          `json:"enabled"`
	ServiceActive    bool          `json:"service_active"`
	RspamdIntegrated bool          `json:"rspamd_integrated"`
	MemoryRSSMB      float64       `json:"memory_rss_mb"`
	ListeningAddr    string        `json:"listening_addr"`
	Version          string        `json:"version,omitempty"`
	Config           UnboundConfig `json:"config"`
}

// ClamAVStatus describe el estado en tiempo real del antivirus ClamAV en el servidor.
type ClamAVStatus struct {
	Installed        bool         `json:"installed"`
	Enabled          bool         `json:"enabled"`
	ServiceActive    bool         `json:"service_active"`
	RspamdIntegrated bool         `json:"rspamd_integrated"`
	MemoryRSSMB      float64      `json:"memory_rss_mb"`
	SocketPath       string       `json:"socket_path,omitempty"`
	Version          string       `json:"version,omitempty"`
	Config           ClamAVConfig `json:"config"`
}

// Status agrupa el estado de todos los módulos opcionales.
type Status struct {
	Fail2Ban Fail2BanStatus `json:"fail2ban"`
	Logwatch LogwatchStatus `json:"logwatch"`
	Netdata  NetdataStatus  `json:"netdata"`
	Unbound  UnboundStatus  `json:"unbound"`
	ClamAV   ClamAVStatus   `json:"clamav"`
}

// DefaultConfig devuelve la configuración inicial (Fail2Ban activo por defecto; Logwatch y Netdata desactivados).
func DefaultConfig() Config {
	return Config{
		Fail2Ban: Fail2BanConfig{
			Enabled:        true,
			MaxRetry:       5,
			FindTime:       "10m",
			BanTime:        "1h",
			IgnoreIPs:      []string{},
			JailPostfix:    true,
			JailDovecot:    true,
			JailSSH:        true,
			JailServerMail: true,
			JailNginx:      true,
		},
		Logwatch: LogwatchConfig{
			Enabled:   false,
			Frequency: "daily",
			MailTo:    "root",
			MailFrom:  "",
			Format:    "text",
			Detail:    "Med",
			Range:     "yesterday",
			Services:  []string{"postfix", "dovecot", "sshd", "fail2ban", "zz-disk_space", "http"},
		},
		Netdata: NetdataConfig{
			Enabled:          false,
			MemoryMode:       "light",
			HistoryMB:        128,
			UpdateEvery:      2,
			DisableCloud:     true,
			DisableTelemetry: true,
			RestrictByIP:     false,
			AllowedIPs:       []string{},
		},
		Unbound: UnboundConfig{
			Enabled:         false,
			IntegrateRspamd: true,
			Prefetch:        true,
			DoIPv6:          false,
		},
		ClamAV: ClamAVConfig{
			Enabled:         false,
			IntegrateRspamd: true,
			Action:          "reject",
			MaxSizeMB:       25,
		},
	}
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func validateEmailAddressOrRoot(addr string, allowRoot bool) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	if strings.ContainsAny(addr, "\r\n;|&$`\"'<>\\") {
		return fmt.Errorf("dirección de correo contiene caracteres no permitidos: %q", addr)
	}
	if allowRoot && strings.EqualFold(addr, "root") {
		return nil
	}
	if !strings.Contains(addr, "@") || strings.Contains(addr, " ") {
		return fmt.Errorf("dirección de correo inválida: %q", addr)
	}
	return nil
}

// ValidateLogwatchConfig valida y normaliza la configuración de Logwatch.
func ValidateLogwatchConfig(cfg *LogwatchConfig) error {
	cfg.Frequency = strings.ToLower(strings.TrimSpace(cfg.Frequency))
	if cfg.Frequency == "" {
		cfg.Frequency = "daily"
	}
	if cfg.Frequency != "daily" && cfg.Frequency != "weekly" {
		return fmt.Errorf("frecuencia inválida para Logwatch: %q (usa daily o weekly)", cfg.Frequency)
	}

	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	if cfg.Format == "" {
		cfg.Format = "text"
	}
	if cfg.Format != "html" && cfg.Format != "text" {
		return fmt.Errorf("formato inválido para Logwatch: %q (usa html o text)", cfg.Format)
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Detail)) {
	case "", "med", "medium", "5":
		cfg.Detail = "Med"
	case "low", "0":
		cfg.Detail = "Low"
	case "high", "10":
		cfg.Detail = "High"
	default:
		return fmt.Errorf("nivel de detalle inválido para Logwatch: %q (usa Low, Med o High)", cfg.Detail)
	}

	cfg.Range = strings.ToLower(strings.TrimSpace(cfg.Range))
	if cfg.Range == "" {
		cfg.Range = "yesterday"
	}
	if cfg.Range != "yesterday" && cfg.Range != "today" && cfg.Range != "all" {
		return fmt.Errorf("rango inválido para Logwatch: %q (usa yesterday, today o all)", cfg.Range)
	}

	cfg.MailTo = sanitizeSingleLine(cfg.MailTo)
	if cfg.MailTo == "" {
		cfg.MailTo = "root"
	}
	for _, part := range strings.Split(cfg.MailTo, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if err := validateEmailAddressOrRoot(p, true); err != nil {
			return fmt.Errorf("destinatario Logwatch: %w", err)
		}
	}

	cfg.MailFrom = sanitizeSingleLine(cfg.MailFrom)
	if cfg.MailFrom != "" {
		if err := validateEmailAddressOrRoot(cfg.MailFrom, false); err != nil {
			return fmt.Errorf("remitente Logwatch: %w", err)
		}
	}

	cleaned := make([]string, 0, len(cfg.Services))
	seen := make(map[string]bool)
	for _, raw := range cfg.Services {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || seen[s] {
			continue
		}
		if !AllowedLogwatchServices[s] {
			return fmt.Errorf("servicio Logwatch no permitido: %q", s)
		}
		seen[s] = true
		cleaned = append(cleaned, s)
	}
	if len(cleaned) == 0 {
		cleaned = []string{"postfix", "dovecot", "sshd", "fail2ban", "zz-disk_space"}
	}
	cfg.Services = cleaned
	return nil
}

// ValidateNetdataConfig valida y normaliza la configuración de Netdata.
func ValidateNetdataConfig(cfg *NetdataConfig) error {
	cfg.MemoryMode = strings.ToLower(strings.TrimSpace(cfg.MemoryMode))
	if cfg.MemoryMode == "" {
		cfg.MemoryMode = "light"
	}
	if cfg.MemoryMode != "light" && cfg.MemoryMode != "standard" {
		return fmt.Errorf("perfil de memoria inválido para Netdata: %q (usa light o standard)", cfg.MemoryMode)
	}

	if cfg.HistoryMB == 0 {
		cfg.HistoryMB = 128
	}
	if cfg.HistoryMB < 32 {
		cfg.HistoryMB = 32
	}
	if cfg.HistoryMB > 2048 {
		cfg.HistoryMB = 2048
	}

	switch cfg.UpdateEvery {
	case 0:
		cfg.UpdateEvery = 2
	case 1, 2, 5:
	default:
		return fmt.Errorf("intervalo de muestreo inválido para Netdata: %d (usa 1, 2 o 5)", cfg.UpdateEvery)
	}

	cleaned := make([]string, 0, len(cfg.AllowedIPs))
	seen := make(map[string]bool)
	for _, raw := range cfg.AllowedIPs {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		if net.ParseIP(s) == nil {
			if _, _, err := net.ParseCIDR(s); err != nil {
				return fmt.Errorf("IP o subred CIDR inválida en lista blanca de Netdata: %q", s)
			}
		}
		seen[s] = true
		cleaned = append(cleaned, s)
	}
	cfg.AllowedIPs = cleaned
	if cfg.RestrictByIP && len(cfg.AllowedIPs) == 0 {
		return fmt.Errorf("debes indicar al menos una IP o CIDR permitida si activas la restricción por IP de Netdata")
	}
	return nil
}

// ValidateFail2BanConfig valida y normaliza la configuración del módulo Fail2Ban.
func ValidateFail2BanConfig(cfg *Fail2BanConfig) error {
	if cfg.MaxRetry == 0 {
		cfg.MaxRetry = 5
	}
	if cfg.MaxRetry < 1 || cfg.MaxRetry > 50 {
		return fmt.Errorf("maxretry inválido para Fail2Ban: %d (rango 1..50)", cfg.MaxRetry)
	}
	cfg.FindTime = strings.ToLower(strings.TrimSpace(cfg.FindTime))
	if cfg.FindTime == "" {
		cfg.FindTime = "10m"
	}
	if !f2bDurationRe.MatchString(cfg.FindTime) || cfg.FindTime == "-1" {
		return fmt.Errorf("findtime inválido para Fail2Ban: %q (ej. 10m, 30m, 1h)", cfg.FindTime)
	}
	cfg.BanTime = strings.ToLower(strings.TrimSpace(cfg.BanTime))
	if cfg.BanTime == "" {
		cfg.BanTime = "1h"
	}
	if !f2bDurationRe.MatchString(cfg.BanTime) {
		return fmt.Errorf("bantime inválido para Fail2Ban: %q (ej. 1h, 24h, 7d o -1)", cfg.BanTime)
	}

	cleaned := make([]string, 0, len(cfg.IgnoreIPs))
	seen := make(map[string]bool)
	for _, raw := range cfg.IgnoreIPs {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		if net.ParseIP(s) == nil {
			if _, _, err := net.ParseCIDR(s); err != nil {
				return fmt.Errorf("IP o subred CIDR inválida en ignoreip de Fail2Ban: %q", s)
			}
		}
		seen[s] = true
		cleaned = append(cleaned, s)
	}
	cfg.IgnoreIPs = cleaned
	return nil
}

// ValidateUnboundConfig valida y normaliza la configuración del módulo Unbound.
func ValidateUnboundConfig(cfg *UnboundConfig) error {
	return nil
}

// ValidateClamAVConfig valida y normaliza la configuración del módulo antivirus ClamAV.
func ValidateClamAVConfig(cfg *ClamAVConfig) error {
	cfg.Action = strings.ToLower(strings.TrimSpace(cfg.Action))
	if cfg.Action == "" {
		cfg.Action = "reject"
	}
	if cfg.Action != "reject" && cfg.Action != "add_header" {
		return fmt.Errorf("acción inválida para ClamAV: %q (usa reject o add_header)", cfg.Action)
	}
	if cfg.MaxSizeMB <= 0 {
		cfg.MaxSizeMB = 25
	}
	if cfg.MaxSizeMB > 100 {
		cfg.MaxSizeMB = 100
	}
	return nil
}

// ValidateConfig valida todos los módulos.
func ValidateConfig(cfg *Config) error {
	if err := ValidateFail2BanConfig(&cfg.Fail2Ban); err != nil {
		return err
	}
	if err := ValidateLogwatchConfig(&cfg.Logwatch); err != nil {
		return err
	}
	if err := ValidateNetdataConfig(&cfg.Netdata); err != nil {
		return err
	}
	if err := ValidateUnboundConfig(&cfg.Unbound); err != nil {
		return err
	}
	return ValidateClamAVConfig(&cfg.ClamAV)
}

// IPAllowed comprueba si una IP cliente cumple la lista blanca (loopback siempre permitido).
func IPAllowed(ipStr string, allowed []string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, entry := range allowed {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		} else if aip := net.ParseIP(entry); aip != nil && aip.Equal(ip) {
			return true
		}
	}
	return false
}

// RenderLogwatchConfig genera /etc/logwatch/conf/logwatch.conf.
func RenderLogwatchConfig(cfg LogwatchConfig) string {
	var b strings.Builder
	b.WriteString("# Gestionado automáticamente por ServerMail — Módulo Logwatch\n")
	b.WriteString("Output = mail\n")
	fmt.Fprintf(&b, "Format = %s\n", cfg.Format)
	fmt.Fprintf(&b, "MailTo = %s\n", cfg.MailTo)
	if cfg.MailFrom != "" {
		fmt.Fprintf(&b, "MailFrom = %s\n", cfg.MailFrom)
	}
	fmt.Fprintf(&b, "Detail = %s\n", cfg.Detail)
	fmt.Fprintf(&b, "Range = %s\n", cfg.Range)

	hasAll := false
	for _, s := range cfg.Services {
		if s == "all" {
			hasAll = true
			break
		}
	}
	// Resetear siempre la lista Service heredada de /usr/share/logwatch/default.conf/logwatch.conf (que incluye Service = All)
	b.WriteString("Service =\n")
	if hasAll {
		b.WriteString("Service = All\n")
		b.WriteString("Service = -eximstats\n")
	} else {
		for _, s := range cfg.Services {
			fmt.Fprintf(&b, "Service = %s\n", s)
		}
	}
	return b.String()
}

// RenderLogwatchCron genera el script cron para /etc/cron.{daily|weekly}/servermail-logwatch.
func RenderLogwatchCron(cfg LogwatchConfig) string {
	return `#!/bin/sh
# Gestionado automáticamente por ServerMail — Módulo Logwatch
set -e
test -x /usr/sbin/logwatch || exit 0
exec /usr/sbin/logwatch --output mail
`
}

// RenderNetdataConfig genera /etc/netdata/netdata.conf blindado solo en 127.0.0.1:19999.
func RenderNetdataConfig(cfg NetdataConfig) string {
	var b strings.Builder
	b.WriteString("# Gestionado automáticamente por ServerMail — Módulo Netdata\n")
	b.WriteString("# Blindado en loopback (127.0.0.1:19999) — acceso exclusivo vía proxy autenticado /servermail/netdata/\n\n")
	b.WriteString("[global]\n")
	fmt.Fprintf(&b, "    update every = %d\n", cfg.UpdateEvery)
	if cfg.MemoryMode == "standard" {
		b.WriteString("    db = dbengine\n")
		fmt.Fprintf(&b, "    dbengine multihost disk space MB = %d\n", cfg.HistoryMB)
		b.WriteString("    page cache size MB = 32\n")
	} else {
		// Perfil ligero para VPS pequeños (1-2 GB RAM): solo RAM acotada (~30-60 min)
		b.WriteString("    db = ram\n")
		b.WriteString("    history = 1800\n")
	}
	b.WriteString("\n[web]\n")
	b.WriteString("    bind to = 127.0.0.1:19999\n")
	b.WriteString("    allow connections from = localhost 127.0.0.1 ::1\n")
	b.WriteString("    allow dashboard from = localhost 127.0.0.1 ::1\n")
	b.WriteString("    enable gzip compression = yes\n")

	if cfg.DisableTelemetry {
		b.WriteString("\n[ml]\n")
		b.WriteString("    enabled = no\n")
	}
	return b.String()
}

// RenderNetdataCloudConfig genera /var/lib/netdata/cloud.d/cloud.conf.
func RenderNetdataCloudConfig(disableCloud bool) string {
	state := "yes"
	if disableCloud {
		state = "no"
	}
	return fmt.Sprintf("# Gestionado automáticamente por ServerMail\n[global]\n    enabled = %s\n", state)
}

// RenderFail2BanFilter devuelve el filtro /etc/fail2ban/filter.d/servermail.conf.
func RenderFail2BanFilter() string {
	return `# ServerMail — Filtro Fail2Ban para intentos fallidos en el panel web (/api/v1/auth/login)
[Definition]
failregex = AUTH_FAIL ip=<HOST> user=.*$
            AUTH_2FA_FAIL ip=<HOST> user=.*$
ignoreregex =
`
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// RenderFail2BanJailLocal genera /etc/fail2ban/jail.d/servermail.local con los parámetros y jails elegidos.
func RenderFail2BanJailLocal(cfg Fail2BanConfig) string {
	ignoreParts := []string{"127.0.0.1/8", "::1"}
	for _, ip := range cfg.IgnoreIPs {
		if ip != "127.0.0.1" && ip != "127.0.0.1/8" && ip != "::1" {
			ignoreParts = append(ignoreParts, ip)
		}
	}
	var b strings.Builder
	b.WriteString("# Gestionado automáticamente por ServerMail — Módulo Fail2Ban\n")
	b.WriteString("[DEFAULT]\n")
	fmt.Fprintf(&b, "ignoreip = %s\n", strings.Join(ignoreParts, " "))
	fmt.Fprintf(&b, "maxretry = %d\n", cfg.MaxRetry)
	fmt.Fprintf(&b, "findtime = %s\n", cfg.FindTime)
	fmt.Fprintf(&b, "bantime = %s\n\n", cfg.BanTime)

	fmt.Fprintf(&b, "[sshd]\nenabled = %s\nbackend = systemd\n\n", boolStr(cfg.JailSSH))
	fmt.Fprintf(&b, "[postfix]\nenabled = %s\nbackend = systemd\n\n", boolStr(cfg.JailPostfix))
	fmt.Fprintf(&b, "[postfix-sasl]\nenabled = %s\nbackend = systemd\n\n", boolStr(cfg.JailPostfix))
	fmt.Fprintf(&b, "[dovecot]\nenabled = %s\nbackend = systemd\n\n", boolStr(cfg.JailDovecot))
	fmt.Fprintf(&b, "[nginx-http-auth]\nenabled = %s\nlogencoding = iso-8859-1\n\n", boolStr(cfg.JailNginx))
	fmt.Fprintf(&b, "[servermail]\nenabled = %s\nbackend = systemd\njournalmatch = _SYSTEMD_UNIT=servermail-server.service\nport = http,https\nfilter = servermail\nmaxretry = %d\nfindtime = %s\nbantime = %s\n",
		boolStr(cfg.JailServerMail), cfg.MaxRetry, cfg.FindTime, cfg.BanTime)
	return b.String()
}

func yesNoStr(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// RenderUnboundConfig genera 99-servermail.conf para Unbound blindado exclusivamente en 127.0.0.1:53.
// Si includeInterface es false (p. ej. Fedora donde /etc/unbound/unbound.conf ya declara interface: localhost),
// se evita duplicar la directiva interface:.
func RenderUnboundConfig(cfg UnboundConfig, includeInterface bool) string {
	var b strings.Builder
	b.WriteString("# Gestionado automáticamente por ServerMail — Módulo Unbound (Resolver DNS Local)\n")
	b.WriteString("# Blindado en loopback (127.0.0.1:53) — nunca expuesto al exterior\n")
	b.WriteString("server:\n")
	if includeInterface {
		b.WriteString("    interface: 127.0.0.1\n")
		b.WriteString("    port: 53\n")
		b.WriteString("    access-control: 127.0.0.0/8 allow\n")
		b.WriteString("    access-control: 0.0.0.0/0 refuse\n")
	}
	b.WriteString("    do-ip4: yes\n")
	fmt.Fprintf(&b, "    do-ip6: %s\n", yesNoStr(cfg.DoIPv6))
	b.WriteString("    do-udp: yes\n")
	b.WriteString("    do-tcp: yes\n")
	b.WriteString("    hide-identity: yes\n")
	b.WriteString("    hide-version: yes\n")
	b.WriteString("    harden-glue: yes\n")
	b.WriteString("    harden-dnssec-stripped: yes\n")
	fmt.Fprintf(&b, "    qname-minimisation: %s\n", yesNoStr(cfg.Prefetch))
	fmt.Fprintf(&b, "    prefetch: %s\n", yesNoStr(cfg.Prefetch))
	b.WriteString("    cache-min-ttl: 60\n")
	b.WriteString("    cache-max-ttl: 86400\n")
	b.WriteString("    msg-cache-size: 16m\n")
	b.WriteString("    rrset-cache-size: 32m\n")
	b.WriteString("    num-threads: 1\n")
	return b.String()
}

// RenderRspamdDNSOptions genera /etc/rspamd/local.d/options.inc apuntando Rspamd al resolver Unbound local.
func RenderRspamdDNSOptions() string {
	return `# Gestionado automáticamente por ServerMail — Módulo Unbound (Resolver DNS Local)
dns {
    nameserver = ["127.0.0.1:53:10"];
}
`
}

// RenderRspamdAntivirusConf genera /etc/rspamd/local.d/antivirus.conf conectando Rspamd a clamd.
func RenderRspamdAntivirusConf(cfg ClamAVConfig, socketPath string) string {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = "/run/clamav/clamd.ctl"
	}
	action := "reject"
	if cfg.Action == "add_header" {
		action = "add header"
	}
	maxBytes := cfg.MaxSizeMB * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = 25 * 1024 * 1024
	}
	return fmt.Sprintf(`# Gestionado automáticamente por ServerMail — Módulo Antivirus ClamAV
clamav {
    action = "%s";
    message = '${SCANNER}: virus encontrado: "${VIRUS}"';
    scan_mime_parts = true;
    scan_text_mime = false;
    symbol = "CLAM_VIRUS";
    type = "clamav";
    servers = "%s";
    max_size = %d;
    log_clean = false;
    timeout = 15.0;
    retransmits = 2;
}
`, action, socketPath, maxBytes)
}

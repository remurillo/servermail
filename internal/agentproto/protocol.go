package agentproto

import (
	"encoding/json"

	"servermail.es/servermail/internal/syshealth"
)

// Action define únicamente operaciones tipadas y permitidas en servermail-agent.
// Nunca se aceptan comandos shell arbitrarios.
type Action string

const (
	ActionPing               Action = "ping"
	ActionDomainGenerateDKIM Action = "domain.generate_dkim"
	ActionDomainImportDKIM   Action = "domain.import_dkim"
	ActionDomainApplyConfig  Action = "domain.apply_config"
	ActionDomainIssueSSL         Action = "domain.issue_ssl"
	ActionDomainInspectSSL       Action = "domain.inspect_ssl"
	ActionDomainInstallCustomSSL Action = "domain.install_custom_ssl"
	ActionDomainDeleteSSL        Action = "domain.delete_ssl"
	ActionDomainRemoveConfig Action = "domain.remove_config"
	ActionServiceStatus      Action = "service.status"
	ActionServiceReload      Action = "service.reload"
	ActionServiceRestart     Action = "service.restart"
	ActionServiceToggle      Action = "service.toggle"
	ActionSystemMetrics       Action = "system.metrics"
	ActionSystemUpdatesApply  Action = "system.updates_apply"
	ActionSystemUpdatesStatus Action = "system.updates_status"
	ActionSystemConfigCheck   Action = "system.config_check"
	ActionSystemReboot       Action = "system.reboot"
	ActionDNSVerify          Action = "dns.verify"
	ActionMailQueueList      Action = "mailq.list"
	ActionMailQueueFlush     Action = "mailq.flush"
	ActionLogsTail           Action = "logs.tail"
	ActionFail2BanStatus     Action = "fail2ban.status"
	ActionFail2BanBan        Action = "fail2ban.ban"
	ActionFail2BanBanAll     Action = "fail2ban.ban_all"
	ActionFail2BanUnban      Action = "fail2ban.unban"
	ActionFail2BanIPDetail   Action = "fail2ban.ip_detail"
	ActionShieldStatus       Action = "shield.status"
	ActionShieldApply        Action = "shield.apply"
	ActionBackupExport       Action = "backup.export"
	ActionBackupRestore      Action = "backup.restore"
	ActionBackupConfigApply  Action = "backup.config_apply"
	ActionBackupList         Action = "backup.list"
	ActionBackupRun          Action = "backup.run"
	ActionBackupDelete       Action = "backup.delete"
	ActionBackupUpload       Action = "backup.upload"
	ActionRspamdSyncPolicy   Action = "rspamd.sync_policy"
	ActionSieveWriteVacation Action = "sieve.write_vacation"
	ActionQuotaGet           Action = "quota.get"
	ActionQuarantinePreview  Action = "quarantine.preview"
	ActionQuarantineRelease  Action = "quarantine.release"
	ActionQuarantineDelete   Action = "quarantine.delete"
	ActionWebmailStatus        Action = "webmail.status"
	ActionWebmailConfigure     Action = "webmail.configure"
	ActionWebmailUninstall     Action = "webmail.uninstall"
	ActionSOGoReset2FA         Action = "sogo.reset_2fa"
	ActionLDAPApply            Action = "ldap.apply"
	ActionModulesStatus        Action = "modules.status"
	ActionModulesApplyFail2Ban Action = "modules.apply_fail2ban"
	ActionModulesApplyLogwatch Action = "modules.apply_logwatch"
	ActionModulesRunLogwatch Action = "modules.run_logwatch"
	ActionModulesApplyNetdata Action = "modules.apply_netdata"
	ActionModulesApplyUnbound  Action = "modules.apply_unbound"
	ActionModulesApplyClamAV   Action = "modules.apply_clamav"
	ActionModulesUninstall     Action = "modules.uninstall"
	ActionLastLoginsCollect    Action = "mail.last_logins"
	ActionPostfixSyncRelays    Action = "postfix.sync_relays"
	ActionDovecotMasterUser    Action = "dovecot.master_user"
)

// Request es el sobre JSON enviado desde servermail-server a servermail-agent vía Unix socket.
type Request struct {
	ID      string          `json:"id"`
	Action  Action          `json:"action"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Response es la respuesta JSON devuelta por servermail-agent.
type Response struct {
	ID    string          `json:"id"`
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

// DomainDKIMPayload representa los datos para generar o importar una clave DKIM en Rspamd.
type DomainDKIMPayload struct {
	Domain        string `json:"domain"`
	Selector      string `json:"selector"`
	PrivateKeyPEM string `json:"private_key_pem,omitempty"` // solo en domain.import_dkim
}

// DomainApplyPayload aplica configuración modular (SNI Postfix/Dovecot, Nginx, Webmail, Rspamd).
type DomainApplyPayload struct {
	Domain        string `json:"domain"`
	MailHostname  string `json:"mail_hostname"`
	HasSSL        bool   `json:"has_ssl"`
	WebmailEngine string `json:"webmail_engine,omitempty"` // none | roundcube | sogo | snappymail
}

// ServiceReloadPayload solicita recarga segura (reload) de servicios permitidos.
type ServiceReloadPayload struct {
	Services []string `json:"services"` // postfix, dovecot, rspamd, nginx, fail2ban
}

// ServiceRestartPayload solicita el reinicio (restart) de un servicio permitido del stack.
type ServiceRestartPayload struct {
	Service string `json:"service"` // postfix, dovecot, rspamd, redis-server, nginx, mariadb, fail2ban, sogo, memcached
}

// SystemUpdatesApplyResult devuelve el estado o resumen tras lanzar/completar actualizaciones
// del sistema junto con la validación automática de sintaxis de Postfix, Dovecot, Rspamd y Nginx.
type SystemUpdatesApplyResult struct {
	OK             bool                            `json:"ok"`
	Async          bool                            `json:"async,omitempty"`
	JobID          string                          `json:"job_id,omitempty"`
	State          string                          `json:"state,omitempty"` // idle | running | done | error
	PackageManager string                          `json:"package_manager,omitempty"`
	StartedAt      string                          `json:"started_at,omitempty"`
	FinishedAt     string                          `json:"finished_at,omitempty"`
	ExitCode       int                             `json:"exit_code,omitempty"`
	Error          string                          `json:"error,omitempty"`
	Output         string                          `json:"output"`
	ConfigOK       bool                            `json:"config_ok"`
	ConfigChecks   []syshealth.ConfigCheckResult   `json:"config_checks,omitempty"`
	StackVersions  []syshealth.StackServiceVersion `json:"stack_versions,omitempty"`
}

// SystemConfigCheckResult devuelve el diagnóstico bajo demanda de sintaxis y versiones del stack.
type SystemConfigCheckResult struct {
	CheckedAt     string                          `json:"checked_at"`
	AllOK         bool                            `json:"all_ok"`
	Checks        []syshealth.ConfigCheckResult   `json:"checks"`
	StackVersions []syshealth.StackServiceVersion `json:"stack_versions,omitempty"`
}

// ServiceTogglePayload activa o desactiva un servicio opcional permitido (p. ej. fail2ban).
type ServiceTogglePayload struct {
	Service string `json:"service"`
	Enabled bool   `json:"enabled"`
}

// PingResult devuelve estado básico y versión del agente privilegiado.
type PingResult struct {
	Version string `json:"version"`
	Status  string `json:"status"`
}

// ServiceInfo describe el estado systemd de un servicio gestionado.
type ServiceInfo struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
	State  string `json:"state"`
}

// ServiceStatusResult contiene el estado de los servicios del stack de correo.
type ServiceStatusResult struct {
	Services []ServiceInfo `json:"services"`
}

// DKIMResult devuelve la clave pública generada o importada para publicar en DNS.
type DKIMResult struct {
	Domain       string `json:"domain"`
	Selector     string `json:"selector"`
	PublicKeyB64 string `json:"public_key_b64"`
	TXTRecord    string `json:"txt_record"`
	KeyPath      string `json:"key_path"`
}

// DomainIssueSSLPayload solicita la emisión de certificado Let's Encrypt y activación SNI.
type DomainIssueSSLPayload struct {
	Domain        string `json:"domain"`
	MailHostname  string `json:"mail_hostname"`
	Email         string `json:"email,omitempty"`
	WebmailEngine string `json:"webmail_engine,omitempty"`
}

// DomainInstallCustomSSLPayload instala un certificado SSL comercial/propio validado en el dominio.
type DomainInstallCustomSSLPayload struct {
	Domain        string `json:"domain"`
	MailHostname  string `json:"mail_hostname"`
	CertPEM       string `json:"cert_pem"`
	ChainPEM      string `json:"chain_pem,omitempty"`
	KeyPEM        string `json:"key_pem"`
	WebmailEngine string `json:"webmail_engine,omitempty"`
}

// DomainDeleteSSLPayload solicita la eliminación del certificado Let's Encrypt y desactivación SNI/HTTPS.
type DomainDeleteSSLPayload struct {
	Domain       string `json:"domain"`
	MailHostname string `json:"mail_hostname"`
}

// DomainInspectSSLPayload consulta los metadatos (SANs, emisor, expiración) del certificado activo.
type DomainInspectSSLPayload struct {
	MailHostname string `json:"mail_hostname"`
}

// SSLResult devuelve el estado y fecha de expiración tras emitir/comprobar un certificado.
type SSLResult struct {
	MailHostname string   `json:"mail_hostname"`
	Provider     string   `json:"provider,omitempty"` // letsencrypt | custom
	Issuer       string   `json:"issuer,omitempty"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
	DNSNames     []string `json:"dns_names,omitempty"`
	Active       bool     `json:"active"`
}

// DomainRemovePayload elimina configuraciones modulares (Nginx, Dovecot SNI, Postfix map, DKIM y SSL).
type DomainRemovePayload struct {
	Domain       string `json:"domain"`
	MailHostname string `json:"mail_hostname"`
	Selector     string `json:"selector,omitempty"`
	KeepDKIM     bool   `json:"keep_dkim,omitempty"` // true al enviar a papelera (conserva DKIM y SSL para restaurar)
	PurgeSSL     bool   `json:"purge_ssl,omitempty"` // true al purgar definitivamente (borra también certificado Let's Encrypt)
}

// MailQueueItem representa un mensaje pendiente en la cola de Postfix (postqueue -j).
type MailQueueItem struct {
	QueueID     string   `json:"queue_id"`
	QueueName   string   `json:"queue_name"`
	ArrivalTime int64    `json:"arrival_time"`
	MessageSize int64    `json:"message_size"`
	Sender      string   `json:"sender"`
	Recipients  []string `json:"recipients"`
	DelayReason string   `json:"delay_reason,omitempty"`
}

// MailQueueResult devuelve los elementos actuales en la cola de Postfix.
type MailQueueResult struct {
	Count int             `json:"count"`
	Items []MailQueueItem `json:"items"`
}

// LogsTailPayload solicita las últimas líneas de journalctl de una unidad permitida.
type LogsTailPayload struct {
	Unit  string `json:"unit"`  // postfix, dovecot, rspamd, nginx, fail2ban, all
	Lines int    `json:"lines"` // 20..300
}

// LogsTailResult contiene las líneas de log devueltas por el agente.
type LogsTailResult struct {
	Unit  string   `json:"unit"`
	Lines []string `json:"lines"`
}

// Fail2BanJailStatus describe el estado de una jail activa de Fail2Ban.
type Fail2BanJailStatus struct {
	Name            string   `json:"name"`
	CurrentlyFailed int      `json:"currently_failed"`
	TotalFailed     int      `json:"total_failed"`
	CurrentlyBanned int      `json:"currently_banned"`
	TotalBanned     int      `json:"total_banned"`
	BannedIPs       []string `json:"banned_ips"`
}

// Fail2BanAttacker describe una IP con intentos fallidos recientes aún sin banear.
type Fail2BanAttacker struct {
	IP                 string `json:"ip"`
	Jail               string `json:"jail"`
	Attempts           int    `json:"attempts"`
	RecentHourAttempts int    `json:"recent_hour_attempts"`
	LastSeen           string `json:"last_seen"`
	IPv4Slash24        string `json:"ipv4_slash24,omitempty"`
	Severity           string `json:"severity"` // low, warning, critical
}

// Fail2BanStatusResult agrupa el estado completo de Fail2Ban, jails, atacantes y eventos.
type Fail2BanStatusResult struct {
	ServiceActive         bool                 `json:"service_active"`
	TotalCurrentlyBanned  int                  `json:"total_currently_banned"`
	TotalCurrentlyFailed  int                  `json:"total_currently_failed"`
	TotalHistoricalBanned int                  `json:"total_historical_banned"`
	Jails                 []Fail2BanJailStatus `json:"jails"`
	UnbannedAttackers     []Fail2BanAttacker   `json:"unbanned_attackers"`
	RecentEvents          []string             `json:"recent_events"`
}

// Fail2BanTargetPayload identifica una jail y una IP/CIDR para banear o desbanear.
type Fail2BanTargetPayload struct {
	Jail   string `json:"jail"`
	Target string `json:"target"`
}

// Fail2BanBanAllPayload solicita banear múltiples IPs en una sola operación.
type Fail2BanBanAllPayload struct {
	Targets []Fail2BanTargetPayload `json:"targets"`
}

// Fail2BanBanAllResult informa cuántas IPs se bloquearon y si hubo errores.
type Fail2BanBanAllResult struct {
	BannedCount int      `json:"banned_count"`
	Errors      []string `json:"errors,omitempty"`
}

// Fail2BanIPDetailPayload solicita el detalle de logs de una IP atacante.
type Fail2BanIPDetailPayload struct {
	IP string `json:"ip"`
}

// Fail2BanIPDetailResult contiene el diagnóstico de logs para una IP concreta.
type Fail2BanIPDetailResult struct {
	IP     string `json:"ip"`
	Output string `json:"output"`
}

// SieveVacationPayload escribe o elimina la regla Sieve de vacaciones en el Maildir del usuario.
type SieveVacationPayload struct {
	Email       string `json:"email"`
	StorageBase string `json:"storage_base"`
	Maildir     string `json:"maildir"`
	Script      string `json:"script"`
	Enabled     bool   `json:"enabled"`
}

// QuotaGetPayload solicita el uso real de cuota de un buzón vía doveadm.
type QuotaGetPayload struct {
	Email string `json:"email"`
}

// QuotaGetResult devuelve bytes y mensajes usados reportados por Dovecot.
type QuotaGetResult struct {
	Email      string `json:"email"`
	UsedBytes  int64  `json:"used_bytes"`
	QuotaBytes int64  `json:"quota_bytes"`
	Messages   int64  `json:"messages"`
}

// QuarantineFilePayload identifica un fichero .eml dentro del almacén de cuarentena.
type QuarantineFilePayload struct {
	StoragePath string `json:"storage_path"`
}

// QuarantineReleasePayload solicita liberar un correo en cuarentena hacia el destinatario.
type QuarantineReleasePayload struct {
	StoragePath string `json:"storage_path"`
	Sender      string `json:"sender"`
	Recipient   string `json:"recipient"`
}

// ModulesRunLogwatchPayload ejecuta Logwatch bajo demanda (envío por correo o vista previa).
type ModulesRunLogwatchPayload struct {
	Mode   string          `json:"mode"` // mail | preview
	Config json.RawMessage `json:"config,omitempty"`
}

// ModulesRunLogwatchResult devuelve el resultado o texto de vista previa de Logwatch.
type ModulesRunLogwatchResult struct {
	Mode   string `json:"mode"`
	SentTo string `json:"sent_to,omitempty"`
	Output string `json:"output,omitempty"`
}

// ModulesUninstallPayload solicita desinstalar por completo un módulo opcional permitido.
type ModulesUninstallPayload struct {
	Module string `json:"module"` // fail2ban | logwatch | netdata
}

// WebmailUninstallPayload solicita desinstalar por completo un motor de webmail permitido.
type WebmailUninstallPayload struct {
	Engine string `json:"engine"` // roundcube | sogo | snappymail
}

// SOGoReset2FAPayload solicita desactivar el doble factor (TOTP) de un buzón en SOGo.
type SOGoReset2FAPayload struct {
	Email string `json:"email"`
}

// SOGoReset2FAResult resume el resultado del reseteo 2FA en SOGo, memcached y Fail2Ban.
type SOGoReset2FAResult struct {
	Email              string   `json:"email"`
	SOGoInstalled      bool     `json:"sogo_installed"`
	SOGoReset          bool     `json:"sogo_reset"`
	Method             string   `json:"method,omitempty"` // sogo-tool | mariadb | none
	MemcachedRestarted bool     `json:"memcached_restarted"`
	Fail2BanBannedIPs  []string `json:"fail2ban_banned_ips,omitempty"`
}

// LastLoginEvent representa el último acceso detectado de un buzón en Dovecot.
type LastLoginEvent struct {
	Email   string `json:"email"`
	Service string `json:"service"` // imap | pop3 | managesieve
	IP      string `json:"ip"`
	At      string `json:"at"` // RFC3339
}

// LastLoginsResult devuelve los accesos recientes recopilados desde journalctl de Dovecot.
type LastLoginsResult struct {
	Events []LastLoginEvent `json:"events"`
}

// SMTPRelayRule define un relay SMTP autenticado por dominio (ej. Amazon SES, Brevo, Mailgun).
type SMTPRelayRule struct {
	Domain    string `json:"domain"` // dominio (ej. ejemplo.com)
	RelayHost string `json:"relay_host"`
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
}

// PostfixSyncRelaysPayload sincroniza sender_dependent_relayhost_maps y smtp_sasl_password_maps en Postfix.
type PostfixSyncRelaysPayload struct {
	Rules []SMTPRelayRule `json:"rules"`
}

// DovecotMasterUserPayload activa o desactiva el usuario maestro de Dovecot (para imapsync / auditoría).
type DovecotMasterUserPayload struct {
	Enabled      bool   `json:"enabled"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash,omitempty"` // {SSHA512}...
	Separator    string `json:"separator,omitempty"`     // por defecto "*"
}

// DovecotMasterUserResult devuelve el estado aplicado del Master User de Dovecot.
type DovecotMasterUserResult struct {
	Enabled   bool   `json:"enabled"`
	Username  string `json:"username,omitempty"`
	Separator string `json:"separator"`
}

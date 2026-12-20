package domain

import "time"

// Role define el nivel de permisos RBAC dentro de ServerMail.
type Role string

const (
	RoleGlobalAdmin Role = "global_admin"
	RoleDomainAdmin Role = "domain_admin"
	RoleMailboxUser Role = "mailbox_user"
)

// SSLStatus representa el estado del certificado TLS de un dominio.
type SSLStatus string

const (
	SSLStatusPending  SSLStatus = "pending"
	SSLStatusActive   SSLStatus = "active"
	SSLStatusExpiring SSLStatus = "expiring"
	SSLStatusError    SSLStatus = "error"
)

// DMARCPolicy representa el nivel progresivo de política DMARC.
type DMARCPolicy string

const (
	DMARCNone       DMARCPolicy = "none"
	DMARCQuarantine DMARCPolicy = "quarantine"
	DMARCReject     DMARCPolicy = "reject"
)

// ServiceFlags controla qué protocolos y servicios están permitidos.
type ServiceFlags struct {
	EnableSMTP        bool `json:"enable_smtp"`
	EnableSMTPSecured bool `json:"enable_smtp_secured"`
	EnableIMAP        bool `json:"enable_imap"`
	EnableIMAPSecured bool `json:"enable_imap_secured"`
	EnablePOP3        bool `json:"enable_pop3"`
	EnablePOP3Secured bool `json:"enable_pop3_secured"`
	EnableSieve       bool `json:"enable_sieve"`
	EnableWebmail     bool `json:"enable_webmail"`
	EnableActiveSync  bool `json:"enable_activesync"`
}

// DefaultServiceFlags devuelve los servicios activados por defecto.
func DefaultServiceFlags() ServiceFlags {
	return ServiceFlags{
		EnableSMTP:        true,
		EnableSMTPSecured: true,
		EnableIMAP:        true,
		EnableIMAPSecured: true,
		EnablePOP3:        true,
		EnablePOP3Secured: true,
		EnableSieve:       true,
		EnableWebmail:     true,
		EnableActiveSync:  true,
	}
}

// ThrottleConfig define límites de envío/recepción (0 = sin límite / hereda global).
type ThrottleConfig struct {
	Enabled          bool   `json:"enabled"`
	MaxMsgsPerHour   uint32 `json:"max_msgs_per_hour"`
	MaxMsgsPerDay    uint32 `json:"max_msgs_per_day"`
	MaxRecipients    uint32 `json:"max_recipients"`
	MaxMessageSizeMB uint32 `json:"max_message_size_mb"`
}

// GlobalAntispamPolicy define los ajustes globales de greylisting, throttling, adjuntos y retención.
type GlobalAntispamPolicy struct {
	GreylistingEnabled        bool           `json:"greylisting_enabled"`
	GreylistExpireDays        int            `json:"greylist_expire_days"`
	GreylistTimeoutSec        int            `json:"greylist_timeout_sec"`
	SpamAddHeaderScore        float64        `json:"spam_add_header_score"`
	SpamGreylistScore         float64        `json:"spam_greylist_score"`
	SpamQuarantineScore       float64        `json:"spam_quarantine_score"`
	SpamRejectScore           float64        `json:"spam_reject_score"`
	Throttle                  ThrottleConfig `json:"throttle"`
	MailLogRetentionDay       int            `json:"mail_log_retention_days"`
	BlockDangerousAttachments bool           `json:"block_dangerous_attachments"`
	BlockedExtensions         []string       `json:"blocked_extensions"`
	TrashRetentionDays        int            `json:"trash_retention_days"` // 0 = desactivado
	JunkRetentionDays         int            `json:"junk_retention_days"`  // 0 = desactivado
}

// DefaultBlockedExtensions devuelve la lista recomendada de extensiones peligrosas.
func DefaultBlockedExtensions() []string {
	return []string{"exe", "bat", "cmd", "com", "scr", "pif", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "msi", "hta", "iso"}
}

// DefaultGlobalAntispamPolicy devuelve valores seguros recomendados para Rspamd.
func DefaultGlobalAntispamPolicy() GlobalAntispamPolicy {
	return GlobalAntispamPolicy{
		GreylistingEnabled:  true,
		GreylistExpireDays:  1,
		GreylistTimeoutSec:  300,
		SpamAddHeaderScore:  6.0,
		SpamGreylistScore:   4.0,
		SpamQuarantineScore: 10.0,
		SpamRejectScore:     15.0,
		Throttle: ThrottleConfig{
			Enabled:          true,
			MaxMsgsPerHour:   200,
			MaxMsgsPerDay:    1000,
			MaxRecipients:    50,
			MaxMessageSizeMB: 50,
		},
		MailLogRetentionDay:       30,
		BlockDangerousAttachments: false,
		BlockedExtensions:         DefaultBlockedExtensions(),
		TrashRetentionDays:        0,
		JunkRetentionDays:         0,
	}
}

// Domain representa un dominio de correo gestionado por ServerMail.
type Domain struct {
	Domain             string         `json:"domain"`
	MailHostname       string         `json:"mail_hostname"`
	Description        string         `json:"description"`
	Transport          string         `json:"transport"`
	MaxQuotaMB         uint64         `json:"max_quota_mb"`
	DefaultUserQuotaMB uint64         `json:"default_user_quota_mb"`
	MaxUsers           uint32         `json:"max_users"`
	MaxAliases         uint32         `json:"max_aliases"`
	DKIMSelector       string         `json:"dkim_selector"`
	DKIMPublicKey      string         `json:"dkim_public_key,omitempty"`
	SSLStatus          SSLStatus      `json:"ssl_status"`
	SSLProvider        string         `json:"ssl_provider"` // letsencrypt | custom
	SSLIssuer          string         `json:"ssl_issuer,omitempty"`
	SSLExpiresAt       *time.Time     `json:"ssl_expires_at,omitempty"`
	DMARCPolicy        DMARCPolicy    `json:"dmarc_policy"`
	DMARCRua           string         `json:"dmarc_rua,omitempty"`
	DMARCRuf           string         `json:"dmarc_ruf,omitempty"`
	GreylistingEnabled bool           `json:"greylisting_enabled"`
	WebmailEngine      string         `json:"webmail_engine"` // inherit | none | roundcube | sogo | snappymail
	Throttle           ThrottleConfig `json:"throttle"`
	Services           ServiceFlags   `json:"services"`
	Active             bool           `json:"active"`
	DeletedAt          *time.Time     `json:"deleted_at,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

// Mailbox representa una cuenta de correo virtual.
type Mailbox struct {
	Email               string         `json:"email"`
	Domain              string         `json:"domain"`
	LocalPart           string         `json:"local_part"`
	PasswordHash        string         `json:"-"`
	DisplayName         string         `json:"display_name"`
	QuotaMB             uint64         `json:"quota_mb"`
	UsedBytes           int64          `json:"used_bytes"`
	UsedMessages        int64          `json:"used_messages"`
	StorageBase         string         `json:"storage_base"`
	Maildir             string         `json:"maildir"`
	Transport           string         `json:"transport,omitempty"`
	SpamPolicy          string         `json:"spam_policy"`
	GreylistingOverride *bool          `json:"greylisting_override,omitempty"`
	Throttle            ThrottleConfig `json:"throttle"`
	InternalOnly        bool           `json:"internal_only"`
	AutoSaveSent        bool           `json:"auto_save_sent"`
	MustChangePassword  bool           `json:"must_change_password"`
	PasswordExpiresAt   *time.Time     `json:"password_expires_at,omitempty"`
	Services            ServiceFlags   `json:"services"`
	Active              bool           `json:"active"`
	LastLoginAt         *time.Time     `json:"last_login_at,omitempty"`
	LastLoginService    string         `json:"last_login_service,omitempty"`
	LastLoginIP         string         `json:"last_login_ip,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

// MailboxForwarding describe el reenvío individual de un buzón.
type MailboxForwarding struct {
	Email         string   `json:"email"`
	Destinations  []string `json:"destinations"`
	KeepLocalCopy bool     `json:"keep_local_copy"`
}

// VacationRule describe la respuesta automática / vacaciones (Dovecot Sieve).
type VacationRule struct {
	Email     string    `json:"email"`
	Enabled   bool      `json:"enabled"`
	Subject   string    `json:"subject"`
	Body      string    `json:"body"`
	StartDate string    `json:"start_date,omitempty"` // YYYY-MM-DD opcional
	EndDate   string    `json:"end_date,omitempty"`   // YYYY-MM-DD opcional
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// Alias representa un alias de correo, catch-all o lista de distribución.
type Alias struct {
	Address       string    `json:"address"`
	Domain        string    `json:"domain"`
	Name          string    `json:"name"`
	Destinations  []string  `json:"destinations"`
	Moderators    []string  `json:"moderators,omitempty"`
	IsMailingList bool      `json:"is_mailing_list"`
	AccessPolicy  string    `json:"access_policy"`
	Active        bool      `json:"active"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AliasDomain enlaza un dominio alias con un dominio destino principal.
type AliasDomain struct {
	AliasDomain  string    `json:"alias_domain"`
	TargetDomain string    `json:"target_domain"`
	Active       bool      `json:"active"`
	CreatedAt    time.Time `json:"created_at"`
}

// BCCRule representa una regla de copia oculta automática (sender/recipient, domain/user).
type BCCRule struct {
	ID            uint64    `json:"id"`
	Direction     string    `json:"direction"` // sender | recipient
	Scope         string    `json:"scope"`     // domain | user
	SourceAddress string    `json:"source_address"`
	TargetAddress string    `json:"target_address"`
	Active        bool      `json:"active"`
	CreatedAt     time.Time `json:"created_at"`
}

// AccessListEntry representa una entrada en whitelist o blacklist (global, dominio o usuario).
type AccessListEntry struct {
	ID        uint64    `json:"id"`
	Owner     string    `json:"owner"`     // @global, @dominio.com o user@dominio.com
	ListType  string    `json:"list_type"` // whitelist | blacklist
	Sender    string    `json:"sender"`    // email, @dominio o IP/CIDR
	CreatedAt time.Time `json:"created_at"`
}

// MailLog registra metadatos de correos enviados/recibidos.
type MailLog struct {
	ID        uint64    `json:"id"`
	Direction string    `json:"direction"` // inbound | outbound
	Sender    string    `json:"sender"`
	Recipient string    `json:"recipient"`
	Domain    string    `json:"domain"`
	SizeBytes uint64    `json:"size_bytes"`
	SpamScore *float64  `json:"spam_score,omitempty"`
	Action    string    `json:"action"` // delivered, deferred, bounced, rejected, quarantined
	StatusMsg string    `json:"status_msg"`
	LoggedAt  time.Time `json:"logged_at"`
}

// MailLogFilter filtra la consulta de mail_logs.
type MailLogFilter struct {
	Domains   []string // vacío = todos (solo global_admin)
	Domain    string
	Direction string
	Action    string
	Query     string
	Limit     int
	Offset    int
}

// QuarantineItem representa un mensaje retenido en cuarentena.
type QuarantineItem struct {
	ID          uint64    `json:"id"`
	MailID      string    `json:"mail_id"`
	Sender      string    `json:"sender"`
	Recipient   string    `json:"recipient"`
	Domain      string    `json:"domain"`
	Subject     string    `json:"subject"`
	SpamScore   float64   `json:"spam_score"`
	Reason      string    `json:"reason"`
	StoragePath string    `json:"-"`
	Status      string    `json:"status"` // quarantined | released | deleted
	ReceivedAt  time.Time `json:"received_at"`
}

// QuarantineFilter filtra la consulta de cuarentena.
type QuarantineFilter struct {
	Domains   []string
	Domain    string
	Recipient string
	Status    string
	Query     string
	Limit     int
}

// AuditLog registra acciones administrativas realizadas en el panel.
type AuditLog struct {
	ID          uint64    `json:"id"`
	Actor       string    `json:"actor"`
	Action      string    `json:"action"`
	Target      string    `json:"target"`
	DetailsJSON string    `json:"details_json,omitempty"`
	IPAddress   string    `json:"ip_address"`
	CreatedAt   time.Time `json:"created_at"`
}

// Admin representa un administrador global o delegado por dominio.
type Admin struct {
	ID                 uint64     `json:"id"`
	Username           string     `json:"username"`
	PasswordHash       string     `json:"-"`
	Role               Role       `json:"role"`
	ManagedDomains     []string   `json:"managed_domains,omitempty"`
	TOTPEnabled        bool       `json:"totp_enabled"`
	MustChangePassword bool       `json:"must_change_password"`
	Active             bool       `json:"active"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

// TOTPState almacena el secreto TOTP y los hashes de códigos de recuperación para cualquier cuenta (admin o buzón).
type TOTPState struct {
	Account             string    `json:"account"`
	Secret              string    `json:"-"`
	Enabled             bool      `json:"enabled"`
	RecoveryCodeHashes  []string  `json:"-"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// DNSRecordStatus refleja el estado de comprobación de un registro DNS.
type DNSRecordStatus struct {
	RecordType    string    `json:"record_type"`
	Host          string    `json:"host"`
	ExpectedValue string    `json:"expected_value"`
	ObservedValue string    `json:"observed_value"`
	Status        string    `json:"status"` // ok, warn, fail, pending
	CheckedAt     time.Time `json:"checked_at"`
}

// APIKey representa una clave API con permisos (scopes) acotados para automatizaciones externas.
type APIKey struct {
	ID             uint64     `json:"id"`
	Name           string     `json:"name"`
	KeyPrefix      string     `json:"key_prefix"`
	KeyHash        string     `json:"-"`
	Scopes         []string   `json:"scopes"`
	AllowedDomains []string   `json:"allowed_domains"`
	CreatedBy      string     `json:"created_by"`
	Active         bool       `json:"active"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

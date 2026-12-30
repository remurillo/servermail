package store

import (
	"context"
	"errors"
	"time"

	"servermail.es/servermail/internal/domain"
)

var (
	ErrNotFound      = errors.New("resource not found")
	ErrAlreadyExists = errors.New("resource already exists")
)

// DomainStore abstrae el almacenamiento de dominios (MariaDB en v1, LDAP en futuro).
type DomainStore interface {
	ListDomains(ctx context.Context) ([]domain.Domain, error)
	ListTrashedDomains(ctx context.Context) ([]domain.Domain, error)
	GetDomain(ctx context.Context, name string) (*domain.Domain, error)
	CreateDomain(ctx context.Context, d *domain.Domain) error
	UpdateDomain(ctx context.Context, d *domain.Domain) error
	SoftDeleteDomain(ctx context.Context, name string) error
	RestoreDomain(ctx context.Context, name string) error
	DeleteDomain(ctx context.Context, name string) error
}

// MailboxStore abstrae la gestión de buzones, cuotas, reenvíos y vacaciones.
type MailboxStore interface {
	ListMailboxes(ctx context.Context, domainName string) ([]domain.Mailbox, error)
	ListAllMailboxes(ctx context.Context) ([]domain.Mailbox, error)
	GetMailbox(ctx context.Context, email string) (*domain.Mailbox, error)
	CreateMailbox(ctx context.Context, m *domain.Mailbox) error
	UpdateMailbox(ctx context.Context, m *domain.Mailbox) error
	UpdateMailboxPassword(ctx context.Context, email, passwordHash string) error
	UpdateMailboxLastLogin(ctx context.Context, email string) error
	UpdateMailboxLastLoginDetails(ctx context.Context, email string, at time.Time, service, ip string) error
	UpdateMailboxQuotaUsage(ctx context.Context, email string, usedBytes, messages int64) error
	CountMailboxesByDomain(ctx context.Context, domainName string) (uint32, uint64, error)
	DeleteMailbox(ctx context.Context, email string) error
	GetMailboxForwarding(ctx context.Context, email string) (*domain.MailboxForwarding, error)
	SetMailboxForwarding(ctx context.Context, email, domainName string, destinations []string, keepLocalCopy bool) error
	ListMailboxAliasAddresses(ctx context.Context, email string) ([]string, error)
	GetVacation(ctx context.Context, email string) (*domain.VacationRule, error)
	UpsertVacation(ctx context.Context, v *domain.VacationRule) error
}

// AliasStore abstrae alias, catch-all y listas de correo.
type AliasStore interface {
	ListAliases(ctx context.Context, domainName string) ([]domain.Alias, error)
	CountAliasesByDomain(ctx context.Context, domainName string) (uint32, error)
	UpsertAlias(ctx context.Context, a *domain.Alias) error
	DeleteAlias(ctx context.Context, address string) error
}

// AliasDomainStore abstrae alias de dominio (dominio-alias.com -> dominio-principal.com).
type AliasDomainStore interface {
	ListAliasDomains(ctx context.Context, targetDomain string) ([]domain.AliasDomain, error)
	CreateAliasDomain(ctx context.Context, ad *domain.AliasDomain) error
	DeleteAliasDomain(ctx context.Context, targetDomain, aliasDomain string) error
}

// BCCStore abstrae reglas sender_bcc y recipient_bcc por dominio o usuario.
type BCCStore interface {
	ListBCCRules(ctx context.Context, domainName string) ([]domain.BCCRule, error)
	CreateBCCRule(ctx context.Context, r *domain.BCCRule) error
	DeleteBCCRule(ctx context.Context, domainName string, id uint64) error
}

// AccessListStore abstrae whitelists y blacklists (global, dominio y usuario).
type AccessListStore interface {
	ListAccessEntries(ctx context.Context, owner string) ([]domain.AccessListEntry, error)
	ListAllAccessEntries(ctx context.Context) ([]domain.AccessListEntry, error)
	AddAccessEntry(ctx context.Context, e *domain.AccessListEntry) error
	DeleteAccessEntry(ctx context.Context, id uint64, owner string) error
}

// MailLogStore abstrae el registro de correos enviados y recibidos.
type MailLogStore interface {
	ListMailLogs(ctx context.Context, f domain.MailLogFilter) ([]domain.MailLog, error)
	InsertMailLog(ctx context.Context, l *domain.MailLog) error
	PurgeOldMailLogs(ctx context.Context, retentionDays int) (int64, error)
}

// QuarantineStore abstrae la gestión de correos en cuarentena.
type QuarantineStore interface {
	ListQuarantine(ctx context.Context, f domain.QuarantineFilter) ([]domain.QuarantineItem, error)
	GetQuarantineItem(ctx context.Context, id uint64) (*domain.QuarantineItem, error)
	InsertQuarantineItem(ctx context.Context, q *domain.QuarantineItem) error
	UpdateQuarantineStatus(ctx context.Context, id uint64, status string) error
}

// AuditStore registra la auditoría administrativa.
type AuditStore interface {
	InsertAuditLog(ctx context.Context, l *domain.AuditLog) error
	ListAuditLogs(ctx context.Context, limit int) ([]domain.AuditLog, error)
}

// AdminStore abstrae administradores del panel y permisos por dominio.
type AdminStore interface {
	ListAdmins(ctx context.Context) ([]domain.Admin, error)
	GetAdminByID(ctx context.Context, id uint64) (*domain.Admin, error)
	GetAdminByUsername(ctx context.Context, username string) (*domain.Admin, error)
	CreateAdmin(ctx context.Context, a *domain.Admin) error
	UpdateAdmin(ctx context.Context, a *domain.Admin) error
	UpdateAdminPassword(ctx context.Context, id uint64, passwordHash string) error
	UpdateAdminLastLogin(ctx context.Context, id uint64) error
	DeleteAdmin(ctx context.Context, id uint64) error
	AssignAdminDomains(ctx context.Context, adminID uint64, domains []string) error
}

// SettingsStore gestiona pares clave-valor de configuración del servidor.
type SettingsStore interface {
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// TOTPStore gestiona el doble factor (TOTP + códigos de recuperación) para admins y buzones.
type TOTPStore interface {
	GetTOTP(ctx context.Context, account string) (*domain.TOTPState, error)
	UpsertTOTP(ctx context.Context, st *domain.TOTPState) error
	DisableTOTP(ctx context.Context, account string) error
	ResetSOGoTOTP(ctx context.Context, email string) (bool, error)
}

// APIKeyStore gestiona claves API con permisos acotados.
type APIKeyStore interface {
	ListAPIKeys(ctx context.Context) ([]domain.APIKey, error)
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*domain.APIKey, error)
	CreateAPIKey(ctx context.Context, k *domain.APIKey) error
	UpdateAPIKey(ctx context.Context, k *domain.APIKey) error
	TouchAPIKeyUsage(ctx context.Context, id uint64) error
	DeleteAPIKey(ctx context.Context, id uint64) error
}

// Store agrupa todos los repositorios de ServerMail.
type Store interface {
	DomainStore
	MailboxStore
	AliasStore
	AliasDomainStore
	BCCStore
	AccessListStore
	MailLogStore
	QuarantineStore
	AuditStore
	AdminStore
	TOTPStore
	APIKeyStore
	SettingsStore
	Ping(ctx context.Context) error
	Close() error
}

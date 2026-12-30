package mariadb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
)

// Store implementa store.Store sobre MariaDB/MySQL.
type Store struct {
	db *sql.DB
}

func appendDSNParam(dsn, param string) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	if strings.HasSuffix(dsn, "?") || strings.HasSuffix(dsn, "&") {
		sep = ""
	}
	return dsn + sep + param
}

func normalizeDSN(dsn string) string {
	if !strings.Contains(dsn, "parseTime=") {
		dsn = appendDSNParam(dsn, "parseTime=true&multiStatements=true&charset=utf8mb4")
	}
	if !strings.Contains(dsn, "clientFoundRows=") {
		dsn = appendDSNParam(dsn, "clientFoundRows=true")
	}
	return dsn
}

// Open abre un pool de conexiones hacia MariaDB.
func Open(dsn string) (*Store, error) {
	dsn = normalizeDSN(dsn)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open mariadb: %w", err)
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)
	return &Store{db: db}, nil
}

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *Store) Close() error                   { return s.db.Close() }

// ApplyMigration ejecuta un script SQL de migración (p. ej. 001_init.sql).
func (s *Store) ApplyMigration(ctx context.Context, sqlScript string) error {
	_, err := s.db.ExecContext(ctx, sqlScript)
	return err
}

func decodeThrottle(raw sql.NullString) domain.ThrottleConfig {
	var t domain.ThrottleConfig
	if raw.Valid && strings.TrimSpace(raw.String) != "" {
		_ = json.Unmarshal([]byte(raw.String), &t)
	}
	return t
}

func encodeThrottle(t domain.ThrottleConfig) sql.NullString {
	if !t.Enabled && t.MaxMsgsPerHour == 0 && t.MaxMsgsPerDay == 0 && t.MaxRecipients == 0 && t.MaxMessageSizeMB == 0 {
		return sql.NullString{}
	}
	b, err := json.Marshal(t)
	if err != nil {
		return sql.NullString{}
	}
	return sql.NullString{String: string(b), Valid: true}
}

// --- DomainStore ---

func (s *Store) listDomainsWhere(ctx context.Context, whereClause, orderBy string) ([]domain.Domain, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT domain, mail_hostname, description, transport, max_quota_mb, default_user_quota_mb,
		       max_users, max_aliases, dkim_selector, COALESCE(dkim_public_key, ''),
		       ssl_status, COALESCE(ssl_provider, 'letsencrypt'), COALESCE(ssl_issuer, ''), ssl_expires_at,
		       dmarc_policy, COALESCE(dmarc_rua, ''), COALESCE(dmarc_ruf, ''),
		       greylisting_enabled, COALESCE(webmail_engine, 'inherit'), throttle_config_json,
		       enable_smtp, enable_smtp_secured, enable_imap, enable_imap_secured,
		       enable_pop3, enable_pop3_secured, enable_sieve, enable_webmail, enable_activesync,
		       active, deleted_at, created_at, updated_at
		FROM domains
		WHERE `+whereClause+`
		ORDER BY `+orderBy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.Domain
	for rows.Next() {
		var d domain.Domain
		var sslExp sql.NullTime
		var deletedAt sql.NullTime
		var throttleRaw sql.NullString
		err := rows.Scan(
			&d.Domain, &d.MailHostname, &d.Description, &d.Transport, &d.MaxQuotaMB, &d.DefaultUserQuotaMB,
			&d.MaxUsers, &d.MaxAliases, &d.DKIMSelector, &d.DKIMPublicKey,
			&d.SSLStatus, &d.SSLProvider, &d.SSLIssuer, &sslExp, &d.DMARCPolicy, &d.DMARCRua, &d.DMARCRuf,
			&d.GreylistingEnabled, &d.WebmailEngine, &throttleRaw,
			&d.Services.EnableSMTP, &d.Services.EnableSMTPSecured,
			&d.Services.EnableIMAP, &d.Services.EnableIMAPSecured, &d.Services.EnablePOP3,
			&d.Services.EnablePOP3Secured, &d.Services.EnableSieve, &d.Services.EnableWebmail,
			&d.Services.EnableActiveSync, &d.Active, &deletedAt, &d.CreatedAt, &d.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		if sslExp.Valid {
			t := sslExp.Time
			d.SSLExpiresAt = &t
		}
		if deletedAt.Valid {
			t := deletedAt.Time
			d.DeletedAt = &t
		}
		d.Throttle = decodeThrottle(throttleRaw)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) ListDomains(ctx context.Context) ([]domain.Domain, error) {
	return s.listDomainsWhere(ctx, "deleted_at IS NULL", "domain ASC")
}

func (s *Store) ListTrashedDomains(ctx context.Context) ([]domain.Domain, error) {
	return s.listDomainsWhere(ctx, "deleted_at IS NOT NULL", "deleted_at DESC")
}

func (s *Store) GetDomain(ctx context.Context, name string) (*domain.Domain, error) {
	var d domain.Domain
	var sslExp sql.NullTime
	var deletedAt sql.NullTime
	var throttleRaw sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT domain, mail_hostname, description, transport, max_quota_mb, default_user_quota_mb,
		       max_users, max_aliases, dkim_selector, COALESCE(dkim_public_key, ''),
		       ssl_status, COALESCE(ssl_provider, 'letsencrypt'), COALESCE(ssl_issuer, ''), ssl_expires_at,
		       dmarc_policy, COALESCE(dmarc_rua, ''), COALESCE(dmarc_ruf, ''),
		       greylisting_enabled, COALESCE(webmail_engine, 'inherit'), throttle_config_json,
		       enable_smtp, enable_smtp_secured, enable_imap, enable_imap_secured,
		       enable_pop3, enable_pop3_secured, enable_sieve, enable_webmail, enable_activesync,
		       active, deleted_at, created_at, updated_at
		FROM domains WHERE domain = ?`, name).Scan(
		&d.Domain, &d.MailHostname, &d.Description, &d.Transport, &d.MaxQuotaMB, &d.DefaultUserQuotaMB,
		&d.MaxUsers, &d.MaxAliases, &d.DKIMSelector, &d.DKIMPublicKey,
		&d.SSLStatus, &d.SSLProvider, &d.SSLIssuer, &sslExp, &d.DMARCPolicy, &d.DMARCRua, &d.DMARCRuf,
		&d.GreylistingEnabled, &d.WebmailEngine, &throttleRaw,
		&d.Services.EnableSMTP, &d.Services.EnableSMTPSecured,
		&d.Services.EnableIMAP, &d.Services.EnableIMAPSecured, &d.Services.EnablePOP3,
		&d.Services.EnablePOP3Secured, &d.Services.EnableSieve, &d.Services.EnableWebmail,
		&d.Services.EnableActiveSync, &d.Active, &deletedAt, &d.CreatedAt, &d.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if sslExp.Valid {
		t := sslExp.Time
		d.SSLExpiresAt = &t
	}
	if deletedAt.Valid {
		t := deletedAt.Time
		d.DeletedAt = &t
	}
	d.Throttle = decodeThrottle(throttleRaw)
	return &d, nil
}

func (s *Store) CreateDomain(ctx context.Context, d *domain.Domain) error {
	if d.MailHostname == "" {
		d.MailHostname = "mail." + d.Domain
	}
	if d.Transport == "" {
		d.Transport = "lmtp:unix:private/dovecot-lmtp"
	}
	if d.DKIMSelector == "" {
		d.DKIMSelector = "dkim"
	}
	if d.SSLStatus == "" {
		d.SSLStatus = domain.SSLStatusPending
	}
	if d.DMARCPolicy == "" {
		d.DMARCPolicy = domain.DMARCNone
	}
	if d.WebmailEngine == "" {
		d.WebmailEngine = "inherit"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO domains (
			domain, mail_hostname, description, transport, max_quota_mb, default_user_quota_mb,
			max_users, max_aliases, dkim_selector, dkim_public_key, ssl_status, dmarc_policy,
			dmarc_rua, dmarc_ruf, greylisting_enabled, webmail_engine, throttle_config_json,
			enable_smtp, enable_smtp_secured, enable_imap, enable_imap_secured,
			enable_pop3, enable_pop3_secured, enable_sieve, enable_webmail, enable_activesync, active
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.Domain, d.MailHostname, d.Description, d.Transport, d.MaxQuotaMB, d.DefaultUserQuotaMB,
		d.MaxUsers, d.MaxAliases, d.DKIMSelector, d.DKIMPublicKey, d.SSLStatus, d.DMARCPolicy,
		d.DMARCRua, d.DMARCRuf, d.GreylistingEnabled, d.WebmailEngine, encodeThrottle(d.Throttle),
		d.Services.EnableSMTP, d.Services.EnableSMTPSecured, d.Services.EnableIMAP, d.Services.EnableIMAPSecured,
		d.Services.EnablePOP3, d.Services.EnablePOP3Secured, d.Services.EnableSieve, d.Services.EnableWebmail,
		d.Services.EnableActiveSync, d.Active,
	)
	return err
}

func (s *Store) UpdateDomain(ctx context.Context, d *domain.Domain) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE domains
		SET mail_hostname = ?, description = ?, transport = ?, max_quota_mb = ?, default_user_quota_mb = ?,
		    max_users = ?, max_aliases = ?, dkim_selector = ?, dkim_public_key = NULLIF(?, ''),
		    ssl_status = ?, ssl_provider = COALESCE(NULLIF(?, ''), 'letsencrypt'), ssl_issuer = NULLIF(?, ''), ssl_expires_at = ?,
		    dmarc_policy = ?, dmarc_rua = NULLIF(?, ''), dmarc_ruf = NULLIF(?, ''),
		    greylisting_enabled = ?, webmail_engine = ?, throttle_config_json = ?,
		    enable_smtp = ?, enable_smtp_secured = ?, enable_imap = ?, enable_imap_secured = ?,
		    enable_pop3 = ?, enable_pop3_secured = ?, enable_sieve = ?, enable_webmail = ?, enable_activesync = ?,
		    active = ?
		WHERE domain = ?`,
		d.MailHostname, d.Description, d.Transport, d.MaxQuotaMB, d.DefaultUserQuotaMB,
		d.MaxUsers, d.MaxAliases, d.DKIMSelector, d.DKIMPublicKey,
		d.SSLStatus, d.SSLProvider, d.SSLIssuer, d.SSLExpiresAt, d.DMARCPolicy, d.DMARCRua, d.DMARCRuf,
		d.GreylistingEnabled, d.WebmailEngine, encodeThrottle(d.Throttle),
		d.Services.EnableSMTP, d.Services.EnableSMTPSecured, d.Services.EnableIMAP, d.Services.EnableIMAPSecured,
		d.Services.EnablePOP3, d.Services.EnablePOP3Secured, d.Services.EnableSieve, d.Services.EnableWebmail,
		d.Services.EnableActiveSync, d.Active, d.Domain,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) SoftDeleteDomain(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE domains SET deleted_at = NOW(), active = 0 WHERE domain = ? AND deleted_at IS NULL`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE mailboxes SET active = 0 WHERE domain = ?`, name)
	return nil
}

func (s *Store) RestoreDomain(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE domains SET deleted_at = NULL, active = 1 WHERE domain = ? AND deleted_at IS NOT NULL`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE mailboxes SET active = 1 WHERE domain = ?`, name)
	return nil
}

func (s *Store) DeleteDomain(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM domains WHERE domain = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- MailboxStore ---

func scanMailboxRow(rows *sql.Rows) (domain.Mailbox, error) {
	var m domain.Mailbox
	var lastLogin sql.NullTime
	var pwdExp sql.NullTime
	var greyOverride sql.NullBool
	var throttleRaw sql.NullString
	err := rows.Scan(
		&m.Email, &m.Domain, &m.LocalPart, &m.DisplayName, &m.QuotaMB,
		&m.UsedBytes, &m.UsedMessages,
		&m.StorageBase, &m.Maildir, &m.Transport, &m.SpamPolicy, &greyOverride, &throttleRaw,
		&m.InternalOnly, &m.AutoSaveSent, &m.MustChangePassword, &pwdExp,
		&m.Services.EnableSMTP, &m.Services.EnableSMTPSecured, &m.Services.EnableIMAP,
		&m.Services.EnableIMAPSecured, &m.Services.EnablePOP3, &m.Services.EnablePOP3Secured,
		&m.Services.EnableSieve, &m.Services.EnableWebmail, &m.Services.EnableActiveSync,
		&m.Active, &lastLogin, &m.LastLoginService, &m.LastLoginIP, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		return m, err
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		m.LastLoginAt = &t
	}
	if pwdExp.Valid {
		t := pwdExp.Time
		m.PasswordExpiresAt = &t
	}
	if greyOverride.Valid {
		v := greyOverride.Bool
		m.GreylistingOverride = &v
	}
	m.Throttle = decodeThrottle(throttleRaw)
	return m, nil
}

func (s *Store) ListMailboxes(ctx context.Context, domainName string) ([]domain.Mailbox, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.email, m.domain, m.local_part, m.display_name, m.quota_mb,
		       COALESCE(q.bytes, 0), COALESCE(q.messages, 0),
		       m.storage_base, m.maildir, m.transport, m.spam_policy, m.greylisting_override, m.throttle_config_json,
		       m.internal_only, m.auto_save_sent, m.must_change_password, m.password_expires_at,
		       m.enable_smtp, m.enable_smtp_secured, m.enable_imap, m.enable_imap_secured,
		       m.enable_pop3, m.enable_pop3_secured, m.enable_sieve, m.enable_webmail, m.enable_activesync,
		       m.active, m.last_login_at, COALESCE(m.last_login_service, ''), COALESCE(m.last_login_ip, ''), m.created_at, m.updated_at
		FROM mailboxes m
		LEFT JOIN used_quota q ON q.email = m.email
		WHERE m.domain = ?
		ORDER BY m.email ASC`, domainName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.Mailbox
	for rows.Next() {
		m, err := scanMailboxRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) ListAllMailboxes(ctx context.Context) ([]domain.Mailbox, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.email, m.domain, m.local_part, m.display_name, m.quota_mb,
		       COALESCE(q.bytes, 0), COALESCE(q.messages, 0),
		       m.storage_base, m.maildir, m.transport, m.spam_policy, m.greylisting_override, m.throttle_config_json,
		       m.internal_only, m.auto_save_sent, m.must_change_password, m.password_expires_at,
		       m.enable_smtp, m.enable_smtp_secured, m.enable_imap, m.enable_imap_secured,
		       m.enable_pop3, m.enable_pop3_secured, m.enable_sieve, m.enable_webmail, m.enable_activesync,
		       m.active, m.last_login_at, COALESCE(m.last_login_service, ''), COALESCE(m.last_login_ip, ''), m.created_at, m.updated_at
		FROM mailboxes m
		LEFT JOIN used_quota q ON q.email = m.email
		ORDER BY m.email ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.Mailbox
	for rows.Next() {
		m, err := scanMailboxRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) GetMailbox(ctx context.Context, email string) (*domain.Mailbox, error) {
	var m domain.Mailbox
	var lastLogin sql.NullTime
	var pwdExp sql.NullTime
	var greyOverride sql.NullBool
	var throttleRaw sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT m.email, m.domain, m.local_part, m.password_hash, m.display_name, m.quota_mb,
		       COALESCE(q.bytes, 0), COALESCE(q.messages, 0),
		       m.storage_base, m.maildir, m.transport, m.spam_policy, m.greylisting_override, m.throttle_config_json,
		       m.internal_only, m.auto_save_sent, m.must_change_password, m.password_expires_at,
		       m.enable_smtp, m.enable_smtp_secured, m.enable_imap, m.enable_imap_secured,
		       m.enable_pop3, m.enable_pop3_secured, m.enable_sieve, m.enable_webmail, m.enable_activesync,
		       m.active, m.last_login_at, COALESCE(m.last_login_service, ''), COALESCE(m.last_login_ip, ''), m.created_at, m.updated_at
		FROM mailboxes m
		LEFT JOIN used_quota q ON q.email = m.email
		WHERE m.email = ?`, email).Scan(
		&m.Email, &m.Domain, &m.LocalPart, &m.PasswordHash, &m.DisplayName, &m.QuotaMB,
		&m.UsedBytes, &m.UsedMessages,
		&m.StorageBase, &m.Maildir, &m.Transport, &m.SpamPolicy, &greyOverride, &throttleRaw,
		&m.InternalOnly, &m.AutoSaveSent, &m.MustChangePassword, &pwdExp,
		&m.Services.EnableSMTP, &m.Services.EnableSMTPSecured, &m.Services.EnableIMAP,
		&m.Services.EnableIMAPSecured, &m.Services.EnablePOP3, &m.Services.EnablePOP3Secured,
		&m.Services.EnableSieve, &m.Services.EnableWebmail, &m.Services.EnableActiveSync,
		&m.Active, &lastLogin, &m.LastLoginService, &m.LastLoginIP, &m.CreatedAt, &m.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		m.LastLoginAt = &t
	}
	if pwdExp.Valid {
		t := pwdExp.Time
		m.PasswordExpiresAt = &t
	}
	if greyOverride.Valid {
		v := greyOverride.Bool
		m.GreylistingOverride = &v
	}
	m.Throttle = decodeThrottle(throttleRaw)
	return &m, nil
}

func (s *Store) CreateMailbox(ctx context.Context, m *domain.Mailbox) error {
	if m.StorageBase == "" {
		m.StorageBase = "/var/vmail"
	}
	if m.Maildir == "" {
		m.Maildir = fmt.Sprintf("%s/%s/", m.Domain, m.LocalPart)
	}
	if m.SpamPolicy == "" {
		m.SpamPolicy = "default"
	}
	var greyNull sql.NullBool
	if m.GreylistingOverride != nil {
		greyNull = sql.NullBool{Bool: *m.GreylistingOverride, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mailboxes (
			email, domain, local_part, password_hash, display_name, quota_mb, storage_base, maildir,
			transport, spam_policy, greylisting_override, throttle_config_json, internal_only, auto_save_sent,
			enable_smtp, enable_smtp_secured, enable_imap, enable_imap_secured,
			enable_pop3, enable_pop3_secured, enable_sieve, enable_webmail, enable_activesync, active
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.Email, m.Domain, m.LocalPart, m.PasswordHash, m.DisplayName, m.QuotaMB, m.StorageBase, m.Maildir,
		m.Transport, m.SpamPolicy, greyNull, encodeThrottle(m.Throttle), m.InternalOnly, m.AutoSaveSent,
		m.Services.EnableSMTP, m.Services.EnableSMTPSecured, m.Services.EnableIMAP, m.Services.EnableIMAPSecured,
		m.Services.EnablePOP3, m.Services.EnablePOP3Secured, m.Services.EnableSieve, m.Services.EnableWebmail,
		m.Services.EnableActiveSync, m.Active,
	)
	return err
}

func (s *Store) UpdateMailbox(ctx context.Context, m *domain.Mailbox) error {
	var greyNull sql.NullBool
	if m.GreylistingOverride != nil {
		greyNull = sql.NullBool{Bool: *m.GreylistingOverride, Valid: true}
	}
	var pwdExp sql.NullTime
	if m.PasswordExpiresAt != nil {
		pwdExp = sql.NullTime{Time: *m.PasswordExpiresAt, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE mailboxes
		SET display_name = ?, quota_mb = ?, transport = ?, spam_policy = ?,
		    greylisting_override = ?, throttle_config_json = ?, internal_only = ?, auto_save_sent = ?,
		    must_change_password = ?, password_expires_at = ?,
		    enable_smtp = ?, enable_smtp_secured = ?, enable_imap = ?, enable_imap_secured = ?,
		    enable_pop3 = ?, enable_pop3_secured = ?, enable_sieve = ?, enable_webmail = ?, enable_activesync = ?,
		    active = ?
		WHERE email = ?`,
		m.DisplayName, m.QuotaMB, m.Transport, m.SpamPolicy,
		greyNull, encodeThrottle(m.Throttle), m.InternalOnly, m.AutoSaveSent,
		m.MustChangePassword, pwdExp,
		m.Services.EnableSMTP, m.Services.EnableSMTPSecured, m.Services.EnableIMAP, m.Services.EnableIMAPSecured,
		m.Services.EnablePOP3, m.Services.EnablePOP3Secured, m.Services.EnableSieve, m.Services.EnableWebmail,
		m.Services.EnableActiveSync, m.Active, m.Email,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) UpdateMailboxPassword(ctx context.Context, email, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE mailboxes
		SET password_hash = ?,
		    must_change_password = 0,
		    password_expires_at = CASE
		        WHEN password_expires_at IS NOT NULL AND password_expires_at <= UTC_TIMESTAMP() THEN NULL
		        ELSE password_expires_at
		    END
		WHERE email = ?`, passwordHash, email)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) UpdateMailboxLastLogin(ctx context.Context, email string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE mailboxes SET last_login_at = CURRENT_TIMESTAMP, last_login_service = 'portal' WHERE email = ?`, email)
	return err
}

func (s *Store) UpdateMailboxLastLoginDetails(ctx context.Context, email string, at time.Time, service, ip string) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE mailboxes
		SET last_login_at = ?, last_login_service = ?, last_login_ip = ?
		WHERE email = ? AND (last_login_at IS NULL OR last_login_at < ?)`,
		at.UTC(), service, ip, email, at.UTC(),
	)
	return err
}

func (s *Store) UpdateMailboxQuotaUsage(ctx context.Context, email string, usedBytes, messages int64) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO used_quota (email, bytes, messages) VALUES (?, ?, ?)
		ON DUPLICATE KEY UPDATE bytes = VALUES(bytes), messages = VALUES(messages)`,
		email, usedBytes, messages,
	)
	return err
}

func (s *Store) CountMailboxesByDomain(ctx context.Context, domainName string) (uint32, uint64, error) {
	var cnt uint32
	var totalQuota uint64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(quota_mb), 0) FROM mailboxes WHERE domain = ?`, domainName).Scan(&cnt, &totalQuota)
	return cnt, totalQuota, err
}

func (s *Store) DeleteMailbox(ctx context.Context, email string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, _ = tx.ExecContext(ctx, `DELETE FROM forwardings WHERE address = ?`, email)
	res, err := tx.ExecContext(ctx, `DELETE FROM mailboxes WHERE email = ?`, email)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return tx.Commit()
}

// --- AliasStore ---

func (s *Store) ListAliases(ctx context.Context, domainName string) ([]domain.Alias, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.address, a.domain, a.name, a.is_mailing_list, a.access_policy, a.active, a.created_at, a.updated_at,
		       COALESCE(GROUP_CONCAT(DISTINCT CASE WHEN f.is_moderator = 0 OR f.is_list_member = 1 THEN f.forwarding END ORDER BY f.forwarding SEPARATOR ','), ''),
		       COALESCE(GROUP_CONCAT(DISTINCT CASE WHEN f.is_moderator = 1 THEN f.forwarding END ORDER BY f.forwarding SEPARATOR ','), '')
		FROM aliases a
		LEFT JOIN forwardings f ON f.address = a.address AND f.active = 1
		WHERE a.domain = ?
		GROUP BY a.address
		ORDER BY a.address ASC`, domainName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.Alias
	for rows.Next() {
		var a domain.Alias
		var destCSV, modCSV string
		if err := rows.Scan(&a.Address, &a.Domain, &a.Name, &a.IsMailingList, &a.AccessPolicy, &a.Active, &a.CreatedAt, &a.UpdatedAt, &destCSV, &modCSV); err != nil {
			return nil, err
		}
		if destCSV != "" {
			a.Destinations = strings.Split(destCSV, ",")
		}
		if modCSV != "" {
			a.Moderators = strings.Split(modCSV, ",")
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) CountAliasesByDomain(ctx context.Context, domainName string) (uint32, error) {
	var cnt uint32
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM aliases WHERE domain = ?`, domainName).Scan(&cnt)
	return cnt, err
}

func (s *Store) UpsertAlias(ctx context.Context, a *domain.Alias) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if a.AccessPolicy == "" {
		a.AccessPolicy = "public"
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO aliases (address, domain, name, is_mailing_list, access_policy, active)
		VALUES (?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE name = VALUES(name), is_mailing_list = VALUES(is_mailing_list),
		                        access_policy = VALUES(access_policy), active = VALUES(active)`,
		a.Address, a.Domain, a.Name, a.IsMailingList, a.AccessPolicy, a.Active,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forwardings WHERE address = ?`, a.Address); err != nil {
		return err
	}
	modSet := make(map[string]bool, len(a.Moderators))
	for _, mod := range a.Moderators {
		mod = strings.ToLower(strings.TrimSpace(mod))
		if mod != "" {
			modSet[mod] = true
		}
	}
	seen := make(map[string]bool)
	for _, dst := range a.Destinations {
		dst = strings.ToLower(strings.TrimSpace(dst))
		if dst == "" || seen[dst] {
			continue
		}
		seen[dst] = true
		destDomain := ""
		if parts := strings.SplitN(dst, "@", 2); len(parts) == 2 {
			destDomain = parts[1]
		}
		isMod := modSet[dst]
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO forwardings (address, forwarding, domain, dest_domain, is_list_member, is_moderator, active)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			a.Address, dst, a.Domain, destDomain, a.IsMailingList, isMod, a.Active,
		); err != nil {
			return err
		}
	}
	for mod := range modSet {
		if seen[mod] {
			continue
		}
		destDomain := ""
		if parts := strings.SplitN(mod, "@", 2); len(parts) == 2 {
			destDomain = parts[1]
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO forwardings (address, forwarding, domain, dest_domain, is_list_member, is_moderator, active)
			VALUES (?, ?, ?, ?, 0, 1, ?)`,
			a.Address, mod, a.Domain, destDomain, a.Active,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteAlias(ctx context.Context, address string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, _ = tx.ExecContext(ctx, `DELETE FROM forwardings WHERE address = ?`, address)
	res, err := tx.ExecContext(ctx, `DELETE FROM aliases WHERE address = ?`, address)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return tx.Commit()
}

// --- SettingsStore ---

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT setting_value FROM server_settings WHERE setting_key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	return val, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO server_settings (setting_key, setting_value) VALUES (?, ?)
		ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)`, key, value)
	return err
}

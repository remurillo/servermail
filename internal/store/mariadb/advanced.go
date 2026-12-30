package mariadb

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
)

// --- AdminStore ---

func (s *Store) loadManagedDomains(ctx context.Context, adminID uint64) []string {
	rows, err := s.db.QueryContext(ctx, `SELECT domain FROM domain_admins WHERE admin_id = ? ORDER BY domain`, adminID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var doms []string
	for rows.Next() {
		var dom string
		if err := rows.Scan(&dom); err == nil {
			doms = append(doms, dom)
		}
	}
	return doms
}

func (s *Store) ListAdmins(ctx context.Context) ([]domain.Admin, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, role, totp_enabled, must_change_password, active, last_login_at, created_at
		FROM admins
		ORDER BY role ASC, username ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.Admin
	for rows.Next() {
		var a domain.Admin
		var lastLogin sql.NullTime
		if err := rows.Scan(&a.ID, &a.Username, &a.Role, &a.TOTPEnabled, &a.MustChangePassword, &a.Active, &lastLogin, &a.CreatedAt); err != nil {
			return nil, err
		}
		if lastLogin.Valid {
			t := lastLogin.Time
			a.LastLoginAt = &t
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Role == domain.RoleDomainAdmin {
			out[i].ManagedDomains = s.loadManagedDomains(ctx, out[i].ID)
		}
	}
	return out, nil
}

func (s *Store) GetAdminByID(ctx context.Context, id uint64) (*domain.Admin, error) {
	var a domain.Admin
	var lastLogin sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, password_hash, role, totp_enabled, must_change_password, active, last_login_at, created_at
		FROM admins WHERE id = ?`, id).Scan(
		&a.ID, &a.Username, &a.PasswordHash, &a.Role, &a.TOTPEnabled, &a.MustChangePassword, &a.Active, &lastLogin, &a.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		a.LastLoginAt = &t
	}
	if a.Role == domain.RoleDomainAdmin {
		a.ManagedDomains = s.loadManagedDomains(ctx, a.ID)
	}
	return &a, nil
}

func (s *Store) GetAdminByUsername(ctx context.Context, username string) (*domain.Admin, error) {
	var a domain.Admin
	var lastLogin sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, password_hash, role, totp_enabled, must_change_password, active, last_login_at, created_at
		FROM admins WHERE username = ?`, username).Scan(
		&a.ID, &a.Username, &a.PasswordHash, &a.Role, &a.TOTPEnabled, &a.MustChangePassword, &a.Active, &lastLogin, &a.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		a.LastLoginAt = &t
	}
	if a.Role == domain.RoleDomainAdmin {
		a.ManagedDomains = s.loadManagedDomains(ctx, a.ID)
	}
	return &a, nil
}

func (s *Store) CreateAdmin(ctx context.Context, a *domain.Admin) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO admins (username, password_hash, role, totp_enabled, must_change_password, active)
		VALUES (?, ?, ?, ?, ?, ?)`,
		a.Username, a.PasswordHash, a.Role, a.TOTPEnabled, a.MustChangePassword, a.Active,
	)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		a.ID = uint64(id)
	}
	if a.Role == domain.RoleDomainAdmin && len(a.ManagedDomains) > 0 {
		_ = s.AssignAdminDomains(ctx, a.ID, a.ManagedDomains)
	}
	return nil
}

func (s *Store) UpdateAdmin(ctx context.Context, a *domain.Admin) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE admins SET role = ?, active = ?, must_change_password = ? WHERE id = ?`,
		a.Role, a.Active, a.MustChangePassword, a.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) UpdateAdminPassword(ctx context.Context, id uint64, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE admins SET password_hash = ?, must_change_password = 0 WHERE id = ?`,
		passwordHash, id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) UpdateAdminLastLogin(ctx context.Context, id uint64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE admins SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteAdmin(ctx context.Context, id uint64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admins WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) AssignAdminDomains(ctx context.Context, adminID uint64, domains []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM domain_admins WHERE admin_id = ?`, adminID); err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, dom := range domains {
		dom = strings.ToLower(strings.TrimSpace(dom))
		if dom == "" || seen[dom] {
			continue
		}
		seen[dom] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO domain_admins (admin_id, domain) VALUES (?, ?)`, adminID, dom); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- Mailbox Forwarding, Alias Addresses & Vacation ---

func (s *Store) GetMailboxForwarding(ctx context.Context, email string) (*domain.MailboxForwarding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT forwarding, keep_local_copy
		FROM forwardings
		WHERE address = ? AND active = 1
		ORDER BY forwarding ASC`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := &domain.MailboxForwarding{
		Email:         email,
		Destinations:  []string{},
		KeepLocalCopy: true,
	}
	hasRows := false
	keepSelf := false
	for rows.Next() {
		var dst string
		var keep bool
		if err := rows.Scan(&dst, &keep); err != nil {
			return nil, err
		}
		hasRows = true
		if strings.EqualFold(dst, email) {
			keepSelf = true
			continue
		}
		res.Destinations = append(res.Destinations, dst)
		res.KeepLocalCopy = keep
	}
	if hasRows {
		res.KeepLocalCopy = keepSelf || res.KeepLocalCopy
	}
	return res, rows.Err()
}

func (s *Store) SetMailboxForwarding(ctx context.Context, email, domainName string, destinations []string, keepLocalCopy bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM forwardings WHERE address = ?`, email); err != nil {
		return err
	}

	cleaned := make([]string, 0, len(destinations))
	seen := make(map[string]bool)
	for _, dst := range destinations {
		dst = strings.ToLower(strings.TrimSpace(dst))
		if dst == "" || dst == strings.ToLower(email) || seen[dst] {
			continue
		}
		seen[dst] = true
		cleaned = append(cleaned, dst)
	}

	// Si no hay destinos externos, no insertamos filas (Postfix entrega directo al buzón virtual).
	if len(cleaned) > 0 {
		if keepLocalCopy {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO forwardings (address, forwarding, domain, dest_domain, keep_local_copy, active)
				VALUES (?, ?, ?, ?, 1, 1)`,
				email, email, domainName, domainName,
			); err != nil {
				return err
			}
		}
		for _, dst := range cleaned {
			destDom := ""
			if parts := strings.SplitN(dst, "@", 2); len(parts) == 2 {
				destDom = parts[1]
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO forwardings (address, forwarding, domain, dest_domain, keep_local_copy, active)
				VALUES (?, ?, ?, ?, ?, 1)`,
				email, dst, domainName, destDom, keepLocalCopy,
			); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) ListMailboxAliasAddresses(ctx context.Context, email string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT address
		FROM forwardings
		WHERE forwarding = ? AND address <> ? AND active = 1
		ORDER BY address ASC`, email, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err == nil {
			out = append(out, addr)
		}
	}
	return out, rows.Err()
}

func (s *Store) GetVacation(ctx context.Context, email string) (*domain.VacationRule, error) {
	var v domain.VacationRule
	err := s.db.QueryRowContext(ctx, `
		SELECT email, enabled, subject, body, start_date, end_date, updated_at
		FROM mailbox_vacations WHERE email = ?`, email).Scan(
		&v.Email, &v.Enabled, &v.Subject, &v.Body, &v.StartDate, &v.EndDate, &v.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return &domain.VacationRule{Email: email, Enabled: false}, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Store) UpsertVacation(ctx context.Context, v *domain.VacationRule) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mailbox_vacations (email, enabled, subject, body, start_date, end_date)
		VALUES (?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), subject = VALUES(subject),
		                        body = VALUES(body), start_date = VALUES(start_date), end_date = VALUES(end_date)`,
		v.Email, v.Enabled, v.Subject, v.Body, v.StartDate, v.EndDate,
	)
	return err
}

// --- AliasDomainStore ---

func (s *Store) ListAliasDomains(ctx context.Context, targetDomain string) ([]domain.AliasDomain, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT alias_domain, target_domain, active, created_at
		FROM alias_domains
		WHERE target_domain = ?
		ORDER BY alias_domain ASC`, targetDomain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AliasDomain
	for rows.Next() {
		var ad domain.AliasDomain
		if err := rows.Scan(&ad.AliasDomain, &ad.TargetDomain, &ad.Active, &ad.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ad)
	}
	return out, rows.Err()
}

func (s *Store) CreateAliasDomain(ctx context.Context, ad *domain.AliasDomain) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alias_domains (alias_domain, target_domain, active) VALUES (?, ?, ?)`,
		ad.AliasDomain, ad.TargetDomain, ad.Active,
	)
	return err
}

func (s *Store) DeleteAliasDomain(ctx context.Context, targetDomain, aliasDomain string) error {
	var (
		res sql.Result
		err error
	)
	if strings.TrimSpace(targetDomain) != "" {
		res, err = s.db.ExecContext(ctx, `DELETE FROM alias_domains WHERE alias_domain = ? AND target_domain = ?`, aliasDomain, targetDomain)
	} else {
		res, err = s.db.ExecContext(ctx, `DELETE FROM alias_domains WHERE alias_domain = ?`, aliasDomain)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- BCCStore ---

func (s *Store) ListBCCRules(ctx context.Context, domainName string) ([]domain.BCCRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, direction, scope, source_address, target_address, active, created_at
		FROM bcc_maps
		WHERE source_address = ? OR source_address LIKE ?
		ORDER BY scope ASC, direction ASC, source_address ASC`, domainName, "%@"+domainName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.BCCRule
	for rows.Next() {
		var r domain.BCCRule
		if err := rows.Scan(&r.ID, &r.Direction, &r.Scope, &r.SourceAddress, &r.TargetAddress, &r.Active, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateBCCRule(ctx context.Context, r *domain.BCCRule) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO bcc_maps (direction, scope, source_address, target_address, active)
		VALUES (?, ?, ?, ?, ?)`,
		r.Direction, r.Scope, r.SourceAddress, r.TargetAddress, r.Active,
	)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		r.ID = uint64(id)
	}
	return nil
}

func (s *Store) DeleteBCCRule(ctx context.Context, domainName string, id uint64) error {
	var (
		res sql.Result
		err error
	)
	if strings.TrimSpace(domainName) != "" {
		res, err = s.db.ExecContext(ctx, `DELETE FROM bcc_maps WHERE id = ? AND (source_address = ? OR source_address LIKE ?)`, id, domainName, "%@"+domainName)
	} else {
		res, err = s.db.ExecContext(ctx, `DELETE FROM bcc_maps WHERE id = ?`, id)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- AccessListStore ---

func (s *Store) ListAccessEntries(ctx context.Context, owner string) ([]domain.AccessListEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner, list_type, sender, created_at
		FROM access_lists
		WHERE owner = ?
		ORDER BY list_type ASC, sender ASC`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AccessListEntry
	for rows.Next() {
		var e domain.AccessListEntry
		if err := rows.Scan(&e.ID, &e.Owner, &e.ListType, &e.Sender, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListAllAccessEntries(ctx context.Context) ([]domain.AccessListEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner, list_type, sender, created_at
		FROM access_lists
		ORDER BY owner ASC, list_type ASC, sender ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AccessListEntry
	for rows.Next() {
		var e domain.AccessListEntry
		if err := rows.Scan(&e.ID, &e.Owner, &e.ListType, &e.Sender, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) AddAccessEntry(ctx context.Context, e *domain.AccessListEntry) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO access_lists (owner, list_type, sender) VALUES (?, ?, ?)`,
		e.Owner, e.ListType, e.Sender,
	)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		e.ID = uint64(id)
	}
	return nil
}

func (s *Store) DeleteAccessEntry(ctx context.Context, id uint64, owner string) error {
	var res sql.Result
	var err error
	if owner != "" {
		res, err = s.db.ExecContext(ctx, `DELETE FROM access_lists WHERE id = ? AND owner = ?`, id, owner)
	} else {
		res, err = s.db.ExecContext(ctx, `DELETE FROM access_lists WHERE id = ?`, id)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- MailLogStore ---

func (s *Store) ListMailLogs(ctx context.Context, f domain.MailLogFilter) ([]domain.MailLog, error) {
	var where []string
	var args []any

	if f.Domain != "" {
		where = append(where, "domain = ?")
		args = append(args, f.Domain)
	} else if len(f.Domains) > 0 {
		ph := make([]string, len(f.Domains))
		for i, d := range f.Domains {
			ph[i] = "?"
			args = append(args, d)
		}
		where = append(where, "domain IN ("+strings.Join(ph, ",")+")")
	}
	if f.Direction != "" {
		where = append(where, "direction = ?")
		args = append(args, f.Direction)
	}
	if f.Action != "" {
		where = append(where, "action = ?")
		args = append(args, f.Action)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		where = append(where, "(sender LIKE ? OR recipient LIKE ? OR status_msg LIKE ?)")
		args = append(args, like, like, like)
	}

	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	q := `SELECT id, direction, sender, recipient, domain, size_bytes, spam_score, action, status_msg, logged_at FROM mail_logs`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY logged_at DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.MailLog
	for rows.Next() {
		var l domain.MailLog
		var score sql.NullFloat64
		if err := rows.Scan(&l.ID, &l.Direction, &l.Sender, &l.Recipient, &l.Domain, &l.SizeBytes, &score, &l.Action, &l.StatusMsg, &l.LoggedAt); err != nil {
			return nil, err
		}
		if score.Valid {
			v := score.Float64
			l.SpamScore = &v
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) InsertMailLog(ctx context.Context, l *domain.MailLog) error {
	var score sql.NullFloat64
	if l.SpamScore != nil {
		score = sql.NullFloat64{Float64: *l.SpamScore, Valid: true}
	}
	var res sql.Result
	var err error
	if !l.LoggedAt.IsZero() {
		res, err = s.db.ExecContext(ctx, `
			INSERT INTO mail_logs (direction, sender, recipient, domain, size_bytes, spam_score, action, status_msg, logged_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			l.Direction, l.Sender, l.Recipient, l.Domain, l.SizeBytes, score, l.Action, l.StatusMsg, l.LoggedAt,
		)
	} else {
		res, err = s.db.ExecContext(ctx, `
			INSERT INTO mail_logs (direction, sender, recipient, domain, size_bytes, spam_score, action, status_msg)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			l.Direction, l.Sender, l.Recipient, l.Domain, l.SizeBytes, score, l.Action, l.StatusMsg,
		)
	}
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		l.ID = uint64(id)
	}
	return nil
}

func (s *Store) PurgeOldMailLogs(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays < 1 {
		retentionDays = 30
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM mail_logs WHERE logged_at < (NOW() - INTERVAL ? DAY)`, retentionDays)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// --- QuarantineStore ---

func (s *Store) ListQuarantine(ctx context.Context, f domain.QuarantineFilter) ([]domain.QuarantineItem, error) {
	var where []string
	var args []any

	if f.Recipient != "" {
		where = append(where, "recipient = ?")
		args = append(args, f.Recipient)
	} else if f.Domain != "" {
		where = append(where, "domain = ?")
		args = append(args, f.Domain)
	} else if len(f.Domains) > 0 {
		ph := make([]string, len(f.Domains))
		for i, d := range f.Domains {
			ph[i] = "?"
			args = append(args, d)
		}
		where = append(where, "domain IN ("+strings.Join(ph, ",")+")")
	}
	if f.Status != "" {
		where = append(where, "status = ?")
		args = append(args, f.Status)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		where = append(where, "(sender LIKE ? OR recipient LIKE ? OR subject LIKE ? OR reason LIKE ?)")
		args = append(args, like, like, like, like)
	}

	limit := f.Limit
	if limit <= 0 || limit > 300 {
		limit = 100
	}

	q := `SELECT id, mail_id, sender, recipient, domain, subject, spam_score, reason, storage_path, status, received_at FROM quarantine`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY received_at DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.QuarantineItem
	for rows.Next() {
		var item domain.QuarantineItem
		if err := rows.Scan(&item.ID, &item.MailID, &item.Sender, &item.Recipient, &item.Domain, &item.Subject, &item.SpamScore, &item.Reason, &item.StoragePath, &item.Status, &item.ReceivedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetQuarantineItem(ctx context.Context, id uint64) (*domain.QuarantineItem, error) {
	var item domain.QuarantineItem
	err := s.db.QueryRowContext(ctx, `
		SELECT id, mail_id, sender, recipient, domain, subject, spam_score, reason, storage_path, status, received_at
		FROM quarantine WHERE id = ?`, id).Scan(
		&item.ID, &item.MailID, &item.Sender, &item.Recipient, &item.Domain, &item.Subject, &item.SpamScore, &item.Reason, &item.StoragePath, &item.Status, &item.ReceivedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Store) InsertQuarantineItem(ctx context.Context, q *domain.QuarantineItem) error {
	if q.Status == "" {
		q.Status = "quarantined"
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO quarantine (mail_id, sender, recipient, domain, subject, spam_score, reason, storage_path, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		q.MailID, q.Sender, q.Recipient, q.Domain, q.Subject, q.SpamScore, q.Reason, q.StoragePath, q.Status,
	)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		q.ID = uint64(id)
	}
	return nil
}

func (s *Store) UpdateQuarantineStatus(ctx context.Context, id uint64, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE quarantine SET status = ? WHERE id = ?`, status, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- AuditStore ---

func (s *Store) InsertAuditLog(ctx context.Context, l *domain.AuditLog) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (actor, action, target, details_json, ip_address)
		VALUES (?, ?, ?, NULLIF(?, ''), ?)`,
		l.Actor, l.Action, l.Target, l.DetailsJSON, l.IPAddress,
	)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, limit int) ([]domain.AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, actor, action, target, COALESCE(details_json, ''), ip_address, created_at
		FROM audit_logs
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.AuditLog
	for rows.Next() {
		var l domain.AuditLog
		if err := rows.Scan(&l.ID, &l.Actor, &l.Action, &l.Target, &l.DetailsJSON, &l.IPAddress, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

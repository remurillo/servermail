package mariadb

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
)

func (s *Store) ensureAPIKeysTable(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS api_keys (
			id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			name            VARCHAR(128)    NOT NULL,
			key_prefix      VARCHAR(32)     NOT NULL,
			key_hash        CHAR(64)        NOT NULL,
			scopes          VARCHAR(512)    NOT NULL DEFAULT 'domains:read',
			allowed_domains TEXT            NOT NULL,
			created_by      VARCHAR(255)    NOT NULL DEFAULT 'admin',
			active          TINYINT(1)      NOT NULL DEFAULT 1,
			expires_at      DATETIME        DEFAULT NULL,
			last_used_at    DATETIME        DEFAULT NULL,
			created_at      TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			UNIQUE KEY uk_api_keys_hash (key_hash),
			KEY idx_api_keys_active (active)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`)
	return err
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (s *Store) ListAPIKeys(ctx context.Context) ([]domain.APIKey, error) {
	if err := s.ensureAPIKeysTable(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, key_prefix, key_hash, scopes, allowed_domains, created_by, active, expires_at, last_used_at, created_at
		FROM api_keys
		ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.APIKey{}
	for rows.Next() {
		var k domain.APIKey
		var scopesCSV, domsCSV string
		var expAt, usedAt sql.NullTime
		if err := rows.Scan(&k.ID, &k.Name, &k.KeyPrefix, &k.KeyHash, &scopesCSV, &domsCSV, &k.CreatedBy, &k.Active, &expAt, &usedAt, &k.CreatedAt); err != nil {
			return nil, err
		}
		k.Scopes = splitCSV(scopesCSV)
		k.AllowedDomains = splitCSV(domsCSV)
		if expAt.Valid {
			t := expAt.Time
			k.ExpiresAt = &t
		}
		if usedAt.Valid {
			t := usedAt.Time
			k.LastUsedAt = &t
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) GetAPIKeyByHash(ctx context.Context, keyHash string) (*domain.APIKey, error) {
	if err := s.ensureAPIKeysTable(ctx); err != nil {
		return nil, err
	}
	var k domain.APIKey
	var scopesCSV, domsCSV string
	var expAt, usedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, key_prefix, key_hash, scopes, allowed_domains, created_by, active, expires_at, last_used_at, created_at
		FROM api_keys WHERE key_hash = ?`, keyHash).Scan(
		&k.ID, &k.Name, &k.KeyPrefix, &k.KeyHash, &scopesCSV, &domsCSV, &k.CreatedBy, &k.Active, &expAt, &usedAt, &k.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.Scopes = splitCSV(scopesCSV)
	k.AllowedDomains = splitCSV(domsCSV)
	if expAt.Valid {
		t := expAt.Time
		k.ExpiresAt = &t
	}
	if usedAt.Valid {
		t := usedAt.Time
		k.LastUsedAt = &t
	}
	return &k, nil
}

func (s *Store) CreateAPIKey(ctx context.Context, k *domain.APIKey) error {
	if err := s.ensureAPIKeysTable(ctx); err != nil {
		return err
	}
	var expNull sql.NullTime
	if k.ExpiresAt != nil {
		expNull = sql.NullTime{Time: *k.ExpiresAt, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO api_keys (name, key_prefix, key_hash, scopes, allowed_domains, created_by, active, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		k.Name, k.KeyPrefix, k.KeyHash,
		strings.Join(k.Scopes, ","),
		strings.Join(k.AllowedDomains, ","),
		k.CreatedBy, k.Active, expNull,
	)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		k.ID = uint64(id)
	}
	return nil
}

func (s *Store) UpdateAPIKey(ctx context.Context, k *domain.APIKey) error {
	if err := s.ensureAPIKeysTable(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE api_keys SET name = ?, scopes = ?, allowed_domains = ?, active = ? WHERE id = ?`,
		k.Name, strings.Join(k.Scopes, ","), strings.Join(k.AllowedDomains, ","), k.Active, k.ID,
	)
	return err
}

func (s *Store) TouchAPIKeyUsage(ctx context.Context, id uint64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = NOW() WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteAPIKey(ctx context.Context, id uint64) error {
	if err := s.ensureAPIKeysTable(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM api_keys WHERE id = ?`, id)
	return err
}

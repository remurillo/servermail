package mariadb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
)

// --- TOTPStore (2FA para administradores y buzones) ---

func (s *Store) GetTOTP(ctx context.Context, account string) (*domain.TOTPState, error) {
	account = strings.ToLower(strings.TrimSpace(account))
	var st domain.TOTPState
	var recJSON sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT account, totp_secret, totp_enabled, recovery_codes_json, updated_at
		FROM user_totp WHERE account = ?`, account).Scan(
		&st.Account, &st.Secret, &st.Enabled, &recJSON, &st.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if recJSON.Valid && strings.TrimSpace(recJSON.String) != "" {
		_ = json.Unmarshal([]byte(recJSON.String), &st.RecoveryCodeHashes)
	}
	return &st, nil
}

func (s *Store) UpsertTOTP(ctx context.Context, st *domain.TOTPState) error {
	acc := strings.ToLower(strings.TrimSpace(st.Account))
	var recNull sql.NullString
	if len(st.RecoveryCodeHashes) > 0 {
		if b, err := json.Marshal(st.RecoveryCodeHashes); err == nil {
			recNull = sql.NullString{String: string(b), Valid: true}
		}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_totp (account, totp_secret, totp_enabled, recovery_codes_json)
		VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE totp_secret = VALUES(totp_secret),
		                        totp_enabled = VALUES(totp_enabled),
		                        recovery_codes_json = VALUES(recovery_codes_json)`,
		acc, st.Secret, st.Enabled, recNull,
	)
	if err != nil {
		return err
	}
	// Sincronizar también en la tabla admins si corresponde a un administrador
	_, _ = s.db.ExecContext(ctx, `
		UPDATE admins SET totp_secret = ?, totp_enabled = ? WHERE username = ?`,
		st.Secret, st.Enabled, acc,
	)
	return nil
}

func (s *Store) DisableTOTP(ctx context.Context, account string) error {
	acc := strings.ToLower(strings.TrimSpace(account))
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_totp WHERE account = ?`, acc)
	if err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE admins SET totp_secret = NULL, totp_enabled = 0 WHERE username = ?`, acc)
	return nil
}

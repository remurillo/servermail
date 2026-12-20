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

// ResetSOGoTOTP desactiva SOGoTOTPEnabled (y limpia SOGoGoogleAuthenticatorEnabled)
// directamente en la tabla sogo_user_profile de MariaDB como fallback seguro cuando
// sogo-tool no está disponible o falla. Devuelve true si existía perfil y se actualizó.
func (s *Store) ResetSOGoTOTP(ctx context.Context, email string) (bool, error) {
	acc := strings.ToLower(strings.TrimSpace(email))
	if acc == "" {
		return false, nil
	}
	var raw sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT c_defaults FROM sogo_user_profile WHERE c_uid = ?`, acc).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		// Si SOGo no está instalado y la tabla sogo_user_profile no existe aún, no es un error
		if strings.Contains(strings.ToLower(err.Error()), "doesn't exist") || strings.Contains(err.Error(), "1146") {
			return false, nil
		}
		return false, err
	}
	prefs := make(map[string]any)
	if raw.Valid && strings.TrimSpace(raw.String) != "" {
		if err := json.Unmarshal([]byte(raw.String), &prefs); err != nil {
			return false, err
		}
	}
	prefs["SOGoTOTPEnabled"] = 0
	delete(prefs, "SOGoGoogleAuthenticatorEnabled")
	updated, err := json.Marshal(prefs)
	if err != nil {
		return false, err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE sogo_user_profile SET c_defaults = ? WHERE c_uid = ?`, string(updated), acc); err != nil {
		return false, err
	}
	return true, nil
}

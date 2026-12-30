package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
	"servermail.es/servermail/internal/totp"
)

func (a *serverApp) isTOTPEnabled(ctx context.Context, account string) (*domain.TOTPState, bool) {
	if a.db == nil {
		return nil, false
	}
	st, err := a.db.GetTOTP(ctx, account)
	if err != nil || !st.Enabled || st.Secret == "" {
		return nil, false
	}
	return st, true
}

func (a *serverApp) verifyUserTOTPOrRecovery(ctx context.Context, st *domain.TOTPState, code string) (ok bool, usedRecovery bool, remaining int) {
	if totp.VerifyCode(st.Secret, code, time.Now().UTC()) {
		return true, false, len(st.RecoveryCodeHashes)
	}
	matched, rem := totp.VerifyAndConsumeRecoveryCode(st.RecoveryCodeHashes, code)
	if matched {
		st.RecoveryCodeHashes = rem
		_ = a.db.UpsertTOTP(ctx, st)
		return true, true, len(rem)
	}
	return false, false, len(st.RecoveryCodeHashes)
}

// handleLogin2FA completa el segundo paso del inicio de sesión con código TOTP o código de recuperación.
func (a *serverApp) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	var body struct {
		ChallengeToken string `json:"challenge_token"`
		Code           string `json:"code"`
		RememberMe     *bool  `json:"remember_me"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	claims, err := a.tokens.Verify(strings.TrimSpace(body.ChallengeToken))
	if err != nil || !claims.Pending2FA {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sesión 2FA caducada o inválida; vuelve a iniciar sesión"})
		return
	}
	remember := claims.RememberMe
	if body.RememberMe != nil {
		remember = *body.RememberMe
	}

	st, enabled := a.isTOTPEnabled(r.Context(), claims.Sub)
	if !enabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "2FA no está activado para esta cuenta"})
		return
	}

	ok, usedRecovery, remaining := a.verifyUserTOTPOrRecovery(r.Context(), st, body.Code)
	if !ok {
		safeUser := strings.ReplaceAll(strings.ReplaceAll(claims.Sub, "\n", ""), "\r", "")
		log.Printf("AUTH_2FA_FAIL ip=%s user=%s", realClientIP(r), safeUser)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "código 2FA o código de recuperación incorrecto"})
		return
	}

	if claims.Role == domain.RoleMailboxUser {
		mb, err := a.db.GetMailbox(r.Context(), claims.Sub)
		if err != nil || !mb.Active {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "cuenta no disponible"})
			return
		}
		_ = a.db.UpdateMailboxLastLoginDetails(r.Context(), mb.Email, time.Now().UTC(), "portal", realClientIP(r))
		token, err := a.tokens.IssueMailboxWithOptions(mb, true, remember)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue token"})
			return
		}
		mustChange := auth.MailboxMustChangePassword(mb, time.Now().UTC())
		a.recordAudit(r.Context(), r, mb.Email, "auth.login_2fa", string(domain.RoleMailboxUser), map[string]any{"recovery": usedRecovery, "remember_me": remember})
		writeJSON(w, http.StatusOK, map[string]any{
			"token":                    token,
			"username":                 mb.Email,
			"role":                     domain.RoleMailboxUser,
			"managed_domains":          []string{mb.Domain},
			"must_change_password":     mustChange,
			"password_expires_at":      mb.PasswordExpiresAt,
			"totp_enabled":             true,
			"remember_me":              remember,
			"used_recovery_code":       usedRecovery,
			"remaining_recovery_codes": remaining,
		})
		return
	}

	admin, err := a.db.GetAdminByUsername(r.Context(), claims.Sub)
	if err != nil || !admin.Active {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "administrador no disponible"})
		return
	}
	_ = a.db.UpdateAdminLastLogin(r.Context(), admin.ID)
	token, err := a.tokens.IssueWithOptions(admin, true, remember)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue token"})
		return
	}
	a.recordAudit(r.Context(), r, admin.Username, "auth.login_2fa", string(admin.Role), map[string]any{"recovery": usedRecovery, "remember_me": remember})
	writeJSON(w, http.StatusOK, map[string]any{
		"token":                    token,
		"username":                 admin.Username,
		"role":                     admin.Role,
		"managed_domains":          admin.ManagedDomains,
		"must_change_password":     admin.MustChangePassword,
		"totp_enabled":             true,
		"remember_me":              remember,
		"used_recovery_code":       usedRecovery,
		"remaining_recovery_codes": remaining,
	})
}

// handle2FAStatus devuelve el estado 2FA actual del usuario autenticado (admin o buzón).
func (a *serverApp) handle2FAStatus(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, enabled := a.isTOTPEnabled(r.Context(), claims.Sub)
	rem := 0
	if st != nil {
		rem = len(st.RecoveryCodeHashes)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":                  enabled,
		"remaining_recovery_codes": rem,
	})
}

// handle2FASetup genera un nuevo secreto TOTP y su código QR PNG local (sin activar 2FA aún).
func (a *serverApp) handle2FASetup(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate secret"})
		return
	}
	issuer := "ServerMail"
	if a.cfg.ServerHostname != "" {
		issuer = "ServerMail (" + a.cfg.ServerHostname + ")"
	}
	uri := totp.BuildOTPAuthURI(issuer, claims.Sub, secret)
	qrDataURL, err := totp.GenerateQRDataURL(uri)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate QR"})
		return
	}

	// Guardar secreto pendiente (totp_enabled = false hasta confirmar con un código válido)
	if err := a.db.UpsertTOTP(r.Context(), &domain.TOTPState{
		Account: claims.Sub,
		Secret:  secret,
		Enabled: false,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
		"qr_data_url": qrDataURL,
	})
}

// handle2FAEnable verifica el código de 6 dígitos de la app autenticadora, activa 2FA y devuelve 8 códigos de recuperación.
func (a *serverApp) handle2FAEnable(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	st, err := a.db.GetTOTP(r.Context(), claims.Sub)
	if errors.Is(err, store.ErrNotFound) || st.Secret == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "inicia primero la configuración 2FA para generar un código QR"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !totp.VerifyCode(st.Secret, body.Code, time.Now().UTC()) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "código de 6 dígitos incorrecto; revisa la hora del teléfono e inténtalo de nuevo"})
		return
	}
	plainCodes, hashes, err := totp.GenerateRecoveryCodes(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate recovery codes"})
		return
	}
	st.Enabled = true
	st.RecoveryCodeHashes = hashes
	if err := a.db.UpsertTOTP(r.Context(), st); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "auth.2fa_enable", claims.Sub, nil)
	// Emitir un nuevo JWT con TwoFAVerified=true para que la sesión actual siga activa mientras se invalidan sesiones previas sin 2FA
	var freshToken string
	if claims.Role == domain.RoleMailboxUser {
		if mb, err := a.db.GetMailbox(r.Context(), claims.Sub); err == nil {
			freshToken, _ = a.tokens.IssueMailboxWithOptions(mb, true, claims.RememberMe)
		}
	} else {
		if adm, err := a.db.GetAdminByUsername(r.Context(), claims.Sub); err == nil {
			freshToken, _ = a.tokens.IssueWithOptions(adm, true, claims.RememberMe)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"recovery_codes": plainCodes,
		"token":          freshToken,
	})
}

// handle2FADisable desactiva 2FA previa confirmación de contraseña actual + código TOTP o de recuperación.
func (a *serverApp) handle2FADisable(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	var body struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}

	// Verificar contraseña actual de la cuenta
	pwOK := false
	if claims.Role == domain.RoleMailboxUser {
		if mb, err := a.db.GetMailbox(r.Context(), claims.Sub); err == nil {
			pwOK = auth.VerifyPassword(mb.PasswordHash, body.Password)
		}
	} else {
		if adm, err := a.db.GetAdminByUsername(r.Context(), claims.Sub); err == nil {
			pwOK = auth.VerifyPassword(adm.PasswordHash, body.Password)
		}
	}
	if !pwOK {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "contraseña actual incorrecta"})
		return
	}

	st, enabled := a.isTOTPEnabled(r.Context(), claims.Sub)
	if enabled {
		ok, _, _ := a.verifyUserTOTPOrRecovery(r.Context(), st, body.Code)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "código 2FA o de recuperación incorrecto"})
			return
		}
	}

	if err := a.db.DisableTOTP(r.Context(), claims.Sub); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "auth.2fa_disable", claims.Sub, nil)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/quarantine"
	"servermail.es/servermail/internal/store"
)

// handleSelfProfile devuelve el perfil completo de autoservicio del buzón autenticado.
func (a *serverApp) handleSelfProfile(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	m, err := a.db.GetMailbox(r.Context(), claims.Sub)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "buzón no encontrado"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	fw, _ := a.db.GetMailboxForwarding(r.Context(), m.Email)
	vac, _ := a.db.GetVacation(r.Context(), m.Email)
	aliases, _ := a.db.ListMailboxAliasAddresses(r.Context(), m.Email)
	acls, _ := a.db.ListAccessEntries(r.Context(), m.Email)
	qItems, _ := a.db.ListQuarantine(r.Context(), domain.QuarantineFilter{
		Recipient: m.Email,
		Status:    "quarantined",
		Limit:     100,
	})
	if acls == nil {
		acls = []domain.AccessListEntry{}
	}
	if aliases == nil {
		aliases = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mailbox":          m,
		"forwarding":       fw,
		"vacation":         vac,
		"alias_addresses":  aliases,
		"access_lists":     acls,
		"quarantine_count": len(qItems),
	})
}

// handleSelfPassword permite al usuario cambiar la contraseña de su propio buzón.
func (a *serverApp) handleSelfPassword(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if len(body.NewPassword) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la nueva contraseña debe tener al menos 8 caracteres"})
		return
	}
	m, err := a.db.GetMailbox(r.Context(), claims.Sub)
	if err != nil || !auth.VerifyPassword(m.PasswordHash, body.CurrentPassword) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "contraseña actual incorrecta"})
		return
	}
	hash, err := auth.HashSSHA512(body.NewPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash error"})
		return
	}
	if err := a.db.UpdateMailboxPassword(r.Context(), m.Email, hash); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	m.MustChangePassword = false
	if m.PasswordExpiresAt != nil && !m.PasswordExpiresAt.UTC().After(time.Now().UTC()) {
		m.PasswordExpiresAt = nil
	}
	a.recordAudit(r.Context(), r, claims.Sub, "self.change_password", m.Email, nil)
	resp := map[string]any{"ok": true}
	if a.tokens != nil {
		if newToken, err := a.tokens.IssueMailboxWithOptions(m, claims.TwoFAVerified, claims.RememberMe); err == nil {
			resp["token"] = newToken
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleSelfForwarding actualiza el reenvío individual del buzón autenticado.
func (a *serverApp) handleSelfForwarding(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m, err := a.db.GetMailbox(r.Context(), claims.Sub)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "buzón no encontrado"})
		return
	}
	var body struct {
		Destinations  []string `json:"destinations"`
		KeepLocalCopy bool     `json:"keep_local_copy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := a.db.SetMailboxForwarding(r.Context(), m.Email, m.Domain, body.Destinations, body.KeepLocalCopy); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	fw, _ := a.db.GetMailboxForwarding(r.Context(), m.Email)
	writeJSON(w, http.StatusOK, map[string]any{"forwarding": fw})
}

// handleSelfVacation configura la respuesta automática (Dovecot Sieve) del buzón autenticado.
func (a *serverApp) handleSelfVacation(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m, err := a.db.GetMailbox(r.Context(), claims.Sub)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "buzón no encontrado"})
		return
	}
	var body struct {
		Enabled   bool   `json:"enabled"`
		Subject   string `json:"subject"`
		Body      string `json:"body"`
		StartDate string `json:"start_date"`
		EndDate   string `json:"end_date"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	v := &domain.VacationRule{
		Email:     m.Email,
		Enabled:   body.Enabled,
		Subject:   strings.TrimSpace(body.Subject),
		Body:      strings.TrimSpace(body.Body),
		StartDate: strings.TrimSpace(body.StartDate),
		EndDate:   strings.TrimSpace(body.EndDate),
	}
	if err := a.db.UpsertVacation(r.Context(), v); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	sieveErr := a.syncMailboxVacationSieve(r.Context(), m, v)
	resp := map[string]any{"vacation": v, "sieve_synced": sieveErr == nil}
	if sieveErr != nil {
		resp["sieve_warning"] = sieveErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleSelfAntispam actualiza la política antispam personal del buzón y sincroniza Rspamd.
func (a *serverApp) handleSelfAntispam(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m, err := a.db.GetMailbox(r.Context(), claims.Sub)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "buzón no encontrado"})
		return
	}
	var body struct {
		SpamPolicy          string `json:"spam_policy"`
		GreylistingOverride *bool  `json:"greylisting_override"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	pol := strings.ToLower(strings.TrimSpace(body.SpamPolicy))
	switch pol {
	case "default", "relaxed", "strict", "disabled":
		m.SpamPolicy = pol
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "spam_policy debe ser default, relaxed, strict o disabled"})
		return
	}
	m.GreylistingOverride = body.GreylistingOverride
	if err := a.db.UpdateMailbox(r.Context(), m); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	syncErr := a.syncRspamdPolicy(r.Context())
	resp := map[string]any{"mailbox": m, "rspamd_synced": syncErr == nil}
	if syncErr != nil {
		resp["rspamd_warning"] = syncErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleSelfAccessLists gestiona whitelist y blacklist personales del buzón autenticado.
func (a *serverApp) handleSelfAccessLists(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/self/access-lists"), "/")
	switch r.Method {
	case http.MethodGet:
		list, err := a.db.ListAccessEntries(r.Context(), claims.Sub)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []domain.AccessListEntry{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": list})

	case http.MethodPost:
		var body struct {
			ListType string `json:"list_type"`
			Sender   string `json:"sender"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		lt := strings.ToLower(strings.TrimSpace(body.ListType))
		if lt != "whitelist" && lt != "blacklist" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "list_type debe ser whitelist o blacklist"})
			return
		}
		sender := strings.ToLower(strings.TrimSpace(body.Sender))
		if sender == "" || strings.ContainsAny(sender, " \t\n\r") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "remitente o dominio inválido"})
			return
		}
		e := &domain.AccessListEntry{
			Owner:    claims.Sub,
			ListType: lt,
			Sender:   sender,
		}
		if err := a.db.AddAccessEntry(r.Context(), e); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "entrada duplicada o error: " + err.Error()})
			return
		}
		_ = a.syncRspamdPolicy(r.Context())
		writeJSON(w, http.StatusCreated, map[string]any{"entry": e})

	case http.MethodDelete:
		id, err := strconv.ParseUint(trimmed, 10, 64)
		if err != nil || id == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id inválido"})
			return
		}
		if err := a.db.DeleteAccessEntry(r.Context(), id, claims.Sub); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		_ = a.syncRspamdPolicy(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleSelfQuarantine gestiona la cuarentena personal del usuario.
func (a *serverApp) handleSelfQuarantine(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/self/quarantine"), "/")
	if trimmed == "" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		items, err := a.db.ListQuarantine(r.Context(), domain.QuarantineFilter{
			Recipient: claims.Sub,
			Status:    strings.TrimSpace(r.URL.Query().Get("status")),
			Query:     strings.TrimSpace(r.URL.Query().Get("q")),
			Limit:     100,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if items == nil {
			items = []domain.QuarantineItem{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return
	}

	parts := strings.Split(trimmed, "/")
	id, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id inválido"})
		return
	}
	item, err := a.db.GetQuarantineItem(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mensaje no encontrado"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !strings.EqualFold(item.Recipient, claims.Sub) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "no tienes acceso a este mensaje"})
		return
	}

	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	switch {
	case action == "preview" && r.Method == http.MethodGet:
		var prev quarantine.Preview
		if err := a.agentClient.Call(r.Context(), agentproto.ActionQuarantinePreview, agentproto.QuarantineFilePayload{
			StoragePath: item.StoragePath,
		}, &prev); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"item": item,
				"preview": quarantine.Preview{
					From:     item.Sender,
					To:       item.Recipient,
					Subject:  item.Subject,
					TextBody: "(Archivo .eml no disponible en disco; motivo: " + item.Reason + ")",
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"item": item, "preview": prev})

	case action == "release" && r.Method == http.MethodPost:
		var body struct {
			WhitelistSender bool `json:"whitelist_sender"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = a.agentClient.Call(r.Context(), agentproto.ActionQuarantineRelease, agentproto.QuarantineReleasePayload{
			StoragePath: item.StoragePath,
			Sender:      item.Sender,
			Recipient:   item.Recipient,
		}, nil)
		_ = a.db.UpdateQuarantineStatus(r.Context(), item.ID, "released")
		if body.WhitelistSender && item.Sender != "" {
			_ = a.db.AddAccessEntry(r.Context(), &domain.AccessListEntry{
				Owner:    claims.Sub,
				ListType: "whitelist",
				Sender:   strings.ToLower(item.Sender),
			})
			_ = a.syncRspamdPolicy(r.Context())
		}
		writeJSON(w, http.StatusOK, map[string]any{"released": item.ID})

	case action == "" && r.Method == http.MethodDelete:
		_ = a.agentClient.Call(r.Context(), agentproto.ActionQuarantineDelete, agentproto.QuarantineFilePayload{
			StoragePath: item.StoragePath,
		}, nil)
		_ = a.db.UpdateQuarantineStatus(r.Context(), item.ID, "deleted")
		writeJSON(w, http.StatusOK, map[string]any{"deleted": item.ID})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

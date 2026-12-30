package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
)

// handleAdminsRoot gestiona GET/POST /api/v1/admins (solo global_admin).
func (a *serverApp) handleAdminsRoot(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := a.db.ListAdmins(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []domain.Admin{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"admins": list})

	case http.MethodPost:
		var body struct {
			Username       string   `json:"username"`
			Password       string   `json:"password"`
			Role           string   `json:"role"`
			ManagedDomains []string `json:"managed_domains"`
			Active         *bool    `json:"active"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		username := strings.ToLower(strings.TrimSpace(body.Username))
		if username == "" || strings.ContainsAny(username, " \t\n\r/\\") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nombre de administrador inválido"})
			return
		}
		if len(body.Password) < 10 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la contraseña del administrador debe tener al menos 10 caracteres"})
			return
		}
		role := domain.Role(strings.TrimSpace(body.Role))
		if role != domain.RoleGlobalAdmin && role != domain.RoleDomainAdmin {
			role = domain.RoleDomainAdmin
		}
		hash, err := auth.HashSSHA512(body.Password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash error"})
			return
		}
		active := true
		if body.Active != nil {
			active = *body.Active
		}
		adm := &domain.Admin{
			Username:           username,
			PasswordHash:       hash,
			Role:               role,
			ManagedDomains:     body.ManagedDomains,
			MustChangePassword: false,
			Active:             active,
		}
		if err := a.db.CreateAdmin(r.Context(), adm); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "no se pudo crear el administrador: " + err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "admin.create", adm.Username, map[string]any{"role": adm.Role, "domains": adm.ManagedDomains})
		writeJSON(w, http.StatusCreated, map[string]any{"admin": adm})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleAdminByID gestiona PATCH/DELETE /api/v1/admins/{id} (solo global_admin).
func (a *serverApp) handleAdminByID(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/admins/"), "/")
	parts := strings.Split(trimmed, "/")
	id, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id de administrador inválido"})
		return
	}
	target, err := a.db.GetAdminByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "administrador no encontrado"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if len(parts) == 2 && parts[1] == "reset-2fa" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := a.db.DisableTOTP(r.Context(), target.Username); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "admin.reset_2fa", target.Username, nil)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": target.Username})
		return
	}

	switch r.Method {
	case http.MethodPatch:
		var body struct {
			Role           *string  `json:"role"`
			Active         *bool    `json:"active"`
			Password       *string  `json:"password"`
			ManagedDomains []string `json:"managed_domains"`
			SetDomains     bool     `json:"set_domains"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if body.Role != nil {
			nr := domain.Role(strings.TrimSpace(*body.Role))
			if nr != domain.RoleGlobalAdmin && nr != domain.RoleDomainAdmin {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role debe ser global_admin o domain_admin"})
				return
			}
			if target.ID == claims.AdminID && nr != domain.RoleGlobalAdmin {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no puedes degradar tu propio usuario"})
				return
			}
			target.Role = nr
		}
		if body.Active != nil {
			if target.ID == claims.AdminID && !*body.Active {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no puedes desactivar tu propio usuario"})
				return
			}
			target.Active = *body.Active
		}
		var newPasswordHash string
		if body.Password != nil && *body.Password != "" {
			if len(*body.Password) < 10 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la contraseña debe tener al menos 10 caracteres"})
				return
			}
			hash, err := auth.HashSSHA512(*body.Password)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash error"})
				return
			}
			newPasswordHash = hash
		}
		if err := a.db.UpdateAdmin(r.Context(), target); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if newPasswordHash != "" {
			if err := a.db.UpdateAdminPassword(r.Context(), target.ID, newPasswordHash); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		}
		if body.SetDomains || body.ManagedDomains != nil {
			if target.Role == domain.RoleDomainAdmin {
				if err := a.db.AssignAdminDomains(r.Context(), target.ID, body.ManagedDomains); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
				target.ManagedDomains = body.ManagedDomains
			} else {
				_ = a.db.AssignAdminDomains(r.Context(), target.ID, nil)
				target.ManagedDomains = nil
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "admin.update", target.Username, map[string]any{"role": target.Role, "active": target.Active, "domains": target.ManagedDomains})
		writeJSON(w, http.StatusOK, map[string]any{"admin": target})

	case http.MethodDelete:
		if target.ID == claims.AdminID {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no puedes eliminar tu propio usuario"})
			return
		}
		if err := a.db.DeleteAdmin(r.Context(), target.ID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "admin.delete", target.Username, nil)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": target.Username})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleAuditLogs devuelve los registros recientes de auditoría (solo global_admin).
func (a *serverApp) handleAuditLogs(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := a.db.ListAuditLogs(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []domain.AuditLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": list})
}

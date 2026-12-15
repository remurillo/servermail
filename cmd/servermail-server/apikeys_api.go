package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
)

// handleAPIKeysRoot gestiona GET/POST /api/v1/api-keys (solo sesión humana global_admin).
func (a *serverApp) handleAPIKeysRoot(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	if claims.IsAPIKey {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "la gestión de API Keys requiere sesión interactiva de administrador"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		keys, err := a.db.ListAPIKeys(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"api_keys":     keys,
			"valid_scopes": auth.ValidAPIScopes,
		})

	case http.MethodPost:
		var body struct {
			Name           string   `json:"name"`
			Scopes         []string `json:"scopes"`
			AllowedDomains []string `json:"allowed_domains"`
			ExpiresInDays  int      `json:"expires_in_days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		body.Name = strings.TrimSpace(body.Name)
		if body.Name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "el nombre de la API Key es obligatorio"})
			return
		}
		scopes, err := auth.NormalizeAPIScopes(body.Scopes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cleanDoms := make([]string, 0, len(body.AllowedDomains))
		for _, d := range body.AllowedDomains {
			if t := strings.ToLower(strings.TrimSpace(d)); t != "" {
				cleanDoms = append(cleanDoms, t)
			}
		}
		rawKey, prefix, keyHash, err := auth.GenerateAPIKey()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		k := &domain.APIKey{
			Name:           body.Name,
			KeyPrefix:      prefix,
			KeyHash:        keyHash,
			Scopes:         scopes,
			AllowedDomains: cleanDoms,
			CreatedBy:      claims.Sub,
			Active:         true,
		}
		if body.ExpiresInDays > 0 {
			exp := time.Now().UTC().Add(time.Duration(body.ExpiresInDays) * 24 * time.Hour)
			k.ExpiresAt = &exp
		}
		if err := a.db.CreateAPIKey(r.Context(), k); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "apikey.create", k.Name, map[string]any{"prefix": k.KeyPrefix, "scopes": k.Scopes})
		writeJSON(w, http.StatusCreated, map[string]any{
			"api_key": k,
			"raw_key": rawKey,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleAPIKeyByID gestiona PATCH/DELETE /api/v1/api-keys/{id}.
func (a *serverApp) handleAPIKeyByID(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	if claims.IsAPIKey {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "la gestión de API Keys requiere sesión interactiva de administrador"})
		return
	}
	idStr := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/api-keys/"), "/")
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid api key id"})
		return
	}

	switch r.Method {
	case http.MethodPatch, http.MethodPut:
		keys, err := a.db.ListAPIKeys(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		var target *domain.APIKey
		for i := range keys {
			if keys[i].ID == id {
				target = &keys[i]
				break
			}
		}
		if target == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "API Key no encontrada"})
			return
		}
		var body struct {
			Name           *string  `json:"name"`
			Scopes         []string `json:"scopes"`
			AllowedDomains []string `json:"allowed_domains"`
			Active         *bool    `json:"active"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
			target.Name = strings.TrimSpace(*body.Name)
		}
		if len(body.Scopes) > 0 {
			sc, err := auth.NormalizeAPIScopes(body.Scopes)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			target.Scopes = sc
		}
		if body.AllowedDomains != nil {
			cleanDoms := make([]string, 0, len(body.AllowedDomains))
			for _, d := range body.AllowedDomains {
				if t := strings.ToLower(strings.TrimSpace(d)); t != "" {
					cleanDoms = append(cleanDoms, t)
				}
			}
			target.AllowedDomains = cleanDoms
		}
		if body.Active != nil {
			target.Active = *body.Active
		}
		if err := a.db.UpdateAPIKey(r.Context(), target); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "apikey.update", target.Name, map[string]any{"id": id, "active": target.Active})
		writeJSON(w, http.StatusOK, map[string]any{"api_key": target})

	case http.MethodDelete:
		if err := a.db.DeleteAPIKey(r.Context(), id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "apikey.delete", idStr, nil)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

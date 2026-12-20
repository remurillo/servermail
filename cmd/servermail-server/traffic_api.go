package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/quarantine"
	"servermail.es/servermail/internal/rspamdpolicy"
	"servermail.es/servermail/internal/store"
)

// handleAntispamPolicy gestiona GET/POST /api/v1/antispam/policy (solo global_admin).
func (a *serverApp) handleAntispamPolicy(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		pol := a.loadGlobalAntispamPolicy(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"policy": pol})

	case http.MethodPost, http.MethodPut:
		var pol domain.GlobalAntispamPolicy
		if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if pol.GreylistTimeoutSec < 30 {
			pol.GreylistTimeoutSec = 300
		}
		if pol.GreylistExpireDays < 1 {
			pol.GreylistExpireDays = 1
		}
		if pol.MailLogRetentionDay < 1 {
			pol.MailLogRetentionDay = 30
		}
		if pol.TrashRetentionDays < 0 {
			pol.TrashRetentionDays = 0
		}
		if pol.TrashRetentionDays > 3650 {
			pol.TrashRetentionDays = 3650
		}
		if pol.JunkRetentionDays < 0 {
			pol.JunkRetentionDays = 0
		}
		if pol.JunkRetentionDays > 3650 {
			pol.JunkRetentionDays = 3650
		}
		pol.BlockedExtensions = rspamdpolicy.SanitizeBlockedExtensions(pol.BlockedExtensions)
		if len(pol.BlockedExtensions) == 0 {
			pol.BlockedExtensions = domain.DefaultBlockedExtensions()
		}
		if err := a.saveGlobalAntispamPolicy(r.Context(), pol); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		syncErr := a.syncRspamdPolicy(r.Context())
		a.recordAudit(r.Context(), r, claims.Sub, "antispam.update_policy", "@global", pol)
		resp := map[string]any{"policy": pol, "rspamd_synced": syncErr == nil}
		if syncErr != nil {
			resp["rspamd_warning"] = syncErr.Error()
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleAccessLists gestiona GET/POST/DELETE /api/v1/access-lists (global_admin o domain_admin).
func (a *serverApp) handleAccessLists(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/access-lists"), "/")

	switch r.Method {
	case http.MethodGet:
		owner := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("owner")))
		if owner == "" {
			if claims.Role == domain.RoleGlobalAdmin {
				owner = "@global"
			} else {
				doms := a.allowedDomainsFor(r.Context(), claims)
				if len(doms) == 0 {
					writeJSON(w, http.StatusOK, map[string]any{"entries": []domain.AccessListEntry{}})
					return
				}
				owner = "@" + doms[0]
			}
		}
		if !a.canManageAccessOwner(r.Context(), claims, owner) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "sin permisos para consultar este propietario"})
			return
		}
		list, err := a.db.ListAccessEntries(r.Context(), owner)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []domain.AccessListEntry{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"owner": owner, "entries": list})

	case http.MethodPost:
		var body struct {
			Owner    string `json:"owner"`
			ListType string `json:"list_type"`
			Sender   string `json:"sender"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		owner := strings.ToLower(strings.TrimSpace(body.Owner))
		if owner == "" {
			owner = "@global"
		}
		if !a.canManageAccessOwner(r.Context(), claims, owner) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "sin permisos para modificar listas de " + owner})
			return
		}
		lt := strings.ToLower(strings.TrimSpace(body.ListType))
		if lt != "whitelist" && lt != "blacklist" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "list_type debe ser whitelist o blacklist"})
			return
		}
		sender := strings.ToLower(strings.TrimSpace(body.Sender))
		if sender == "" || strings.ContainsAny(sender, " \t\n\r") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "remitente, @dominio o IP inválido"})
			return
		}
		entry := &domain.AccessListEntry{Owner: owner, ListType: lt, Sender: sender}
		if err := a.db.AddAccessEntry(r.Context(), entry); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "la entrada ya existe o error: " + err.Error()})
			return
		}
		syncErr := a.syncRspamdPolicy(r.Context())
		a.recordAudit(r.Context(), r, claims.Sub, "access_list.add", owner, entry)
		resp := map[string]any{"entry": entry, "rspamd_synced": syncErr == nil}
		if syncErr != nil {
			resp["rspamd_warning"] = syncErr.Error()
		}
		writeJSON(w, http.StatusCreated, resp)

	case http.MethodDelete:
		id, err := strconv.ParseUint(trimmed, 10, 64)
		if err != nil || id == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id inválido"})
			return
		}
		owner := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("owner")))
		if claims.Role != domain.RoleGlobalAdmin {
			if owner == "" || !a.canManageAccessOwner(r.Context(), claims, owner) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "especifica un owner autorizado"})
				return
			}
		}
		if err := a.db.DeleteAccessEntry(r.Context(), id, owner); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		_ = a.syncRspamdPolicy(r.Context())
		a.recordAudit(r.Context(), r, claims.Sub, "access_list.delete", owner, map[string]uint64{"id": id})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *serverApp) canManageAccessOwner(ctx context.Context, claims *auth.Claims, owner string) bool {
	if claims.Role == domain.RoleGlobalAdmin {
		return true
	}
	if claims.Role != domain.RoleDomainAdmin {
		return false
	}
	if owner == "@global" {
		return false
	}
	if strings.HasPrefix(owner, "@") {
		return a.canManageDomain(ctx, claims, strings.TrimPrefix(owner, "@"))
	}
	if parts := strings.SplitN(owner, "@", 2); len(parts) == 2 {
		return a.canManageDomain(ctx, claims, parts[1])
	}
	return false
}

// handleMailLogs gestiona GET /api/v1/mail-logs, POST /api/v1/mail-logs/sync y POST /api/v1/mail-logs/purge.
func (a *serverApp) handleMailLogs(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/mail-logs"), "/")

	switch {
	case trimmed == "" && r.Method == http.MethodGet:
		dom := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if dom != "" && !a.canManageDomain(r.Context(), claims, dom) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "sin acceso a logs de este dominio"})
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		f := domain.MailLogFilter{
			Domains:   a.allowedDomainsFor(r.Context(), claims),
			Domain:    dom,
			Direction: strings.ToLower(strings.TrimSpace(r.URL.Query().Get("direction"))),
			Action:    strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action"))),
			Query:     strings.TrimSpace(r.URL.Query().Get("q")),
			Limit:     limit,
			Offset:    offset,
		}
		if claims.Role == domain.RoleDomainAdmin && len(f.Domains) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"logs": []domain.MailLog{}})
			return
		}
		list, err := a.db.ListMailLogs(r.Context(), f)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []domain.MailLog{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"logs": list})

	case trimmed == "sync" && r.Method == http.MethodPost:
		var res agentproto.LogsTailResult
		if err := a.agentClient.Call(r.Context(), agentproto.ActionLogsTail, agentproto.LogsTailPayload{
			Unit:  "postfix",
			Lines: 250,
		}, &res); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "no se pudieron leer logs de Postfix: " + err.Error()})
			return
		}
		doms, _ := a.db.ListDomains(r.Context())
		localSet := make(map[string]bool, len(doms))
		for _, d := range doms {
			localSet[d.Domain] = true
		}
		parsed := rspamdpolicy.ParseMailLogLines(res.Lines, localSet)
		// Deduplicar respecto a los últimos 100 registros recientes
		existing, _ := a.db.ListMailLogs(r.Context(), domain.MailLogFilter{Limit: 100})
		seen := make(map[string]bool, len(existing))
		for _, e := range existing {
			seen[e.Sender+"|"+e.Recipient+"|"+e.Action+"|"+e.LoggedAt.UTC().Format("20060102150405")] = true
		}
		imported := 0
		for i := range parsed {
			l := &parsed[i]
			if claims.Role == domain.RoleDomainAdmin && !a.canManageDomain(r.Context(), claims, l.Domain) {
				continue
			}
			key := l.Sender + "|" + l.Recipient + "|" + l.Action + "|" + l.LoggedAt.UTC().Format("20060102150405")
			if seen[key] {
				continue
			}
			seen[key] = true
			if err := a.db.InsertMailLog(r.Context(), l); err == nil {
				imported++
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"imported": imported, "scanned_lines": len(res.Lines)})

	case trimmed == "purge" && r.Method == http.MethodPost:
		if claims.Role != domain.RoleGlobalAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede purgar registros"})
			return
		}
		pol := a.loadGlobalAntispamPolicy(r.Context())
		days := pol.MailLogRetentionDay
		var body struct {
			RetentionDays int `json:"retention_days"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.RetentionDays > 0 {
			days = body.RetentionDays
		}
		deleted, err := a.db.PurgeOldMailLogs(r.Context(), days)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "mail_logs.purge", strconv.Itoa(days)+"d", map[string]int64{"deleted": deleted})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted, "retention_days": days})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleQuarantine gestiona /api/v1/quarantine y sus acciones (preview, release, delete).
func (a *serverApp) handleQuarantine(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/quarantine"), "/")
	if trimmed == "" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		dom := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if dom != "" && !a.canManageDomain(r.Context(), claims, dom) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "sin acceso a la cuarentena de este dominio"})
			return
		}
		allowed := a.allowedDomainsFor(r.Context(), claims)
		if claims.Role == domain.RoleDomainAdmin && len(allowed) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"items": []domain.QuarantineItem{}})
			return
		}
		items, err := a.db.ListQuarantine(r.Context(), domain.QuarantineFilter{
			Domains: allowed,
			Domain:  dom,
			Status:  strings.TrimSpace(r.URL.Query().Get("status")),
			Query:   strings.TrimSpace(r.URL.Query().Get("q")),
			Limit:   150,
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id de cuarentena inválido"})
		return
	}
	item, err := a.db.GetQuarantineItem(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mensaje en cuarentena no encontrado"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !a.canManageDomain(r.Context(), claims, item.Domain) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sin acceso a la cuarentena de este dominio"})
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
					TextBody: "(Archivo .eml no disponible en disco; motivo registrado: " + item.Reason + ")",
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
		releaseErr := a.agentClient.Call(r.Context(), agentproto.ActionQuarantineRelease, agentproto.QuarantineReleasePayload{
			StoragePath: item.StoragePath,
			Sender:      item.Sender,
			Recipient:   item.Recipient,
		}, nil)
		_ = a.db.UpdateQuarantineStatus(r.Context(), item.ID, "released")
		if body.WhitelistSender && item.Sender != "" {
			owner := "@" + item.Domain
			if claims.Role == domain.RoleGlobalAdmin {
				owner = "@global"
			}
			_ = a.db.AddAccessEntry(r.Context(), &domain.AccessListEntry{
				Owner:    owner,
				ListType: "whitelist",
				Sender:   strings.ToLower(item.Sender),
			})
			_ = a.syncRspamdPolicy(r.Context())
		}
		a.recordAudit(r.Context(), r, claims.Sub, "quarantine.release", item.MailID, map[string]any{"recipient": item.Recipient, "whitelist": body.WhitelistSender})
		resp := map[string]any{"released": item.ID, "delivered": releaseErr == nil}
		if releaseErr != nil {
			resp["warning"] = releaseErr.Error()
		}
		writeJSON(w, http.StatusOK, resp)

	case action == "" && r.Method == http.MethodDelete:
		_ = a.agentClient.Call(r.Context(), agentproto.ActionQuarantineDelete, agentproto.QuarantineFilePayload{
			StoragePath: item.StoragePath,
		}, nil)
		_ = a.db.UpdateQuarantineStatus(r.Context(), item.ID, "deleted")
		a.recordAudit(r.Context(), r, claims.Sub, "quarantine.delete", item.MailID, nil)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": item.ID})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/rbl"
	"servermail.es/servermail/internal/store"
)

func (a *serverApp) handleDomainMailboxes(w http.ResponseWriter, r *http.Request, claims *auth.Claims, d *domain.Domain, subParts []string) {
	// subParts[0] == "mailboxes", subParts[1] (opcional) == email, subParts[2] (opcional) == "quota-sync"
	if len(subParts) == 1 {
		switch r.Method {
		case http.MethodGet:
			list, err := a.db.ListMailboxes(r.Context(), d.Domain)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if list == nil {
				list = []domain.Mailbox{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"mailboxes": list})

		case http.MethodPost:
			var body struct {
				LocalPart   string `json:"local_part"`
				DisplayName string `json:"display_name"`
				Password    string `json:"password"`
				QuotaMB     uint64 `json:"quota_mb"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			local := strings.ToLower(strings.TrimSpace(body.LocalPart))
			if local == "" || strings.ContainsAny(local, " @/\\") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nombre de buzón inválido"})
				return
			}
			if len(body.Password) < 8 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la contraseña debe tener al menos 8 caracteres"})
				return
			}
			quota := body.QuotaMB
			if quota == 0 {
				quota = d.DefaultUserQuotaMB
				if quota == 0 {
					quota = 2048
				}
			}

			// Validar límites del dominio (max_users y max_quota_mb)
			if d.MaxUsers > 0 || d.MaxQuotaMB > 0 {
				cnt, usedQuotaMB, err := a.db.CountMailboxesByDomain(r.Context(), d.Domain)
				if err == nil {
					if d.MaxUsers > 0 && cnt >= d.MaxUsers {
						writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("límite de buzones alcanzado para %s (%d/%d)", d.Domain, cnt, d.MaxUsers)})
						return
					}
					if d.MaxQuotaMB > 0 && usedQuotaMB+quota > d.MaxQuotaMB {
						writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("cuota total del dominio excedida (%d + %d > %d MB)", usedQuotaMB, quota, d.MaxQuotaMB)})
						return
					}
				}
			}

			hash, err := auth.HashSSHA512(body.Password)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash error"})
				return
			}
			email := fmt.Sprintf("%s@%s", local, d.Domain)
			m := &domain.Mailbox{
				Email:        email,
				Domain:       d.Domain,
				LocalPart:    local,
				PasswordHash: hash,
				DisplayName:  strings.TrimSpace(body.DisplayName),
				QuotaMB:      quota,
				StorageBase:  "/var/vmail",
				Maildir:      fmt.Sprintf("%s/%s/", d.Domain, local),
				SpamPolicy:   "default",
				Services:     d.Services,
				Active:       true,
			}
			if err := a.db.CreateMailbox(r.Context(), m); err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "no se pudo crear el buzón: " + err.Error()})
				return
			}
			a.recordAudit(r.Context(), r, claims.Sub, "mailbox.create", m.Email, map[string]any{"quota_mb": m.QuotaMB})
			writeJSON(w, http.StatusCreated, map[string]any{"mailbox": m})

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}

	email, _ := url.PathUnescape(subParts[1])
	email = strings.ToLower(strings.TrimSpace(email))
	if !strings.HasSuffix(email, "@"+d.Domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "el buzón no pertenece a este dominio"})
		return
	}

	m, err := a.db.GetMailbox(r.Context(), email)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "buzón no encontrado"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	// Subacción: POST /api/v1/domains/{domain}/mailboxes/{email}/quota-sync
	if len(subParts) >= 3 && subParts[2] == "quota-sync" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var qres agentproto.QuotaGetResult
		if err := a.agentClient.Call(r.Context(), agentproto.ActionQuotaGet, agentproto.QuotaGetPayload{Email: m.Email}, &qres); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		_ = a.db.UpdateMailboxQuotaUsage(r.Context(), m.Email, qres.UsedBytes, qres.Messages)
		m.UsedBytes = qres.UsedBytes
		m.UsedMessages = qres.Messages
		writeJSON(w, http.StatusOK, map[string]any{"mailbox": m, "quota": qres})
		return
	}

	// Subacción: POST /api/v1/domains/{domain}/mailboxes/{email}/reset-2fa
	// Desactiva el 2FA (TOTP) del portal ServerMail y de SOGo (vía sogo-tool + fallback MariaDB + memcached).
	if len(subParts) >= 3 && subParts[2] == "reset-2fa" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := a.db.DisableTOTP(r.Context(), m.Email); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error desactivando 2FA en ServerMail: " + err.Error()})
			return
		}
		var sogoRes agentproto.SOGoReset2FAResult
		sogoRes.Email = m.Email
		sogoRes.Method = "none"
		if a.agentClient != nil {
			sogoCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			_ = a.agentClient.Call(sogoCtx, agentproto.ActionSOGoReset2FA, agentproto.SOGoReset2FAPayload{Email: m.Email}, &sogoRes)
			cancel()
		}
		// Fallback seguro en MariaDB (sogo_user_profile) si sogo-tool no pudo aplicarlo
		if !sogoRes.SOGoReset {
			if updated, err := a.db.ResetSOGoTOTP(r.Context(), m.Email); err == nil && updated {
				sogoRes.SOGoReset = true
				sogoRes.Method = "mariadb"
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "mailbox.reset_2fa", m.Email, map[string]any{
			"sogo_installed":      sogoRes.SOGoInstalled,
			"sogo_reset":          sogoRes.SOGoReset,
			"sogo_method":         sogoRes.Method,
			"memcached_restarted": sogoRes.MemcachedRestarted,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"email":               m.Email,
			"servermail_2fa_reset": true,
			"sogo_installed":      sogoRes.SOGoInstalled,
			"sogo_2fa_reset":      sogoRes.SOGoReset,
			"sogo_method":         sogoRes.Method,
			"memcached_restarted": sogoRes.MemcachedRestarted,
			"fail2ban_banned_ips": sogoRes.Fail2BanBannedIPs,
		})
		return
	}

	switch r.Method {
	case http.MethodGet:
		fw, _ := a.db.GetMailboxForwarding(r.Context(), m.Email)
		vac, _ := a.db.GetVacation(r.Context(), m.Email)
		aliases, _ := a.db.ListMailboxAliasAddresses(r.Context(), m.Email)
		if aliases == nil {
			aliases = []string{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mailbox":         m,
			"forwarding":      fw,
			"vacation":        vac,
			"alias_addresses": aliases,
		})

	case http.MethodPatch:
		var body struct {
			DisplayName         *string                `json:"display_name"`
			QuotaMB             *uint64                `json:"quota_mb"`
			Transport           *string                `json:"transport"`
			SpamPolicy          *string                `json:"spam_policy"`
			GreylistingOverride *string                `json:"greylisting_override"` // "inherit" | "true" | "false"
			Throttle            *domain.ThrottleConfig `json:"throttle"`
			InternalOnly        *bool                  `json:"internal_only"`
			AutoSaveSent        *bool                  `json:"auto_save_sent"`
			MustChangePassword  *bool                  `json:"must_change_password"`
			PasswordExpiresAt   *string                `json:"password_expires_at"` // YYYY-MM-DD o "" para limpiar
			Services            *domain.ServiceFlags   `json:"services"`
			Active              *bool                  `json:"active"`
			Password            *string                `json:"password"`
			Forwarding          *struct {
				Destinations  []string `json:"destinations"`
				KeepLocalCopy bool     `json:"keep_local_copy"`
			} `json:"forwarding"`
			Vacation *struct {
				Enabled   bool   `json:"enabled"`
				Subject   string `json:"subject"`
				Body      string `json:"body"`
				StartDate string `json:"start_date"`
				EndDate   string `json:"end_date"`
			} `json:"vacation"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if body.DisplayName != nil {
			m.DisplayName = strings.TrimSpace(*body.DisplayName)
		}
		if body.QuotaMB != nil {
			if d.MaxQuotaMB > 0 && *body.QuotaMB > m.QuotaMB {
				_, usedQuotaMB, err := a.db.CountMailboxesByDomain(r.Context(), d.Domain)
				if err == nil && (usedQuotaMB-m.QuotaMB+*body.QuotaMB) > d.MaxQuotaMB {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "la nueva cuota supera la cuota máxima asignada al dominio"})
					return
				}
			}
			m.QuotaMB = *body.QuotaMB
		}
		if body.Transport != nil && claims.Role == domain.RoleGlobalAdmin {
			m.Transport = strings.TrimSpace(*body.Transport)
		}
		rspamdChanged := false
		if body.SpamPolicy != nil {
			pol := strings.ToLower(strings.TrimSpace(*body.SpamPolicy))
			if pol != "default" && pol != "relaxed" && pol != "strict" && pol != "disabled" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "spam_policy inválido"})
				return
			}
			m.SpamPolicy = pol
			rspamdChanged = true
		}
		if body.GreylistingOverride != nil {
			switch strings.ToLower(strings.TrimSpace(*body.GreylistingOverride)) {
			case "", "inherit":
				m.GreylistingOverride = nil
			case "true", "on", "1":
				v := true
				m.GreylistingOverride = &v
			case "false", "off", "0":
				v := false
				m.GreylistingOverride = &v
			}
			rspamdChanged = true
		}
		if body.Throttle != nil {
			m.Throttle = *body.Throttle
			rspamdChanged = true
		}
		if body.InternalOnly != nil {
			m.InternalOnly = *body.InternalOnly
		}
		if body.AutoSaveSent != nil {
			m.AutoSaveSent = *body.AutoSaveSent
		}
		if body.MustChangePassword != nil {
			m.MustChangePassword = *body.MustChangePassword
		}
		if body.PasswordExpiresAt != nil {
			rawDate := strings.TrimSpace(*body.PasswordExpiresAt)
			if rawDate == "" {
				m.PasswordExpiresAt = nil
			} else if t, err := time.Parse("2006-01-02", rawDate); err == nil {
				exp := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC)
				m.PasswordExpiresAt = &exp
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password_expires_at inválido (usa YYYY-MM-DD)"})
				return
			}
		}
		if body.Services != nil {
			m.Services = *body.Services
		}
		if body.Active != nil {
			m.Active = *body.Active
		}
		var newPasswordHash string
		if body.Password != nil && *body.Password != "" {
			if len(*body.Password) < 8 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la contraseña debe tener al menos 8 caracteres"})
				return
			}
			hash, err := auth.HashSSHA512(*body.Password)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash error"})
				return
			}
			newPasswordHash = hash
			if body.MustChangePassword == nil {
				m.MustChangePassword = false
			}
		}
		if newPasswordHash != "" {
			if err := a.db.UpdateMailboxPassword(r.Context(), m.Email, newPasswordHash); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		}
		if err := a.db.UpdateMailbox(r.Context(), m); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if body.Forwarding != nil {
			if err := a.db.SetMailboxForwarding(r.Context(), m.Email, m.Domain, body.Forwarding.Destinations, body.Forwarding.KeepLocalCopy); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error guardando reenvío: " + err.Error()})
				return
			}
		}
		if body.Vacation != nil {
			v := &domain.VacationRule{
				Email:     m.Email,
				Enabled:   body.Vacation.Enabled,
				Subject:   strings.TrimSpace(body.Vacation.Subject),
				Body:      strings.TrimSpace(body.Vacation.Body),
				StartDate: strings.TrimSpace(body.Vacation.StartDate),
				EndDate:   strings.TrimSpace(body.Vacation.EndDate),
			}
			if err := a.db.UpsertVacation(r.Context(), v); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error guardando vacaciones: " + err.Error()})
				return
			}
			_ = a.syncMailboxVacationSieve(r.Context(), m, v)
		}
		if rspamdChanged {
			_ = a.syncRspamdPolicy(r.Context())
		}
		a.recordAudit(r.Context(), r, claims.Sub, "mailbox.update", m.Email, nil)
		fw, _ := a.db.GetMailboxForwarding(r.Context(), m.Email)
		vac, _ := a.db.GetVacation(r.Context(), m.Email)
		writeJSON(w, http.StatusOK, map[string]any{"mailbox": m, "forwarding": fw, "vacation": vac})

	case http.MethodDelete:
		if err := a.db.DeleteMailbox(r.Context(), email); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "mailbox.delete", email, nil)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": email})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *serverApp) handleDomainAliases(w http.ResponseWriter, r *http.Request, claims *auth.Claims, d *domain.Domain, subParts []string) {
	// subParts[0] == "aliases", subParts[1] (opcional) == address
	if len(subParts) == 1 {
		switch r.Method {
		case http.MethodGet:
			list, err := a.db.ListAliases(r.Context(), d.Domain)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if list == nil {
				list = []domain.Alias{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"aliases": list})

		case http.MethodPost:
			var body struct {
				LocalPart     string   `json:"local_part"` // vacío o "*" = catch-all @dominio
				Name          string   `json:"name"`
				Destinations  []string `json:"destinations"`
				Moderators    []string `json:"moderators"`
				IsMailingList bool     `json:"is_mailing_list"`
				AccessPolicy  string   `json:"access_policy"`
				Active        *bool    `json:"active"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			if len(body.Destinations) == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "debes indicar al menos un destino"})
				return
			}
			local := strings.ToLower(strings.TrimSpace(body.LocalPart))
			addr := "@" + d.Domain
			if local != "" && local != "*" {
				if strings.ContainsAny(local, " @/\\") {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "alias inválido"})
					return
				}
				addr = local + "@" + d.Domain
			}
			if d.MaxAliases > 0 {
				if cnt, err := a.db.CountAliasesByDomain(r.Context(), d.Domain); err == nil && cnt >= d.MaxAliases {
					existing, _ := a.db.ListAliases(r.Context(), d.Domain)
					isUpdate := false
					for _, e := range existing {
						if strings.EqualFold(e.Address, addr) {
							isUpdate = true
							break
						}
					}
					if !isUpdate {
						writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("límite de alias alcanzado para %s (%d/%d)", d.Domain, cnt, d.MaxAliases)})
						return
					}
				}
			}
			active := true
			if body.Active != nil {
				active = *body.Active
			}
			al := &domain.Alias{
				Address:       addr,
				Domain:        d.Domain,
				Name:          strings.TrimSpace(body.Name),
				Destinations:  body.Destinations,
				Moderators:    body.Moderators,
				IsMailingList: body.IsMailingList,
				AccessPolicy:  body.AccessPolicy,
				Active:        active,
			}
			if err := a.db.UpsertAlias(r.Context(), al); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			a.recordAudit(r.Context(), r, claims.Sub, "alias.upsert", al.Address, map[string]any{"list": al.IsMailingList, "policy": al.AccessPolicy})
			writeJSON(w, http.StatusCreated, map[string]any{"alias": al})

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}

	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	addr, _ := url.PathUnescape(subParts[1])
	addr = strings.ToLower(strings.TrimSpace(addr))
	if !strings.HasSuffix(addr, "@"+d.Domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "el alias no pertenece a este dominio"})
		return
	}
	if err := a.db.DeleteAlias(r.Context(), addr); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "alias.delete", addr, nil)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": addr})
}

func (a *serverApp) handleMailQueue(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var res agentproto.MailQueueResult
	if err := a.agentClient.Call(r.Context(), agentproto.ActionMailQueueList, nil, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) handleMailQueueFlush(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := a.agentClient.Call(r.Context(), agentproto.ActionMailQueueFlush, nil, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *serverApp) handleSystemLogs(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	unit := r.URL.Query().Get("unit")
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	var res agentproto.LogsTailResult
	err := a.agentClient.Call(r.Context(), agentproto.ActionLogsTail, agentproto.LogsTailPayload{
		Unit:  unit,
		Lines: lines,
	}, &res)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) handleSystemRBL(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mode")))
	if mode == "auto" || mode == "cached" {
		cfg := a.loadRBLMonitorConfig(r.Context())
		last := a.loadLastRBLReport(r.Context())
		ip := strings.TrimSpace(a.cfg.PublicIP)
		if mode == "auto" && cfg.CheckOnOpen && ip != "" && isRBLReportStale(last, ip, cfg.IntervalHours, time.Now().UTC()) {
			st := a.runAndStoreServerRBLCheck(r.Context())
			last = &st
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"public_ip":       ip,
			"config":          cfg,
			"last_report":     last,
			"unbound_enabled": a.loadModulesConfig(r.Context()).Unbound.Enabled,
		})
		return
	}

	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		ip = a.cfg.PublicIP
	}
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no hay IP pública configurada (pasa ?ip=x.x.x.x)"})
		return
	}
	rep, err := rbl.CheckIPWithDNS(r.Context(), ip, nil, a.rblDNSServer(r.Context()))
	if err != nil {
		if ip == strings.TrimSpace(a.cfg.PublicIP) {
			a.saveLastRBLReport(r.Context(), rblStoredReport{
				CheckedAt: time.Now().UTC(),
				Error:     err.Error(),
			})
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if ip == strings.TrimSpace(a.cfg.PublicIP) {
		a.saveLastRBLReport(r.Context(), rblStoredReport{
			Report:    rep,
			CheckedAt: time.Now().UTC(),
		})
	}
	writeJSON(w, http.StatusOK, rep)
}

// syncAllMailboxQuotas consulta a Dovecot (doveadm quota get) el uso real de todos los buzones
// activos y actualiza la tabla used_quota en MariaDB (clave en Dovecot 2.4 con driver count).
func (a *serverApp) syncAllMailboxQuotas(ctx context.Context) int {
	if a.db == nil || a.agentClient == nil {
		return 0
	}
	doms, err := a.db.ListDomains(ctx)
	if err != nil {
		return 0
	}
	synced := 0
	for _, d := range doms {
		if ctx.Err() != nil {
			return synced
		}
		mbs, err := a.db.ListMailboxes(ctx, d.Domain)
		if err != nil {
			continue
		}
		for _, m := range mbs {
			if ctx.Err() != nil {
				return synced
			}
			if !m.Active {
				continue
			}
			qCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			var qres agentproto.QuotaGetResult
			err := a.agentClient.Call(qCtx, agentproto.ActionQuotaGet, agentproto.QuotaGetPayload{Email: m.Email}, &qres)
			cancel()
			if err != nil {
				continue
			}
			_ = a.db.UpdateMailboxQuotaUsage(ctx, m.Email, qres.UsedBytes, qres.Messages)
			synced++
		}
	}
	return synced
}

// startQuotaSyncLoop sincroniza automáticamente las cuotas de los buzones al arrancar y cada 15 minutos.
func (a *serverApp) startQuotaSyncLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(20 * time.Second):
	}
	a.syncAllMailboxQuotas(ctx)

	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.syncAllMailboxQuotas(ctx)
		}
	}
}

func (a *serverApp) syncMailboxLastLogins(ctx context.Context) {
	if a.db == nil || a.agentClient == nil {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	var res agentproto.LastLoginsResult
	err := a.agentClient.Call(callCtx, agentproto.ActionLastLoginsCollect, nil, &res)
	cancel()
	if err != nil || len(res.Events) == 0 {
		return
	}
	for _, ev := range res.Events {
		at, err := time.Parse(time.RFC3339, ev.At)
		if err != nil {
			at = time.Now().UTC()
		}
		_ = a.db.UpdateMailboxLastLoginDetails(ctx, ev.Email, at, ev.Service, ev.IP)
	}
}

// startLastLoginSyncLoop sincroniza periódicamente el último acceso IMAP/POP3/Sieve de cada buzón.
func (a *serverApp) startLastLoginSyncLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(35 * time.Second):
	}
	a.syncMailboxLastLogins(ctx)

	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.syncMailboxLastLogins(ctx)
		}
	}
}

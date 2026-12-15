package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
)

type fail2banIgnoredEntry struct {
	IP        string `json:"ip"`
	Jail      string `json:"jail,omitempty"` // vacío = todas las jails
	Note      string `json:"note,omitempty"`
	IgnoredAt string `json:"ignored_at"`
}

func (a *serverApp) loadFail2BanIgnored(ctx context.Context) []fail2banIgnoredEntry {
	if a.db == nil {
		return []fail2banIgnoredEntry{}
	}
	raw, err := a.db.GetSetting(ctx, "fail2ban_ignored")
	if err != nil || strings.TrimSpace(raw) == "" {
		return []fail2banIgnoredEntry{}
	}
	var out []fail2banIgnoredEntry
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []fail2banIgnoredEntry{}
	}
	return out
}

func (a *serverApp) saveFail2BanIgnored(ctx context.Context, list []fail2banIgnoredEntry) error {
	if a.db == nil {
		return nil
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return a.db.SetSetting(ctx, "fail2ban_ignored", string(b))
}

func isAttackerIgnored(ip, jail string, ignored []fail2banIgnoredEntry) bool {
	ip = strings.TrimSpace(ip)
	jail = strings.TrimSpace(jail)
	parsedIP := net.ParseIP(ip)
	for _, ig := range ignored {
		if ig.Jail != "" && !strings.EqualFold(ig.Jail, jail) {
			continue
		}
		if strings.EqualFold(ig.IP, ip) {
			return true
		}
		if parsedIP != nil && strings.Contains(ig.IP, "/") {
			if _, ipn, err := net.ParseCIDR(ig.IP); err == nil && ipn.Contains(parsedIP) {
				return true
			}
		}
	}
	return false
}

func (a *serverApp) handleFail2BanStatus(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var res agentproto.Fail2BanStatusResult
	if err := a.agentClient.Call(r.Context(), agentproto.ActionFail2BanStatus, nil, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	ignored := a.loadFail2BanIgnored(r.Context())
	filtered := make([]agentproto.Fail2BanAttacker, 0, len(res.UnbannedAttackers))
	for _, att := range res.UnbannedAttackers {
		if !isAttackerIgnored(att.IP, att.Jail, ignored) {
			filtered = append(filtered, att)
		}
	}
	res.UnbannedAttackers = filtered

	writeJSON(w, http.StatusOK, map[string]any{
		"service_active":          res.ServiceActive,
		"total_currently_banned":  res.TotalCurrentlyBanned,
		"total_currently_failed":  res.TotalCurrentlyFailed,
		"total_historical_banned": res.TotalHistoricalBanned,
		"jails":                   res.Jails,
		"unbanned_attackers":      res.UnbannedAttackers,
		"recent_events":           res.RecentEvents,
		"ignored":                 ignored,
	})
}

func (a *serverApp) handleFail2BanIgnore(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		IP   string `json:"ip"`
		Jail string `json:"jail"`
		Note string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	ip := strings.TrimSpace(body.IP)
	if net.ParseIP(ip) == nil {
		if _, _, err := net.ParseCIDR(ip); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "IP o CIDR inválido"})
			return
		}
	}
	jail := strings.TrimSpace(body.Jail)
	list := a.loadFail2BanIgnored(r.Context())
	found := false
	for i := range list {
		if strings.EqualFold(list[i].IP, ip) && strings.EqualFold(list[i].Jail, jail) {
			list[i].Note = strings.TrimSpace(body.Note)
			list[i].IgnoredAt = time.Now().UTC().Format(time.RFC3339)
			found = true
			break
		}
	}
	if !found {
		list = append([]fail2banIgnoredEntry{{
			IP:        ip,
			Jail:      jail,
			Note:      strings.TrimSpace(body.Note),
			IgnoredAt: time.Now().UTC().Format(time.RFC3339),
		}}, list...)
	}
	if err := a.saveFail2BanIgnored(r.Context(), list); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "fail2ban.ignore", ip, map[string]string{"jail": jail, "note": body.Note})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": list})
}

func (a *serverApp) handleFail2BanUnignore(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		IP   string `json:"ip"`
		Jail string `json:"jail"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	ip := strings.TrimSpace(body.IP)
	jail := strings.TrimSpace(body.Jail)
	list := a.loadFail2BanIgnored(r.Context())
	next := make([]fail2banIgnoredEntry, 0, len(list))
	for _, item := range list {
		if strings.EqualFold(item.IP, ip) && strings.EqualFold(item.Jail, jail) {
			continue
		}
		next = append(next, item)
	}
	if err := a.saveFail2BanIgnored(r.Context(), next); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "fail2ban.unignore", ip, map[string]string{"jail": jail})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": next})
}

func (a *serverApp) handleFail2BanBan(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body agentproto.Fail2BanTargetPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := a.agentClient.Call(r.Context(), agentproto.ActionFail2BanBan, body, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jail": body.Jail, "target": body.Target})
}

func (a *serverApp) handleFail2BanBanAll(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body agentproto.Fail2BanBanAllPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Targets) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "debes indicar al menos un objetivo"})
		return
	}
	banCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var res agentproto.Fail2BanBanAllResult
	if err := a.agentClient.Call(banCtx, agentproto.ActionFail2BanBanAll, body, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) handleFail2BanUnban(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body agentproto.Fail2BanTargetPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := a.agentClient.Call(r.Context(), agentproto.ActionFail2BanUnban, body, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jail": body.Jail, "target": body.Target})
}

func (a *serverApp) handleFail2BanDetail(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "parámetro ip requerido"})
		return
	}
	var res agentproto.Fail2BanIPDetailResult
	if err := a.agentClient.Call(r.Context(), agentproto.ActionFail2BanIPDetail, agentproto.Fail2BanIPDetailPayload{IP: ip}, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

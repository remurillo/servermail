package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/alerts"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/config"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/sysconfig"
	"servermail.es/servermail/internal/syshealth"
)

func (a *serverApp) handleSettings(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	switch r.Method {
	case http.MethodGet:
		defaultQuota := "2048"
		if a.db != nil {
			if q, err := a.db.GetSetting(r.Context(), "default_user_quota_mb"); err == nil && q != "" {
				defaultQuota = q
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"server_hostname":       a.cfg.ServerHostname,
			"public_ip":             a.cfg.PublicIP,
			"base_path":             a.cfg.BasePath,
			"default_user_quota_mb": defaultQuota,
		})

	case http.MethodPatch:
		if claims.Role != domain.RoleGlobalAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede modificar ajustes"})
			return
		}
		var body struct {
			ServerHostname     *string `json:"server_hostname"`
			PublicIP           *string `json:"public_ip"`
			DefaultUserQuotaMB *string `json:"default_user_quota_mb"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if body.ServerHostname != nil {
			h := strings.ToLower(strings.TrimSpace(*body.ServerHostname))
			if h != "" {
				if err := sysconfig.ValidateHostname(h); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hostname inválido"})
					return
				}
				a.cfg.ServerHostname = h
				if a.db != nil {
					_ = a.db.SetSetting(r.Context(), "server_hostname", h)
				}
			}
		}
		if body.PublicIP != nil {
			ip := strings.TrimSpace(*body.PublicIP)
			if ip != "" && net.ParseIP(ip) == nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "IP pública inválida"})
				return
			}
			a.cfg.PublicIP = ip
			if a.db != nil {
				_ = a.db.SetSetting(r.Context(), "public_ip", ip)
			}
		}
		if body.DefaultUserQuotaMB != nil && a.db != nil {
			_ = a.db.SetSetting(r.Context(), "default_user_quota_mb", strings.TrimSpace(*body.DefaultUserQuotaMB))
		}
		if a.configPath != "" {
			_ = config.Save(a.configPath, a.cfg)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"server_hostname": a.cfg.ServerHostname,
			"public_ip":       a.cfg.PublicIP,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *serverApp) handleServiceToggle(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if claims.Role != domain.RoleGlobalAdmin {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede activar/desactivar servicios"})
		return
	}
	var body agentproto.ServiceTogglePayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := a.agentClient.Call(r.Context(), agentproto.ActionServiceToggle, body, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": body.Service, "enabled": body.Enabled})
}

func (a *serverApp) handleServiceReload(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if claims.Role != domain.RoleGlobalAdmin {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede recargar servicios"})
		return
	}
	var body agentproto.ServiceReloadPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Services) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "indica los servicios a recargar"})
		return
	}
	if err := a.agentClient.Call(r.Context(), agentproto.ActionServiceReload, body, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "service.reload", strings.Join(body.Services, ","), nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reloaded": body.Services})
}

func (a *serverApp) handleServiceRestart(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body agentproto.ServiceRestartPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Service) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "indica el servicio a reiniciar"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	if err := a.agentClient.Call(ctx, agentproto.ActionServiceRestart, body, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "service.restart", body.Service, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarted": body.Service})
}

func (a *serverApp) handleSystemMetrics(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var m syshealth.SystemMetrics
	if err := a.agentClient.Call(r.Context(), agentproto.ActionSystemMetrics, nil, &m); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metrics": m})
}

func (a *serverApp) handleSystemConfigCheck(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var res agentproto.SystemConfigCheckResult
	if err := a.agentClient.Call(ctx, agentproto.ActionSystemConfigCheck, nil, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) markUpdateJobNotified(jobID string) bool {
	if jobID == "" {
		return false
	}
	a.updatesNotifyMu.Lock()
	defer a.updatesNotifyMu.Unlock()
	if a.updatesNotified == nil {
		a.updatesNotified = make(map[string]bool)
	}
	if a.updatesNotified[jobID] {
		return false
	}
	a.updatesNotified[jobID] = true
	return true
}

func (a *serverApp) notifyPostUpdateFailure(res agentproto.SystemUpdatesApplyResult) {
	if !res.OK || res.ConfigOK || len(res.ConfigChecks) == 0 || a.db == nil {
		return
	}
	go func(checks []syshealth.ConfigCheckResult) {
		alertCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cfg := a.loadAlertsConfig(alertCtx)
		if !cfg.Enabled {
			return
		}
		var failed []string
		for _, c := range checks {
			if !c.OK {
				failed = append(failed, fmt.Sprintf("%s (%s)", c.Service, c.Detail))
			}
		}
		if len(failed) == 0 {
			return
		}
		host := a.cfg.ServerHostname
		if host == "" {
			host = "servermail"
		}
		ev := alerts.Event{
			Key:       "updates:config_check_failed",
			Severity:  "critical",
			Title:     "Error de configuración tras actualizar paquetes",
			Message:   "Tras aplicar actualizaciones del sistema, falló la validación de configuración en: " + strings.Join(failed, "; "),
			Hostname:  host,
			Timestamp: time.Now().UTC(),
		}
		disp := alerts.NewDispatcher()
		if sendRes := disp.Send(alertCtx, cfg, ev); len(sendRes) > 0 {
			a.recordAlertHistory(alertCtx, alerts.HistoryEntry{Event: ev, Results: sendRes})
		}
	}(res.ConfigChecks)
}

func (a *serverApp) handleSystemUpdatesApply(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var res agentproto.SystemUpdatesApplyResult
	if err := a.agentClient.Call(ctx, agentproto.ActionSystemUpdatesApply, nil, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "system.updates_apply", a.cfg.ServerHostname, map[string]any{
		"ok":        res.OK,
		"async":     res.Async,
		"job_id":    res.JobID,
		"state":     res.State,
		"config_ok": res.ConfigOK,
	})
	if !res.Async {
		a.notifyPostUpdateFailure(res)
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) handleSystemUpdatesStatus(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var res agentproto.SystemUpdatesApplyResult
	if err := a.agentClient.Call(ctx, agentproto.ActionSystemUpdatesStatus, nil, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if (res.State == "done" || res.State == "error") && a.markUpdateJobNotified(res.JobID) {
		a.recordAudit(r.Context(), r, claims.Sub, "system.updates_complete", a.cfg.ServerHostname, map[string]any{
			"ok":        res.OK,
			"job_id":    res.JobID,
			"state":     res.State,
			"exit_code": res.ExitCode,
			"config_ok": res.ConfigOK,
		})
		a.notifyPostUpdateFailure(res)
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) handleSystemReboot(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Confirm {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirmación requerida (confirm: true)"})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "system.reboot", a.cfg.ServerHostname, nil)
	if err := a.agentClient.Call(r.Context(), agentproto.ActionSystemReboot, nil, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "El servidor se reiniciará en 2 segundos. Espera ~30-60s antes de recargar el panel.",
	})
}

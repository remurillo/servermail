package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"servermail.es/servermail/internal/alerts"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/rbl"
)

const (
	settingRBLMonitorCfg  = "rbl_monitor_config"
	settingRBLLastReport  = "rbl_last_report"
)

type rblMonitorConfig struct {
	DailyEnabled  bool `json:"daily_enabled"`
	IntervalHours int  `json:"interval_hours"`
	CheckOnOpen   bool `json:"check_on_open"`
}

type rblStoredReport struct {
	Report    *rbl.Report `json:"report,omitempty"`
	CheckedAt time.Time   `json:"checked_at"`
	Error     string      `json:"error,omitempty"`
}

func defaultRBLMonitorConfig() rblMonitorConfig {
	return rblMonitorConfig{
		DailyEnabled:  true,
		IntervalHours: 24,
		CheckOnOpen:   true,
	}
}

func normalizeRBLMonitorConfig(cfg rblMonitorConfig) rblMonitorConfig {
	switch cfg.IntervalHours {
	case 6, 12, 24, 48:
	default:
		cfg.IntervalHours = 24
	}
	return cfg
}

func (a *serverApp) loadRBLMonitorConfig(ctx context.Context) rblMonitorConfig {
	cfg := defaultRBLMonitorConfig()
	if a.db == nil {
		return cfg
	}
	if raw, err := a.db.GetSetting(ctx, settingRBLMonitorCfg); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return normalizeRBLMonitorConfig(cfg)
}

func (a *serverApp) saveRBLMonitorConfig(ctx context.Context, cfg rblMonitorConfig) error {
	cfg = normalizeRBLMonitorConfig(cfg)
	if a.db == nil {
		return nil
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return a.db.SetSetting(ctx, settingRBLMonitorCfg, string(b))
}

func (a *serverApp) loadLastRBLReport(ctx context.Context) *rblStoredReport {
	if a.db == nil {
		return nil
	}
	raw, err := a.db.GetSetting(ctx, settingRBLLastReport)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var st rblStoredReport
	if json.Unmarshal([]byte(raw), &st) != nil {
		return nil
	}
	return &st
}

func (a *serverApp) saveLastRBLReport(ctx context.Context, st rblStoredReport) {
	if a.db == nil {
		return
	}
	if b, err := json.Marshal(st); err == nil {
		_ = a.db.SetSetting(ctx, settingRBLLastReport, string(b))
	}
}

func (a *serverApp) runAndStoreServerRBLCheck(ctx context.Context) rblStoredReport {
	ip := strings.TrimSpace(a.cfg.PublicIP)
	now := time.Now().UTC()
	if ip == "" {
		st := rblStoredReport{
			CheckedAt: now,
			Error:     "no hay IP pública configurada",
		}
		return st
	}
	qCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	rep, err := rbl.CheckIPWithDNS(qCtx, ip, nil, a.rblDNSServer(ctx))
	st := rblStoredReport{CheckedAt: now}
	if err != nil {
		st.Error = err.Error()
	} else {
		st.Report = rep
	}
	a.saveLastRBLReport(ctx, st)
	return st
}

// isRBLReportStale indica si el último informe guardado ya no sirve para la IP actual o superó el intervalo.
func isRBLReportStale(st *rblStoredReport, publicIP string, intervalHours int, now time.Time) bool {
	if st == nil || st.CheckedAt.IsZero() {
		return true
	}
	if st.Report != nil && publicIP != "" && st.Report.IP != publicIP {
		return true
	}
	if intervalHours <= 0 {
		intervalHours = 24
	}
	return now.Sub(st.CheckedAt) >= time.Duration(intervalHours)*time.Hour
}

// startRBLDailyMonitor ejecuta comprobaciones periódicas automáticas de RBL (por defecto 1 vez al día)
// independientemente de las notificaciones externas, para mantener actualizado el aviso en el panel.
func (a *serverApp) startRBLDailyMonitor(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
	}

	checkIfDue := func() {
		ip := strings.TrimSpace(a.cfg.PublicIP)
		if ip == "" {
			return
		}
		cfg := a.loadRBLMonitorConfig(ctx)
		if !cfg.DailyEnabled {
			return
		}
		last := a.loadLastRBLReport(ctx)
		if !isRBLReportStale(last, ip, cfg.IntervalHours, time.Now().UTC()) {
			return
		}
		st := a.runAndStoreServerRBLCheck(ctx)
		// Si además las alertas externas están activas, notificar incidencias o recuperación RBL
		if st.Report != nil {
			alCfg := a.loadAlertsConfig(ctx)
			if alCfg.Enabled && alCfg.AlertOnRBL {
				host := a.cfg.ServerHostname
				if host == "" {
					host = "servermail"
				}
				now := time.Now().UTC()
				a.alertsState.mu.Lock()
				a.alertsState.lastRBLCheck = now
				a.alertsState.mu.Unlock()
				if st.Report.ListedCount > 0 {
					var names []string
					for _, item := range st.Report.Results {
						if item.Listed {
							names = append(names, item.List)
						}
					}
					ev := alerts.Event{
						Key:       "rbl:" + ip,
						Severity:  "critical",
						Title:     fmt.Sprintf("IP %s listada en %d RBL", ip, st.Report.ListedCount),
						Message:   fmt.Sprintf("La IP pública del servidor figura en las listas negras: %s.", strings.Join(names, ", ")),
						Hostname:  host,
						Timestamp: now,
					}
					res := alerts.NewDispatcher().Send(ctx, alCfg, ev)
					if len(res) > 0 {
						a.recordAlertHistory(ctx, alerts.HistoryEntry{Event: ev, Results: res})
						a.markActiveAlert(ctx, activeAlert{
							Key:       "rbl:" + ip,
							Kind:      "rbl",
							Target:    ip,
							Title:     ev.Title,
							Severity:  ev.Severity,
							StartedAt: now,
						})
					}
				} else if prev, resolved := a.resolveActiveAlert(ctx, "rbl:"+ip, ""); resolved {
					ev := alerts.Event{
						Key:       "rbl:" + ip,
						Severity:  "resolved",
						Title:     fmt.Sprintf("IP %s limpia en listas RBL", ip),
						Message:   fmt.Sprintf("La IP pública %s ya no figura en ninguna lista negra RBL tras %s.", ip, formatAlertDuration(now.Sub(prev.StartedAt))),
						Hostname:  host,
						Timestamp: now,
					}
					res := alerts.NewDispatcher().Send(ctx, alCfg, ev)
					if len(res) > 0 {
						a.recordAlertHistory(ctx, alerts.HistoryEntry{Event: ev, Results: res})
					}
				}
			}
		}
	}

	checkIfDue()
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkIfDue()
		}
	}
}

func (a *serverApp) handleSystemRBLConfig(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"public_ip":   a.cfg.PublicIP,
			"config":      a.loadRBLMonitorConfig(r.Context()),
			"last_report": a.loadLastRBLReport(r.Context()),
		})
	case http.MethodPut, http.MethodPost:
		var body rblMonitorConfig
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		body = normalizeRBLMonitorConfig(body)
		if err := a.saveRBLMonitorConfig(r.Context(), body); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "rbl.config.update", fmt.Sprintf("daily=%v interval=%dh open=%v", body.DailyEnabled, body.IntervalHours, body.CheckOnOpen), nil)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"public_ip":   a.cfg.PublicIP,
			"config":      body,
			"last_report": a.loadLastRBLReport(r.Context()),
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

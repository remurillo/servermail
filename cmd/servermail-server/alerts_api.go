package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/alerts"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/rbl"
	"servermail.es/servermail/internal/syshealth"
)

type alertState struct {
	mu           sync.Mutex
	lastSent     map[string]time.Time
	lastRBLCheck time.Time
	history      []alerts.HistoryEntry
}

func newAlertState() *alertState {
	return &alertState{
		lastSent: make(map[string]time.Time),
		history:  []alerts.HistoryEntry{},
	}
}

func (a *serverApp) loadAlertsConfig(ctx context.Context) alerts.Config {
	cfg := alerts.DefaultConfig()
	if a.db == nil {
		return cfg
	}
	if raw, err := a.db.GetSetting(ctx, "alerts_config"); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return cfg
}

func (a *serverApp) loadAlertsHistory(ctx context.Context) []alerts.HistoryEntry {
	a.alertsState.mu.Lock()
	if len(a.alertsState.history) > 0 {
		out := append([]alerts.HistoryEntry(nil), a.alertsState.history...)
		a.alertsState.mu.Unlock()
		return out
	}
	a.alertsState.mu.Unlock()

	if a.db != nil {
		if raw, err := a.db.GetSetting(ctx, "alerts_history"); err == nil && strings.TrimSpace(raw) != "" {
			var hist []alerts.HistoryEntry
			if json.Unmarshal([]byte(raw), &hist) == nil {
				a.alertsState.mu.Lock()
				a.alertsState.history = hist
				a.alertsState.mu.Unlock()
				return hist
			}
		}
	}
	return []alerts.HistoryEntry{}
}

func (a *serverApp) recordAlertHistory(ctx context.Context, entry alerts.HistoryEntry) {
	a.alertsState.mu.Lock()
	a.alertsState.history = append([]alerts.HistoryEntry{entry}, a.alertsState.history...)
	if len(a.alertsState.history) > 40 {
		a.alertsState.history = a.alertsState.history[:40]
	}
	snap := append([]alerts.HistoryEntry(nil), a.alertsState.history...)
	a.alertsState.mu.Unlock()

	if a.db != nil {
		if b, err := json.Marshal(snap); err == nil {
			_ = a.db.SetSetting(ctx, "alerts_history", string(b))
		}
	}
}

// startAlertsMonitor ejecuta la comprobación periódica en segundo plano de servicios, disco, RAM, cola y RBL.
func (a *serverApp) startAlertsMonitor(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	var lastRun time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			cfg := a.loadAlertsConfig(ctx)
			if !cfg.Enabled {
				continue
			}
			interval := time.Duration(cfg.CheckIntervalMin) * time.Minute
			if interval < time.Minute {
				interval = 5 * time.Minute
			}
			if !lastRun.IsZero() && now.Sub(lastRun) < interval {
				continue
			}
			lastRun = now
			_ = a.runAlertCheck(ctx, cfg, false)
		}
	}
}

func (a *serverApp) runAlertCheck(ctx context.Context, cfg alerts.Config, ignoreCooldown bool) []alerts.Event {
	checkCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	host := a.cfg.ServerHostname
	if host == "" {
		host = "servermail"
	}
	var triggered []alerts.Event

	// 1. Servicios críticos
	if cfg.AlertOnServiceDown && a.agentClient != nil {
		var st agentproto.ServiceStatusResult
		if err := a.agentClient.Call(checkCtx, agentproto.ActionServiceStatus, nil, &st); err == nil {
			core := map[string]bool{
				"postfix": true, "dovecot": true, "rspamd": true,
				"redis-server": true, "valkey": true, "redis": true,
				"nginx": true, "mariadb": true,
			}
			for _, svc := range st.Services {
				if core[svc.Name] && !svc.Active {
					triggered = append(triggered, alerts.Event{
						Key:      "service:" + svc.Name,
						Severity: "critical",
						Title:    fmt.Sprintf("Servicio caído: %s", svc.Name),
						Message:  fmt.Sprintf("El servicio %s está en estado '%s'. Revisa Salud & Servicios o ejecuta systemctl status %s.", svc.Name, svc.State, svc.Name),
						Hostname: host,
					})
				}
			}
		}
	}

	// 2. Disco y RAM
	if (cfg.DiskThresholdPct > 0 || cfg.RAMThresholdPct > 0) && a.agentClient != nil {
		var m syshealth.SystemMetrics
		if err := a.agentClient.Call(checkCtx, agentproto.ActionSystemMetrics, nil, &m); err == nil {
			if cfg.DiskThresholdPct > 0 {
				for _, d := range m.Disks {
					if int(d.UsedPercent) >= cfg.DiskThresholdPct {
						triggered = append(triggered, alerts.Event{
							Key:      "disk:" + d.MountPoint,
							Severity: "critical",
							Title:    fmt.Sprintf("Disco al %.0f%% (%s)", d.UsedPercent, d.MountPoint),
							Message:  fmt.Sprintf("Partición %s (%s) superó el umbral del %d%%: %s usados de %s.", d.MountPoint, d.Filesystem, cfg.DiskThresholdPct, d.Used, d.Size),
							Hostname: host,
						})
					}
				}
			}
			if cfg.RAMThresholdPct > 0 && int(m.MemUsedPercent) >= cfg.RAMThresholdPct {
				triggered = append(triggered, alerts.Event{
					Key:      "ram:high",
					Severity: "warning",
					Title:    fmt.Sprintf("Memoria RAM al %.0f%%", m.MemUsedPercent),
					Message:  fmt.Sprintf("Uso de memoria RAM superó el umbral del %d%% (%d MB usados de %d MB).", cfg.RAMThresholdPct, m.MemUsedMB, m.MemTotalMB),
					Hostname: host,
				})
			}
		}
	}

	// 3. Cola de correo Postfix
	if cfg.QueueThreshold > 0 && a.agentClient != nil {
		var q agentproto.MailQueueResult
		if err := a.agentClient.Call(checkCtx, agentproto.ActionMailQueueList, nil, &q); err == nil {
			if q.Count >= cfg.QueueThreshold {
				triggered = append(triggered, alerts.Event{
					Key:      "queue:high",
					Severity: "warning",
					Title:    fmt.Sprintf("Cola de correo elevada (%d mensajes)", q.Count),
					Message:  fmt.Sprintf("La cola de Postfix tiene %d mensajes pendientes (umbral configurado: %d).", q.Count, cfg.QueueThreshold),
					Hostname: host,
				})
			}
		}
	}

	// 4. RBL (máximo 1 consulta cada 60 min para no saturar listas DNSBL)
	if cfg.AlertOnRBL && strings.TrimSpace(a.cfg.PublicIP) != "" {
		a.alertsState.mu.Lock()
		due := ignoreCooldown || time.Since(a.alertsState.lastRBLCheck) >= 60*time.Minute
		if due {
			a.alertsState.lastRBLCheck = time.Now()
		}
		a.alertsState.mu.Unlock()
		if due {
			if rep, err := rbl.CheckIPWithDNS(checkCtx, a.cfg.PublicIP, nil, a.rblDNSServer(ctx)); err == nil && rep.ListedCount > 0 {
				var names []string
				for _, item := range rep.Results {
					if item.Listed {
						names = append(names, item.List)
					}
				}
				triggered = append(triggered, alerts.Event{
					Key:      "rbl:" + a.cfg.PublicIP,
					Severity: "critical",
					Title:    fmt.Sprintf("IP %s listada en %d RBL", a.cfg.PublicIP, rep.ListedCount),
					Message:  fmt.Sprintf("La IP pública del servidor figura en las listas negras: %s.", strings.Join(names, ", ")),
					Hostname: host,
				})
			}
		}
	}

	// 5. Caducidad de certificados SSL (certificados propios CA externa y Let's Encrypt si no renovó)
	if cfg.SSLExpiryWarnDays > 0 && a.db != nil {
		if doms, err := a.db.ListDomains(checkCtx); err == nil {
			now := time.Now().UTC()
			for _, d := range doms {
				if d.SSLStatus != domain.SSLStatusActive || d.SSLExpiresAt == nil {
					continue
				}
				daysLeft := int(d.SSLExpiresAt.Sub(now).Hours() / 24)
				isCustom := d.SSLProvider == "custom"
				threshold := cfg.SSLExpiryWarnDays
				if !isCustom && threshold > 14 {
					// Let's Encrypt renueva automáticamente ~30 días antes; avisar solo si baja de 14 días
					threshold = 14
				}
				if daysLeft > threshold {
					continue
				}
				provLabel := "Let's Encrypt"
				hint := "Comprueba `certbot renew --dry-run` o renueva el certificado desde Dominios → DNS & SSL."
				if isCustom {
					provLabel = "Personalizado"
					if d.SSLIssuer != "" {
						provLabel += " (" + d.SSLIssuer + ")"
					}
					hint = "Sube el nuevo certificado renovado desde Dominios → DNS & SSL → Subir SSL propio."
				}
				sev := "warning"
				tier := "warn"
				title := fmt.Sprintf("SSL de %s caduca en %d días", d.MailHostname, daysLeft)
				if daysLeft <= 0 {
					sev = "critical"
					tier = "expired"
					title = fmt.Sprintf("SSL CADUCADO: %s", d.MailHostname)
				} else if daysLeft <= 7 {
					sev = "critical"
					tier = "7d"
				} else if daysLeft <= 15 {
					tier = "15d"
				}
				triggered = append(triggered, alerts.Event{
					Key:      fmt.Sprintf("ssl:%s:%s", d.Domain, tier),
					Severity: sev,
					Title:    title,
					Message:  fmt.Sprintf("El certificado SSL %s de %s (dominio %s) expira el %s (%d días restantes). %s", provLabel, d.MailHostname, d.Domain, d.SSLExpiresAt.UTC().Format("2006-01-02"), daysLeft, hint),
					Hostname: host,
				})
			}
		}
	}

	// Enviar respetando cooldown por clave
	cooldown := time.Duration(cfg.CooldownMin) * time.Minute
	if cooldown < time.Minute {
		cooldown = 60 * time.Minute
	}
	disp := alerts.NewDispatcher()
	for _, ev := range triggered {
		ev.Timestamp = time.Now().UTC()
		evCooldown := cooldown
		if strings.HasPrefix(ev.Key, "ssl:") && evCooldown < 24*time.Hour {
			evCooldown = 24 * time.Hour
		}
		a.alertsState.mu.Lock()
		prev, exists := a.alertsState.lastSent[ev.Key]
		skip := !ignoreCooldown && exists && time.Since(prev) < evCooldown
		if !skip {
			a.alertsState.lastSent[ev.Key] = time.Now()
		}
		a.alertsState.mu.Unlock()
		if skip {
			continue
		}
		res := disp.Send(checkCtx, cfg, ev)
		if len(res) > 0 {
			a.recordAlertHistory(checkCtx, alerts.HistoryEntry{Event: ev, Results: res})
		}
	}
	return triggered
}

// handleAlerts gestiona /api/v1/alerts, /api/v1/alerts/test y /api/v1/alerts/check.
func (a *serverApp) handleAlerts(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	sub := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/alerts"), "/")

	switch {
	case sub == "" && r.Method == http.MethodGet:
		cfg := a.loadAlertsConfig(r.Context())
		hasTGToken := cfg.TelegramBotToken != ""
		hasWHSecret := cfg.WebhookSecret != ""
		cfg.TelegramBotToken = ""
		cfg.WebhookSecret = ""
		writeJSON(w, http.StatusOK, map[string]any{
			"alerts":             cfg,
			"has_telegram_token": hasTGToken,
			"has_webhook_secret": hasWHSecret,
			"history":            a.loadAlertsHistory(r.Context()),
		})

	case sub == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		var incoming alerts.Config
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		cur := a.loadAlertsConfig(r.Context())
		if strings.TrimSpace(incoming.TelegramBotToken) == "" {
			incoming.TelegramBotToken = cur.TelegramBotToken
		}
		if strings.TrimSpace(incoming.WebhookSecret) == "" {
			incoming.WebhookSecret = cur.WebhookSecret
		}
		if err := alerts.Validate(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		b, _ := json.Marshal(incoming)
		if err := a.db.SetSetting(r.Context(), "alerts_config", string(b)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "alerts.update", "config", map[string]any{
			"enabled": incoming.Enabled, "telegram": incoming.TelegramEnabled, "webhook": incoming.WebhookEnabled, "email": incoming.EmailEnabled,
		})
		incoming.TelegramBotToken = ""
		incoming.WebhookSecret = ""
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "alerts": incoming})

	case sub == "test" && r.Method == http.MethodPost:
		cfg := a.loadAlertsConfig(r.Context())
		if !cfg.TelegramEnabled && !cfg.WebhookEnabled && !cfg.EmailEnabled {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "activa y guarda al menos un canal (Telegram, Webhook o Email) antes de probar"})
			return
		}
		ev := alerts.Event{
			Key:       "test",
			Severity:  "info",
			Title:     "Prueba de alerta desde ServerMail",
			Message:   fmt.Sprintf("Notificación de prueba disparada manualmente por %s. Tus canales de alerta están operativos.", claims.Sub),
			Hostname:  a.cfg.ServerHostname,
			Timestamp: time.Now().UTC(),
		}
		res := alerts.NewDispatcher().Send(r.Context(), cfg, ev)
		a.recordAlertHistory(r.Context(), alerts.HistoryEntry{Event: ev, Results: res})
		a.recordAudit(r.Context(), r, claims.Sub, "alerts.test", "manual", res)
		allOK := len(res) > 0
		for _, item := range res {
			if !item.OK {
				allOK = false
				break
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": allOK, "results": res})

	case sub == "check" && r.Method == http.MethodPost:
		cfg := a.loadAlertsConfig(r.Context())
		evs := a.runAlertCheck(r.Context(), cfg, true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "triggered_count": len(evs), "events": evs})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

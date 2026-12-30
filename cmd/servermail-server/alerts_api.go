package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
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

var coreAlertServices = map[string]bool{
	"postfix": true, "dovecot": true, "rspamd": true,
	"redis-server": true, "valkey": true, "redis": true,
	"nginx": true, "mariadb": true,
}

type activeAlert struct {
	Key       string    `json:"key"`    // clave de recuperación: service:<name>, disk:<mount>, ram:high, queue:high, rbl:<ip>, ssl:<domain>
	Kind      string    `json:"kind"`   // service | disk | ram | queue | rbl | ssl
	Target    string    `json:"target"` // nombre de servicio, punto de montaje, IP o hostname SSL
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	StartedAt time.Time `json:"started_at"`
}

type alertState struct {
	mu                  sync.Mutex
	lastSent            map[string]time.Time
	lastRBLCheck        time.Time
	history             []alerts.HistoryEntry
	active              map[string]activeAlert
	activeLoaded        bool
	serviceRecheckDelay time.Duration
}

func newAlertState() *alertState {
	return &alertState{
		lastSent:            make(map[string]time.Time),
		history:             []alerts.HistoryEntry{},
		active:              make(map[string]activeAlert),
		serviceRecheckDelay: 4 * time.Second,
	}
}

type alertCandidate struct {
	Event       alerts.Event
	RecoveryKey string
	Kind        string
	Target      string
}

type alertCheckSnapshot struct {
	ServicesChecked bool
	Services        []agentproto.ServiceInfo

	MetricsChecked bool
	Metrics        syshealth.SystemMetrics

	QueueChecked bool
	QueueCount   int

	RBLChecked     bool
	RBLIP          string
	RBLListedNames []string

	SSLChecked bool
	Domains    []domain.Domain
}

type alertCheckOutcome struct {
	Triggered []alerts.Event
	Resolved  []alerts.Event
}

func isTransientServiceState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "activating", "deactivating", "reloading":
		return true
	default:
		return false
	}
}

func hasTransientCoreService(services []agentproto.ServiceInfo) bool {
	for _, svc := range services {
		if coreAlertServices[svc.Name] && !svc.Active && isTransientServiceState(svc.State) {
			return true
		}
	}
	return false
}

func formatAlertDuration(d time.Duration) string {
	if d <= 0 {
		return "menos de 1 min"
	}
	if d < time.Minute {
		secs := int(d.Round(time.Second).Seconds())
		if secs < 1 {
			secs = 1
		}
		return fmt.Sprintf("%ds", secs)
	}
	totalMin := int(d.Round(time.Minute).Minutes())
	if totalMin < 60 {
		return fmt.Sprintf("%d min", totalMin)
	}
	hours := totalMin / 60
	mins := totalMin % 60
	if hours < 24 {
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	days := hours / 24
	remHours := hours % 24
	if remHours == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd %dh", days, remHours)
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

func (a *serverApp) ensureActiveAlertsLoaded(ctx context.Context) {
	a.alertsState.mu.Lock()
	if a.alertsState.active == nil {
		a.alertsState.active = make(map[string]activeAlert)
	}
	if a.alertsState.activeLoaded {
		a.alertsState.mu.Unlock()
		return
	}
	a.alertsState.mu.Unlock()

	var loaded map[string]activeAlert
	if a.db != nil {
		if raw, err := a.db.GetSetting(ctx, "alerts_active"); err == nil && strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &loaded)
		}
	}

	a.alertsState.mu.Lock()
	if !a.alertsState.activeLoaded {
		if a.alertsState.active == nil {
			a.alertsState.active = make(map[string]activeAlert)
		}
		for k, v := range loaded {
			if _, exists := a.alertsState.active[k]; !exists {
				a.alertsState.active[k] = v
			}
		}
		a.alertsState.activeLoaded = true
	}
	a.alertsState.mu.Unlock()
}

func (a *serverApp) persistActiveAlerts(ctx context.Context, snap map[string]activeAlert) {
	if a.db == nil {
		return
	}
	if b, err := json.Marshal(snap); err == nil {
		_ = a.db.SetSetting(ctx, "alerts_active", string(b))
	}
}

func (a *serverApp) loadActiveAlertsList(ctx context.Context) []activeAlert {
	a.ensureActiveAlertsLoaded(ctx)
	a.alertsState.mu.Lock()
	out := make([]activeAlert, 0, len(a.alertsState.active))
	for _, item := range a.alertsState.active {
		out = append(out, item)
	}
	a.alertsState.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

func (a *serverApp) markActiveAlert(ctx context.Context, item activeAlert) {
	a.ensureActiveAlertsLoaded(ctx)
	a.alertsState.mu.Lock()
	if existing, ok := a.alertsState.active[item.Key]; ok && !existing.StartedAt.IsZero() {
		item.StartedAt = existing.StartedAt
	}
	if item.StartedAt.IsZero() {
		item.StartedAt = time.Now().UTC()
	}
	a.alertsState.active[item.Key] = item
	snap := make(map[string]activeAlert, len(a.alertsState.active))
	for k, v := range a.alertsState.active {
		snap[k] = v
	}
	a.alertsState.mu.Unlock()
	a.persistActiveAlerts(ctx, snap)
}

func (a *serverApp) resolveActiveAlert(ctx context.Context, recoveryKey string, cooldownPrefix string) (activeAlert, bool) {
	a.ensureActiveAlertsLoaded(ctx)
	a.alertsState.mu.Lock()
	prev, ok := a.alertsState.active[recoveryKey]
	if !ok {
		a.alertsState.mu.Unlock()
		return activeAlert{}, false
	}
	delete(a.alertsState.active, recoveryKey)
	delete(a.alertsState.lastSent, recoveryKey)
	if cooldownPrefix != "" {
		for k := range a.alertsState.lastSent {
			if strings.HasPrefix(k, cooldownPrefix) {
				delete(a.alertsState.lastSent, k)
			}
		}
	}
	snap := make(map[string]activeAlert, len(a.alertsState.active))
	for k, v := range a.alertsState.active {
		snap[k] = v
	}
	a.alertsState.mu.Unlock()
	a.persistActiveAlerts(ctx, snap)
	return prev, true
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

func (a *serverApp) runAlertCheck(ctx context.Context, cfg alerts.Config, ignoreCooldown bool) alertCheckOutcome {
	checkCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	var snap alertCheckSnapshot

	// 1. Servicios críticos (con reconfirmación breve si algún servicio está en estado transitorio de reinicio)
	if cfg.AlertOnServiceDown && a.agentClient != nil {
		var st agentproto.ServiceStatusResult
		if err := a.agentClient.Call(checkCtx, agentproto.ActionServiceStatus, nil, &st); err == nil {
			if hasTransientCoreService(st.Services) {
				delay := a.alertsState.serviceRecheckDelay
				if delay > 0 {
					select {
					case <-checkCtx.Done():
					case <-time.After(delay):
						var st2 agentproto.ServiceStatusResult
						if err2 := a.agentClient.Call(checkCtx, agentproto.ActionServiceStatus, nil, &st2); err2 == nil {
							st = st2
						}
					}
				}
			}
			snap.ServicesChecked = true
			snap.Services = st.Services
		}
	}

	// 2. Disco y RAM
	if (cfg.DiskThresholdPct > 0 || cfg.RAMThresholdPct > 0) && a.agentClient != nil {
		var m syshealth.SystemMetrics
		if err := a.agentClient.Call(checkCtx, agentproto.ActionSystemMetrics, nil, &m); err == nil {
			snap.MetricsChecked = true
			snap.Metrics = m
		}
	}

	// 3. Cola de correo Postfix
	if cfg.QueueThreshold > 0 && a.agentClient != nil {
		var q agentproto.MailQueueResult
		if err := a.agentClient.Call(checkCtx, agentproto.ActionMailQueueList, nil, &q); err == nil {
			snap.QueueChecked = true
			snap.QueueCount = q.Count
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
			if rep, err := rbl.CheckIPWithDNS(checkCtx, a.cfg.PublicIP, nil, a.rblDNSServer(ctx)); err == nil {
				snap.RBLChecked = true
				snap.RBLIP = a.cfg.PublicIP
				if rep.ListedCount > 0 {
					for _, item := range rep.Results {
						if item.Listed {
							snap.RBLListedNames = append(snap.RBLListedNames, item.List)
						}
					}
				}
			}
		}
	}

	// 5. Caducidad de certificados SSL (certificados propios CA externa y Let's Encrypt si no renovó)
	if cfg.SSLExpiryWarnDays > 0 && a.db != nil {
		if doms, err := a.db.ListDomains(checkCtx); err == nil {
			snap.SSLChecked = true
			snap.Domains = doms
		}
	}

	return a.processAlertSnapshot(checkCtx, cfg, snap, ignoreCooldown, time.Now().UTC(), alerts.NewDispatcher())
}

func (a *serverApp) processAlertSnapshot(
	ctx context.Context,
	cfg alerts.Config,
	snap alertCheckSnapshot,
	ignoreCooldown bool,
	now time.Time,
	disp *alerts.Dispatcher,
) alertCheckOutcome {
	a.ensureActiveAlertsLoaded(ctx)
	if disp == nil {
		disp = alerts.NewDispatcher()
	}

	host := a.cfg.ServerHostname
	if host == "" {
		host = "servermail"
	}

	var candidates []alertCandidate
	currentActive := make(map[string]bool)
	svcByName := make(map[string]agentproto.ServiceInfo, len(snap.Services))
	diskByMount := make(map[string]syshealth.DiskUsage, len(snap.Metrics.Disks))
	domByName := make(map[string]domain.Domain, len(snap.Domains))

	// 1. Servicios críticos
	if cfg.AlertOnServiceDown && snap.ServicesChecked {
		for _, svc := range snap.Services {
			svcByName[svc.Name] = svc
			if coreAlertServices[svc.Name] && !svc.Active {
				rk := "service:" + svc.Name
				currentActive[rk] = true
				candidates = append(candidates, alertCandidate{
					RecoveryKey: rk,
					Kind:        "service",
					Target:      svc.Name,
					Event: alerts.Event{
						Key:      rk,
						Severity: "critical",
						Title:    fmt.Sprintf("Servicio caído: %s", svc.Name),
						Message:  fmt.Sprintf("El servicio %s está en estado '%s'. Revisa Salud & Servicios o ejecuta systemctl status %s.", svc.Name, svc.State, svc.Name),
						Hostname: host,
					},
				})
			}
		}
	}

	// 2. Disco y RAM
	if snap.MetricsChecked {
		for _, d := range snap.Metrics.Disks {
			diskByMount[d.MountPoint] = d
		}
		if cfg.DiskThresholdPct > 0 {
			for _, d := range snap.Metrics.Disks {
				if int(d.UsedPercent) >= cfg.DiskThresholdPct {
					rk := "disk:" + d.MountPoint
					currentActive[rk] = true
					candidates = append(candidates, alertCandidate{
						RecoveryKey: rk,
						Kind:        "disk",
						Target:      d.MountPoint,
						Event: alerts.Event{
							Key:      rk,
							Severity: "critical",
							Title:    fmt.Sprintf("Disco al %.0f%% (%s)", d.UsedPercent, d.MountPoint),
							Message:  fmt.Sprintf("Partición %s (%s) superó el umbral del %d%%: %s usados de %s.", d.MountPoint, d.Filesystem, cfg.DiskThresholdPct, d.Used, d.Size),
							Hostname: host,
						},
					})
				}
			}
		}
		if cfg.RAMThresholdPct > 0 && int(snap.Metrics.MemUsedPercent) >= cfg.RAMThresholdPct {
			rk := "ram:high"
			currentActive[rk] = true
			candidates = append(candidates, alertCandidate{
				RecoveryKey: rk,
				Kind:        "ram",
				Target:      "RAM",
				Event: alerts.Event{
					Key:      rk,
					Severity: "warning",
					Title:    fmt.Sprintf("Memoria RAM al %.0f%%", snap.Metrics.MemUsedPercent),
					Message:  fmt.Sprintf("Uso de memoria RAM superó el umbral del %d%% (%d MB usados de %d MB).", cfg.RAMThresholdPct, snap.Metrics.MemUsedMB, snap.Metrics.MemTotalMB),
					Hostname: host,
				},
			})
		}
	}

	// 3. Cola de correo Postfix
	if cfg.QueueThreshold > 0 && snap.QueueChecked && snap.QueueCount >= cfg.QueueThreshold {
		rk := "queue:high"
		currentActive[rk] = true
		candidates = append(candidates, alertCandidate{
			RecoveryKey: rk,
			Kind:        "queue",
			Target:      "Postfix",
			Event: alerts.Event{
				Key:      rk,
				Severity: "warning",
				Title:    fmt.Sprintf("Cola de correo elevada (%d mensajes)", snap.QueueCount),
				Message:  fmt.Sprintf("La cola de Postfix tiene %d mensajes pendientes (umbral configurado: %d).", snap.QueueCount, cfg.QueueThreshold),
				Hostname: host,
			},
		})
	}

	// 4. RBL
	if cfg.AlertOnRBL && snap.RBLChecked && len(snap.RBLListedNames) > 0 {
		rk := "rbl:" + snap.RBLIP
		currentActive[rk] = true
		candidates = append(candidates, alertCandidate{
			RecoveryKey: rk,
			Kind:        "rbl",
			Target:      snap.RBLIP,
			Event: alerts.Event{
				Key:      rk,
				Severity: "critical",
				Title:    fmt.Sprintf("IP %s listada en %d RBL", snap.RBLIP, len(snap.RBLListedNames)),
				Message:  fmt.Sprintf("La IP pública del servidor figura en las listas negras: %s.", strings.Join(snap.RBLListedNames, ", ")),
				Hostname: host,
			},
		})
	}

	// 5. Caducidad SSL
	if cfg.SSLExpiryWarnDays > 0 && snap.SSLChecked {
		for _, d := range snap.Domains {
			domByName[d.Domain] = d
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
			rk := "ssl:" + d.Domain
			currentActive[rk] = true
			candidates = append(candidates, alertCandidate{
				RecoveryKey: rk,
				Kind:        "ssl",
				Target:      d.MailHostname,
				Event: alerts.Event{
					Key:      fmt.Sprintf("ssl:%s:%s", d.Domain, tier),
					Severity: sev,
					Title:    title,
					Message:  fmt.Sprintf("El certificado SSL %s de %s (dominio %s) expira el %s (%d días restantes). %s", provLabel, d.MailHostname, d.Domain, d.SSLExpiresAt.UTC().Format("2006-01-02"), daysLeft, hint),
					Hostname: host,
				},
			})
		}
	}

	var outcome alertCheckOutcome

	// Enviar incidencias activas respetando cooldown por clave
	cooldown := time.Duration(cfg.CooldownMin) * time.Minute
	if cooldown < time.Minute {
		cooldown = 60 * time.Minute
	}
	for _, cand := range candidates {
		ev := cand.Event
		ev.Timestamp = now
		outcome.Triggered = append(outcome.Triggered, ev)

		evCooldown := cooldown
		if strings.HasPrefix(ev.Key, "ssl:") && evCooldown < 24*time.Hour {
			evCooldown = 24 * time.Hour
		}
		a.alertsState.mu.Lock()
		prev, exists := a.alertsState.lastSent[ev.Key]
		skip := !ignoreCooldown && exists && now.Sub(prev) < evCooldown
		if !skip {
			a.alertsState.lastSent[ev.Key] = now
		}
		a.alertsState.mu.Unlock()
		if skip {
			continue
		}
		res := disp.Send(ctx, cfg, ev)
		if len(res) > 0 {
			a.recordAlertHistory(ctx, alerts.HistoryEntry{Event: ev, Results: res})
			a.markActiveAlert(ctx, activeAlert{
				Key:       cand.RecoveryKey,
				Kind:      cand.Kind,
				Target:    cand.Target,
				Title:     ev.Title,
				Severity:  ev.Severity,
				StartedAt: now,
			})
		}
	}

	// Comprobar alertas previamente activas que ya se han recuperado (o cuya regla fue desactivada)
	a.alertsState.mu.Lock()
	activeCopy := make([]activeAlert, 0, len(a.alertsState.active))
	for _, item := range a.alertsState.active {
		activeCopy = append(activeCopy, item)
	}
	a.alertsState.mu.Unlock()
	sort.Slice(activeCopy, func(i, j int) bool {
		return activeCopy[i].Key < activeCopy[j].Key
	})

	for _, item := range activeCopy {
		if currentActive[item.Key] {
			continue
		}
		// Si el usuario desactivó la regla correspondiente, limpiar el estado sin disparar recuperación falsa
		ruleDisabled := (item.Kind == "service" && !cfg.AlertOnServiceDown) ||
			(item.Kind == "disk" && cfg.DiskThresholdPct <= 0) ||
			(item.Kind == "ram" && cfg.RAMThresholdPct <= 0) ||
			(item.Kind == "queue" && cfg.QueueThreshold <= 0) ||
			(item.Kind == "rbl" && !cfg.AlertOnRBL) ||
			(item.Kind == "ssl" && cfg.SSLExpiryWarnDays <= 0)
		if ruleDisabled {
			prefix := ""
			if item.Kind == "ssl" {
				prefix = item.Key + ":"
			}
			_, _ = a.resolveActiveAlert(ctx, item.Key, prefix)
			continue
		}

		// Solo emitir recuperación si esa categoría se comprobó correctamente en este ciclo
		checked := false
		switch item.Kind {
		case "service":
			checked = snap.ServicesChecked
		case "disk", "ram":
			checked = snap.MetricsChecked
		case "queue":
			checked = snap.QueueChecked
		case "rbl":
			checked = snap.RBLChecked && (item.Target == "" || item.Target == snap.RBLIP)
		case "ssl":
			checked = snap.SSLChecked
		}
		if !checked {
			continue
		}

		ev, shouldNotify := buildRecoveryEvent(item, host, now, cfg, svcByName, diskByMount, snap, domByName)
		prefix := ""
		if item.Kind == "ssl" {
			prefix = item.Key + ":"
		}
		_, _ = a.resolveActiveAlert(ctx, item.Key, prefix)
		if !shouldNotify {
			continue
		}
		outcome.Resolved = append(outcome.Resolved, ev)
		res := disp.Send(ctx, cfg, ev)
		if len(res) > 0 {
			a.recordAlertHistory(ctx, alerts.HistoryEntry{Event: ev, Results: res})
		}
	}

	return outcome
}

func buildRecoveryEvent(
	item activeAlert,
	host string,
	now time.Time,
	cfg alerts.Config,
	svcByName map[string]agentproto.ServiceInfo,
	diskByMount map[string]syshealth.DiskUsage,
	snap alertCheckSnapshot,
	domByName map[string]domain.Domain,
) (alerts.Event, bool) {
	durStr := formatAlertDuration(now.Sub(item.StartedAt))
	ev := alerts.Event{
		Key:       item.Key,
		Severity:  "resolved",
		Hostname:  host,
		Timestamp: now,
	}

	switch item.Kind {
	case "service":
		svc, found := svcByName[item.Target]
		if !found {
			// El servicio ya no existe en la lista monitorizada (p. ej. desinstalado)
			return ev, false
		}
		state := svc.State
		if state == "" {
			state = "active"
		}
		ev.Title = fmt.Sprintf("Servicio recuperado: %s", item.Target)
		ev.Message = fmt.Sprintf("El servicio %s vuelve a estar activo ('%s') tras %s de incidencia.", item.Target, state, durStr)
		return ev, true

	case "disk":
		ev.Title = fmt.Sprintf("Disco recuperado (%s)", item.Target)
		if d, ok := diskByMount[item.Target]; ok {
			ev.Message = fmt.Sprintf("La partición %s (%s) volvió por debajo del umbral del %d%% (uso actual: %.0f%%, %s de %s) tras %s.",
				d.MountPoint, d.Filesystem, cfg.DiskThresholdPct, d.UsedPercent, d.Used, d.Size, durStr)
		} else {
			ev.Message = fmt.Sprintf("La partición %s ya no supera el umbral del %d%% tras %s.", item.Target, cfg.DiskThresholdPct, durStr)
		}
		return ev, true

	case "ram":
		ev.Title = "Memoria RAM recuperada"
		ev.Message = fmt.Sprintf("El uso de memoria RAM volvió por debajo del umbral del %d%% (uso actual: %.0f%%, %d MB de %d MB) tras %s.",
			cfg.RAMThresholdPct, snap.Metrics.MemUsedPercent, snap.Metrics.MemUsedMB, snap.Metrics.MemTotalMB, durStr)
		return ev, true

	case "queue":
		ev.Title = "Cola de correo normalizada"
		ev.Message = fmt.Sprintf("La cola de Postfix volvió por debajo del umbral de %d mensajes (actualmente: %d mensajes) tras %s.",
			cfg.QueueThreshold, snap.QueueCount, durStr)
		return ev, true

	case "rbl":
		ev.Title = fmt.Sprintf("IP %s limpia en listas RBL", item.Target)
		ev.Message = fmt.Sprintf("La IP pública %s ya no figura en ninguna lista negra RBL tras %s.", item.Target, durStr)
		return ev, true

	case "ssl":
		domName := strings.TrimPrefix(item.Key, "ssl:")
		d, found := domByName[domName]
		if !found || d.SSLStatus != domain.SSLStatusActive || d.SSLExpiresAt == nil {
			// Dominio eliminado o SSL desactivado: limpiar sin enviar falso "renovado"
			return ev, false
		}
		daysLeft := int(d.SSLExpiresAt.Sub(now).Hours() / 24)
		target := d.MailHostname
		if target == "" {
			target = item.Target
		}
		ev.Title = fmt.Sprintf("Certificado SSL renovado: %s", target)
		ev.Message = fmt.Sprintf("El certificado SSL de %s (dominio %s) se ha renovado y vuelve a estar vigente (%d días restantes, expira el %s) tras %s.",
			target, d.Domain, daysLeft, d.SSLExpiresAt.UTC().Format("2006-01-02"), durStr)
		return ev, true

	default:
		ev.Title = fmt.Sprintf("Alerta recuperada: %s", item.Title)
		ev.Message = fmt.Sprintf("La incidencia '%s' se ha resuelto tras %s.", item.Title, durStr)
		return ev, true
	}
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
			"active":             a.loadActiveAlertsList(r.Context()),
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
		out := a.runAlertCheck(r.Context(), cfg, true)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"triggered_count": len(out.Triggered),
			"events":          out.Triggered,
			"resolved_count":  len(out.Resolved),
			"resolved_events": out.Resolved,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

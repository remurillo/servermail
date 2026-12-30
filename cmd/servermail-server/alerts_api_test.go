package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/alerts"
	"servermail.es/servermail/internal/config"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/syshealth"
)

func newTestWebhookCollector(t *testing.T) (*httptest.Server, func() []map[string]any) {
	t.Helper()
	var mu sync.Mutex
	var events []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		events = append(events, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		out := make([]map[string]any, len(events))
		copy(out, events)
		return out
	}
}

func TestAlertServiceDownRecoveryAndCooldownReset(t *testing.T) {
	whSrv, getEvents := newTestWebhookCollector(t)

	app := &serverApp{
		cfg:         config.Config{ServerHostname: "mail.chikiart.com"},
		alertsState: newAlertState(),
	}
	cfg := alerts.DefaultConfig()
	cfg.Enabled = true
	cfg.CooldownMin = 60
	cfg.AlertOnServiceDown = true
	cfg.WebhookEnabled = true
	cfg.WebhookURL = whSrv.URL

	disp := alerts.NewDispatcher()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 30, 11, 55, 0, 0, time.UTC)

	// 1. rspamd caído -> envía alerta critical
	out := app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		ServicesChecked: true,
		Services: []agentproto.ServiceInfo{
			{Name: "rspamd", Active: false, State: "deactivating"},
			{Name: "postfix", Active: true, State: "active"},
		},
	}, false, t0, disp)
	if len(out.Triggered) != 1 || len(out.Resolved) != 0 {
		t.Fatalf("expected 1 triggered, 0 resolved; got %+v", out)
	}
	if len(getEvents()) != 1 || getEvents()[0]["severity"] != "critical" {
		t.Fatalf("expected 1 critical webhook event, got %+v", getEvents())
	}

	// 2. 5 min después sigue caído -> cooldown suprime duplicado, sigue activa
	t1 := t0.Add(5 * time.Minute)
	out = app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		ServicesChecked: true,
		Services: []agentproto.ServiceInfo{
			{Name: "rspamd", Active: false, State: "failed"},
			{Name: "postfix", Active: true, State: "active"},
		},
	}, false, t1, disp)
	if len(out.Triggered) != 1 || len(out.Resolved) != 0 {
		t.Fatalf("expected still triggered without resolved, got %+v", out)
	}
	if len(getEvents()) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate, got %d events", len(getEvents()))
	}

	// 3. Fallo puntual leyendo servicios (ServicesChecked=false) -> NO debe emitir recuperación falsa
	t2 := t0.Add(10 * time.Minute)
	out = app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		ServicesChecked: false,
	}, false, t2, disp)
	if len(out.Resolved) != 0 || len(getEvents()) != 1 {
		t.Fatalf("unchecked category must not resolve active alerts: out=%+v events=%d", out, len(getEvents()))
	}

	// 4. rspamd vuelve a estar active -> envía notificación resolved con duración y limpia cooldown
	t3 := t0.Add(12 * time.Minute)
	out = app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		ServicesChecked: true,
		Services: []agentproto.ServiceInfo{
			{Name: "rspamd", Active: true, State: "active"},
			{Name: "postfix", Active: true, State: "active"},
		},
	}, false, t3, disp)
	if len(out.Triggered) != 0 || len(out.Resolved) != 1 {
		t.Fatalf("expected 0 triggered, 1 resolved; got %+v", out)
	}
	if out.Resolved[0].Severity != "resolved" || !strings.Contains(out.Resolved[0].Title, "Servicio recuperado: rspamd") {
		t.Fatalf("unexpected resolved event: %+v", out.Resolved[0])
	}
	if !strings.Contains(out.Resolved[0].Message, "12 min") {
		t.Fatalf("expected duration in recovery message, got: %q", out.Resolved[0].Message)
	}
	evts := getEvents()
	if len(evts) != 2 || evts[1]["severity"] != "resolved" {
		t.Fatalf("expected 2nd event to be resolved, got %+v", evts)
	}

	// 5. Siguiente ciclo sano -> NO repite recuperación
	t4 := t0.Add(17 * time.Minute)
	out = app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		ServicesChecked: true,
		Services: []agentproto.ServiceInfo{
			{Name: "rspamd", Active: true, State: "active"},
		},
	}, false, t4, disp)
	if len(out.Resolved) != 0 || len(getEvents()) != 2 {
		t.Fatalf("recovery must not repeat: out=%+v events=%d", out, len(getEvents()))
	}

	// 6. Vuelve a caer dentro del cooldown original de 60 min -> debe alertar de inmediato (cooldown limpiado)
	t5 := t0.Add(20 * time.Minute)
	out = app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		ServicesChecked: true,
		Services: []agentproto.ServiceInfo{
			{Name: "rspamd", Active: false, State: "failed"},
		},
	}, false, t5, disp)
	if len(out.Triggered) != 1 || len(getEvents()) != 3 || getEvents()[2]["severity"] != "critical" {
		t.Fatalf("expected immediate re-alert after recovery reset cooldown, got events=%+v", getEvents())
	}
}

func TestAlertRecoveryForMetricsQueueRBLAndSSLEscalation(t *testing.T) {
	whSrv, getEvents := newTestWebhookCollector(t)

	app := &serverApp{
		cfg:         config.Config{ServerHostname: "mail.ejemplo.es", PublicIP: "1.2.3.4"},
		alertsState: newAlertState(),
	}
	cfg := alerts.DefaultConfig()
	cfg.Enabled = true
	cfg.CooldownMin = 60
	cfg.DiskThresholdPct = 85
	cfg.RAMThresholdPct = 90
	cfg.QueueThreshold = 50
	cfg.AlertOnRBL = true
	cfg.SSLExpiryWarnDays = 30
	cfg.WebhookEnabled = true
	cfg.WebhookURL = whSrv.URL

	disp := alerts.NewDispatcher()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	exp10 := t0.Add(10 * 24 * time.Hour)

	// Dispara disco, RAM, cola, RBL y SSL (10 días -> tier 15d)
	out := app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		MetricsChecked: true,
		Metrics: syshealth.SystemMetrics{
			MemUsedPercent: 93, MemUsedMB: 3700, MemTotalMB: 4000,
			Disks: []syshealth.DiskUsage{{MountPoint: "/", Filesystem: "/dev/vda1", UsedPercent: 91, Used: "91G", Size: "100G"}},
		},
		QueueChecked:   true,
		QueueCount:     75,
		RBLChecked:     true,
		RBLIP:          "1.2.3.4",
		RBLListedNames: []string{"zen.spamhaus.org"},
		SSLChecked:     true,
		Domains: []domain.Domain{{
			Domain:       "ejemplo.es",
			MailHostname: "mail.ejemplo.es",
			SSLStatus:    domain.SSLStatusActive,
			SSLProvider:  "letsencrypt",
			SSLExpiresAt: &exp10,
		}},
	}, false, t0, disp)
	if len(out.Triggered) != 5 || len(out.Resolved) != 0 {
		t.Fatalf("expected 5 triggered, 0 resolved; got %+v", out)
	}

	// Escalado SSL de 10d a 5d (tier 7d) NO debe disparar recuperación SSL; RBL no comprobado NO debe recuperar RBL
	t1 := t0.Add(5 * 24 * time.Hour)
	out = app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		MetricsChecked: true,
		Metrics: syshealth.SystemMetrics{
			MemUsedPercent: 60, MemUsedMB: 2400, MemTotalMB: 4000,
			Disks: []syshealth.DiskUsage{{MountPoint: "/", Filesystem: "/dev/vda1", UsedPercent: 70, Used: "70G", Size: "100G"}},
		},
		QueueChecked: true,
		QueueCount:   3,
		RBLChecked:   false, // RBL no tocaba en este ciclo
		SSLChecked:   true,
		Domains: []domain.Domain{{
			Domain:       "ejemplo.es",
			MailHostname: "mail.ejemplo.es",
			SSLStatus:    domain.SSLStatusActive,
			SSLProvider:  "letsencrypt",
			SSLExpiresAt: &exp10, // quedan 5 días -> escala a 7d
		}},
	}, false, t1, disp)
	if len(out.Triggered) != 1 || out.Triggered[0].Key != "ssl:ejemplo.es:7d" {
		t.Fatalf("expected SSL escalation to 7d, got triggered=%+v", out.Triggered)
	}
	if len(out.Resolved) != 3 {
		t.Fatalf("expected 3 recoveries (disk, ram, queue) without RBL or SSL, got %+v", out.Resolved)
	}

	// Ahora se renueva el SSL y la RBL sale limpia -> 2 recuperaciones restantes
	t2 := t1.Add(2 * time.Hour)
	exp90 := t2.Add(89 * 24 * time.Hour)
	out = app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		RBLChecked:     true,
		RBLIP:          "1.2.3.4",
		RBLListedNames: nil,
		SSLChecked:     true,
		Domains: []domain.Domain{{
			Domain:       "ejemplo.es",
			MailHostname: "mail.ejemplo.es",
			SSLStatus:    domain.SSLStatusActive,
			SSLProvider:  "letsencrypt",
			SSLExpiresAt: &exp90,
		}},
	}, false, t2, disp)
	if len(out.Resolved) != 2 {
		t.Fatalf("expected 2 recoveries (rbl + ssl), got %+v", out.Resolved)
	}
	// Total enviado: 5 iniciales + 1 escalado SSL + 3 recuperaciones + 2 recuperaciones = 11
	if len(getEvents()) != 11 {
		t.Fatalf("expected 11 webhook events total, got %d", len(getEvents()))
	}
}

func TestAlertDisabledRulePrunesWithoutFalseRecovery(t *testing.T) {
	whSrv, getEvents := newTestWebhookCollector(t)

	app := &serverApp{
		cfg:         config.Config{ServerHostname: "mail.ejemplo.es"},
		alertsState: newAlertState(),
	}
	cfg := alerts.DefaultConfig()
	cfg.Enabled = true
	cfg.AlertOnServiceDown = true
	cfg.WebhookEnabled = true
	cfg.WebhookURL = whSrv.URL

	disp := alerts.NewDispatcher()
	ctx := context.Background()
	t0 := time.Now().UTC()

	app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{
		ServicesChecked: true,
		Services:        []agentproto.ServiceInfo{{Name: "rspamd", Active: false, State: "failed"}},
	}, false, t0, disp)
	if len(getEvents()) != 1 {
		t.Fatalf("expected 1 event, got %d", len(getEvents()))
	}

	// El admin desactiva AlertOnServiceDown -> limpia estado sin enviar recuperación falsa
	cfg.AlertOnServiceDown = false
	out := app.processAlertSnapshot(ctx, cfg, alertCheckSnapshot{}, false, t0.Add(5*time.Minute), disp)
	if len(out.Resolved) != 0 || len(getEvents()) != 1 {
		t.Fatalf("disabling rule must not emit recovery: out=%+v events=%d", out, len(getEvents()))
	}
	if len(app.loadActiveAlertsList(ctx)) != 0 {
		t.Fatalf("expected active alerts to be pruned when rule disabled")
	}
}

func TestTransientServiceStateAndDurationFormat(t *testing.T) {
	if !hasTransientCoreService([]agentproto.ServiceInfo{
		{Name: "rspamd", Active: false, State: "deactivating"},
	}) {
		t.Fatal("expected rspamd deactivating to be detected as transient")
	}
	if hasTransientCoreService([]agentproto.ServiceInfo{
		{Name: "rspamd", Active: false, State: "failed"},
	}) {
		t.Fatal("failed state must not be treated as transient")
	}
	if hasTransientCoreService([]agentproto.ServiceInfo{
		{Name: "unrelated-svc", Active: false, State: "deactivating"},
	}) {
		t.Fatal("non-core service must not trigger transient recheck")
	}

	if got := formatAlertDuration(35 * time.Second); got != "35s" {
		t.Errorf("formatAlertDuration(35s) = %q", got)
	}
	if got := formatAlertDuration(5 * time.Minute); got != "5 min" {
		t.Errorf("formatAlertDuration(5m) = %q", got)
	}
	if got := formatAlertDuration(2*time.Hour + 15*time.Minute); got != "2h 15m" {
		t.Errorf("formatAlertDuration(2h15m) = %q", got)
	}
	if got := formatAlertDuration(26 * time.Hour); got != "1d 2h" {
		t.Errorf("formatAlertDuration(26h) = %q", got)
	}
}

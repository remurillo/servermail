package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/modules"
)

const (
	modulesSettingKey = "modules_config"
	netdataCookieName = "servermail_netdata_sess"
	netdataUpstream   = "http://127.0.0.1:19999"
)

func (a *serverApp) loadModulesConfig(ctx context.Context) modules.Config {
	cfg := modules.DefaultConfig()
	if a.db == nil {
		return cfg
	}
	if raw, err := a.db.GetSetting(ctx, modulesSettingKey); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	_ = modules.ValidateConfig(&cfg)
	return cfg
}

func (a *serverApp) rblDNSServer(ctx context.Context) string {
	cfg := a.loadModulesConfig(ctx)
	if cfg.Unbound.Enabled {
		return "127.0.0.1:53"
	}
	return ""
}

func (a *serverApp) saveModulesConfig(ctx context.Context, cfg modules.Config) {
	if a.db == nil {
		return
	}
	if b, err := json.Marshal(cfg); err == nil {
		_ = a.db.SetSetting(ctx, modulesSettingKey, string(b))
	}
}

// handleModules gestiona /api/v1/modules y sus subrutas (solo global_admin).
func (a *serverApp) handleModules(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	sub := strings.TrimPrefix(r.URL.Path, "/api/v1/modules")
	sub = strings.Trim(sub, "/")

	switch sub {
	case "":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		cfg := a.loadModulesConfig(r.Context())
		var st modules.Status
		if err := a.agentClient.Call(r.Context(), agentproto.ActionModulesStatus, cfg, &st); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"modules":   st,
			"client_ip": realClientIP(r),
		})

	case "fail2ban":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var f2bCfg modules.Fail2BanConfig
		if err := json.NewDecoder(r.Body).Decode(&f2bCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := modules.ValidateFail2BanConfig(&f2bCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 360*time.Second)
		defer cancel()
		var f2bStatus modules.Fail2BanStatus
		if err := a.agentClient.Call(ctx, agentproto.ActionModulesApplyFail2Ban, f2bCfg, &f2bStatus); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		full := a.loadModulesConfig(r.Context())
		full.Fail2Ban = f2bCfg
		a.saveModulesConfig(r.Context(), full)
		a.recordAudit(r.Context(), r, claims.Sub, "modules.fail2ban.apply", "fail2ban", map[string]any{
			"enabled":  f2bCfg.Enabled,
			"maxretry": f2bCfg.MaxRetry,
			"bantime":  f2bCfg.BanTime,
		})
		writeJSON(w, http.StatusOK, map[string]any{"fail2ban": f2bStatus})

	case "logwatch":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var lwCfg modules.LogwatchConfig
		if err := json.NewDecoder(r.Body).Decode(&lwCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := modules.ValidateLogwatchConfig(&lwCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 360*time.Second)
		defer cancel()
		var lwStatus modules.LogwatchStatus
		if err := a.agentClient.Call(ctx, agentproto.ActionModulesApplyLogwatch, lwCfg, &lwStatus); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		full := a.loadModulesConfig(r.Context())
		full.Logwatch = lwCfg
		a.saveModulesConfig(r.Context(), full)
		a.recordAudit(r.Context(), r, claims.Sub, "modules.logwatch.apply", "logwatch", map[string]any{
			"enabled":   lwCfg.Enabled,
			"frequency": lwCfg.Frequency,
			"mail_to":   lwCfg.MailTo,
		})
		writeJSON(w, http.StatusOK, map[string]any{"logwatch": lwStatus})

	case "logwatch/run":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var body struct {
			Mode   string                  `json:"mode"`
			Config *modules.LogwatchConfig `json:"config,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		lwCfg := a.loadModulesConfig(r.Context()).Logwatch
		if body.Config != nil {
			lwCfg = *body.Config
		}
		if err := modules.ValidateLogwatchConfig(&lwCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		rawCfg, _ := json.Marshal(lwCfg)
		ctx, cancel := context.WithTimeout(r.Context(), 130*time.Second)
		defer cancel()
		var res agentproto.ModulesRunLogwatchResult
		if err := a.agentClient.Call(ctx, agentproto.ActionModulesRunLogwatch, agentproto.ModulesRunLogwatchPayload{
			Mode:   body.Mode,
			Config: rawCfg,
		}, &res); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)

	case "netdata":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var ndCfg modules.NetdataConfig
		if err := json.NewDecoder(r.Body).Decode(&ndCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := modules.ValidateNetdataConfig(&ndCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 510*time.Second)
		defer cancel()
		var ndStatus modules.NetdataStatus
		if err := a.agentClient.Call(ctx, agentproto.ActionModulesApplyNetdata, ndCfg, &ndStatus); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		full := a.loadModulesConfig(r.Context())
		full.Netdata = ndCfg
		a.saveModulesConfig(r.Context(), full)
		a.recordAudit(r.Context(), r, claims.Sub, "modules.netdata.apply", "netdata", map[string]any{
			"enabled":        ndCfg.Enabled,
			"memory_mode":    ndCfg.MemoryMode,
			"restrict_by_ip": ndCfg.RestrictByIP,
		})
		writeJSON(w, http.StatusOK, map[string]any{"netdata": ndStatus})

	case "netdata/session":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		full := a.loadModulesConfig(r.Context())
		if !full.Netdata.Enabled {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "el módulo Netdata no está activado"})
			return
		}
		sessClaims := auth.Claims{
			Sub:           claims.Sub,
			AdminID:       claims.AdminID,
			Role:          domain.RoleGlobalAdmin,
			TwoFAVerified: claims.TwoFAVerified,
		}
		cookieTok, err := a.tokens.IssueWithTTL(sessClaims, 8*time.Hour)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error emitiendo sesión Netdata"})
			return
		}
		ticketTok, err := a.tokens.IssueWithTTL(sessClaims, 90*time.Second)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error emitiendo ticket Netdata"})
			return
		}
		basePath := a.netdataBasePath()
		http.SetCookie(w, &http.Cookie{
			Name:     netdataCookieName,
			Value:    cookieTok,
			Path:     basePath,
			HttpOnly: true,
			Secure:   isHTTPSRequest(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   8 * 3600,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"url":    basePath,
			"ticket": ticketTok,
		})

	case "netdata/logout":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     netdataCookieName,
			Value:    "",
			Path:     a.netdataBasePath(),
			HttpOnly: true,
			Secure:   isHTTPSRequest(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case "unbound":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var ubCfg modules.UnboundConfig
		if err := json.NewDecoder(r.Body).Decode(&ubCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := modules.ValidateUnboundConfig(&ubCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 360*time.Second)
		defer cancel()
		var ubStatus modules.UnboundStatus
		if err := a.agentClient.Call(ctx, agentproto.ActionModulesApplyUnbound, ubCfg, &ubStatus); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		full := a.loadModulesConfig(r.Context())
		full.Unbound = ubCfg
		a.saveModulesConfig(r.Context(), full)
		go a.runAndStoreServerRBLCheck(context.Background())
		a.recordAudit(r.Context(), r, claims.Sub, "modules.unbound.apply", "unbound", map[string]any{
			"enabled":          ubCfg.Enabled,
			"integrate_rspamd": ubCfg.IntegrateRspamd,
			"prefetch":         ubCfg.Prefetch,
			"do_ipv6":          ubCfg.DoIPv6,
		})
		writeJSON(w, http.StatusOK, map[string]any{"unbound": ubStatus})

	case "clamav":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var clamCfg modules.ClamAVConfig
		if err := json.NewDecoder(r.Body).Decode(&clamCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := modules.ValidateClamAVConfig(&clamCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 480*time.Second)
		defer cancel()
		var clamStatus modules.ClamAVStatus
		if err := a.agentClient.Call(ctx, agentproto.ActionModulesApplyClamAV, clamCfg, &clamStatus); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		full := a.loadModulesConfig(r.Context())
		full.ClamAV = clamCfg
		a.saveModulesConfig(r.Context(), full)
		a.recordAudit(r.Context(), r, claims.Sub, "modules.clamav.apply", "clamav", map[string]any{
			"enabled":          clamCfg.Enabled,
			"integrate_rspamd": clamCfg.IntegrateRspamd,
			"action":           clamCfg.Action,
			"max_size_mb":      clamCfg.MaxSizeMB,
		})
		writeJSON(w, http.StatusOK, map[string]any{"clamav": clamStatus})

	case "uninstall":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var body agentproto.ModulesUninstallPayload
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		mod := strings.ToLower(strings.TrimSpace(body.Module))
		if mod != "fail2ban" && mod != "logwatch" && mod != "netdata" && mod != "unbound" && mod != "clamav" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "módulo inválido (usa fail2ban, logwatch, netdata, unbound o clamav)"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
		defer cancel()
		if err := a.agentClient.Call(ctx, agentproto.ActionModulesUninstall, agentproto.ModulesUninstallPayload{Module: mod}, nil); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		full := a.loadModulesConfig(r.Context())
		switch mod {
		case "fail2ban":
			full.Fail2Ban.Enabled = false
		case "logwatch":
			full.Logwatch.Enabled = false
		case "netdata":
			full.Netdata.Enabled = false
		case "unbound":
			full.Unbound.Enabled = false
		case "clamav":
			full.ClamAV.Enabled = false
		}
		a.saveModulesConfig(r.Context(), full)
		if mod == "unbound" {
			go a.runAndStoreServerRBLCheck(context.Background())
		}
		a.recordAudit(r.Context(), r, claims.Sub, "modules.uninstall", mod, nil)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "module": mod})

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "ruta de módulos no encontrada"})
	}
}

func (a *serverApp) netdataBasePath() string {
	base := strings.TrimRight(a.cfg.BasePath, "/")
	if base == "" {
		base = "/servermail"
	}
	return base + "/netdata/"
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// handleNetdataProxy sirve el dashboard de Netdata (127.0.0.1:19999) bajo /servermail/netdata/
// protegido por sesión global_admin (cookie HttpOnly firmada) y lista blanca opcional de IPs.
func (a *serverApp) handleNetdataProxy(w http.ResponseWriter, r *http.Request) {
	cfg := a.loadModulesConfig(r.Context()).Netdata
	if !cfg.Enabled {
		http.Error(w, "Módulo Netdata desactivado en ServerMail", http.StatusNotFound)
		return
	}

	if cfg.RestrictByIP {
		cip := realClientIP(r)
		if !modules.IPAllowed(cip, cfg.AllowedIPs) {
			http.Error(w, "Acceso a Netdata denegado para tu IP ("+cip+")", http.StatusForbidden)
			return
		}
	}

	basePath := a.netdataBasePath()
	baseNoSlash := strings.TrimRight(basePath, "/")

	// Canje de ticket temporal (permite abrir Netdata en 1 clic desde navegador o app de escritorio)
	if ticket := strings.TrimSpace(r.URL.Query().Get("_sm_ticket")); ticket != "" {
		claims, err := a.tokens.Verify(ticket)
		if err != nil || claims.Pending2FA || claims.Role != domain.RoleGlobalAdmin {
			http.Error(w, "Ticket de sesión Netdata inválido o caducado. Vuelve al panel ServerMail.", http.StatusUnauthorized)
			return
		}
		cookieTok, err := a.tokens.IssueWithTTL(auth.Claims{
			Sub:           claims.Sub,
			AdminID:       claims.AdminID,
			Role:          domain.RoleGlobalAdmin,
			TwoFAVerified: claims.TwoFAVerified,
		}, 8*time.Hour)
		if err != nil {
			http.Error(w, "Error iniciando sesión Netdata", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     netdataCookieName,
			Value:    cookieTok,
			Path:     basePath,
			HttpOnly: true,
			Secure:   isHTTPSRequest(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   8 * 3600,
		})
		http.Redirect(w, r, basePath, http.StatusFound)
		return
	}

	// Verificar cookie de sesión global_admin
	c, err := r.Cookie(netdataCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Netdata · Acceso restringido</title><style>body{font-family:system-ui,sans-serif;background:#0b1020;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}div{background:#121a2f;border:1px solid #26324d;border-radius:14px;padding:28px;max-width:440px;text-align:center}a{display:inline-block;margin-top:16px;padding:10px 18px;border-radius:9px;background:#3b82f6;color:#fff;text-decoration:none;font-weight:700}</style></head><body><div><h2>Acceso restringido (Netdata)</h2><p>Inicia sesión como administrador en ServerMail y pulsa <strong>Abrir Netdata</strong> desde <em>Ajustes → Módulos</em>.</p><a href="` + strings.TrimRight(a.cfg.BasePath, "/") + `/">Ir a ServerMail</a></div></body></html>`))
		return
	}
	claims, err := a.tokens.Verify(c.Value)
	if err != nil || claims.Pending2FA || claims.Role != domain.RoleGlobalAdmin {
		http.Error(w, "Sesión Netdata caducada. Ábrelo de nuevo desde Ajustes → Módulos en ServerMail.", http.StatusUnauthorized)
		return
	}

	if r.URL.Path == baseNoSlash {
		http.Redirect(w, r, basePath, http.StatusMovedPermanently)
		return
	}

	target, err := url.Parse(netdataUpstream)
	if err != nil {
		http.Error(w, "Upstream Netdata inválido", http.StatusInternalServerError)
		return
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		trimmed := strings.TrimPrefix(req.URL.Path, baseNoSlash)
		if trimmed == "" {
			trimmed = "/"
		}
		req.URL.Path = trimmed
		req.URL.RawPath = ""
		req.Host = target.Host
		req.Header.Set("X-Forwarded-Prefix", baseNoSlash)
		// Nunca reenviar la cookie interna de ServerMail al backend de Netdata
		req.Header.Del("Cookie")
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/html") {
			resp.Header.Set("Cache-Control", "no-cache, no-store, must-revalidate")
			resp.Header.Del("Expires")
		}
		return nil
	}
	proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(rw, "Netdata no responde en 127.0.0.1:19999 (comprueba que el servicio netdata esté iniciado).", http.StatusBadGateway)
	}
	proxy.ServeHTTP(w, r)
}

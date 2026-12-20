package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/dnsprovider"
	"servermail.es/servermail/internal/dnsverify"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/i18n"
	"servermail.es/servermail/internal/ldapcfg"
	"servermail.es/servermail/internal/webmail"
)

// handleI18n es público (accesible antes de iniciar sesión) para selector de idioma en login y ajustes.
// Autodetecta en tiempo de ejecución ficheros externos en /etc/servermail/idiomas/*.conf.
func (a *serverApp) handleI18n(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" && a.db != nil {
		if defLang, err := a.db.GetSetting(r.Context(), "default_lang"); err == nil && defLang != "" {
			lang = defLang
		}
	}
	mgr := i18n.NewManager(a.cfg.I18nDir)
	writeJSON(w, http.StatusOK, mgr.Load(lang))
}

func (a *serverApp) loadWebmailServerConfig(ctx context.Context) webmail.ServerConfig {
	cfg := webmail.ServerConfig{
		DefaultEngine:  webmail.EngineNone,
		EnableFail2Ban: true,
	}
	if a.db == nil {
		return cfg
	}
	if raw, err := a.db.GetSetting(ctx, "webmail_config"); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return cfg
}

func parseDBDSN(dsn string) (user, pass, dbName string) {
	// Formato estándar go-sql-driver: user:pass@tcp(127.0.0.1:3306)/dbname?params
	user, dbName = "servermail", "servermail"
	at := strings.IndexByte(dsn, '@')
	if at > 0 {
		cred := dsn[:at]
		if col := strings.IndexByte(cred, ':'); col > 0 {
			user = cred[:col]
			pass = cred[col+1:]
		}
	}
	if slash := strings.LastIndexByte(dsn, '/'); slash > 0 {
		rest := dsn[slash+1:]
		if q := strings.IndexByte(rest, '?'); q >= 0 {
			rest = rest[:q]
		}
		if rest != "" {
			dbName = rest
		}
	}
	return user, pass, dbName
}

// handleWebmail gestiona GET/POST /api/v1/extras/webmail (solo global_admin).
func (a *serverApp) handleWebmail(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	switch r.Method {
	case http.MethodGet:
		cfg := a.loadWebmailServerConfig(r.Context())
		var st webmail.ServerStatus
		if err := a.agentClient.Call(r.Context(), agentproto.ActionWebmailStatus, cfg, &st); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"webmail":   st,
			"client_ip": realClientIP(r),
		})

	case http.MethodPost, http.MethodPut:
		var cfg webmail.ServerConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := webmail.ValidateServerConfig(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// Pasar credenciales MariaDB al agente únicamente para /etc/sogo/sogo.conf (sin guardarlas en webmail_config)
		agentCfg := cfg
		agentCfg.DBUser, agentCfg.DBPass, agentCfg.DBName = parseDBDSN(a.cfg.DBDSN)

		ctx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
		defer cancel()
		var st webmail.ServerStatus
		if err := a.agentClient.Call(ctx, agentproto.ActionWebmailConfigure, agentCfg, &st); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		cfg.DBUser, cfg.DBPass, cfg.DBName = "", "", ""
		if a.db != nil {
			if b, err := json.Marshal(cfg); err == nil {
				_ = a.db.SetSetting(r.Context(), "webmail_config", string(b))
			}
			// Regenerar vhosts Nginx de todos los dominios existentes con su motor webmail resuelto
			if doms, err := a.db.ListDomains(r.Context()); err == nil {
				for _, d := range doms {
					eff := webmail.ResolveDomainEngine(d.WebmailEngine, cfg)
					_ = a.agentClient.Call(ctx, agentproto.ActionDomainApplyConfig, agentproto.DomainApplyPayload{
						Domain:        d.Domain,
						MailHostname:  d.MailHostname,
						HasSSL:        d.SSLStatus == domain.SSLStatusActive,
						WebmailEngine: eff,
					}, nil)
				}
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "webmail.configure", cfg.DefaultEngine, cfg)
		writeJSON(w, http.StatusOK, map[string]any{
			"webmail":   st,
			"client_ip": realClientIP(r),
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleWebmailUninstall desinstala por completo un motor de webmail (POST /api/v1/extras/webmail/uninstall).
func (a *serverApp) handleWebmailUninstall(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var body agentproto.WebmailUninstallPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	eng := strings.ToLower(strings.TrimSpace(body.Engine))
	if eng != webmail.EngineRoundcube && eng != webmail.EngineSOGo && eng != webmail.EngineSnappyMail {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "motor webmail inválido (usa roundcube, sogo o snappymail)"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()
	if err := a.agentClient.Call(ctx, agentproto.ActionWebmailUninstall, agentproto.WebmailUninstallPayload{Engine: eng}, nil); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	cfg := a.loadWebmailServerConfig(r.Context())
	switch eng {
	case webmail.EngineRoundcube:
		cfg.RoundcubeEnabled = false
	case webmail.EngineSOGo:
		cfg.SOGoEnabled = false
	case webmail.EngineSnappyMail:
		cfg.SnappyMailEnabled = false
	}
	if cfg.DefaultEngine == eng {
		cfg.DefaultEngine = webmail.EngineNone
	}
	_ = webmail.ValidateServerConfig(&cfg)

	agentCfg := cfg
	agentCfg.DBUser, agentCfg.DBPass, agentCfg.DBName = parseDBDSN(a.cfg.DBDSN)
	var st webmail.ServerStatus
	if err := a.agentClient.Call(ctx, agentproto.ActionWebmailConfigure, agentCfg, &st); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	cfg.DBUser, cfg.DBPass, cfg.DBName = "", "", ""
	if a.db != nil {
		if b, err := json.Marshal(cfg); err == nil {
			_ = a.db.SetSetting(r.Context(), "webmail_config", string(b))
		}
		if doms, err := a.db.ListDomains(r.Context()); err == nil {
			for _, d := range doms {
				eff := webmail.ResolveDomainEngine(d.WebmailEngine, cfg)
				_ = a.agentClient.Call(ctx, agentproto.ActionDomainApplyConfig, agentproto.DomainApplyPayload{
					Domain:        d.Domain,
					MailHostname:  d.MailHostname,
					HasSSL:        d.SSLStatus == domain.SSLStatusActive,
					WebmailEngine: eff,
				}, nil)
			}
		}
	}
	a.recordAudit(r.Context(), r, claims.Sub, "webmail.uninstall", eng, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"webmail":   st,
		"client_ip": realClientIP(r),
	})
}

func (a *serverApp) loadDNSProviderMultiConfig(ctx context.Context) dnsprovider.MultiConfig {
	if a.db == nil {
		return dnsprovider.MultiConfig{DefaultProvider: "none", Providers: map[string]dnsprovider.Config{}}
	}
	if raw, err := a.db.GetSetting(ctx, "dns_provider_config"); err == nil && strings.TrimSpace(raw) != "" {
		return dnsprovider.ParseMultiConfig(raw)
	}
	return dnsprovider.MultiConfig{DefaultProvider: "none", Providers: map[string]dnsprovider.Config{}}
}

func maskDNSSecret(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 8 {
		return s[:4] + "••••••••" + s[len(s)-4:]
	}
	if s != "" {
		return "••••••••"
	}
	return ""
}

func (a *serverApp) buildDNSPublicView(mc dnsprovider.MultiConfig) map[string]any {
	demoSimulated := false
	if a.cfg.DemoMode && len(mc.ConfiguredProviders()) == 0 {
		demoSimulated = true
		mc = dnsprovider.MultiConfig{
			DefaultProvider: "cloudflare",
			Providers: map[string]dnsprovider.Config{
				"cloudflare": {Provider: "cloudflare", APIToken: "demo-cf-token-0001"},
				"namecheap":  {Provider: "namecheap", APIUser: "demo-servermail", APIKey: "demo-nc-key-0002", ClientIP: a.cfg.PublicIP, Endpoint: "prod"},
				"ovh":        {Provider: "ovh", AppKey: "demoOVHAppKey", AppSecret: "demo-ovh-secret", ConsumerKey: "demo-ovh-ck", Endpoint: "ovh-eu"},
			},
		}
	}

	providersPublic := make(map[string]map[string]any)
	for _, p := range dnsprovider.SupportedProviders() {
		if p == "none" {
			continue
		}
		cfg := mc.Providers[p]
		cfg.Provider = p
		providersPublic[p] = map[string]any{
			"provider":         p,
			"configured":       cfg.HasCredentials(),
			"has_token":        cfg.APIToken != "",
			"api_token_masked": maskDNSSecret(cfg.APIToken),
			"api_user":         cfg.APIUser,
			"has_api_key":      cfg.APIKey != "",
			"api_key_masked":   maskDNSSecret(cfg.APIKey),
			"has_api_secret":   cfg.APISecret != "",
			"client_ip":        cfg.ClientIP,
			"app_key":          cfg.AppKey,
			"has_app_secret":   cfg.AppSecret != "",
			"has_consumer_key": cfg.ConsumerKey != "",
			"endpoint":         cfg.Endpoint,
			"base_url":         cfg.BaseURL,
		}
	}

	configured := mc.ConfiguredProviders()
	defProv := mc.DefaultProvider
	if defProv == "" {
		defProv = "none"
	}
	if defProv == "none" && len(configured) > 0 {
		defProv = configured[0]
	}
	defCfg := mc.Providers[defProv]
	defCfg.Provider = defProv

	return map[string]any{
		"default_provider":     defProv,
		"configured_providers": configured,
		"providers":            providersPublic,
		"supported_providers":  dnsprovider.SupportedProviders(),
		"server_public_ip":     a.cfg.PublicIP,
		"demo_simulated":       demoSimulated,
		// Campos legados del proveedor por defecto para compatibilidad con clientes previos
		"provider":         defProv,
		"has_token":        defCfg.HasCredentials(),
		"api_token_masked": maskDNSSecret(defCfg.APIToken),
		"app_key":          defCfg.AppKey,
		"has_app_secret":   defCfg.AppSecret != "",
		"has_consumer_key": defCfg.ConsumerKey != "",
		"endpoint":         defCfg.Endpoint,
		"base_url":         defCfg.BaseURL,
	}
}

// handleDNSIntegration gestiona GET/PUT/DELETE /api/v1/integrations/dns (multi-proveedor, solo global_admin).
func (a *serverApp) handleDNSIntegration(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		mc := a.loadDNSProviderMultiConfig(r.Context())
		writeJSON(w, http.StatusOK, a.buildDNSPublicView(mc))

	case http.MethodDelete:
		prov := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
		if prov == "" || prov == "none" || !dnsprovider.IsSupported(prov) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "indica un proveedor DNS válido a eliminar"})
			return
		}
		mc := a.loadDNSProviderMultiConfig(r.Context())
		delete(mc.Providers, prov)
		if mc.DefaultProvider == prov {
			configured := mc.ConfiguredProviders()
			if len(configured) > 0 {
				mc.DefaultProvider = configured[0]
			} else {
				mc.DefaultProvider = "none"
			}
		}
		b, _ := json.Marshal(mc)
		if err := a.db.SetSetting(r.Context(), "dns_provider_config", string(b)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "integrations.dns.delete", prov, nil)
		out := a.buildDNSPublicView(mc)
		out["ok"] = true
		writeJSON(w, http.StatusOK, out)

	case http.MethodPut, http.MethodPost:
		var body struct {
			Action      string `json:"action"` // opcional: "delete" | "set_default"
			Provider    string `json:"provider"`
			SetDefault  *bool  `json:"set_default"`
			APIToken    string `json:"api_token"`
			APIUser     string `json:"api_user"`
			APIKey      string `json:"api_key"`
			APISecret   string `json:"api_secret"`
			ClientIP    string `json:"client_ip"`
			AppKey      string `json:"app_key"`
			AppSecret   string `json:"app_secret"`
			ConsumerKey string `json:"consumer_key"`
			Endpoint    string `json:"endpoint"`
			BaseURL     string `json:"base_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		mc := a.loadDNSProviderMultiConfig(r.Context())
		if mc.Providers == nil {
			mc.Providers = map[string]dnsprovider.Config{}
		}
		prov := strings.ToLower(strings.TrimSpace(body.Provider))
		if prov == "" {
			prov = "none"
		}
		if !dnsprovider.IsSupported(prov) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "proveedor DNS no soportado"})
			return
		}

		action := strings.ToLower(strings.TrimSpace(body.Action))
		if action == "delete" {
			if prov == "none" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "indica el proveedor a eliminar"})
				return
			}
			delete(mc.Providers, prov)
			if mc.DefaultProvider == prov {
				configured := mc.ConfiguredProviders()
				if len(configured) > 0 {
					mc.DefaultProvider = configured[0]
				} else {
					mc.DefaultProvider = "none"
				}
			}
			b, _ := json.Marshal(mc)
			if err := a.db.SetSetting(r.Context(), "dns_provider_config", string(b)); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			a.recordAudit(r.Context(), r, claims.Sub, "integrations.dns.delete", prov, nil)
			out := a.buildDNSPublicView(mc)
			out["ok"] = true
			writeJSON(w, http.StatusOK, out)
			return
		}

		if action == "set_default" {
			if prov != "none" {
				if cfg, ok := mc.Providers[prov]; !ok || !cfg.HasCredentials() {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "configura primero las credenciales de " + prov})
					return
				}
			}
			mc.DefaultProvider = prov
			b, _ := json.Marshal(mc)
			if err := a.db.SetSetting(r.Context(), "dns_provider_config", string(b)); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			a.recordAudit(r.Context(), r, claims.Sub, "integrations.dns.default", prov, nil)
			out := a.buildDNSPublicView(mc)
			out["ok"] = true
			writeJSON(w, http.StatusOK, out)
			return
		}

		if prov == "none" {
			mc.DefaultProvider = "none"
		} else {
			cur := mc.Providers[prov]
			cur.Provider = prov
			if strings.TrimSpace(body.APIToken) != "" {
				cur.APIToken = strings.TrimSpace(body.APIToken)
			}
			if strings.TrimSpace(body.APIUser) != "" {
				cur.APIUser = strings.TrimSpace(body.APIUser)
			}
			if strings.TrimSpace(body.APIKey) != "" {
				cur.APIKey = strings.TrimSpace(body.APIKey)
			}
			if strings.TrimSpace(body.APISecret) != "" {
				cur.APISecret = strings.TrimSpace(body.APISecret)
			}
			if prov == "namecheap" {
				cur.ClientIP = strings.TrimSpace(body.ClientIP)
			}
			if strings.TrimSpace(body.AppKey) != "" {
				cur.AppKey = strings.TrimSpace(body.AppKey)
			}
			if strings.TrimSpace(body.AppSecret) != "" {
				cur.AppSecret = strings.TrimSpace(body.AppSecret)
			}
			if strings.TrimSpace(body.ConsumerKey) != "" {
				cur.ConsumerKey = strings.TrimSpace(body.ConsumerKey)
			}
			if strings.TrimSpace(body.Endpoint) != "" || prov == "ovh" || prov == "namecheap" || prov == "godaddy" {
				cur.Endpoint = strings.TrimSpace(body.Endpoint)
			}
			cur.BaseURL = strings.TrimSpace(body.BaseURL)
			if !cur.HasCredentials() {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "faltan credenciales obligatorias para " + prov})
				return
			}
			mc.Providers[prov] = cur
			if (body.SetDefault != nil && *body.SetDefault) || mc.DefaultProvider == "" || mc.DefaultProvider == "none" {
				mc.DefaultProvider = prov
			}
		}

		b, _ := json.Marshal(mc)
		if err := a.db.SetSetting(r.Context(), "dns_provider_config", string(b)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "integrations.dns.update", prov, nil)
		out := a.buildDNSPublicView(mc)
		out["ok"] = true
		writeJSON(w, http.StatusOK, out)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleDomainDNSSync ejecuta POST /api/v1/domains/{domain}/dns-sync contra el proveedor DNS elegido (o el proveedor por defecto).
func (a *serverApp) handleDomainDNSSync(w http.ResponseWriter, r *http.Request, claims *auth.Claims, d *domain.Domain) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Provider string `json:"provider"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	requested := strings.TrimSpace(body.Provider)
	if requested == "" {
		requested = strings.TrimSpace(r.URL.Query().Get("provider"))
	}

	mc := a.loadDNSProviderMultiConfig(r.Context())
	cfg, err := mc.Resolve(requested)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "configura primero tu proveedor DNS en Ajustes -> Integraciones (" + err.Error() + ")"})
		return
	}
	if cfg.Provider == "namecheap" && strings.TrimSpace(cfg.ClientIP) == "" && strings.TrimSpace(a.cfg.PublicIP) != "" {
		cfg.ClientIP = strings.TrimSpace(a.cfg.PublicIP)
	}
	prov, err := dnsprovider.NewFromConfig(cfg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "configura primero tu proveedor DNS en Ajustes -> Integraciones (" + err.Error() + ")"})
		return
	}
	expected := dnsverify.BuildExpectedRecords(d, a.cfg.PublicIP, a.cfg.ServerHostname)
	res, err := prov.SyncDomainRecords(r.Context(), d.Domain, expected)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "domain.dns_sync", d.Domain, map[string]any{"provider": res.Provider, "count": len(res.Items)})
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) loadMultiLDAPConfig(ctx context.Context) ldapcfg.MultiConfig {
	if a.db == nil {
		return ldapcfg.MultiConfig{}
	}
	if raw, err := a.db.GetSetting(ctx, "ldap_config"); err == nil && strings.TrimSpace(raw) != "" {
		return ldapcfg.ParseMultiConfig(raw)
	}
	return ldapcfg.MultiConfig{}
}

type ldapDirPublic struct {
	ldapcfg.Config
	HasPassword bool `json:"has_password"`
}

func toPublicLDAPDirs(mc ldapcfg.MultiConfig) []ldapDirPublic {
	out := make([]ldapDirPublic, 0, len(mc.Directories))
	for _, d := range mc.Directories {
		hasPw := d.BindPassword != ""
		d.BindPassword = ""
		out = append(out, ldapDirPublic{Config: d, HasPassword: hasPw})
	}
	return out
}

// handleLDAPIntegration gestiona /api/v1/integrations/ldap[, /test, /apply] (multi-LDAP, solo global_admin).
func (a *serverApp) handleLDAPIntegration(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/integrations/ldap"), "/")

	switch {
	case trimmed == "" && r.Method == http.MethodGet:
		mc := a.loadMultiLDAPConfig(r.Context())
		pub := toPublicLDAPDirs(mc)
		var first ldapcfg.Config
		hasPass := false
		if len(pub) > 0 {
			first = pub[0].Config
			hasPass = pub[0].HasPassword
		} else {
			first = ldapcfg.DefaultConfig()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"directories":  pub,
			"ldap":         first,
			"has_password": hasPass,
		})

	case trimmed == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(rawBody, &probe); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		cur := a.loadMultiLDAPConfig(r.Context())
		curByID := make(map[string]ldapcfg.Config, len(cur.Directories))
		for _, d := range cur.Directories {
			curByID[d.ID] = d
		}

		var incoming ldapcfg.MultiConfig
		if _, hasDirs := probe["directories"]; hasDirs {
			if err := json.Unmarshal(rawBody, &incoming); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid directories json"})
				return
			}
		} else {
			// Compatibilidad con clientes que envían un único Config
			var single ldapcfg.Config
			if err := json.Unmarshal(rawBody, &single); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ldap json"})
				return
			}
			if single.ID == "" {
				single.ID = "ldap1"
			}
			incoming.Directories = []ldapcfg.Config{single}
		}

		for i := range incoming.Directories {
			d := &incoming.Directories[i]
			if d.BindPassword == "" {
				if prev, ok := curByID[ldapcfg.SanitizeID(d.ID)]; ok {
					d.BindPassword = prev.BindPassword
				} else if prev, ok := curByID[d.ID]; ok {
					d.BindPassword = prev.BindPassword
				}
			}
		}
		if err := ldapcfg.ValidateMulti(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		b, _ := json.Marshal(incoming)
		if err := a.db.SetSetting(r.Context(), "ldap_config", string(b)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		activeCnt := 0
		for _, d := range incoming.Directories {
			if d.Enabled {
				activeCnt++
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "integrations.ldap.update", fmt.Sprintf("%d directorios", len(incoming.Directories)), map[string]int{"total": len(incoming.Directories), "active": activeCnt})
		pub := toPublicLDAPDirs(incoming)
		writeJSON(w, http.StatusOK, map[string]any{"directories": pub})

	case trimmed == "test" && r.Method == http.MethodPost:
		var incoming ldapcfg.Config
		_ = json.NewDecoder(r.Body).Decode(&incoming)
		cur := a.loadMultiLDAPConfig(r.Context())
		if strings.TrimSpace(incoming.URL) == "" && len(cur.Directories) > 0 {
			incoming = cur.Directories[0]
		} else if incoming.BindPassword == "" {
			for _, prev := range cur.Directories {
				if (incoming.ID != "" && prev.ID == ldapcfg.SanitizeID(incoming.ID)) ||
					(strings.TrimSpace(incoming.BindDN) != "" && strings.TrimSpace(prev.BindDN) == strings.TrimSpace(incoming.BindDN) && strings.TrimSpace(prev.URL) == strings.TrimSpace(incoming.URL)) {
					incoming.BindPassword = prev.BindPassword
					break
				}
			}
		}
		res, err := ldapcfg.TestConnectionDetailed(r.Context(), incoming)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"message":       res.Message,
			"latency_ms":    res.LatencyMS,
			"matched_count": res.MatchedCount,
			"sample_users":  res.SampleUsers,
		})

	case trimmed == "apply" && r.Method == http.MethodPost:
		mc := a.loadMultiLDAPConfig(r.Context())
		ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
		defer cancel()
		if err := a.agentClient.Call(ctx, agentproto.ActionLDAPApply, mc, nil); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		activeCnt := 0
		for _, d := range mc.Directories {
			if d.Enabled {
				activeCnt++
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "integrations.ldap.apply", fmt.Sprintf("%d activos", activeCnt), map[string]int{"active": activeCnt})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": activeCnt > 0, "active_count": activeCnt})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleDomainLDAPUsers devuelve los usuarios detectados en modo solo lectura en los directorios LDAP activos para el dominio.
func (a *serverApp) handleDomainLDAPUsers(w http.ResponseWriter, r *http.Request, claims *auth.Claims, d *domain.Domain) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mc := a.loadMultiLDAPConfig(r.Context())
	var matchedDirs []ldapcfg.Config
	var dirNames []string
	for _, dir := range mc.Directories {
		if ldapcfg.MatchesDomain(dir, d.Domain) {
			matchedDirs = append(matchedDirs, dir)
			name := strings.TrimSpace(dir.Name)
			if name == "" {
				name = dir.ID
			}
			dirNames = append(dirNames, name)
		}
	}
	if len(matchedDirs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":  false,
			"directories": []string{},
			"users":       []ldapcfg.LDAPUser{},
		})
		return
	}

	seen := make(map[string]struct{})
	users := make([]ldapcfg.LDAPUser, 0)
	var errs []string
	for _, dir := range matchedDirs {
		qctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		list, err := ldapcfg.ListUsersForDomain(qctx, dir, d.Domain, 250)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", dir.Name, err.Error()))
			continue
		}
		for _, u := range list {
			if _, ok := seen[u.Email]; ok {
				continue
			}
			seen[u.Email] = struct{}{}
			users = append(users, u)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":  true,
		"directories": dirNames,
		"users":       users,
		"errors":      errs,
	})
}

const (
	smtpRelaysSettingKey = "smtp_auth_relays"
	masterUserSettingKey = "dovecot_master_user"
)

type storedMasterUserConfig struct {
	Enabled   bool   `json:"enabled"`
	Username  string `json:"username"`
	Separator string `json:"separator"`
}

func (a *serverApp) loadSMTPRelays(ctx context.Context) []agentproto.SMTPRelayRule {
	if a.db == nil {
		return nil
	}
	raw, err := a.db.GetSetting(ctx, smtpRelaysSettingKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var rules []agentproto.SMTPRelayRule
	_ = json.Unmarshal([]byte(raw), &rules)
	return rules
}

func (a *serverApp) saveSMTPRelays(ctx context.Context, rules []agentproto.SMTPRelayRule) error {
	if a.db == nil {
		return nil
	}
	b, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	return a.db.SetSetting(ctx, smtpRelaysSettingKey, string(b))
}

func maskSMTPRelays(rules []agentproto.SMTPRelayRule) []map[string]any {
	out := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		out = append(out, map[string]any{
			"domain":       r.Domain,
			"relay_host":   r.RelayHost,
			"username":     r.Username,
			"has_password": r.Password != "",
		})
	}
	return out
}

// handleSMTPRelays gestiona GET/POST/DELETE /api/v1/extras/smtp-relays (relays SMTP autenticados por dominio).
func (a *serverApp) handleSMTPRelays(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	switch r.Method {
	case http.MethodGet:
		rules := a.loadSMTPRelays(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"relays": maskSMTPRelays(rules)})

	case http.MethodPost, http.MethodPut:
		var body agentproto.SMTPRelayRule
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		dom := strings.ToLower(strings.TrimSpace(body.Domain))
		host := strings.TrimSpace(body.RelayHost)
		if dom == "" || host == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain y relay_host son obligatorios"})
			return
		}
		rules := a.loadSMTPRelays(r.Context())
		updated := false
		for i := range rules {
			if strings.EqualFold(rules[i].Domain, dom) {
				rules[i].RelayHost = host
				rules[i].Username = strings.TrimSpace(body.Username)
				if body.Password != "" {
					rules[i].Password = body.Password
				}
				updated = true
				break
			}
		}
		if !updated {
			rules = append(rules, agentproto.SMTPRelayRule{
				Domain:    dom,
				RelayHost: host,
				Username:  strings.TrimSpace(body.Username),
				Password:  body.Password,
			})
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if err := a.agentClient.Call(ctx, agentproto.ActionPostfixSyncRelays, agentproto.PostfixSyncRelaysPayload{Rules: rules}, nil); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if err := a.saveSMTPRelays(r.Context(), rules); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "postfix.relay.upsert", dom, map[string]any{"relay_host": host, "has_user": body.Username != ""})
		writeJSON(w, http.StatusOK, map[string]any{"relays": maskSMTPRelays(rules)})

	case http.MethodDelete:
		dom := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if dom == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "indica ?domain=<dominio>"})
			return
		}
		rules := a.loadSMTPRelays(r.Context())
		filtered := make([]agentproto.SMTPRelayRule, 0, len(rules))
		for _, r := range rules {
			if !strings.EqualFold(r.Domain, dom) {
				filtered = append(filtered, r)
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if err := a.agentClient.Call(ctx, agentproto.ActionPostfixSyncRelays, agentproto.PostfixSyncRelaysPayload{Rules: filtered}, nil); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		_ = a.saveSMTPRelays(r.Context(), filtered)
		a.recordAudit(r.Context(), r, claims.Sub, "postfix.relay.delete", dom, nil)
		writeJSON(w, http.StatusOK, map[string]any{"relays": maskSMTPRelays(filtered)})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleMasterUser gestiona GET/POST /api/v1/extras/master-user (Dovecot Master User para imapsync/auditoría).
func (a *serverApp) handleMasterUser(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	loadCfg := func() storedMasterUserConfig {
		cfg := storedMasterUserConfig{Separator: "*"}
		if a.db != nil {
			if raw, err := a.db.GetSetting(r.Context(), masterUserSettingKey); err == nil && strings.TrimSpace(raw) != "" {
				_ = json.Unmarshal([]byte(raw), &cfg)
			}
		}
		if cfg.Separator == "" {
			cfg.Separator = "*"
		}
		return cfg
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"master_user": loadCfg()})

	case http.MethodPost, http.MethodPut:
		var body struct {
			Enabled   bool   `json:"enabled"`
			Username  string `json:"username"`
			Password  string `json:"password"`
			Separator string `json:"separator"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		sep := strings.TrimSpace(body.Separator)
		if sep != "*" && sep != "#" && sep != "!" {
			sep = "*"
		}
		payload := agentproto.DovecotMasterUserPayload{
			Enabled:   body.Enabled,
			Username:  strings.TrimSpace(body.Username),
			Separator: sep,
		}
		if body.Enabled && body.Password != "" {
			if len(body.Password) < 10 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la contraseña del Master User debe tener al menos 10 caracteres"})
				return
			}
			hash, err := auth.HashSSHA512(body.Password)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash error"})
				return
			}
			payload.PasswordHash = hash
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		var res agentproto.DovecotMasterUserResult
		if err := a.agentClient.Call(ctx, agentproto.ActionDovecotMasterUser, payload, &res); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		stored := storedMasterUserConfig{
			Enabled:   res.Enabled,
			Username:  res.Username,
			Separator: res.Separator,
		}
		if a.db != nil {
			if b, err := json.Marshal(stored); err == nil {
				_ = a.db.SetSetting(r.Context(), masterUserSettingKey, string(b))
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "dovecot.master_user.apply", res.Username, map[string]any{"enabled": res.Enabled})
		writeJSON(w, http.StatusOK, map[string]any{"master_user": stored})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

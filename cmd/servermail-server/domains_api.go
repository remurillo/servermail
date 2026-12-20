package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/autoconfig"
	"servermail.es/servermail/internal/dnsverify"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
	"servermail.es/servermail/internal/sysconfig"
	"servermail.es/servermail/internal/webmail"
)

var emailExtractRe = regexp.MustCompile(`(?i)<EMailAddress>([^<]+)</EMailAddress>`)

// handleDomainsRoot gestiona GET/POST /api/v1/domains.
func (a *serverApp) handleDomainsRoot(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		domains, err := a.db.ListDomains(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if claims.Role == domain.RoleDomainAdmin {
			allowed := make(map[string]bool)
			for _, dm := range a.allowedDomainsFor(r.Context(), claims) {
				allowed[strings.ToLower(dm)] = true
			}
			filtered := make([]domain.Domain, 0, len(allowed))
			for _, d := range domains {
				if allowed[strings.ToLower(d.Domain)] {
					filtered = append(filtered, d)
				}
			}
			domains = filtered
		}
		if domains == nil {
			domains = []domain.Domain{}
		}
		var trashed []domain.Domain
		if claims.Role == domain.RoleGlobalAdmin {
			trashed, _ = a.db.ListTrashedDomains(r.Context())
		}
		if trashed == nil {
			trashed = []domain.Domain{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"domains":         domains,
			"trashed_domains": trashed,
		})

	case http.MethodPost:
		if claims.Role != domain.RoleGlobalAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede crear dominios"})
			return
		}
		if a.cfg.DemoMode {
			if existing, err := a.db.ListDomains(r.Context()); err == nil && len(existing) >= demoMaxDomains {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error": "Modo Demo interactivo: límite de 5 dominios de prueba alcanzado.",
					"code":  "demo_domain_limit",
				})
				return
			}
		}
		var body struct {
			Domain             string `json:"domain"`
			MailHostname       string `json:"mail_hostname"`
			Description        string `json:"description"`
			DefaultUserQuotaMB uint64 `json:"default_user_quota_mb"`
			DKIMSelector       string `json:"dkim_selector"`
			ImportDKIMPEM      string `json:"import_dkim_pem"`
			DMARCRua           string `json:"dmarc_rua"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		domName := strings.ToLower(strings.TrimSpace(body.Domain))
		if err := sysconfig.ValidateHostname(domName); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nombre de dominio inválido"})
			return
		}
		if existing, err := a.db.GetDomain(r.Context(), domName); err == nil && existing != nil {
			if existing.DeletedAt != nil {
				writeJSON(w, http.StatusConflict, map[string]string{
					"error": "este dominio está en la Papelera; puedes restaurarlo con 1 clic desde Dominios → Papelera o eliminarlo definitivamente antes de crearlo de nuevo",
				})
				return
			}
			writeJSON(w, http.StatusConflict, map[string]string{"error": "el dominio ya existe"})
			return
		}
		mailHost := strings.ToLower(strings.TrimSpace(body.MailHostname))
		if mailHost == "" {
			mailHost = "mail." + domName
		}
		if err := sysconfig.ValidateHostname(mailHost); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "subdominio de correo inválido"})
			return
		}
		selector := strings.TrimSpace(body.DKIMSelector)
		if selector == "" {
			selector = "dkim"
		}
		quota := body.DefaultUserQuotaMB
		if quota == 0 {
			quota = 2048
		}
		rua := strings.TrimSpace(body.DMARCRua)
		if rua == "" {
			rua = "postmaster@" + domName
		}

		// Generar o importar clave DKIM mediante servermail-agent
		var dkimRes agentproto.DKIMResult
		action := agentproto.ActionDomainGenerateDKIM
		payload := agentproto.DomainDKIMPayload{
			Domain:   domName,
			Selector: selector,
		}
		if strings.TrimSpace(body.ImportDKIMPEM) != "" {
			action = agentproto.ActionDomainImportDKIM
			payload.PrivateKeyPEM = body.ImportDKIMPEM
		}
		if err := a.agentClient.Call(r.Context(), action, payload, &dkimRes); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "dkim agent error: " + err.Error()})
			return
		}

		// Preparar vhost HTTP en Nginx (pendiente de SSL) con motor webmail por defecto
		wmSrv := a.loadWebmailServerConfig(r.Context())
		effWM := webmail.ResolveDomainEngine(webmail.EngineInherit, wmSrv)
		_ = a.agentClient.Call(r.Context(), agentproto.ActionDomainApplyConfig, agentproto.DomainApplyPayload{
			Domain:        domName,
			MailHostname:  mailHost,
			HasSSL:        false,
			WebmailEngine: effWM,
		}, nil)

		d := &domain.Domain{
			Domain:             domName,
			MailHostname:       mailHost,
			Description:        strings.TrimSpace(body.Description),
			DefaultUserQuotaMB: quota,
			DKIMSelector:       selector,
			DKIMPublicKey:      dkimRes.TXTRecord,
			SSLStatus:          domain.SSLStatusPending,
			DMARCPolicy:        domain.DMARCNone,
			DMARCRua:           rua,
			GreylistingEnabled: true,
			WebmailEngine:      webmail.EngineInherit,
			Services:           domain.DefaultServiceFlags(),
			Active:             true,
		}
		if err := a.db.CreateDomain(r.Context(), d); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "no se pudo crear el dominio: " + err.Error()})
			return
		}

		records := dnsverify.BuildExpectedRecords(d, a.cfg.PublicIP, a.cfg.ServerHostname)
		writeJSON(w, http.StatusCreated, map[string]any{
			"domain":      d,
			"dns_records": records,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleDomainSubroutes gestiona /api/v1/domains/{domain}[/{action}].
func (a *serverApp) handleDomainSubroutes(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/domains/")
	parts := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	domName := strings.ToLower(parts[0])
	if err := sysconfig.ValidateHostname(domName); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "dominio inválido"})
		return
	}
	if !a.canManageDomain(r.Context(), claims, domName) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "no tienes permisos sobre el dominio " + domName})
		return
	}
	sub := ""
	if len(parts) > 1 {
		sub = parts[1]
	}

	d, err := a.db.GetDomain(r.Context(), domName)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dominio no encontrado"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	switch sub {
	case "":
		switch r.Method {
		case http.MethodGet:
			records := dnsverify.BuildExpectedRecords(d, a.cfg.PublicIP, a.cfg.ServerHostname)
			wmSrv := a.loadWebmailServerConfig(r.Context())
			effWM := webmail.ResolveDomainEngine(d.WebmailEngine, wmSrv)
			dnsView := a.buildDNSPublicView(a.loadDNSProviderMultiConfig(r.Context()))
			var sslDNSNames []string
			if d.SSLStatus == domain.SSLStatusActive || d.SSLStatus == domain.SSLStatusExpiring {
				inspCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
				var insp agentproto.SSLResult
				if err := a.agentClient.Call(inspCtx, agentproto.ActionDomainInspectSSL, agentproto.DomainInspectSSLPayload{
					MailHostname: d.MailHostname,
				}, &insp); err == nil && insp.Active {
					sslDNSNames = insp.DNSNames
				}
				cancel()
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"domain":               d,
				"dns_records":          records,
				"ssl_dns_names":        sslDNSNames,
				"effective_webmail":    effWM,
				"server_webmail":       wmSrv,
				"dns_providers":        dnsView["configured_providers"],
				"default_dns_provider": dnsView["default_provider"],
			})

		case http.MethodPatch:
			var body struct {
				Description        *string                `json:"description"`
				Transport          *string                `json:"transport"`
				MaxQuotaMB         *uint64                `json:"max_quota_mb"`
				DefaultUserQuotaMB *uint64                `json:"default_user_quota_mb"`
				MaxUsers           *uint32                `json:"max_users"`
				MaxAliases         *uint32                `json:"max_aliases"`
				DMARCPolicy        *string                `json:"dmarc_policy"`
				DMARCRua           *string                `json:"dmarc_rua"`
				DMARCRuf           *string                `json:"dmarc_ruf"`
				GreylistingEnabled *bool                  `json:"greylisting_enabled"`
				WebmailEngine      *string                `json:"webmail_engine"`
				Throttle           *domain.ThrottleConfig `json:"throttle"`
				Services           *domain.ServiceFlags   `json:"services"`
				Active             *bool                  `json:"active"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			if body.Description != nil {
				d.Description = strings.TrimSpace(*body.Description)
			}
			if body.DefaultUserQuotaMB != nil {
				d.DefaultUserQuotaMB = *body.DefaultUserQuotaMB
			}
			if claims.Role == domain.RoleGlobalAdmin {
				if body.Transport != nil {
					tr := strings.TrimSpace(*body.Transport)
					if tr == "" {
						tr = "lmtp:unix:private/dovecot-lmtp"
					}
					d.Transport = tr
				}
				if body.MaxQuotaMB != nil {
					d.MaxQuotaMB = *body.MaxQuotaMB
				}
				if body.MaxUsers != nil {
					d.MaxUsers = *body.MaxUsers
				}
				if body.MaxAliases != nil {
					d.MaxAliases = *body.MaxAliases
				}
			}
			if body.DMARCPolicy != nil {
				p := domain.DMARCPolicy(strings.ToLower(strings.TrimSpace(*body.DMARCPolicy)))
				if p != domain.DMARCNone && p != domain.DMARCQuarantine && p != domain.DMARCReject {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "dmarc_policy debe ser none, quarantine o reject"})
					return
				}
				d.DMARCPolicy = p
			}
			if body.DMARCRua != nil {
				d.DMARCRua = strings.TrimSpace(*body.DMARCRua)
			}
			if body.DMARCRuf != nil {
				d.DMARCRuf = strings.TrimSpace(*body.DMARCRuf)
			}
			rspamdChanged := false
			webmailChanged := false
			if body.GreylistingEnabled != nil {
				d.GreylistingEnabled = *body.GreylistingEnabled
				rspamdChanged = true
			}
			if body.WebmailEngine != nil {
				wm, err := webmail.ValidateDomainEngine(*body.WebmailEngine)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				d.WebmailEngine = wm
				webmailChanged = true
			}
			if body.Throttle != nil {
				d.Throttle = *body.Throttle
				rspamdChanged = true
			}
			if body.Services != nil {
				d.Services = *body.Services
			}
			if body.Active != nil {
				d.Active = *body.Active
			}
			if err := a.db.UpdateDomain(r.Context(), d); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			wmSrv := a.loadWebmailServerConfig(r.Context())
			effWM := webmail.ResolveDomainEngine(d.WebmailEngine, wmSrv)
			if webmailChanged {
				_ = a.agentClient.Call(r.Context(), agentproto.ActionDomainApplyConfig, agentproto.DomainApplyPayload{
					Domain:        d.Domain,
					MailHostname:  d.MailHostname,
					HasSSL:        d.SSLStatus == domain.SSLStatusActive,
					WebmailEngine: effWM,
				}, nil)
			}
			if rspamdChanged {
				_ = a.syncRspamdPolicy(r.Context())
			}
			a.recordAudit(r.Context(), r, claims.Sub, "domain.update", d.Domain, map[string]any{"webmail_engine": d.WebmailEngine})
			records := dnsverify.BuildExpectedRecords(d, a.cfg.PublicIP, a.cfg.ServerHostname)
			writeJSON(w, http.StatusOK, map[string]any{
				"domain":            d,
				"dns_records":       records,
				"effective_webmail": effWM,
				"server_webmail":    wmSrv,
			})

		case http.MethodDelete:
			if claims.Role != domain.RoleGlobalAdmin {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede eliminar dominios"})
				return
			}
			// Envío seguro a la Papelera (soft-delete): desactiva servicios web/SNI y buzones pero conserva BD, DKIM, SSL y /var/vmail
			if err := a.db.SoftDeleteDomain(r.Context(), d.Domain); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			_ = a.agentClient.Call(r.Context(), agentproto.ActionDomainRemoveConfig, agentproto.DomainRemovePayload{
				Domain:       d.Domain,
				MailHostname: d.MailHostname,
				Selector:     d.DKIMSelector,
				KeepDKIM:     true,
				PurgeSSL:     false,
			}, nil)
			_ = a.syncRspamdPolicy(r.Context())
			a.recordAudit(r.Context(), r, claims.Sub, "domain.trash", d.Domain, map[string]any{"mail_hostname": d.MailHostname})
			writeJSON(w, http.StatusOK, map[string]any{"trashed": d.Domain})

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}

	case "restore":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if claims.Role != domain.RoleGlobalAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede restaurar dominios"})
			return
		}
		if d.DeletedAt == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "el dominio no está en la papelera"})
			return
		}
		if a.cfg.DemoMode {
			if existing, err := a.db.ListDomains(r.Context()); err == nil && len(existing) >= demoMaxDomains {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error": "Modo Demo interactivo: límite de 5 dominios de prueba alcanzado.",
					"code":  "demo_domain_limit",
				})
				return
			}
		}
		if err := a.db.RestoreDomain(r.Context(), d.Domain); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		wmSrv := a.loadWebmailServerConfig(r.Context())
		effWM := webmail.ResolveDomainEngine(d.WebmailEngine, wmSrv)
		_ = a.agentClient.Call(r.Context(), agentproto.ActionDomainApplyConfig, agentproto.DomainApplyPayload{
			Domain:        d.Domain,
			MailHostname:  d.MailHostname,
			HasSSL:        d.SSLStatus == domain.SSLStatusActive,
			WebmailEngine: effWM,
		}, nil)
		_ = a.syncRspamdPolicy(r.Context())
		a.recordAudit(r.Context(), r, claims.Sub, "domain.restore", d.Domain, map[string]any{"mail_hostname": d.MailHostname})
		restored, _ := a.db.GetDomain(r.Context(), d.Domain)
		writeJSON(w, http.StatusOK, map[string]any{"restored": d.Domain, "domain": restored})

	case "purge":
		if r.Method != http.MethodDelete && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if claims.Role != domain.RoleGlobalAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede eliminar dominios definitivamente"})
			return
		}
		_ = a.agentClient.Call(r.Context(), agentproto.ActionDomainRemoveConfig, agentproto.DomainRemovePayload{
			Domain:       d.Domain,
			MailHostname: d.MailHostname,
			Selector:     d.DKIMSelector,
			KeepDKIM:     false,
			PurgeSSL:     true,
		}, nil)
		if err := a.db.DeleteDomain(r.Context(), d.Domain); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = a.syncRspamdPolicy(r.Context())
		a.recordAudit(r.Context(), r, claims.Sub, "domain.purge", d.Domain, map[string]any{"mail_hostname": d.MailHostname})
		writeJSON(w, http.StatusOK, map[string]any{"purged": d.Domain})

	case "dns-verify":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		records := dnsverify.VerifyDomain(r.Context(), d, a.cfg.PublicIP, a.cfg.ServerHostname)
		readyForSSL := false
		for _, rec := range records {
			if rec.RecordType == "A" && rec.Status == "ok" {
				readyForSSL = true
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"domain":        d.Domain,
			"ready_for_ssl": readyForSSL,
			"dns_records":   records,
		})

	case "dns-sync":
		a.handleDomainDNSSync(w, r, claims, d)

	case "issue-ssl":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sslCtx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		defer cancel()
		wmSrv := a.loadWebmailServerConfig(r.Context())
		effWM := webmail.ResolveDomainEngine(d.WebmailEngine, wmSrv)
		var sslRes agentproto.SSLResult
		err := a.agentClient.Call(sslCtx, agentproto.ActionDomainIssueSSL, agentproto.DomainIssueSSLPayload{
			Domain:        d.Domain,
			MailHostname:  d.MailHostname,
			Email:         d.DMARCRua,
			WebmailEngine: effWM,
		}, &sslRes)
		if err != nil {
			d.SSLStatus = domain.SSLStatusError
			_ = a.db.UpdateDomain(r.Context(), d)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		d.SSLStatus = domain.SSLStatusActive
		d.SSLProvider = "letsencrypt"
		d.SSLIssuer = sslRes.Issuer
		if t, parseErr := time.Parse(time.RFC3339, sslRes.ExpiresAt); parseErr == nil {
			d.SSLExpiresAt = &t
		}
		_ = a.db.UpdateDomain(r.Context(), d)
		a.recordAudit(r.Context(), r, claims.Sub, "domain.issue_ssl", d.Domain, map[string]any{"provider": "letsencrypt", "issuer": d.SSLIssuer})
		writeJSON(w, http.StatusOK, map[string]any{
			"domain": d,
			"ssl":    sslRes,
		})

	case "custom-ssl":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			CertPEM  string `json:"cert_pem"`
			ChainPEM string `json:"chain_pem"`
			KeyPEM   string `json:"key_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
			return
		}
		sslCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		wmSrv := a.loadWebmailServerConfig(r.Context())
		effWM := webmail.ResolveDomainEngine(d.WebmailEngine, wmSrv)
		var sslRes agentproto.SSLResult
		err := a.agentClient.Call(sslCtx, agentproto.ActionDomainInstallCustomSSL, agentproto.DomainInstallCustomSSLPayload{
			Domain:        d.Domain,
			MailHostname:  d.MailHostname,
			CertPEM:       body.CertPEM,
			ChainPEM:      body.ChainPEM,
			KeyPEM:        body.KeyPEM,
			WebmailEngine: effWM,
		}, &sslRes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		d.SSLStatus = domain.SSLStatusActive
		d.SSLProvider = "custom"
		d.SSLIssuer = sslRes.Issuer
		if t, parseErr := time.Parse(time.RFC3339, sslRes.ExpiresAt); parseErr == nil {
			d.SSLExpiresAt = &t
		}
		_ = a.db.UpdateDomain(r.Context(), d)
		a.recordAudit(r.Context(), r, claims.Sub, "domain.install_custom_ssl", d.Domain, map[string]any{"provider": "custom", "issuer": d.SSLIssuer, "expires_at": sslRes.ExpiresAt})
		writeJSON(w, http.StatusOK, map[string]any{
			"domain": d,
			"ssl":    sslRes,
		})

	case "delete-ssl", "ssl":
		if (parts[0] == "delete-ssl" && r.Method != http.MethodPost) || (parts[0] == "ssl" && r.Method != http.MethodDelete) {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sslCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		err := a.agentClient.Call(sslCtx, agentproto.ActionDomainDeleteSSL, agentproto.DomainDeleteSSLPayload{
			Domain:       d.Domain,
			MailHostname: d.MailHostname,
		}, nil)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		d.SSLStatus = domain.SSLStatusPending
		d.SSLProvider = "letsencrypt"
		d.SSLIssuer = ""
		d.SSLExpiresAt = nil
		_ = a.db.UpdateDomain(r.Context(), d)
		a.recordAudit(r.Context(), r, claims.Sub, "domain.delete_ssl", d.Domain, map[string]any{"mail_hostname": d.MailHostname})
		writeJSON(w, http.StatusOK, map[string]any{
			"domain":  d,
			"deleted": true,
		})

	case "mobileconfig":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		email := strings.TrimSpace(r.URL.Query().Get("email"))
		if email == "" {
			email = "usuario@" + d.Domain
		}
		xmlData := autoconfig.AppleMobileConfig(d.Domain, d.MailHostname, email)
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.mobileconfig"`, d.Domain))
		_, _ = w.Write([]byte(xmlData))

	case "mailboxes":
		a.handleDomainMailboxes(w, r, claims, d, parts[1:])

	case "ldap-users":
		a.handleDomainLDAPUsers(w, r, claims, d)

	case "aliases":
		a.handleDomainAliases(w, r, claims, d, parts[1:])

	case "alias-domains":
		a.handleDomainAliasDomains(w, r, claims, d, parts[1:])

	case "bcc":
		a.handleDomainBCC(w, r, claims, d, parts[1:])

	default:
		http.NotFound(w, r)
	}
}

// handleThunderbirdAutoconfig sirve /.well-known/autoconfig/mail/config-v1.1.xml.
func (a *serverApp) handleThunderbirdAutoconfig(w http.ResponseWriter, r *http.Request) {
	domName, mailHost := a.resolveAutoconfigDomain(r, r.URL.Query().Get("emailaddress"))
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = w.Write([]byte(autoconfig.ThunderbirdXML(domName, mailHost)))
}

// handleOutlookAutodiscover sirve /autodiscover/autodiscover.xml (tanto Outlook IMAP/SMTP como Exchange ActiveSync MobileSync).
func (a *serverApp) handleOutlookAutodiscover(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	isMobileSync := false
	if r.Body != nil {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if m := emailExtractRe.FindSubmatch(b); len(m) == 2 {
			email = strings.TrimSpace(string(m[1]))
		}
		if strings.Contains(strings.ToLower(string(b)), "mobilesync/responseschema/2006") {
			isMobileSync = true
		}
	}
	domName, mailHost := a.resolveAutoconfigDomain(r, email)
	if email == "" {
		email = "user@" + domName
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	if isMobileSync {
		_, _ = w.Write([]byte(autoconfig.MobileSyncAutodiscoverXML(domName, mailHost, email)))
		return
	}
	_, _ = w.Write([]byte(autoconfig.OutlookAutodiscoverXML(domName, mailHost, email)))
}

func (a *serverApp) resolveAutoconfigDomain(r *http.Request, email string) (string, string) {
	domName := ""
	if parts := strings.SplitN(strings.TrimSpace(email), "@", 2); len(parts) == 2 {
		domName = strings.ToLower(parts[1])
	}
	if domName == "" {
		host := strings.ToLower(strings.Split(r.Host, ":")[0])
		host = strings.TrimPrefix(host, "autoconfig.")
		host = strings.TrimPrefix(host, "autodiscover.")
		host = strings.TrimPrefix(host, "mail.")
		domName = host
	}
	if a.db != nil && domName != "" {
		if d, err := a.db.GetDomain(r.Context(), domName); err == nil {
			return d.Domain, d.MailHostname
		}
	}
	if domName == "" {
		domName = "localhost"
	}
	return domName, "mail." + domName
}

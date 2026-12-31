// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Robert Eduardo Murillo Orellana

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/config"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/shield"
	"servermail.es/servermail/internal/store"
	"servermail.es/servermail/internal/store/mariadb"
	"servermail.es/servermail/web"
)

const version = "2.2.9"

type serverApp struct {
	configPath  string
	cfg         config.Config
	db          store.Store
	agentClient *agentproto.Client
	tokens      *auth.TokenManager
	shieldMu    sync.RWMutex
	shieldCfg   shield.Config
	alertsState     *alertState
	updatesNotifyMu sync.Mutex
	updatesNotified map[string]bool
}

func main() {
	configPath := flag.String("config", "/etc/servermail/config.json", "Path to JSON config file")
	listenFlag := flag.String("listen", "", "Override HTTP listen address")
	agentFlag := flag.String("agent-socket", "", "Override servermail-agent Unix socket path")
	baseFlag := flag.String("base-path", "", "Override web UI base path")
	dsnFlag := flag.String("db-dsn", "", "Override MariaDB DSN")

	// Flags exclusivos de bootstrap (instalador .deb / primera ejecución)
	bootstrap := flag.Bool("bootstrap", false, "Initialize DB schema, config file, and default admin credentials")
	migrationFile := flag.String("migration-sql", "/usr/share/servermail/migrations/001_init.sql", "Initial SQL migration path for --bootstrap")
	credsFile := flag.String("credentials-out", "/root/servermail-credentials.txt", "Credentials output file for --bootstrap")
	hostnameFlag := flag.String("hostname", "", "Public server hostname (e.g. mail.example.com) for --bootstrap")
	publicIPFlag := flag.String("public-ip", "", "Public server IPv4 for --bootstrap")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config %s: %v", *configPath, err)
	}
	if *listenFlag != "" {
		cfg.ListenAddr = *listenFlag
	}
	if *agentFlag != "" {
		cfg.AgentSocket = *agentFlag
	}
	if *baseFlag != "" {
		cfg.BasePath = *baseFlag
	}
	if *dsnFlag != "" {
		cfg.DBDSN = *dsnFlag
	}
	if *hostnameFlag != "" {
		cfg.ServerHostname = *hostnameFlag
	}
	if *publicIPFlag != "" {
		cfg.PublicIP = *publicIPFlag
	}

	if *bootstrap {
		if err := runBootstrap(cfg, *configPath, *migrationFile, *credsFile); err != nil {
			log.Fatalf("bootstrap failed: %v", err)
		}
		return
	}

	if cfg.JWTSecret == "" {
		sec, err := auth.GenerateRandomHex(32)
		if err != nil {
			log.Fatalf("generate ephemeral jwt secret: %v", err)
		}
		cfg.JWTSecret = sec
	}

	var dbStore store.Store
	if cfg.DBDSN != "" {
		ms, err := mariadb.Open(cfg.DBDSN)
		if err != nil {
			log.Printf("warning: open mariadb failed: %v", err)
		} else {
			dbStore = ms
			defer ms.Close()
		}
	}

	app := &serverApp{
		configPath:  *configPath,
		cfg:         cfg,
		db:          dbStore,
		agentClient: agentproto.NewClient(cfg.AgentSocket, 15*time.Second),
		tokens:      auth.NewTokenManager(cfg.JWTSecret, 12*time.Hour),
		shieldCfg:       shield.DefaultConfig(),
		alertsState:     newAlertState(),
		updatesNotified: make(map[string]bool),
	}
	app.reloadShieldState()

	assets, err := web.Assets()
	if err != nil {
		log.Fatalf("load embedded web assets: %v", err)
	}
	fileServer := http.FileServer(http.FS(assets))

	cleanBase := "/" + strings.Trim(strings.TrimSpace(cfg.BasePath), "/")
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/health", app.handleHealth)
	mux.HandleFunc("/api/v1/i18n", app.handleI18n)
	mux.HandleFunc("/api/v1/auth/login", app.handleLogin)
	mux.HandleFunc("/api/v1/auth/login-2fa", app.handleLogin2FA)
	mux.HandleFunc("/api/v1/auth/demo-login", app.handleDemoLogin)
	mux.HandleFunc("/api/v1/auth/refresh", app.requireAuth(app.handleRefreshSession))
	mux.HandleFunc("/api/v1/auth/me", app.requireAuth(app.handleMe))
	mux.HandleFunc("/api/v1/auth/change-password", app.requireAuth(app.handleChangePassword))
	mux.HandleFunc("/api/v1/auth/2fa/status", app.requireAuth(app.handle2FAStatus))
	mux.HandleFunc("/api/v1/auth/2fa/setup", app.requireAuth(app.handle2FASetup))
	mux.HandleFunc("/api/v1/auth/2fa/enable", app.requireAuth(app.handle2FAEnable))
	mux.HandleFunc("/api/v1/auth/2fa/disable", app.requireAuth(app.handle2FADisable))

	// Sistema, Seguridad, Ajustes y Administración Delegada (global_admin)
	mux.HandleFunc("/api/v1/system/services", app.requireAdmin(app.handleServices))
	mux.HandleFunc("/api/v1/system/services/toggle", app.requireGlobalAdmin(app.handleServiceToggle))
	mux.HandleFunc("/api/v1/system/services/reload", app.requireGlobalAdmin(app.handleServiceReload))
	mux.HandleFunc("/api/v1/system/services/restart", app.requireGlobalAdmin(app.handleServiceRestart))
	mux.HandleFunc("/api/v1/system/metrics", app.requireAdmin(app.handleSystemMetrics))
	mux.HandleFunc("/api/v1/system/config-check", app.requireAdmin(app.handleSystemConfigCheck))
	mux.HandleFunc("/api/v1/system/updates/apply", app.requireGlobalAdmin(app.handleSystemUpdatesApply))
	mux.HandleFunc("/api/v1/system/updates/status", app.requireGlobalAdmin(app.handleSystemUpdatesStatus))
	mux.HandleFunc("/api/v1/system/reboot", app.requireGlobalAdmin(app.handleSystemReboot))
	mux.HandleFunc("/api/v1/alerts", app.requireGlobalAdmin(app.handleAlerts))
	mux.HandleFunc("/api/v1/alerts/", app.requireGlobalAdmin(app.handleAlerts))
	mux.HandleFunc("/api/v1/backups", app.requireGlobalAdmin(app.handleBackups))
	mux.HandleFunc("/api/v1/backups/", app.requireGlobalAdmin(app.handleBackups))
	mux.HandleFunc("/api/v1/api-keys", app.requireGlobalAdmin(app.handleAPIKeysRoot))
	mux.HandleFunc("/api/v1/api-keys/", app.requireGlobalAdmin(app.handleAPIKeyByID))
	mux.HandleFunc("/api/v1/settings", app.requireGlobalAdmin(app.handleSettings))
	mux.HandleFunc("/api/v1/system/queue", app.requireGlobalAdmin(app.handleMailQueue))
	mux.HandleFunc("/api/v1/system/queue/flush", app.requireGlobalAdmin(app.handleMailQueueFlush))
	mux.HandleFunc("/api/v1/system/logs", app.requireGlobalAdmin(app.handleSystemLogs))
	mux.HandleFunc("/api/v1/system/rbl", app.requireAdmin(app.handleSystemRBL))
	mux.HandleFunc("/api/v1/system/rbl/config", app.requireGlobalAdmin(app.handleSystemRBLConfig))
	mux.HandleFunc("/api/v1/security/fail2ban", app.requireGlobalAdmin(app.handleFail2BanStatus))
	mux.HandleFunc("/api/v1/security/fail2ban/ban", app.requireGlobalAdmin(app.handleFail2BanBan))
	mux.HandleFunc("/api/v1/security/fail2ban/ban-all", app.requireGlobalAdmin(app.handleFail2BanBanAll))
	mux.HandleFunc("/api/v1/security/fail2ban/unban", app.requireGlobalAdmin(app.handleFail2BanUnban))
	mux.HandleFunc("/api/v1/security/fail2ban/detail", app.requireGlobalAdmin(app.handleFail2BanDetail))
	mux.HandleFunc("/api/v1/security/fail2ban/ignore", app.requireGlobalAdmin(app.handleFail2BanIgnore))
	mux.HandleFunc("/api/v1/security/fail2ban/unignore", app.requireGlobalAdmin(app.handleFail2BanUnignore))
	mux.HandleFunc("/api/v1/security/shield", app.requireGlobalAdmin(app.handleShield))

	// Fase 5 — RBAC, Admins, Auditoría, Antispam, Listas, Logs de correo y Cuarentena
	mux.HandleFunc("/api/v1/admins", app.requireGlobalAdmin(app.handleAdminsRoot))
	mux.HandleFunc("/api/v1/admins/", app.requireGlobalAdmin(app.handleAdminByID))
	mux.HandleFunc("/api/v1/audit", app.requireGlobalAdmin(app.handleAuditLogs))
	mux.HandleFunc("/api/v1/antispam/policy", app.requireGlobalAdmin(app.handleAntispamPolicy))
	mux.HandleFunc("/api/v1/access-lists", app.requireAdmin(app.handleAccessLists))
	mux.HandleFunc("/api/v1/access-lists/", app.requireAdmin(app.handleAccessLists))
	mux.HandleFunc("/api/v1/mail-logs", app.requireAdmin(app.handleMailLogs))
	mux.HandleFunc("/api/v1/mail-logs/", app.requireAdmin(app.handleMailLogs))
	mux.HandleFunc("/api/v1/quarantine", app.requireAdmin(app.handleQuarantine))
	mux.HandleFunc("/api/v1/quarantine/", app.requireAdmin(app.handleQuarantine))

	// Fase 5 — Portal de Autoservicio (User Self-Service: mailbox_user)
	mux.HandleFunc("/api/v1/self/profile", app.requireMailboxUser(app.handleSelfProfile))
	mux.HandleFunc("/api/v1/self/password", app.requireMailboxUser(app.handleSelfPassword))
	mux.HandleFunc("/api/v1/self/forwarding", app.requireMailboxUser(app.handleSelfForwarding))
	mux.HandleFunc("/api/v1/self/vacation", app.requireMailboxUser(app.handleSelfVacation))
	mux.HandleFunc("/api/v1/self/antispam", app.requireMailboxUser(app.handleSelfAntispam))
	mux.HandleFunc("/api/v1/self/access-lists", app.requireMailboxUser(app.handleSelfAccessLists))
	mux.HandleFunc("/api/v1/self/access-lists/", app.requireMailboxUser(app.handleSelfAccessLists))
	mux.HandleFunc("/api/v1/self/quarantine", app.requireMailboxUser(app.handleSelfQuarantine))
	mux.HandleFunc("/api/v1/self/quarantine/", app.requireMailboxUser(app.handleSelfQuarantine))

	// Fase 6 — Webmail opcional, Integraciones API DNS (Cloudflare), LDAP y Módulos opcionales (Logwatch/Netdata)
	mux.HandleFunc("/api/v1/extras/webmail", app.requireGlobalAdmin(app.handleWebmail))
	mux.HandleFunc("/api/v1/extras/webmail/uninstall", app.requireGlobalAdmin(app.handleWebmailUninstall))
	mux.HandleFunc("/api/v1/extras/smtp-relays", app.requireGlobalAdmin(app.handleSMTPRelays))
	mux.HandleFunc("/api/v1/extras/master-user", app.requireGlobalAdmin(app.handleMasterUser))
	mux.HandleFunc("/api/v1/modules", app.requireGlobalAdmin(app.handleModules))
	mux.HandleFunc("/api/v1/modules/", app.requireGlobalAdmin(app.handleModules))
	mux.HandleFunc("/api/v1/integrations/dns", app.requireGlobalAdmin(app.handleDNSIntegration))
	mux.HandleFunc("/api/v1/integrations/ldap", app.requireGlobalAdmin(app.handleLDAPIntegration))
	mux.HandleFunc("/api/v1/integrations/ldap/", app.requireGlobalAdmin(app.handleLDAPIntegration))

	// Dominios, Buzones, Alias, Alias Domains y BCC (global_admin / domain_admin filtrado)
	mux.HandleFunc("/api/v1/domains", app.requireAdmin(app.handleDomainsRoot))
	mux.HandleFunc("/api/v1/domains/", app.requireAdmin(app.handleDomainSubroutes))

	// Endpoints públicos de Autoconfig (Thunderbird/Android) y Autodiscover (Outlook/Exchange ActiveSync)
	mux.HandleFunc("/mail/config-v1.1.xml", app.handleThunderbirdAutoconfig)
	mux.HandleFunc("/.well-known/autoconfig/mail/config-v1.1.xml", app.handleThunderbirdAutoconfig)
	mux.HandleFunc("/autodiscover/autodiscover.xml", app.handleOutlookAutodiscover)
	mux.HandleFunc("/Autodiscover/Autodiscover.xml", app.handleOutlookAutodiscover)

	// Proxy autenticado de Netdata bajo /servermail/netdata/ (127.0.0.1:19999)
	mux.HandleFunc(cleanBase+"/netdata", app.handleNetdataProxy)
	mux.HandleFunc(cleanBase+"/netdata/", app.handleNetdataProxy)

	mux.Handle(cleanBase+"/", http.StripPrefix(cleanBase, fileServer))
	mux.HandleFunc(cleanBase, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, cleanBase+"/", http.StatusMovedPermanently)
	})
	if cleanBase != "/servermail" {
		mux.HandleFunc("/servermail", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, cleanBase+"/", http.StatusMovedPermanently)
		})
		mux.HandleFunc("/servermail/", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, cleanBase+"/", http.StatusMovedPermanently)
		})
	}
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		fileServer.ServeHTTP(w, r)
	})
	mux.HandleFunc("/favicon.svg", func(w http.ResponseWriter, r *http.Request) {
		fileServer.ServeHTTP(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, cleanBase+"/", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           withCORS(app.withPanelShield(app.withDemoGuard(mux))),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go app.startAlertsMonitor(ctx)
	go app.startRBLDailyMonitor(ctx)
	go app.startQuotaSyncLoop(ctx)
	go app.startLastLoginSyncLoop(ctx)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("servermail-server %s listening on http://%s%s/", version, cfg.ListenAddr, cleanBase)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("http server error: %v", err)
	}
	log.Println("servermail-server stopped")
}

func runBootstrap(cfg config.Config, configPath, migrationPath, credsPath string) error {
	if cfg.DBDSN == "" {
		return errors.New("--db-dsn or db_dsn in config is required for --bootstrap")
	}
	if cfg.JWTSecret == "" {
		sec, err := auth.GenerateRandomHex(32)
		if err != nil {
			return err
		}
		cfg.JWTSecret = sec
	}
	if cfg.ServerHostname == "" {
		h, _ := os.Hostname()
		cfg.ServerHostname = h
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ms, err := mariadb.Open(cfg.DBDSN)
	if err != nil {
		return err
	}
	defer ms.Close()

	if err := ms.Ping(ctx); err != nil {
		return fmt.Errorf("ping mariadb: %w", err)
	}

	sqlBytes, err := os.ReadFile(migrationPath)
	if err != nil {
		return fmt.Errorf("read migration %s: %w", migrationPath, err)
	}
	if err := ms.ApplyMigration(ctx, string(sqlBytes)); err != nil {
		return fmt.Errorf("apply migration: %w", err)
	}

	_ = ms.SetSetting(ctx, "server_hostname", cfg.ServerHostname)
	if cfg.PublicIP != "" {
		_ = ms.SetSetting(ctx, "public_ip", cfg.PublicIP)
	}

	if err := config.Save(configPath, cfg); err != nil {
		return fmt.Errorf("save config %s: %w", configPath, err)
	}

	// Crear admin inicial solo si no existe todavía (idempotente en upgrades .deb)
	if _, err := ms.GetAdminByUsername(ctx, "admin"); errors.Is(err, store.ErrNotFound) {
		plainPass, err := auth.GenerateRandomPassword(20)
		if err != nil {
			return err
		}
		hash, err := auth.HashSSHA512(plainPass)
		if err != nil {
			return err
		}
		admin := &domain.Admin{
			Username:           "admin",
			PasswordHash:       hash,
			Role:               domain.RoleGlobalAdmin,
			MustChangePassword: true,
			Active:             true,
		}
		if err := ms.CreateAdmin(ctx, admin); err != nil {
			return fmt.Errorf("create default admin: %w", err)
		}

		cleanBase := "/" + strings.Trim(strings.TrimSpace(cfg.BasePath), "/")
		accessIP := strings.TrimSpace(cfg.PublicIP)
		if accessIP == "" {
			accessIP = detectFirstNonLoopbackIPv4()
		}
		hostLabel := strings.TrimSpace(cfg.ServerHostname)

		var adminURL string
		var extraURLLine string
		if accessIP != "" {
			if strings.Contains(accessIP, ":") {
				adminURL = fmt.Sprintf("http://[%s]%s/", accessIP, cleanBase)
			} else {
				adminURL = fmt.Sprintf("http://%s%s/", accessIP, cleanBase)
			}
			if hostLabel != "" && strings.Contains(hostLabel, ".") && hostLabel != accessIP {
				extraURLLine = fmt.Sprintf("URL SSL:  https://%s%s/ (tras configurar DNS y emitir SSL)\n", hostLabel, cleanBase)
			}
		} else {
			if hostLabel == "" {
				hostLabel = "localhost"
			}
			adminURL = fmt.Sprintf("http://%s%s/", hostLabel, cleanBase)
		}

		credsContent := fmt.Sprintf(
			"ServerMail — Gestión de servidores de correo\n"+
				"Dominios, cuentas, buzones, alias y seguridad desde un único panel.\n"+
				"===================================================================\n"+
				"URL:      %s\n"+
				"%s"+
				"Usuario:  admin\n"+
				"Password: %s\n"+
				"Generado: %s\n\n"+
				"Por seguridad, cambia la contraseña en tu primer acceso.\n",
			adminURL, extraURLLine, plainPass, time.Now().UTC().Format(time.RFC3339),
		)
		if err := os.MkdirAll(filepath.Dir(credsPath), 0o700); err == nil {
			_ = os.WriteFile(credsPath, []byte(credsContent), 0o600)
		}
		fmt.Printf("\n%s\n", credsContent)
		fmt.Printf("Credenciales guardadas en: %s (chmod 600)\n", credsPath)
	} else if err != nil {
		return fmt.Errorf("check existing admin: %w", err)
	} else {
		fmt.Println("ServerMail bootstrap: el usuario 'admin' ya existe, credenciales preservadas.")
	}

	return nil
}

func detectFirstNonLoopbackIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return ""
}

func (a *serverApp) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var ping agentproto.PingResult
	pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	agentOK := a.agentClient.Call(pingCtx, agentproto.ActionPing, nil, &ping) == nil
	cancel()
	dbOK := false
	if a.db != nil {
		dbOK = a.db.Ping(r.Context()) == nil
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"version":         version,
		"agent_connected": agentOK,
		"db_connected":    dbOK,
		"hostname":        a.cfg.ServerHostname,
		"public_ip":       a.cfg.PublicIP,
		"demo_mode":       a.cfg.DemoMode,
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
	})
}

func (a *serverApp) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	var body struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		TOTPCode   string `json:"totp_code"`
		RememberMe bool   `json:"remember_me"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	user := strings.ToLower(strings.TrimSpace(body.Username))
	// 1. Intentar autenticación como administrador (global_admin o domain_admin)
	if admin, err := a.db.GetAdminByUsername(r.Context(), user); err == nil && admin.Active && auth.VerifyPassword(admin.PasswordHash, body.Password) {
		verified2FA := false
		if st, enabled := a.isTOTPEnabled(r.Context(), admin.Username); enabled {
			if strings.TrimSpace(body.TOTPCode) == "" {
				ch, err := a.tokens.Issue2FAChallengeWithRemember(admin.Username, admin.ID, admin.Role, body.RememberMe)
				if err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue 2fa challenge"})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"requires_2fa":    true,
					"challenge_token": ch,
					"username":        admin.Username,
					"role":            admin.Role,
					"remember_me":     body.RememberMe,
				})
				return
			}
			ok, _, _ := a.verifyUserTOTPOrRecovery(r.Context(), st, body.TOTPCode)
			if !ok {
				log.Printf("AUTH_2FA_FAIL ip=%s user=%s", realClientIP(r), admin.Username)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "código 2FA incorrecto"})
				return
			}
			verified2FA = true
		}
		_ = a.db.UpdateAdminLastLogin(r.Context(), admin.ID)
		token, err := a.tokens.IssueWithOptions(admin, verified2FA, body.RememberMe)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue token"})
			return
		}
		a.recordAudit(r.Context(), r, admin.Username, "auth.login", string(admin.Role), map[string]any{"remember_me": body.RememberMe})
		_, totpOn := a.isTOTPEnabled(r.Context(), admin.Username)
		writeJSON(w, http.StatusOK, map[string]any{
			"token":                token,
			"username":             admin.Username,
			"role":                 admin.Role,
			"managed_domains":      admin.ManagedDomains,
			"must_change_password": admin.MustChangePassword,
			"totp_enabled":         totpOn,
			"remember_me":          body.RememberMe,
		})
		return
	}

	// 2. Intentar autenticación como usuario de buzón (User Self-Service: mailbox_user)
	if strings.Contains(user, "@") {
		if mb, err := a.db.GetMailbox(r.Context(), user); err == nil && mb.Active && auth.VerifyPassword(mb.PasswordHash, body.Password) {
			verified2FA := false
			if st, enabled := a.isTOTPEnabled(r.Context(), mb.Email); enabled {
				if strings.TrimSpace(body.TOTPCode) == "" {
					ch, err := a.tokens.Issue2FAChallengeWithRemember(mb.Email, 0, domain.RoleMailboxUser, body.RememberMe)
					if err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue 2fa challenge"})
						return
					}
					writeJSON(w, http.StatusOK, map[string]any{
						"requires_2fa":    true,
						"challenge_token": ch,
						"username":        mb.Email,
						"role":            domain.RoleMailboxUser,
						"remember_me":     body.RememberMe,
					})
					return
				}
				ok, _, _ := a.verifyUserTOTPOrRecovery(r.Context(), st, body.TOTPCode)
				if !ok {
					log.Printf("AUTH_2FA_FAIL ip=%s user=%s", realClientIP(r), mb.Email)
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "código 2FA incorrecto"})
					return
				}
				verified2FA = true
			}
			_ = a.db.UpdateMailboxLastLoginDetails(r.Context(), mb.Email, time.Now().UTC(), "portal", realClientIP(r))
			token, err := a.tokens.IssueMailboxWithOptions(mb, verified2FA, body.RememberMe)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue token"})
				return
			}
			_, totpOn := a.isTOTPEnabled(r.Context(), mb.Email)
			mustChange := auth.MailboxMustChangePassword(mb, time.Now().UTC())
			writeJSON(w, http.StatusOK, map[string]any{
				"token":                token,
				"username":             mb.Email,
				"role":                 domain.RoleMailboxUser,
				"managed_domains":      []string{mb.Domain},
				"must_change_password": mustChange,
				"password_expires_at":  mb.PasswordExpiresAt,
				"totp_enabled":         totpOn,
				"remember_me":          body.RememberMe,
			})
			return
		}
	}

	safeUser := strings.ReplaceAll(strings.ReplaceAll(user, "\n", ""), "\r", "")
	log.Printf("AUTH_FAIL ip=%s user=%s", realClientIP(r), safeUser)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenciales inválidas"})
}

func (a *serverApp) handleMe(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	_, totpOn := a.isTOTPEnabled(r.Context(), claims.Sub)
	mustChange := claims.MustChangePassword
	if claims.Role == domain.RoleMailboxUser && a.db != nil {
		if mb, err := a.db.GetMailbox(r.Context(), claims.Sub); err == nil {
			mustChange = auth.MailboxMustChangePassword(mb, time.Now().UTC())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":             claims.Sub,
		"role":                 claims.Role,
		"managed_domains":      a.allowedDomainsFor(r.Context(), claims),
		"must_change_password": mustChange,
		"totp_enabled":         totpOn,
		"remember_me":          claims.RememberMe,
		"expires_at":           claims.ExpiresAt,
	})
}

// handleRefreshSession renueva de forma deslizante el token JWT actual mientras la cuenta siga activa.
func (a *serverApp) handleRefreshSession(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if claims.IsAPIKey {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "las API Keys no necesitan renovación de sesión"})
		return
	}
	var body struct {
		RememberMe *bool `json:"remember_me"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	remember := claims.RememberMe
	if body.RememberMe != nil {
		remember = *body.RememberMe
	}

	if claims.Role == domain.RoleMailboxUser {
		if a.db == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
			return
		}
		mb, err := a.db.GetMailbox(r.Context(), claims.Sub)
		if err != nil || !mb.Active {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "cuenta no disponible"})
			return
		}
		tok, err := a.tokens.IssueMailboxWithOptions(mb, claims.TwoFAVerified, remember)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to refresh token"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"token":       tok,
			"username":    mb.Email,
			"remember_me": remember,
		})
		return
	}

	var adm *domain.Admin
	if a.db != nil {
		if loaded, err := a.db.GetAdminByUsername(r.Context(), claims.Sub); err == nil {
			if !loaded.Active {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "administrador desactivado"})
				return
			}
			adm = loaded
		}
	}
	if adm == nil && a.cfg.DemoMode && claims.Sub == "admin" {
		adm = &domain.Admin{
			ID:       1,
			Username: "admin",
			Role:     domain.RoleGlobalAdmin,
			Active:   true,
		}
	}
	if adm == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "administrador no disponible"})
		return
	}
	tok, err := a.tokens.IssueWithOptions(adm, claims.TwoFAVerified, remember)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to refresh token"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":       tok,
		"username":    adm.Username,
		"remember_me": remember,
	})
}

func (a *serverApp) handleChangePassword(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if claims.Role == domain.RoleMailboxUser {
		if len(body.NewPassword) < 8 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la nueva contraseña debe tener al menos 8 caracteres"})
			return
		}
		mb, err := a.db.GetMailbox(r.Context(), claims.Sub)
		if err != nil || !auth.VerifyPassword(mb.PasswordHash, body.CurrentPassword) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "contraseña actual incorrecta"})
			return
		}
		newHash, err := auth.HashSSHA512(body.NewPassword)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash failed"})
			return
		}
		if err := a.db.UpdateMailboxPassword(r.Context(), mb.Email, newHash); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "update failed"})
			return
		}
		mb.MustChangePassword = false
		if mb.PasswordExpiresAt != nil && !mb.PasswordExpiresAt.UTC().After(time.Now().UTC()) {
			mb.PasswordExpiresAt = nil
		}
		a.recordAudit(r.Context(), r, claims.Sub, "self.change_password", mb.Email, nil)
		newToken, _ := a.tokens.IssueMailboxWithOptions(mb, claims.TwoFAVerified, claims.RememberMe)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"token": newToken,
		})
		return
	}
	if len(body.NewPassword) < 12 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "la nueva contraseña debe tener al menos 12 caracteres"})
		return
	}
	admin, err := a.db.GetAdminByUsername(r.Context(), claims.Sub)
	if err != nil || !auth.VerifyPassword(admin.PasswordHash, body.CurrentPassword) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "contraseña actual incorrecta"})
		return
	}
	newHash, err := auth.HashSSHA512(body.NewPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash failed"})
		return
	}
	if err := a.db.UpdateAdminPassword(r.Context(), admin.ID, newHash); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "update failed"})
		return
	}
	admin.MustChangePassword = false
	newToken, _ := a.tokens.IssueWithOptions(admin, claims.TwoFAVerified, claims.RememberMe)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"token": newToken,
	})
}

func (a *serverApp) handleServices(w http.ResponseWriter, r *http.Request, _ *auth.Claims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var res agentproto.ServiceStatusResult
	if err := a.agentClient.Call(r.Context(), agentproto.ActionServiceStatus, nil, &res); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *serverApp) requireAuth(next func(http.ResponseWriter, *http.Request, *auth.Claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		apiKeyRaw := strings.TrimSpace(r.Header.Get("X-API-Key"))
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if apiKeyRaw == "" && strings.HasPrefix(authz, "Bearer sm_") {
			apiKeyRaw = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		}
		if apiKeyRaw != "" {
			if a.db == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
				return
			}
			k, err := a.db.GetAPIKeyByHash(r.Context(), auth.HashAPIKey(apiKeyRaw))
			if err != nil || !k.Active {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "API Key inválida o desactivada"})
				return
			}
			if k.ExpiresAt != nil && time.Now().UTC().After(*k.ExpiresAt) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "API Key expirada"})
				return
			}
			if !auth.ScopeAllowed(k.Scopes, r.Method, r.URL.Path) {
				req := auth.RequiredScopeForRequest(r.Method, r.URL.Path)
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "API Key sin permiso suficiente (requiere scope: " + req + ")"})
				return
			}
			role := domain.RoleGlobalAdmin
			if len(k.AllowedDomains) > 0 {
				role = domain.RoleDomainAdmin
			}
			claims := &auth.Claims{
				Sub:            "apikey:" + k.Name,
				Role:           role,
				ManagedDomains: k.AllowedDomains,
				TwoFAVerified:  true,
				IsAPIKey:       true,
				APIKeyID:       k.ID,
				APIScopes:      k.Scopes,
			}
			go func(id uint64) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = a.db.TouchAPIKeyUsage(ctx, id)
			}(k.ID)
			next(w, r, claims)
			return
		}

		if !strings.HasPrefix(authz, "Bearer ") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bearer token"})
			return
		}
		claims, err := a.tokens.Verify(strings.TrimPrefix(authz, "Bearer "))
		if err != nil || claims.Pending2FA {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired token"})
			return
		}
		if _, enabled := a.isTOTPEnabled(r.Context(), claims.Sub); enabled && !claims.TwoFAVerified {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "2FA activado: vuelve a iniciar sesión con tu código 2FA"})
			return
		}
		next(w, r, claims)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func realClientIP(r *http.Request) string {
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(xri) != nil {
		return xri
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if net.ParseIP(first) != nil {
			return first
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && net.ParseIP(host) != nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// withCORS habilita acceso desde la App de Escritorio (Tauri) y clientes API autorizados.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "tauri://localhost" ||
			origin == "http://tauri.localhost" ||
			origin == "https://tauri.localhost" ||
			strings.HasPrefix(origin, "http://localhost:") ||
			strings.HasPrefix(origin, "http://127.0.0.1:") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

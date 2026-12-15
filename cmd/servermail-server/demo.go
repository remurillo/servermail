package main

import (
	"net/http"
	"strings"

	"servermail.es/servermail/internal/domain"
)

const demoMaxDomains = 5
const demoBlockedMsg = "Acción deshabilitada en modo demo para proteger el servidor. El entorno se restablece cada día a las 00:00."

// isDemoMutationAllowed define la política sandbox del Modo Demo interactivo (Opción 1A):
// permite explorar todo el panel y probar operaciones de correo (dominios, buzones, alias,
// listas antispam y verificación DNS), bloqueando cualquier acción sensible de sistema,
// red, firewall, credenciales, SSL real, módulos o envío de correo.
func isDemoMutationAllowed(method, path string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}

	p := strings.TrimSuffix(path, "/")
	switch p {
	case "/api/v1/auth/login",
		"/api/v1/auth/login-2fa",
		"/api/v1/auth/demo-login",
		"/api/v1/auth/refresh",
		"/api/v1/domains",
		"/api/v1/antispam/policy",
		"/api/v1/access-lists",
		"/api/v1/mail-logs/sync",
		"/api/v1/system/rbl",
		"/api/v1/security/fail2ban/detail",
		"/api/v1/modules/netdata/logout":
		return true
	}

	if strings.HasPrefix(p, "/api/v1/domains/") {
		// Bloquear emisión/modificación SSL real y publicación DNS API externa
		if strings.HasSuffix(p, "/issue-ssl") ||
			strings.HasSuffix(p, "/ssl/custom") ||
			strings.HasSuffix(p, "/ssl/delete") ||
			strings.HasSuffix(p, "/ssl") ||
			strings.HasSuffix(p, "/dns-sync") {
			return false
		}
		return true
	}

	if strings.HasPrefix(p, "/api/v1/access-lists/") {
		return true
	}

	if strings.HasPrefix(p, "/api/v1/quarantine/") {
		// No permitir reinyectar mensajes desde cuarentena en la demo
		if strings.HasSuffix(p, "/release") {
			return false
		}
		return true
	}

	if strings.HasPrefix(p, "/api/v1/self/") {
		if p == "/api/v1/self/password" {
			return false
		}
		return true
	}

	return false
}

func (a *serverApp) withDemoGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.cfg.DemoMode {
			next.ServeHTTP(w, r)
			return
		}
		if !isDemoMutationAllowed(r.Method, r.URL.Path) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": demoBlockedMsg,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleDemoLogin permite acceder en 1 clic a la instancia demo pública
// únicamente cuando demo_mode está activado explícitamente en config.json.
func (a *serverApp) handleDemoLogin(w http.ResponseWriter, r *http.Request) {
	if !a.cfg.DemoMode {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database not configured"})
		return
	}

	admin, err := a.db.GetAdminByUsername(r.Context(), "admin")
	if err != nil || admin == nil {
		admin = &domain.Admin{
			ID:       1,
			Username: "admin",
			Role:     domain.RoleGlobalAdmin,
			Active:   true,
		}
	}

	token, err := a.tokens.IssueWithOptions(admin, true, true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue demo token"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":                token,
		"username":             admin.Username,
		"role":                 admin.Role,
		"managed_domains":      admin.ManagedDomains,
		"must_change_password": false,
		"totp_enabled":         false,
		"remember_me":          true,
		"demo_mode":            true,
	})
}

package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

// Scopes válidos para API Keys de ServerMail.
var ValidAPIScopes = []string{
	"domains:read",
	"domains:write",
	"mailboxes:read",
	"mailboxes:write",
	"aliases:read",
	"aliases:write",
	"system:read",
	"system:write",
	"backups:read",
	"backups:write",
	"*",
}

// GenerateAPIKey crea una clave API aleatoria con formato sm_<8hex>_<40hex>, su prefijo visible y su hash SHA-256.
func GenerateAPIKey() (rawKey, prefix, hashHex string, err error) {
	pHex, err := GenerateRandomHex(4)
	if err != nil {
		return "", "", "", err
	}
	secHex, err := GenerateRandomHex(20)
	if err != nil {
		return "", "", "", err
	}
	prefix = "sm_" + pHex
	rawKey = prefix + "_" + secHex
	hashHex = HashAPIKey(rawKey)
	return rawKey, prefix, hashHex, nil
}

// HashAPIKey calcula el SHA-256 hexadecimal de una clave API en texto plano.
func HashAPIKey(rawKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawKey)))
	return hex.EncodeToString(sum[:])
}

// NormalizeAPIScopes valida y deduplica la lista de scopes solicitados.
func NormalizeAPIScopes(scopes []string) ([]string, error) {
	valid := make(map[string]bool, len(ValidAPIScopes))
	for _, s := range ValidAPIScopes {
		valid[s] = true
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if !valid[s] {
			return nil, fmt.Errorf("scope no válido: %s", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("debes seleccionar al menos un permiso (scope)")
	}
	return out, nil
}

// RequiredScopeForRequest determina qué scope necesita una petición HTTP autenticada con API Key.
// Devuelve "" si el endpoint está prohibido para API Keys (ej. gestión de API Keys, 2FA, cambio de contraseña).
func RequiredScopeForRequest(method, path string) string {
	p := strings.ToLower(strings.TrimSpace(path))
	isRead := method == http.MethodGet || method == http.MethodHead

	// Endpoints estrictamente reservados a sesión humana (evita escalada de privilegios)
	if strings.HasPrefix(p, "/api/v1/api-keys") ||
		strings.HasPrefix(p, "/api/v1/auth/2fa") ||
		strings.HasPrefix(p, "/api/v1/auth/change-password") ||
		strings.HasPrefix(p, "/api/v1/admins") {
		return ""
	}
	if p == "/api/v1/auth/me" {
		return "ANY"
	}

	// Backups
	if strings.HasPrefix(p, "/api/v1/backups") {
		if isRead {
			return "backups:read"
		}
		return "backups:write"
	}

	// Dominios, buzones y alias
	if strings.HasPrefix(p, "/api/v1/domains") {
		if strings.Contains(p, "/mailboxes") {
			if isRead {
				return "mailboxes:read"
			}
			return "mailboxes:write"
		}
		if strings.Contains(p, "/aliases") || strings.Contains(p, "/alias-domains") || strings.Contains(p, "/bcc") {
			if isRead {
				return "aliases:read"
			}
			return "aliases:write"
		}
		if isRead {
			return "domains:read"
		}
		return "domains:write"
	}

	// Sistema, alertas, seguridad, antispam, logs, cuarentena, ajustes
	if strings.HasPrefix(p, "/api/v1/system") ||
		strings.HasPrefix(p, "/api/v1/security") ||
		strings.HasPrefix(p, "/api/v1/alerts") ||
		strings.HasPrefix(p, "/api/v1/antispam") ||
		strings.HasPrefix(p, "/api/v1/access-lists") ||
		strings.HasPrefix(p, "/api/v1/mail-logs") ||
		strings.HasPrefix(p, "/api/v1/quarantine") ||
		strings.HasPrefix(p, "/api/v1/settings") ||
		strings.HasPrefix(p, "/api/v1/audit") ||
		strings.HasPrefix(p, "/api/v1/extras") ||
		strings.HasPrefix(p, "/api/v1/integrations") {
		if isRead {
			return "system:read"
		}
		return "system:write"
	}

	return ""
}

// ScopeAllowed verifica si el conjunto de scopes de una API Key autoriza una petición HTTP.
func ScopeAllowed(scopes []string, method, path string) bool {
	req := RequiredScopeForRequest(method, path)
	if req == "" {
		return false
	}
	if req == "ANY" {
		return len(scopes) > 0
	}
	// Nota: un permiso *:write implica implícitamente *:read del mismo recurso
	resource := strings.Split(req, ":")[0]
	writeScope := resource + ":write"
	for _, s := range scopes {
		if s == "*" || s == req {
			return true
		}
		if strings.HasSuffix(req, ":read") && s == writeScope {
			return true
		}
	}
	return false
}

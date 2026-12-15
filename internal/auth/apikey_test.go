package auth

import (
	"net/http"
	"strings"
	"testing"
)

func TestAPIKeyGenerationAndScopes(t *testing.T) {
	raw, prefix, hash, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	if !strings.HasPrefix(raw, "sm_") || !strings.HasPrefix(raw, prefix+"_") || len(hash) != 64 {
		t.Fatalf("unexpected api key format: raw=%s prefix=%s hashLen=%d", raw, prefix, len(hash))
	}
	if HashAPIKey(raw) != hash {
		t.Fatalf("hash mismatch")
	}

	// mailboxes:write permite leer y escribir buzones, pero no tocar sistema ni api-keys
	scopes := []string{"mailboxes:write"}
	if !ScopeAllowed(scopes, http.MethodGet, "/api/v1/domains/ejemplo.com/mailboxes") {
		t.Fatalf("expected mailboxes:write to imply mailboxes:read")
	}
	if !ScopeAllowed(scopes, http.MethodPost, "/api/v1/domains/ejemplo.com/mailboxes") {
		t.Fatalf("expected mailboxes:write to allow POST mailboxes")
	}
	if ScopeAllowed(scopes, http.MethodPost, "/api/v1/system/reboot") {
		t.Fatalf("mailboxes:write must not allow system reboot")
	}
	if ScopeAllowed([]string{"*"}, http.MethodPost, "/api/v1/api-keys") {
		t.Fatalf("wildcard API key must NEVER manage /api/v1/api-keys")
	}
	if ScopeAllowed([]string{"*"}, http.MethodPost, "/api/v1/admins") {
		t.Fatalf("wildcard API key must NEVER manage /api/v1/admins")
	}
	if !ScopeAllowed([]string{"backups:write"}, http.MethodPost, "/api/v1/backups/run") {
		t.Fatalf("expected backups:write to allow /api/v1/backups/run")
	}
}

package main

import (
	"net/http"
	"testing"
)

func TestIsDemoMutationAllowed(t *testing.T) {
	allowed := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/system/metrics"},
		{http.MethodGet, "/api/v1/system/updates/status"},
		{http.MethodGet, "/api/v1/security/shield"},
		{http.MethodPost, "/api/v1/auth/demo-login"},
		{http.MethodPost, "/api/v1/auth/refresh"},
		{http.MethodPost, "/api/v1/domains"},
		{http.MethodPost, "/api/v1/domains/empresa-demo.es/mailboxes"},
		{http.MethodDelete, "/api/v1/domains/empresa-demo.es/mailboxes/test@empresa-demo.es"},
		{http.MethodPost, "/api/v1/domains/empresa-demo.es/aliases"},
		{http.MethodPost, "/api/v1/domains/empresa-demo.es/dns-verify"},
		{http.MethodPut, "/api/v1/antispam/policy"},
		{http.MethodPost, "/api/v1/access-lists"},
		{http.MethodDelete, "/api/v1/access-lists/1"},
	}
	for _, tc := range allowed {
		if !isDemoMutationAllowed(tc.method, tc.path) {
			t.Errorf("expected ALLOWED for %s %s", tc.method, tc.path)
		}
	}

	blocked := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/auth/change-password"},
		{http.MethodPost, "/api/v1/auth/2fa/enable"},
		{http.MethodPost, "/api/v1/admins"},
		{http.MethodDelete, "/api/v1/admins/1"},
		{http.MethodPost, "/api/v1/api-keys"},
		{http.MethodPost, "/api/v1/system/reboot"},
		{http.MethodPost, "/api/v1/system/updates/apply"},
		{http.MethodPost, "/api/v1/system/services/restart"},
		{http.MethodPost, "/api/v1/security/shield"},
		{http.MethodPost, "/api/v1/security/fail2ban/ban"},
		{http.MethodPost, "/api/v1/extras/webmail"},
		{http.MethodPost, "/api/v1/extras/webmail/uninstall"},
		{http.MethodPost, "/api/v1/modules/netdata"},
		{http.MethodPost, "/api/v1/modules/unbound"},
		{http.MethodPost, "/api/v1/backups/run"},
		{http.MethodPost, "/api/v1/domains/empresa-demo.es/issue-ssl"},
		{http.MethodPost, "/api/v1/domains/empresa-demo.es/ssl/custom"},
		{http.MethodPost, "/api/v1/domains/empresa-demo.es/dns-sync"},
		{http.MethodPost, "/api/v1/quarantine/12/release"},
		{http.MethodPut, "/api/v1/self/password"},
	}
	for _, tc := range blocked {
		if isDemoMutationAllowed(tc.method, tc.path) {
			t.Errorf("expected BLOCKED for %s %s", tc.method, tc.path)
		}
	}
}

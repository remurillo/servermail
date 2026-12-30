package auth

import (
	"strings"
	"testing"
	"time"

	"servermail.es/servermail/internal/domain"
)

func TestHashAndVerifySSHA512(t *testing.T) {
	pw, err := GenerateRandomPassword(20)
	if err != nil {
		t.Fatalf("generate password: %v", err)
	}
	if len(pw) != 20 {
		t.Fatalf("expected length 20, got %d", len(pw))
	}

	hash, err := HashSSHA512(pw)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !strings.HasPrefix(hash, "{SSHA512}") {
		t.Fatalf("expected {SSHA512} prefix, got %s", hash)
	}
	if !VerifyPassword(hash, pw) {
		t.Fatalf("expected password verification to succeed")
	}
	if VerifyPassword(hash, pw+"wrong") {
		t.Fatalf("expected wrong password verification to fail")
	}

	portalHash, err := HashPortalPassword(pw)
	if err != nil {
		t.Fatalf("HashPortalPassword: %v", err)
	}
	if !strings.HasPrefix(portalHash, "{PBKDF2-SHA512}$") {
		t.Fatalf("expected PBKDF2-SHA512 prefix, got %s", portalHash)
	}
	if !VerifyPassword(portalHash, pw) {
		t.Fatalf("expected PBKDF2 password verification to succeed")
	}
	if VerifyPassword(portalHash, pw+"wrong") {
		t.Fatalf("expected PBKDF2 wrong password verification to fail")
	}
	if NeedsPasswordRehash(portalHash) {
		t.Fatalf("fresh PBKDF2 hash should not need rehash")
	}
	if !NeedsPasswordRehash(hash) {
		t.Fatalf("legacy SSHA512 hash should be flagged for portal rehash")
	}
}

func TestTokenManagerIssueAndVerify(t *testing.T) {
	secret, err := GenerateRandomHex(32)
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	tm := NewTokenManager(secret, time.Hour)

	admin := &domain.Admin{
		ID:                 1,
		Username:           "admin",
		Role:               domain.RoleGlobalAdmin,
		MustChangePassword: true,
	}
	tok, err := tm.Issue(admin)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	claims, err := tm.Verify(tok)
	if err != nil {
		t.Fatalf("verify token: %v", err)
	}
	if claims.Sub != "admin" || claims.Role != domain.RoleGlobalAdmin || !claims.MustChangePassword {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	if _, err := tm.Verify(tok + "tampered"); err == nil {
		t.Fatalf("expected tampered token to fail")
	}
}

func TestTokenManagerRBACRoles(t *testing.T) {
	tm := NewTokenManager("super-secret-test-key", time.Hour)

	domAdmin := &domain.Admin{
		ID:             2,
		Username:       "cliente1",
		Role:           domain.RoleDomainAdmin,
		ManagedDomains: []string{"ejemplo.com", "demo.es"},
	}
	tok, err := tm.Issue(domAdmin)
	if err != nil {
		t.Fatalf("issue domain admin: %v", err)
	}
	c, err := tm.Verify(tok)
	if err != nil {
		t.Fatalf("verify domain admin: %v", err)
	}
	if c.Role != domain.RoleDomainAdmin || len(c.ManagedDomains) != 2 {
		t.Fatalf("unexpected domain_admin claims: %+v", c)
	}

	mbTok, err := tm.IssueMailbox(&domain.Mailbox{Email: "ana@ejemplo.com", Domain: "ejemplo.com"})
	if err != nil {
		t.Fatalf("issue mailbox: %v", err)
	}
	mc, err := tm.Verify(mbTok)
	if err != nil {
		t.Fatalf("verify mailbox: %v", err)
	}
	if mc.Role != domain.RoleMailboxUser || mc.Sub != "ana@ejemplo.com" || len(mc.ManagedDomains) != 1 || mc.ManagedDomains[0] != "ejemplo.com" || mc.MustChangePassword {
		t.Fatalf("unexpected mailbox claims: %+v", mc)
	}

	past := time.Now().UTC().Add(-24 * time.Hour)
	future := time.Now().UTC().Add(24 * time.Hour)
	for _, tc := range []struct {
		name string
		mb   *domain.Mailbox
		want bool
	}{
		{
			name: "flag must_change_password",
			mb:   &domain.Mailbox{Email: "ana@ejemplo.com", Domain: "ejemplo.com", MustChangePassword: true},
			want: true,
		},
		{
			name: "expired password_expires_at",
			mb:   &domain.Mailbox{Email: "ana@ejemplo.com", Domain: "ejemplo.com", PasswordExpiresAt: &past},
			want: true,
		},
		{
			name: "future password_expires_at",
			mb:   &domain.Mailbox{Email: "ana@ejemplo.com", Domain: "ejemplo.com", PasswordExpiresAt: &future},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := tm.IssueMailboxWithOptions(tc.mb, true, false)
			if err != nil {
				t.Fatalf("IssueMailboxWithOptions: %v", err)
			}
			got, err := tm.Verify(tok)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got.MustChangePassword != tc.want {
				t.Fatalf("MustChangePassword = %v, want %v", got.MustChangePassword, tc.want)
			}
		})
	}

	chTok, err := tm.Issue2FAChallengeWithRemember("admin", 1, domain.RoleGlobalAdmin, true)
	if err != nil {
		t.Fatalf("issue 2fa challenge: %v", err)
	}
	chClaims, err := tm.Verify(chTok)
	if err != nil || !chClaims.Pending2FA || chClaims.Sub != "admin" || !chClaims.RememberMe {
		t.Fatalf("unexpected 2fa challenge claims: err=%v claims=%+v", err, chClaims)
	}

	remTok, err := tm.IssueWithOptions(domAdmin, true, true)
	if err != nil {
		t.Fatalf("issue remember token: %v", err)
	}
	remClaims, err := tm.Verify(remTok)
	if err != nil || !remClaims.RememberMe || !remClaims.TwoFAVerified {
		t.Fatalf("unexpected remember claims: err=%v claims=%+v", err, remClaims)
	}
	if remClaims.ExpiresAt-remClaims.IssuedAt < int64((300 * 24 * time.Hour).Seconds()) {
		t.Fatalf("expected long TTL for remember_me token, got %d seconds", remClaims.ExpiresAt-remClaims.IssuedAt)
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/store"
	"servermail.es/servermail/internal/totp"
)

type stubStore struct {
	store.Store

	mailboxes      map[string]*domain.Mailbox
	admins         map[uint64]*domain.Admin
	totpStates     map[string]*domain.TOTPState
	aliasDomains   map[string]string // alias_domain -> target_domain
	bccRules       map[uint64]string // id -> source_address
	updateMbCalls  int
	updateAdmCalls int
	lastLoginCalls []struct {
		email   string
		service string
		ip      string
	}
}

func newStubStore() *stubStore {
	return &stubStore{
		mailboxes:    make(map[string]*domain.Mailbox),
		admins:       make(map[uint64]*domain.Admin),
		totpStates:   make(map[string]*domain.TOTPState),
		aliasDomains: make(map[string]string),
		bccRules:     make(map[uint64]string),
	}
}

func (s *stubStore) GetMailbox(_ context.Context, email string) (*domain.Mailbox, error) {
	m, ok := s.mailboxes[email]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *m
	return &cp, nil
}

func (s *stubStore) UpdateMailbox(_ context.Context, m *domain.Mailbox) error {
	s.updateMbCalls++
	if _, ok := s.mailboxes[m.Email]; !ok {
		return store.ErrNotFound
	}
	cp := *m
	s.mailboxes[m.Email] = &cp
	return nil
}

func (s *stubStore) UpdateMailboxPassword(_ context.Context, email, passwordHash string) error {
	m, ok := s.mailboxes[email]
	if !ok {
		return store.ErrNotFound
	}
	m.PasswordHash = passwordHash
	m.MustChangePassword = false
	if m.PasswordExpiresAt != nil && !m.PasswordExpiresAt.UTC().After(time.Now().UTC()) {
		m.PasswordExpiresAt = nil
	}
	return nil
}

func (s *stubStore) UpdateMailboxLastLoginDetails(_ context.Context, email string, at time.Time, service, ip string) error {
	s.lastLoginCalls = append(s.lastLoginCalls, struct {
		email   string
		service string
		ip      string
	}{email: email, service: service, ip: ip})
	if m, ok := s.mailboxes[email]; ok {
		m.LastLoginAt = &at
		m.LastLoginService = service
		m.LastLoginIP = ip
	}
	return nil
}

func (s *stubStore) GetMailboxForwarding(_ context.Context, email string) (*domain.MailboxForwarding, error) {
	return &domain.MailboxForwarding{Email: email, Destinations: []string{}, KeepLocalCopy: true}, nil
}

func (s *stubStore) GetVacation(_ context.Context, email string) (*domain.VacationRule, error) {
	return &domain.VacationRule{Email: email}, nil
}

func (s *stubStore) GetAdminByID(_ context.Context, id uint64) (*domain.Admin, error) {
	a, ok := s.admins[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *a
	return &cp, nil
}

func (s *stubStore) UpdateAdmin(_ context.Context, a *domain.Admin) error {
	s.updateAdmCalls++
	if _, ok := s.admins[a.ID]; !ok {
		return store.ErrNotFound
	}
	cp := *a
	s.admins[a.ID] = &cp
	return nil
}

func (s *stubStore) UpdateAdminPassword(_ context.Context, id uint64, passwordHash string) error {
	a, ok := s.admins[id]
	if !ok {
		return store.ErrNotFound
	}
	a.PasswordHash = passwordHash
	a.MustChangePassword = false
	return nil
}

func (s *stubStore) GetTOTP(_ context.Context, account string) (*domain.TOTPState, error) {
	st, ok := s.totpStates[strings.ToLower(account)]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *st
	return &cp, nil
}

func (s *stubStore) DeleteAliasDomain(_ context.Context, targetDomain, aliasDomain string) error {
	tgt, ok := s.aliasDomains[aliasDomain]
	if !ok || (targetDomain != "" && tgt != targetDomain) {
		return store.ErrNotFound
	}
	delete(s.aliasDomains, aliasDomain)
	return nil
}

func (s *stubStore) DeleteBCCRule(_ context.Context, domainName string, id uint64) error {
	src, ok := s.bccRules[id]
	if !ok {
		return store.ErrNotFound
	}
	if domainName != "" && src != domainName && !strings.HasSuffix(src, "@"+domainName) {
		return store.ErrNotFound
	}
	delete(s.bccRules, id)
	return nil
}

func (s *stubStore) InsertAuditLog(_ context.Context, _ *domain.AuditLog) error {
	return nil
}

func TestMailbox2FALoginTracksIPAndPasswordPolicy(t *testing.T) {
	st := newStubStore()
	pwHash, err := auth.HashSSHA512("OldPass1234!")
	if err != nil {
		t.Fatalf("HashSSHA512: %v", err)
	}
	expired := time.Now().UTC().Add(-2 * time.Hour)
	st.mailboxes["ana@a.com"] = &domain.Mailbox{
		Email:              "ana@a.com",
		Domain:             "a.com",
		PasswordHash:       pwHash,
		Active:             true,
		MustChangePassword: true,
		PasswordExpiresAt:  &expired,
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	st.totpStates["ana@a.com"] = &domain.TOTPState{
		Account: "ana@a.com",
		Secret:  secret,
		Enabled: true,
	}

	tm := auth.NewTokenManager("test-secret-key", time.Hour)
	app := &serverApp{db: st, tokens: tm}

	challenge, err := tm.Issue2FAChallengeWithRemember("ana@a.com", 0, domain.RoleMailboxUser, false)
	if err != nil {
		t.Fatalf("Issue2FAChallenge: %v", err)
	}
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}

	payload, _ := json.Marshal(map[string]any{
		"challenge_token": challenge,
		"code":            code,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login-2fa", bytes.NewReader(payload))
	req.RemoteAddr = "198.51.100.42:54321"
	rec := httptest.NewRecorder()
	app.handleLogin2FA(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token              string `json:"token"`
		MustChangePassword bool   `json:"must_change_password"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.MustChangePassword {
		t.Fatalf("expected must_change_password=true on 2FA login")
	}
	claims, err := tm.Verify(resp.Token)
	if err != nil || !claims.MustChangePassword {
		t.Fatalf("expected JWT claim MustChangePassword=true, err=%v claims=%+v", err, claims)
	}
	if len(st.lastLoginCalls) != 1 || st.lastLoginCalls[0].ip != "198.51.100.42" || st.lastLoginCalls[0].service != "portal" {
		t.Fatalf("expected UpdateMailboxLastLoginDetails with client IP, got %+v", st.lastLoginCalls)
	}

	// /api/v1/auth/change-password debe funcionar también para mailbox_user y limpiar must_change_password
	cpPayload, _ := json.Marshal(map[string]string{
		"current_password": "OldPass1234!",
		"new_password":     "NewPass5678!",
	})
	cpReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", bytes.NewReader(cpPayload))
	cpRec := httptest.NewRecorder()
	app.handleChangePassword(cpRec, cpReq, claims)
	if cpRec.Code != http.StatusOK {
		t.Fatalf("change-password status = %d, want 200; body=%s", cpRec.Code, cpRec.Body.String())
	}
	var cpResp struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(cpRec.Body.Bytes(), &cpResp); err != nil || !cpResp.OK || cpResp.Token == "" {
		t.Fatalf("unexpected change-password response: %s", cpRec.Body.String())
	}
	freshClaims, err := tm.Verify(cpResp.Token)
	if err != nil || freshClaims.MustChangePassword {
		t.Fatalf("expected fresh JWT MustChangePassword=false, err=%v claims=%+v", err, freshClaims)
	}

	// /api/v1/auth/me debe reflejar el estado actualizado de BD
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meRec := httptest.NewRecorder()
	app.handleMe(meRec, meReq, claims) // incluso con el token viejo, lee BD
	var meResp struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if meResp.MustChangePassword {
		t.Fatalf("expected /auth/me must_change_password=false after password change")
	}
}

func TestDeleteAliasDomainAndBCCRuleScopedToDomain(t *testing.T) {
	st := newStubStore()
	st.aliasDomains["alias-a.com"] = "a.com"
	st.aliasDomains["alias-b.com"] = "b.com"
	st.bccRules[10] = "user@a.com"
	st.bccRules[20] = "user@b.com"

	app := &serverApp{db: st}
	domA := &domain.Domain{Domain: "a.com"}
	claims := &auth.Claims{Sub: "domadmin", Role: domain.RoleDomainAdmin, ManagedDomains: []string{"a.com"}}

	// Intentar borrar alias-b.com desde /domains/a.com/alias-domains/alias-b.com -> 404 y no se borra
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/domains/a.com/alias-domains/alias-b.com", nil)
	rec := httptest.NewRecorder()
	app.handleDomainAliasDomains(rec, req, claims, domA, []string{"alias-domains", "alias-b.com"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-domain alias-domain delete status = %d, want 404", rec.Code)
	}
	if _, exists := st.aliasDomains["alias-b.com"]; !exists {
		t.Fatalf("alias-b.com should NOT have been deleted from domain a.com")
	}

	// Borrar el propio alias-a.com -> 200
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/domains/a.com/alias-domains/alias-a.com", nil)
	rec = httptest.NewRecorder()
	app.handleDomainAliasDomains(rec, req, claims, domA, []string{"alias-domains", "alias-a.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("own alias-domain delete status = %d, want 200", rec.Code)
	}
	if _, exists := st.aliasDomains["alias-a.com"]; exists {
		t.Fatalf("alias-a.com should have been deleted")
	}

	// Intentar borrar regla BCC #20 (de b.com) desde /domains/a.com/bcc/20 -> 404 y no se borra
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/domains/a.com/bcc/20", nil)
	rec = httptest.NewRecorder()
	app.handleDomainBCC(rec, req, claims, domA, []string{"bcc", "20"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-domain BCC delete status = %d, want 404", rec.Code)
	}
	if _, exists := st.bccRules[20]; !exists {
		t.Fatalf("BCC rule #20 belonging to b.com should NOT have been deleted")
	}

	// Borrar la propia regla BCC #10 -> 200
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/domains/a.com/bcc/10", nil)
	rec = httptest.NewRecorder()
	app.handleDomainBCC(rec, req, claims, domA, []string{"bcc", "10"})
	if rec.Code != http.StatusOK {
		t.Fatalf("own BCC delete status = %d, want 200", rec.Code)
	}
	if _, exists := st.bccRules[10]; exists {
		t.Fatalf("BCC rule #10 should have been deleted")
	}
}

func TestMailboxAndAdminPatchPasswordValidationAndMustChangePreserved(t *testing.T) {
	st := newStubStore()
	st.mailboxes["ana@a.com"] = &domain.Mailbox{
		Email:       "ana@a.com",
		Domain:      "a.com",
		DisplayName: "Original",
		Active:      true,
	}
	st.admins[2] = &domain.Admin{
		ID:       2,
		Username: "domadmin",
		Role:     domain.RoleDomainAdmin,
		Active:   true,
	}

	app := &serverApp{db: st}
	domA := &domain.Domain{Domain: "a.com"}
	globalClaims := &auth.Claims{Sub: "admin", AdminID: 1, Role: domain.RoleGlobalAdmin}

	// 1. PATCH buzón con contraseña corta (< 8) no debe guardar display_name
	badMbBody := `{"display_name":"Changed","password":"short"}`
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/domains/a.com/mailboxes/ana@a.com", strings.NewReader(badMbBody))
	rec := httptest.NewRecorder()
	app.handleDomainMailboxes(rec, req, globalClaims, domA, []string{"mailboxes", "ana@a.com"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short mailbox password status = %d, want 400", rec.Code)
	}
	if st.updateMbCalls != 0 || st.mailboxes["ana@a.com"].DisplayName != "Original" {
		t.Fatalf("UpdateMailbox should not have run on invalid password; calls=%d name=%q", st.updateMbCalls, st.mailboxes["ana@a.com"].DisplayName)
	}

	// 2. PATCH buzón con nueva contraseña + must_change_password=true debe conservar must_change_password=true
	resetMbBody := `{"password":"ValidPassword123","must_change_password":true}`
	req = httptest.NewRequest(http.MethodPatch, "/api/v1/domains/a.com/mailboxes/ana@a.com", strings.NewReader(resetMbBody))
	rec = httptest.NewRecorder()
	app.handleDomainMailboxes(rec, req, globalClaims, domA, []string{"mailboxes", "ana@a.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("mailbox reset+mcp status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !st.mailboxes["ana@a.com"].MustChangePassword {
		t.Fatalf("expected MustChangePassword=true to be preserved when explicitly set alongside password reset")
	}

	// 3. PATCH buzón con nueva contraseña sin must_change_password limpia el flag a false
	resetOnlyBody := `{"password":"AnotherPassword123"}`
	req = httptest.NewRequest(http.MethodPatch, "/api/v1/domains/a.com/mailboxes/ana@a.com", strings.NewReader(resetOnlyBody))
	rec = httptest.NewRecorder()
	app.handleDomainMailboxes(rec, req, globalClaims, domA, []string{"mailboxes", "ana@a.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("mailbox reset-only status = %d, want 200", rec.Code)
	}
	if st.mailboxes["ana@a.com"].MustChangePassword {
		t.Fatalf("expected MustChangePassword=false when password is reset without must_change_password")
	}

	// 4. PATCH admin con contraseña corta (< 10) no debe guardar active=false
	badAdmBody := `{"active":false,"password":"shortpw"}`
	req = httptest.NewRequest(http.MethodPatch, "/api/v1/admins/2", strings.NewReader(badAdmBody))
	rec = httptest.NewRecorder()
	app.handleAdminByID(rec, req, globalClaims)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short admin password status = %d, want 400", rec.Code)
	}
	if st.updateAdmCalls != 0 || !st.admins[2].Active {
		t.Fatalf("UpdateAdmin should not have run on invalid password; calls=%d active=%v", st.updateAdmCalls, st.admins[2].Active)
	}
}

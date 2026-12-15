package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/rspamdpolicy"
)

func (a *serverApp) requireGlobalAdmin(next func(http.ResponseWriter, *http.Request, *auth.Claims)) http.HandlerFunc {
	return a.requireAuth(func(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
		if claims.Role != domain.RoleGlobalAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "requiere permisos de administrador global (global_admin)"})
			return
		}
		next(w, r, claims)
	})
}

func (a *serverApp) requireAdmin(next func(http.ResponseWriter, *http.Request, *auth.Claims)) http.HandlerFunc {
	return a.requireAuth(func(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
		if claims.Role != domain.RoleGlobalAdmin && claims.Role != domain.RoleDomainAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "requiere permisos de administrador"})
			return
		}
		next(w, r, claims)
	})
}

func (a *serverApp) requireMailboxUser(next func(http.ResponseWriter, *http.Request, *auth.Claims)) http.HandlerFunc {
	return a.requireAuth(func(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
		if claims.Role != domain.RoleMailboxUser {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "endpoint exclusivo del portal de autoservicio de usuarios"})
			return
		}
		next(w, r, claims)
	})
}

func (a *serverApp) allowedDomainsFor(ctx context.Context, claims *auth.Claims) []string {
	if claims.Role == domain.RoleGlobalAdmin {
		return nil // sin restricción
	}
	if claims.IsAPIKey {
		return claims.ManagedDomains
	}
	if claims.Role == domain.RoleDomainAdmin && a.db != nil {
		if adm, err := a.db.GetAdminByUsername(ctx, claims.Sub); err == nil && adm.Active {
			return adm.ManagedDomains
		}
	}
	return claims.ManagedDomains
}

func (a *serverApp) canManageDomain(ctx context.Context, claims *auth.Claims, domName string) bool {
	if claims.Role == domain.RoleGlobalAdmin {
		return true
	}
	if claims.Role != domain.RoleDomainAdmin {
		return false
	}
	domName = strings.ToLower(strings.TrimSpace(domName))
	for _, allowed := range a.allowedDomainsFor(ctx, claims) {
		if strings.EqualFold(allowed, domName) {
			return true
		}
	}
	return false
}

func (a *serverApp) recordAudit(ctx context.Context, r *http.Request, actor, action, target string, details any) {
	if a.db == nil {
		return
	}
	var detJSON string
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			detJSON = string(b)
		}
	}
	_ = a.db.InsertAuditLog(ctx, &domain.AuditLog{
		Actor:       actor,
		Action:      action,
		Target:      target,
		DetailsJSON: detJSON,
		IPAddress:   realClientIP(r),
	})
}

func (a *serverApp) loadGlobalAntispamPolicy(ctx context.Context) domain.GlobalAntispamPolicy {
	pol := domain.DefaultGlobalAntispamPolicy()
	if a.db == nil {
		return pol
	}
	if raw, err := a.db.GetSetting(ctx, "antispam_policy"); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &pol)
	}
	return pol
}

func (a *serverApp) saveGlobalAntispamPolicy(ctx context.Context, pol domain.GlobalAntispamPolicy) error {
	if a.db == nil {
		return nil
	}
	b, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	return a.db.SetSetting(ctx, "antispam_policy", string(b))
}

func (a *serverApp) syncRspamdPolicy(ctx context.Context) error {
	if a.db == nil || a.agentClient == nil {
		return nil
	}
	pol := a.loadGlobalAntispamPolicy(ctx)
	doms, err := a.db.ListDomains(ctx)
	if err != nil {
		return err
	}
	mbs, err := a.db.ListAllMailboxes(ctx)
	if err != nil {
		return err
	}
	acls, err := a.db.ListAllAccessEntries(ctx)
	if err != nil {
		return err
	}

	snap := rspamdpolicy.PolicySnapshot{
		Global:      pol,
		Domains:     make([]rspamdpolicy.DomainPolicyInput, 0, len(doms)),
		Mailboxes:   make([]rspamdpolicy.MailboxPolicyInput, 0, len(mbs)),
		AccessLists: acls,
	}
	for _, d := range doms {
		snap.Domains = append(snap.Domains, rspamdpolicy.DomainPolicyInput{
			Domain:             d.Domain,
			GreylistingEnabled: d.GreylistingEnabled,
			Throttle:           d.Throttle,
		})
	}
	for _, m := range mbs {
		snap.Mailboxes = append(snap.Mailboxes, rspamdpolicy.MailboxPolicyInput{
			Email:               m.Email,
			Domain:              m.Domain,
			SpamPolicy:          m.SpamPolicy,
			GreylistingOverride: m.GreylistingOverride,
			Throttle:            m.Throttle,
		})
	}

	syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return a.agentClient.Call(syncCtx, agentproto.ActionRspamdSyncPolicy, snap, nil)
}

func (a *serverApp) syncMailboxVacationSieve(ctx context.Context, m *domain.Mailbox, v *domain.VacationRule) error {
	if a.agentClient == nil {
		return nil
	}
	script := rspamdpolicy.RenderVacationSieve(*v)
	syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return a.agentClient.Call(syncCtx, agentproto.ActionSieveWriteVacation, agentproto.SieveVacationPayload{
		Email:       m.Email,
		StorageBase: m.StorageBase,
		Maildir:     m.Maildir,
		Script:      script,
		Enabled:     v.Enabled,
	}, nil)
}

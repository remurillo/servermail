package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/sysconfig"
)

// handleDomainAliasDomains gestiona /api/v1/domains/{domain}/alias-domains[/{alias_domain}].
func (a *serverApp) handleDomainAliasDomains(w http.ResponseWriter, r *http.Request, claims *auth.Claims, d *domain.Domain, subParts []string) {
	if len(subParts) == 1 {
		switch r.Method {
		case http.MethodGet:
			list, err := a.db.ListAliasDomains(r.Context(), d.Domain)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if list == nil {
				list = []domain.AliasDomain{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"alias_domains": list})

		case http.MethodPost:
			var body struct {
				AliasDomain string `json:"alias_domain"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			aliasDom := strings.ToLower(strings.TrimSpace(body.AliasDomain))
			if err := sysconfig.ValidateHostname(aliasDom); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "dominio alias inválido"})
				return
			}
			if aliasDom == d.Domain {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "el dominio alias no puede ser igual al dominio principal"})
				return
			}
			ad := &domain.AliasDomain{
				AliasDomain:  aliasDom,
				TargetDomain: d.Domain,
				Active:       true,
			}
			if err := a.db.CreateAliasDomain(r.Context(), ad); err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "no se pudo crear el alias de dominio: " + err.Error()})
				return
			}
			a.recordAudit(r.Context(), r, claims.Sub, "alias_domain.create", aliasDom, map[string]string{"target": d.Domain})
			writeJSON(w, http.StatusCreated, map[string]any{"alias_domain": ad})

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}

	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	aliasDom, _ := url.PathUnescape(subParts[1])
	aliasDom = strings.ToLower(strings.TrimSpace(aliasDom))
	if err := a.db.DeleteAliasDomain(r.Context(), d.Domain, aliasDom); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "alias_domain.delete", aliasDom, map[string]string{"target": d.Domain})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": aliasDom})
}

// handleDomainBCC gestiona /api/v1/domains/{domain}/bcc[/{id}].
func (a *serverApp) handleDomainBCC(w http.ResponseWriter, r *http.Request, claims *auth.Claims, d *domain.Domain, subParts []string) {
	if len(subParts) == 1 {
		switch r.Method {
		case http.MethodGet:
			list, err := a.db.ListBCCRules(r.Context(), d.Domain)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if list == nil {
				list = []domain.BCCRule{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"bcc_rules": list})

		case http.MethodPost:
			var body struct {
				Direction     string `json:"direction"`      // sender | recipient
				Scope         string `json:"scope"`          // domain | user
				SourceAddress string `json:"source_address"` // vacío si scope=domain
				TargetAddress string `json:"target_address"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			dir := strings.ToLower(strings.TrimSpace(body.Direction))
			if dir != "sender" && dir != "recipient" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "direction debe ser sender o recipient"})
				return
			}
			scope := strings.ToLower(strings.TrimSpace(body.Scope))
			if scope != "domain" && scope != "user" {
				scope = "domain"
			}
			src := strings.ToLower(strings.TrimSpace(body.SourceAddress))
			if scope == "domain" || src == "" {
				scope = "domain"
				src = d.Domain
			} else if !strings.HasSuffix(src, "@"+d.Domain) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "el usuario origen BCC debe pertenecer a " + d.Domain})
				return
			}
			target := strings.ToLower(strings.TrimSpace(body.TargetAddress))
			if !strings.Contains(target, "@") || strings.ContainsAny(target, " \t\n\r") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "dirección destino BCC inválida"})
				return
			}
			rule := &domain.BCCRule{
				Direction:     dir,
				Scope:         scope,
				SourceAddress: src,
				TargetAddress: target,
				Active:        true,
			}
			if err := a.db.CreateBCCRule(r.Context(), rule); err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "no se pudo crear la regla BCC: " + err.Error()})
				return
			}
			a.recordAudit(r.Context(), r, claims.Sub, "bcc.create", src, rule)
			writeJSON(w, http.StatusCreated, map[string]any{"bcc_rule": rule})

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}

	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, err := strconv.ParseUint(subParts[1], 10, 64)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id BCC inválido"})
		return
	}
	if err := a.db.DeleteBCCRule(r.Context(), d.Domain, id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	a.recordAudit(r.Context(), r, claims.Sub, "bcc.delete", d.Domain, map[string]uint64{"id": id})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

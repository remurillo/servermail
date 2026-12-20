package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/shield"
)

func (a *serverApp) reloadShieldState() {
	if scfg, err := shield.Load(shield.DefaultConfigPath); err == nil {
		a.shieldMu.Lock()
		a.shieldCfg = scfg
		a.shieldMu.Unlock()
	}
}

func (a *serverApp) getShieldState() shield.Config {
	a.shieldMu.RLock()
	defer a.shieldMu.RUnlock()
	return a.shieldCfg
}

// withPanelShield protege el acceso al panel web y la API REST mediante lista blanca de IPs/CIDR.
// Mantiene siempre abiertos /.well-known/autoconfig y /autodiscover para clientes de correo.
func (a *serverApp) withPanelShield(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/.well-known/") || strings.HasPrefix(strings.ToLower(p), "/autodiscover/") || p == "/mail/config-v1.1.xml" {
			next.ServeHTTP(w, r)
			return
		}
		scfg := a.getShieldState()
		if scfg.PanelRestrictEnabled {
			ip := realClientIP(r)
			if !shield.IsIPAllowed(ip, scfg.PanelAllowedIPs) {
				if strings.HasPrefix(p, "/api/") {
					writeJSON(w, http.StatusForbidden, map[string]string{
						"error": "Acceso al panel bloqueado para tu IP (" + ip + "). Emergencia SSH: servermail shield unlock-panel",
					})
				} else {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`<!doctype html><html lang="es"><body style="background:#080A0F;color:#E2E8F0;font-family:system-ui;display:flex;align-items:center;justify-content:center;height:100vh;margin:0"><div style="max-width:480px;background:#11151E;border:1px solid rgba(239,68,68,.4);border-radius:14px;padding:24px"><h2 style="color:#EF4444;margin-top:0">Acceso restringido por Escudo IP</h2><p>Tu IP actual (<code>` + ip + `</code>) no está autorizada para acceder al panel de administración.</p><p style="font-size:13px;color:#94A3B8">Si necesitas desbloquearlo en caso de emergencia, conéctate por SSH al servidor y ejecuta:<br/><code style="color:#38BDF8">servermail shield unlock-panel</code></p></div></body></html>`))
				}
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (a *serverApp) handleShield(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	clientIP := realClientIP(r)

	switch r.Method {
	case http.MethodGet:
		var res struct {
			Config    shield.Config `json:"config"`
			NFTActive bool          `json:"nft_active"`
		}
		if err := a.agentClient.Call(r.Context(), agentproto.ActionShieldStatus, nil, &res); err != nil {
			// Fallback a estado local si el agente no responde
			res.Config = a.getShieldState()
		} else {
			a.shieldMu.Lock()
			a.shieldCfg = res.Config
			a.shieldMu.Unlock()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config":     res.Config,
			"nft_active": res.NFTActive,
			"client_ip":  clientIP,
		})

	case http.MethodPut:
		if claims.Role != domain.RoleGlobalAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "solo global_admin puede configurar el escudo"})
			return
		}
		var body struct {
			Config shield.Config `json:"config"`
			Force  bool          `json:"force"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := shield.Validate(&body.Config); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// Protección anti-autobloqueo del panel
		if !body.Force {
			if err := shield.EnsureClientAllowed(clientIP, body.Config); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}

		var res struct {
			Config    shield.Config `json:"config"`
			NFTActive bool          `json:"nft_active"`
		}
		if err := a.agentClient.Call(r.Context(), agentproto.ActionShieldApply, body.Config, &res); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		a.shieldMu.Lock()
		a.shieldCfg = res.Config
		a.shieldMu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"config":     res.Config,
			"nft_active": res.NFTActive,
			"client_ip":  clientIP,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

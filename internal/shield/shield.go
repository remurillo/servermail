package shield

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const DefaultConfigPath = "/etc/servermail/shield.json"
const DefaultNFTPath = "/etc/servermail/shield.nft"

// PortMode define la política de acceso de un puerto en el escudo nftables.
type PortMode string

const (
	ModeAllowAll PortMode = "allow_all"
	ModeAllowIPs PortMode = "allow_ips"
	ModeBlock    PortMode = "block"
)

// PortRule configura el comportamiento de un puerto específico.
type PortRule struct {
	Port       int      `json:"port"`
	Proto      string   `json:"proto"` // tcp o udp
	Label      string   `json:"label"`
	Mode       PortMode `json:"mode"`
	AllowedIPs []string `json:"allowed_ips,omitempty"`
}

// Config almacena la configuración completa del Escudo (acceso al panel + firewall de puertos).
type Config struct {
	PanelRestrictEnabled bool       `json:"panel_restrict_enabled"`
	PanelAllowedIPs      []string   `json:"panel_allowed_ips"`
	FirewallEnabled      bool       `json:"firewall_enabled"`
	BlockedIPs           []string   `json:"blocked_ips"`
	Ports                []PortRule `json:"ports"`
}

// DefaultConfig devuelve un perfil seguro sin bloqueos activos hasta que el usuario lo active.
func DefaultConfig() Config {
	return Config{
		PanelRestrictEnabled: false,
		PanelAllowedIPs:      []string{},
		FirewallEnabled:      false,
		BlockedIPs:           []string{},
		Ports: []PortRule{
			{Port: 22, Proto: "tcp", Label: "SSH (Consola)", Mode: ModeAllowAll},
			{Port: 25, Proto: "tcp", Label: "SMTP (Correo entrante)", Mode: ModeAllowAll},
			{Port: 80, Proto: "tcp", Label: "HTTP / Let's Encrypt", Mode: ModeAllowAll},
			{Port: 443, Proto: "tcp", Label: "HTTPS / Panel / Webmail", Mode: ModeAllowAll},
			{Port: 465, Proto: "tcp", Label: "SMTPS (Envío SSL)", Mode: ModeAllowAll},
			{Port: 587, Proto: "tcp", Label: "Submission (Envío STARTTLS)", Mode: ModeAllowAll},
			{Port: 993, Proto: "tcp", Label: "IMAPS (Correo SSL)", Mode: ModeAllowAll},
			{Port: 995, Proto: "tcp", Label: "POP3S (SSL)", Mode: ModeAllowAll},
			{Port: 143, Proto: "tcp", Label: "IMAP sin cifrar (opcional cerrar)", Mode: ModeAllowAll},
			{Port: 110, Proto: "tcp", Label: "POP3 sin cifrar (recomendado cerrar)", Mode: ModeBlock},
			{Port: 4190, Proto: "tcp", Label: "ManageSieve (filtros)", Mode: ModeAllowAll},
		},
	}
}

// Load lee shield.json o devuelve DefaultConfig si aún no existe.
func Load(path string) (Config, error) {
	if path == "" {
		path = DefaultConfigPath
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), nil
		}
		return DefaultConfig(), err
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return DefaultConfig(), err
	}
	if cfg.PanelAllowedIPs == nil {
		cfg.PanelAllowedIPs = []string{}
	}
	if cfg.BlockedIPs == nil {
		cfg.BlockedIPs = []string{}
	}
	if len(cfg.Ports) == 0 {
		cfg.Ports = DefaultConfig().Ports
	}
	return cfg, nil
}

// Save persiste shield.json con permisos 0640.
func Save(path string, cfg Config) error {
	if path == "" {
		path = DefaultConfigPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o640)
}

// Validate comprueba sintaxis de IPs/CIDR, puertos y protocolos antes de guardar o aplicar.
func Validate(cfg *Config) error {
	var err error
	if cfg.PanelAllowedIPs, err = sanitizeIPList(cfg.PanelAllowedIPs); err != nil {
		return fmt.Errorf("panel_allowed_ips: %w", err)
	}
	if cfg.BlockedIPs, err = sanitizeIPList(cfg.BlockedIPs); err != nil {
		return fmt.Errorf("blocked_ips: %w", err)
	}
	seen := make(map[string]bool)
	for i := range cfg.Ports {
		r := &cfg.Ports[i]
		if r.Port < 1 || r.Port > 65535 {
			return fmt.Errorf("puerto inválido: %d", r.Port)
		}
		r.Proto = strings.ToLower(strings.TrimSpace(r.Proto))
		if r.Proto == "" {
			r.Proto = "tcp"
		}
		if r.Proto != "tcp" && r.Proto != "udp" {
			return fmt.Errorf("protocolo inválido en puerto %d: %s", r.Port, r.Proto)
		}
		key := fmt.Sprintf("%s/%d", r.Proto, r.Port)
		if seen[key] {
			return fmt.Errorf("regla duplicada para %s", key)
		}
		seen[key] = true

		switch r.Mode {
		case ModeAllowAll, ModeAllowIPs, ModeBlock:
		default:
			return fmt.Errorf("modo inválido en puerto %d: %s", r.Port, r.Mode)
		}
		if r.AllowedIPs, err = sanitizeIPList(r.AllowedIPs); err != nil {
			return fmt.Errorf("puerto %d allowed_ips: %w", r.Port, err)
		}
		if r.Mode == ModeAllowIPs && len(r.AllowedIPs) == 0 {
			return fmt.Errorf("el puerto %d está en modo 'Solo IPs permitidas' pero no tiene ninguna IP indicada", r.Port)
		}
	}
	sort.Slice(cfg.Ports, func(i, j int) bool {
		if cfg.Ports[i].Port != cfg.Ports[j].Port {
			return cfg.Ports[i].Port < cfg.Ports[j].Port
		}
		return cfg.Ports[i].Proto < cfg.Ports[j].Proto
	})
	return nil
}

// IsIPAllowed devuelve true si clientIP coincide con alguna IP o CIDR de allowed (o es loopback).
func IsIPAllowed(clientIP string, allowed []string) bool {
	ip := net.ParseIP(strings.TrimSpace(clientIP))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, entry := range allowed {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, ipNet, err := net.ParseCIDR(entry); err == nil && ipNet.Contains(ip) {
				return true
			}
		} else if aIP := net.ParseIP(entry); aIP != nil && aIP.Equal(ip) {
			return true
		}
	}
	return false
}

// RenderNFT genera el fichero atómico nftables para la tabla dedicada `inet servermail_shield`.
func RenderNFT(cfg Config) string {
	var sb strings.Builder
	sb.WriteString("# Gestionado automáticamente por ServerMail Shield\n")
	sb.WriteString("# Desactivación de emergencia: nft delete table inet servermail_shield\n")
	sb.WriteString("table inet servermail_shield\n")
	sb.WriteString("delete table inet servermail_shield\n")
	sb.WriteString("table inet servermail_shield {\n")
	sb.WriteString("  chain input {\n")
	sb.WriteString("    type filter hook input priority 10; policy accept;\n")
	sb.WriteString("    iif \"lo\" accept\n")
	sb.WriteString("    ct state established,related accept\n")

	v4Blk, v6Blk := splitV4V6(cfg.BlockedIPs)
	if len(v4Blk) > 0 {
		sb.WriteString(fmt.Sprintf("    ip saddr { %s } drop\n", strings.Join(v4Blk, ", ")))
	}
	if len(v6Blk) > 0 {
		sb.WriteString(fmt.Sprintf("    ip6 saddr { %s } drop\n", strings.Join(v6Blk, ", ")))
	}

	for _, r := range cfg.Ports {
		switch r.Mode {
		case ModeBlock:
			sb.WriteString(fmt.Sprintf("    %s dport %d drop\n", r.Proto, r.Port))
		case ModeAllowIPs:
			v4, v6 := splitV4V6(r.AllowedIPs)
			if len(v4) > 0 {
				sb.WriteString(fmt.Sprintf("    ip saddr { %s } %s dport %d accept\n", strings.Join(v4, ", "), r.Proto, r.Port))
			}
			if len(v6) > 0 {
				sb.WriteString(fmt.Sprintf("    ip6 saddr { %s } %s dport %d accept\n", strings.Join(v6, ", "), r.Proto, r.Port))
			}
			sb.WriteString(fmt.Sprintf("    %s dport %d drop\n", r.Proto, r.Port))
		}
	}

	sb.WriteString("  }\n")
	sb.WriteString("}\n")
	return sb.String()
}

// ApplyNFT aplica o elimina la tabla `inet servermail_shield` en el kernel mediante nftables.
func ApplyNFT(ctx context.Context, cfg Config, nftPath string) error {
	if nftPath == "" {
		nftPath = DefaultNFTPath
	}
	if !cfg.FirewallEnabled {
		c, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		// Si la tabla no existe, ignorar error limpiamente.
		_ = exec.CommandContext(c, "nft", "delete", "table", "inet", "servermail_shield").Run()
		_ = os.Remove(nftPath)
		return nil
	}

	content := RenderNFT(cfg)
	if err := os.MkdirAll(filepath.Dir(nftPath), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(nftPath, []byte(content), 0o640); err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, "nft", "-f", nftPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft -f failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IsNFTActive comprueba si la tabla inet servermail_shield está cargada en el kernel.
func IsNFTActive(ctx context.Context) bool {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return exec.CommandContext(c, "nft", "list", "table", "inet", "servermail_shield").Run() == nil
}

func sanitizeIPList(list []string) ([]string, error) {
	seen := make(map[string]bool)
	out := make([]string, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, _, err := net.ParseCIDR(s); err != nil {
				return nil, fmt.Errorf("CIDR inválido %q", s)
			}
		} else if net.ParseIP(s) == nil {
			return nil, fmt.Errorf("IP inválida %q", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

func splitV4V6(list []string) (v4 []string, v6 []string) {
	for _, s := range list {
		if strings.Contains(s, ":") {
			v6 = append(v6, s)
		} else if s != "" {
			v4 = append(v4, s)
		}
	}
	return v4, v6
}

// EnsureClientAllowed evita autobloqueos al activar la restricción de panel.
func EnsureClientAllowed(clientIP string, cfg Config) error {
	if !cfg.PanelRestrictEnabled {
		return nil
	}
	if len(cfg.PanelAllowedIPs) == 0 {
		return errors.New("añade al menos tu IP actual antes de activar el bloqueo del panel")
	}
	if clientIP != "" && !IsIPAllowed(clientIP, cfg.PanelAllowedIPs) {
		return fmt.Errorf("tu IP actual (%s) no está en la lista blanca; añádela primero para no bloquearte", clientIP)
	}
	return nil
}

package rspamdpolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/domain"
)

// Paths agrupa las rutas de configuración de Rspamd gestionadas por servermail-agent.
type Paths struct {
	LocalDDir string // /etc/rspamd/local.d
	MapsDir   string // /var/lib/rspamd/servermail
}

// DefaultPaths devuelve las rutas estándar en Debian/Ubuntu.
func DefaultPaths() Paths {
	return Paths{
		LocalDDir: "/etc/rspamd/local.d",
		MapsDir:   "/var/lib/rspamd/servermail",
	}
}

// PolicySnapshot agrupa todo el estado necesario para regenerar la configuración de Rspamd.
type PolicySnapshot struct {
	Global      domain.GlobalAntispamPolicy `json:"global"`
	Domains     []DomainPolicyInput         `json:"domains"`
	Mailboxes   []MailboxPolicyInput        `json:"mailboxes"`
	AccessLists []domain.AccessListEntry    `json:"access_lists"`
}

// DomainPolicyInput resume la configuración antispam/tráfico de un dominio.
type DomainPolicyInput struct {
	Domain             string                `json:"domain"`
	GreylistingEnabled bool                  `json:"greylisting_enabled"`
	Throttle           domain.ThrottleConfig `json:"throttle"`
}

// MailboxPolicyInput resume la configuración antispam/tráfico de un buzón.
type MailboxPolicyInput struct {
	Email               string                `json:"email"`
	Domain              string                `json:"domain"`
	SpamPolicy          string                `json:"spam_policy"` // default, relaxed, strict, disabled
	GreylistingOverride *bool                 `json:"greylisting_override,omitempty"`
	Throttle            domain.ThrottleConfig `json:"throttle"`
}

// RenderGreylistConf genera /etc/rspamd/local.d/greylist.conf.
func RenderGreylistConf(g domain.GlobalAntispamPolicy) string {
	timeout := g.GreylistTimeoutSec
	if timeout < 30 {
		timeout = 300
	}
	expireDays := g.GreylistExpireDays
	if expireDays < 1 {
		expireDays = 1
	}
	return fmt.Sprintf(`# Gestionado por ServerMail (Fase 5) — No editar manualmente
enabled = %t;
timeout = %ds;
expire = %dd;
greylist_min_score = %.1f;
whitelisted_ip = "/var/lib/rspamd/servermail/whitelist_ip.map";
`, g.GreylistingEnabled, timeout, expireDays, clampScore(g.SpamGreylistScore, 4.0))
}

// RenderRatelimitConf genera /etc/rspamd/local.d/ratelimit.conf (throttling por usuario/IP).
func RenderRatelimitConf(g domain.GlobalAntispamPolicy) string {
	if !g.Throttle.Enabled {
		return "# Gestionado por ServerMail (Fase 5)\nenabled = false;\n"
	}
	perHour := g.Throttle.MaxMsgsPerHour
	if perHour == 0 {
		perHour = 200
	}
	perMin := perHour / 10
	if perMin < 5 {
		perMin = 5
	}
	return fmt.Sprintf(`# Gestionado por ServerMail (Fase 5) — Throttling nativo en Rspamd + Redis
enabled = true;
rates {
  user = {
    bucket = [
      {
        burst = %d;
        rate = "%d / 1h";
      },
      {
        burst = %d;
        rate = "%d / 1m";
      }
    ];
  }
  bounce_to_ip = {
    bucket = {
      burst = 20;
      rate = "20 / 1h";
    };
  }
}
`, perHour, perHour, perMin, perMin)
}

var safeExtRe = regexp.MustCompile(`^[a-z0-9]{1,12}$`)

// SanitizeBlockedExtensions normaliza y filtra extensiones de adjuntos seguras para Rspamd.
func SanitizeBlockedExtensions(exts []string) []string {
	seen := make(map[string]struct{}, len(exts))
	var out []string
	for _, raw := range exts {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
		}) {
			e := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(tok)), ".")
			if safeExtRe.MatchString(e) {
				if _, ok := seen[e]; !ok {
					seen[e] = struct{}{}
					out = append(out, e)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// RenderExpungeCron genera /etc/cron.d/servermail-expunge para limpiar Trash/Junk antiguos con doveadm.
// Devuelve cadena vacía si ambas retenciones están desactivadas (0).
func RenderExpungeCron(trashDays, junkDays int) string {
	if trashDays <= 0 && junkDays <= 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Gestionado por ServerMail — Auto-limpieza periódica de Papelera (Trash) y Spam (Junk)\n")
	if trashDays > 0 {
		fmt.Fprintf(&b, "15 3 * * * root /usr/bin/doveadm expunge -A mailbox Trash savedbefore %dd >/dev/null 2>&1\n", trashDays)
	}
	if junkDays > 0 {
		fmt.Fprintf(&b, "30 3 * * * root /usr/bin/doveadm expunge -A mailbox Junk savedbefore %dd >/dev/null 2>&1\n", junkDays)
	}
	return b.String()
}

// RenderMultimapConf genera /etc/rspamd/local.d/multimap.conf para listas globales y bloqueo de adjuntos.
func RenderMultimapConf(mapsDir string, blockAttachments ...bool) string {
	blockExt := len(blockAttachments) > 0 && blockAttachments[0]
	base := fmt.Sprintf(`# Gestionado por ServerMail (Fase 5) — Whitelists y Blacklists globales
SERVERMAIL_WHITELIST_FROM {
  type = "from";
  map = "file://%s/whitelist_from.map";
  action = "accept";
  prefilter = true;
}
SERVERMAIL_WHITELIST_DOMAIN {
  type = "from";
  filter = "email:domain";
  map = "file://%s/whitelist_domain.map";
  action = "accept";
  prefilter = true;
}
SERVERMAIL_WHITELIST_IP {
  type = "ip";
  map = "file://%s/whitelist_ip.map";
  action = "accept";
  prefilter = true;
}
SERVERMAIL_BLACKLIST_FROM {
  type = "from";
  map = "file://%s/blacklist_from.map";
  action = "reject";
  prefilter = true;
  message = "Remitente bloqueado por política del servidor";
}
SERVERMAIL_BLACKLIST_DOMAIN {
  type = "from";
  filter = "email:domain";
  map = "file://%s/blacklist_domain.map";
  action = "reject";
  prefilter = true;
  message = "Dominio bloqueado por política del servidor";
}
SERVERMAIL_BLACKLIST_IP {
  type = "ip";
  map = "file://%s/blacklist_ip.map";
  action = "reject";
  prefilter = true;
  message = "IP bloqueada por política del servidor";
}
`, mapsDir, mapsDir, mapsDir, mapsDir, mapsDir, mapsDir)
	if blockExt {
		base += fmt.Sprintf(`SERVERMAIL_BLOCKED_EXTENSIONS {
  type = "filename";
  filter = "extension";
  map = "file://%s/blocked_extensions.map";
  action = "reject";
  prefilter = true;
  message = "Adjunto con extensión peligrosa bloqueado por política del servidor";
}
`, mapsDir)
	}
	return base
}

// RenderSettingsConf genera /etc/rspamd/local.d/settings.conf con reglas por dominio y usuario.
func RenderSettingsConf(snap PolicySnapshot) string {
	var b strings.Builder
	b.WriteString("# Gestionado por ServerMail (Fase 5) — Políticas por dominio y autoservicio por usuario\n")
	b.WriteString("settings {\n")

	// 1. Dominios con greylisting desactivado
	for _, d := range snap.Domains {
		if !d.GreylistingEnabled && safeID(d.Domain) != "" {
			id := "dom_nogrey_" + safeID(d.Domain)
			fmt.Fprintf(&b, `  %s {
    id = "%s";
    priority = medium;
    rcpt = "/@%s$/i";
    apply {
      flags = ["skip_greylist"];
    }
  }
`, id, id, escapeRegex(d.Domain))
		}
	}

	// 2. Buzones con política antispam personalizada o override de greylisting
	for _, m := range snap.Mailboxes {
		if m.SpamPolicy == "" || m.SpamPolicy == "default" {
			if m.GreylistingOverride == nil {
				continue
			}
		}
		id := "user_pol_" + safeID(m.Email)
		fmt.Fprintf(&b, "  %s {\n", id)
		fmt.Fprintf(&b, "    id = %q;\n", id)
		b.WriteString("    priority = high;\n")
		fmt.Fprintf(&b, "    rcpt = %q;\n", m.Email)
		b.WriteString("    apply {\n")
		switch m.SpamPolicy {
		case "disabled":
			b.WriteString("      want_spam = yes;\n")
		case "relaxed":
			b.WriteString("      actions {\n        add_header = 9.0;\n        greylist = 7.0;\n        reject = 22.0;\n      }\n")
		case "strict":
			b.WriteString("      actions {\n        add_header = 4.0;\n        greylist = 2.5;\n        reject = 10.0;\n      }\n")
		}
		if m.GreylistingOverride != nil && !*m.GreylistingOverride {
			b.WriteString("      flags = [\"skip_greylist\"];\n")
		}
		b.WriteString("    }\n  }\n")
	}

	// 3. Whitelists y Blacklists a nivel de dominio (@dominio) o usuario (user@dominio)
	type ownerBucket struct {
		wl []string
		bl []string
	}
	buckets := make(map[string]*ownerBucket)
	for _, e := range snap.AccessLists {
		if e.Owner == "@global" || e.Owner == "" {
			continue
		}
		bk, ok := buckets[e.Owner]
		if !ok {
			bk = &ownerBucket{}
			buckets[e.Owner] = bk
		}
		if e.ListType == "whitelist" {
			bk.wl = append(bk.wl, e.Sender)
		} else if e.ListType == "blacklist" {
			bk.bl = append(bk.bl, e.Sender)
		}
	}
	owners := make([]string, 0, len(buckets))
	for k := range buckets {
		owners = append(owners, k)
	}
	sort.Strings(owners)

	for _, owner := range owners {
		bk := buckets[owner]
		rcptExpr := fmt.Sprintf("%q", owner)
		if strings.HasPrefix(owner, "@") {
			rcptExpr = fmt.Sprintf(`"/@%s$/i"`, escapeRegex(strings.TrimPrefix(owner, "@")))
		}
		for i, sender := range bk.wl {
			id := fmt.Sprintf("wl_%s_%d", safeID(owner), i)
			fmt.Fprintf(&b, `  %s {
    id = "%s";
    priority = high;
    rcpt = %s;
    from = %s;
    apply {
      want_spam = yes;
    }
  }
`, id, id, rcptExpr, formatRspamdMatch(sender))
		}
		for i, sender := range bk.bl {
			id := fmt.Sprintf("bl_%s_%d", safeID(owner), i)
			fmt.Fprintf(&b, `  %s {
    id = "%s";
    priority = high;
    rcpt = %s;
    from = %s;
    apply {
      actions {
        reject = 0.01;
      }
      symbols_enabled = [];
    }
  }
`, id, id, rcptExpr, formatRspamdMatch(sender))
		}
	}

	b.WriteString("}\n")
	return b.String()
}

// WriteAll escribe los ficheros modulares y mapas de Rspamd en disco de forma idempotente.
func WriteAll(p Paths, snap PolicySnapshot) error {
	if err := os.MkdirAll(p.LocalDDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", p.LocalDDir, err)
	}
	if err := os.MkdirAll(p.MapsDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", p.MapsDir, err)
	}

	var wlFrom, wlDom, wlIP, blFrom, blDom, blIP []string
	for _, e := range snap.AccessLists {
		if e.Owner != "@global" {
			continue
		}
		s := strings.TrimSpace(strings.ToLower(e.Sender))
		if s == "" {
			continue
		}
		isWL := e.ListType == "whitelist"
		switch {
		case strings.HasPrefix(s, "@"):
			dom := strings.TrimPrefix(s, "@")
			if isWL {
				wlDom = append(wlDom, dom)
			} else {
				blDom = append(blDom, dom)
			}
		case strings.Contains(s, "@"):
			if isWL {
				wlFrom = append(wlFrom, s)
			} else {
				blFrom = append(blFrom, s)
			}
		default:
			if isWL {
				wlIP = append(wlIP, s)
			} else {
				blIP = append(blIP, s)
			}
		}
	}

	blockedExts := SanitizeBlockedExtensions(snap.Global.BlockedExtensions)
	maps := map[string][]string{
		"whitelist_from.map":     wlFrom,
		"whitelist_domain.map":   wlDom,
		"whitelist_ip.map":       wlIP,
		"blacklist_from.map":     blFrom,
		"blacklist_domain.map":   blDom,
		"blacklist_ip.map":       blIP,
		"blocked_extensions.map": blockedExts,
	}
	for name, lines := range maps {
		content := "# Gestionado por ServerMail\n"
		if len(lines) > 0 {
			sort.Strings(lines)
			content += strings.Join(lines, "\n") + "\n"
		}
		if err := os.WriteFile(filepath.Join(p.MapsDir, name), []byte(content), 0o644); err != nil {
			return fmt.Errorf("write map %s: %w", name, err)
		}
	}

	files := map[string]string{
		"greylist.conf":  RenderGreylistConf(snap.Global),
		"ratelimit.conf": RenderRatelimitConf(snap.Global),
		"multimap.conf":  RenderMultimapConf(p.MapsDir, snap.Global.BlockDangerousAttachments && len(blockedExts) > 0),
		"settings.conf":  RenderSettingsConf(snap),
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(p.LocalDDir, name), []byte(content), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

// RenderVacationSieve genera una regla Dovecot Sieve RFC 5230 segura para respuesta automática.
func RenderVacationSieve(v domain.VacationRule) string {
	if !v.Enabled {
		return "# Respuesta automática desactivada por ServerMail\n"
	}
	subj := escapeSieveString(strings.TrimSpace(v.Subject))
	if subj == "" {
		subj = "Fuera de la oficina / Out of Office"
	}
	body := escapeSieveString(strings.TrimSpace(v.Body))
	if body == "" {
		body = "Gracias por su mensaje. Actualmente estoy ausente y responderé a mi regreso."
	}

	hasDates := validDate(v.StartDate) || validDate(v.EndDate)
	var b strings.Builder
	b.WriteString("# Gestionado por ServerMail (Fase 5) — Regla Sieve de vacaciones\n")
	if hasDates {
		b.WriteString("require [\"vacation\", \"date\", \"relational\"];\n\n")
		var conds []string
		if validDate(v.StartDate) {
			conds = append(conds, fmt.Sprintf(`currentdate :value "ge" "date" "%s"`, v.StartDate))
		}
		if validDate(v.EndDate) {
			conds = append(conds, fmt.Sprintf(`currentdate :value "le" "date" "%s"`, v.EndDate))
		}
		fmt.Fprintf(&b, "if allof(%s) {\n", strings.Join(conds, ", "))
		fmt.Fprintf(&b, "  vacation :days 1 :addresses [\"%s\"] :subject \"%s\" \"%s\";\n",
			escapeSieveString(v.Email), subj, body)
		b.WriteString("}\n")
	} else {
		b.WriteString("require [\"vacation\"];\n\n")
		fmt.Fprintf(&b, "vacation :days 1 :addresses [\"%s\"] :subject \"%s\" \"%s\";\n",
			escapeSieveString(v.Email), subj, body)
	}
	return b.String()
}

var (
	rePostfixTo     = regexp.MustCompile(`to=<([^>]+)>`)
	rePostfixFrom   = regexp.MustCompile(`from=<([^>]*)>`)
	rePostfixSize   = regexp.MustCompile(`size=(\d+)`)
	rePostfixStatus = regexp.MustCompile(`status=([a-zA-Z]+) \(([^)]*)\)`)
	reQueueID       = regexp.MustCompile(`postfix/[a-zA-Z0-9_-]+\[\d+\]:\s+([A-F0-9]{6,}):`)
	reDateYMD       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reSafeID        = regexp.MustCompile(`[^a-zA-Z0-9_]+`)
)

// ParseMailLogLines analiza líneas de journalctl de Postfix y extrae eventos estructurados.
func ParseMailLogLines(lines []string, localDomains map[string]bool) []domain.MailLog {
	sendersByQID := make(map[string]string)
	sizeByQID := make(map[string]uint64)
	var out []domain.MailLog

	for _, line := range lines {
		qm := reQueueID.FindStringSubmatch(line)
		if len(qm) < 2 {
			continue
		}
		qid := qm[1]
		if fm := rePostfixFrom.FindStringSubmatch(line); len(fm) == 2 {
			sendersByQID[qid] = strings.ToLower(strings.TrimSpace(fm[1]))
			if sm := rePostfixSize.FindStringSubmatch(line); len(sm) == 2 {
				if sz, err := strconv.ParseUint(sm[1], 10, 64); err == nil {
					sizeByQID[qid] = sz
				}
			}
			continue
		}
		tm := rePostfixTo.FindStringSubmatch(line)
		stm := rePostfixStatus.FindStringSubmatch(line)
		if len(tm) < 2 || len(stm) < 3 {
			continue
		}
		rcpt := strings.ToLower(strings.TrimSpace(tm[1]))
		sender := sendersByQID[qid]
		status := strings.ToLower(stm[1])
		msg := strings.TrimSpace(stm[2])

		action := "delivered"
		switch status {
		case "sent":
			action = "delivered"
		case "deferred":
			action = "deferred"
		case "bounced":
			action = "bounced"
		case "rejected":
			action = "rejected"
		default:
			action = status
		}

		senderDom := emailDomain(sender)
		rcptDom := emailDomain(rcpt)
		direction := "inbound"
		dom := rcptDom
		if localDomains[senderDom] && !localDomains[rcptDom] {
			direction = "outbound"
			dom = senderDom
		} else if dom == "" {
			dom = senderDom
		}

		loggedAt := time.Now().UTC()
		if fields := strings.Fields(line); len(fields) > 0 {
			if t, err := time.Parse("2006-01-02T15:04:05-0700", fields[0]); err == nil {
				loggedAt = t.UTC()
			} else if t, err := time.Parse(time.RFC3339, fields[0]); err == nil {
				loggedAt = t.UTC()
			}
		}

		out = append(out, domain.MailLog{
			Direction: direction,
			Sender:    sender,
			Recipient: rcpt,
			Domain:    dom,
			SizeBytes: sizeByQID[qid],
			Action:    action,
			StatusMsg: truncate(msg, 240),
			LoggedAt:  loggedAt,
		})
	}
	return out
}

func emailDomain(addr string) string {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(addr)), "@", 2)
	if len(parts) == 2 {
		return parts[1]
	}
	return ""
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func clampScore(v, def float64) float64 {
	if v <= 0 {
		return def
	}
	return v
}

func safeID(s string) string {
	return strings.Trim(reSafeID.ReplaceAllString(strings.ToLower(s), "_"), "_")
}

func escapeRegex(s string) string {
	repl := strings.NewReplacer(".", `\.`, "+", `\+`, "-", `\-`, "*", `\*`, "?", `\?`)
	return repl.Replace(s)
}

func formatRspamdMatch(sender string) string {
	sender = strings.ToLower(strings.TrimSpace(sender))
	if strings.HasPrefix(sender, "@") {
		return fmt.Sprintf(`"/@%s$/i"`, escapeRegex(strings.TrimPrefix(sender, "@")))
	}
	return fmt.Sprintf("%q", sender)
}

func escapeSieveString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\r", "")
	return s
}

func validDate(d string) bool {
	return reDateYMD.MatchString(strings.TrimSpace(d))
}

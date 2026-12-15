package fail2ban

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
)

var (
	jailNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	eventRe    = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*\[([^\]]+)\]\s+(Found|Ban|Unban)\s+([0-9a-fA-F:.]+)`)
)

// ValidateJail valida un nombre de jail de Fail2Ban de forma estricta.
func ValidateJail(jail string) error {
	if !jailNameRe.MatchString(jail) {
		return fmt.Errorf("invalid jail name: %q", jail)
	}
	return nil
}

// ValidateTarget valida una IP (IPv4/IPv6) o prefijo CIDR (p. ej. 1.2.3.0/24).
func ValidateTarget(target string) error {
	t := strings.TrimSpace(target)
	if net.ParseIP(t) != nil {
		return nil
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		return nil
	}
	return fmt.Errorf("invalid IP or CIDR target: %q", target)
}

// IPv4Slash24 devuelve el bloque /24 de una IPv4 o cadena vacía si es IPv6.
func IPv4Slash24(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
}

// Inspect recoge el estado actual de Fail2Ban, jails, atacantes sin bloquear (24h) y eventos.
func Inspect(ctx context.Context) (*agentproto.Fail2BanStatusResult, error) {
	activeOut, activeErr := runQuick(ctx, 3*time.Second, "systemctl", "is-active", "fail2ban")
	serviceActive := activeErr == nil && strings.TrimSpace(activeOut) == "active"

	jails := []agentproto.Fail2BanJailStatus{}
	if serviceActive {
		statusOut, err := runQuick(ctx, 5*time.Second, "fail2ban-client", "status")
		if err == nil {
			for _, jName := range parseJailList(statusOut) {
				if ValidateJail(jName) != nil {
					continue
				}
				jOut, err := runQuick(ctx, 4*time.Second, "fail2ban-client", "status", jName)
				if err != nil {
					continue
				}
				jails = append(jails, parseJailStatus(jName, jOut))
			}
		}
	}

	historyLines, recentEvents := readFail2BanLogs(ctx)
	return BuildStatus(serviceActive, jails, historyLines, recentEvents, time.Now()), nil
}

// BuildStatus construye el resumen completo (puro, testeable sin fail2ban instalado).
func BuildStatus(
	serviceActive bool,
	jails []agentproto.Fail2BanJailStatus,
	historyLines []string,
	recentEvents []string,
	now time.Time,
) *agentproto.Fail2BanStatusResult {
	bannedSet := make(map[string]struct{})
	totCurBanned, totCurFailed, totHistBanned := 0, 0, 0
	for _, j := range jails {
		totCurBanned += j.CurrentlyBanned
		totCurFailed += j.CurrentlyFailed
		totHistBanned += j.TotalBanned
		for _, ip := range j.BannedIPs {
			bannedSet[ip] = struct{}{}
		}
	}

	counts := make(map[string]int)
	recentHourCounts := make(map[string]int)
	jailByIP := make(map[string]string)
	lastSeenByIP := make(map[string]string)

	linesToAnalyze := historyLines
	if len(linesToAnalyze) == 0 {
		linesToAnalyze = recentEvents
	}
	for _, line := range linesToAnalyze {
		m := eventRe.FindStringSubmatch(strings.TrimSpace(line))
		if len(m) != 5 {
			continue
		}
		tsStr, jail, kind, ip := m[1], m[2], m[3], m[4]
		if kind == "Ban" || kind == "Unban" {
			delete(counts, ip)
			delete(recentHourCounts, ip)
			continue
		}
		if _, isBanned := bannedSet[ip]; isBanned {
			continue
		}
		withinHour := false
		if parsed, err := time.ParseInLocation("2006-01-02 15:04:05", tsStr, now.Location()); err == nil {
			age := now.Sub(parsed)
			if age > 24*time.Hour {
				continue
			}
			if age >= 0 && age <= time.Hour {
				withinHour = true
			}
		}
		counts[ip]++
		if withinHour {
			recentHourCounts[ip]++
		}
		jailByIP[ip] = jail
		lastSeenByIP[ip] = tsStr
	}

	defaultJail := "postfix"
	if len(jails) > 0 {
		defaultJail = jails[0].Name
	}

	attackers := make([]agentproto.Fail2BanAttacker, 0, len(counts))
	for ip, c := range counts {
		rh := recentHourCounts[ip]
		sev := "low"
		if c >= 8 || rh >= 5 {
			sev = "critical"
		} else if c >= 5 || rh >= 3 {
			sev = "warning"
		}
		j := jailByIP[ip]
		if j == "" {
			j = defaultJail
		}
		attackers = append(attackers, agentproto.Fail2BanAttacker{
			IP:                 ip,
			Jail:               j,
			Attempts:           c,
			RecentHourAttempts: rh,
			LastSeen:           lastSeenByIP[ip],
			IPv4Slash24:        IPv4Slash24(ip),
			Severity:           sev,
		})
	}
	sort.Slice(attackers, func(i, j int) bool {
		if attackers[i].Attempts != attackers[j].Attempts {
			return attackers[i].Attempts > attackers[j].Attempts
		}
		return attackers[i].IP < attackers[j].IP
	})

	// Eventos más recientes primero (máximo 40)
	revEvents := make([]string, 0, len(recentEvents))
	for i := len(recentEvents) - 1; i >= 0 && len(revEvents) < 40; i-- {
		revEvents = append(revEvents, recentEvents[i])
	}

	return &agentproto.Fail2BanStatusResult{
		ServiceActive:         serviceActive,
		TotalCurrentlyBanned:  totCurBanned,
		TotalCurrentlyFailed:  totCurFailed,
		TotalHistoricalBanned: totHistBanned,
		Jails:                 jails,
		UnbannedAttackers:     attackers,
		RecentEvents:          revEvents,
	}
}

// Ban bloquea una IP o CIDR en la jail indicada.
func Ban(ctx context.Context, jail, target string) error {
	if err := ValidateJail(jail); err != nil {
		return err
	}
	if err := ValidateTarget(target); err != nil {
		return err
	}
	out, err := runQuick(ctx, 8*time.Second, "fail2ban-client", "set", jail, "banip", strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("fail2ban ban %s in %s: %v (%s)", target, jail, err, strings.TrimSpace(out))
	}
	return nil
}

// Unban desbloquea una IP o CIDR en la jail indicada.
func Unban(ctx context.Context, jail, target string) error {
	if err := ValidateJail(jail); err != nil {
		return err
	}
	if err := ValidateTarget(target); err != nil {
		return err
	}
	out, err := runQuick(ctx, 8*time.Second, "fail2ban-client", "set", jail, "unbanip", strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("fail2ban unban %s in %s: %v (%s)", target, jail, err, strings.TrimSpace(out))
	}
	return nil
}

// IPDetail recopila líneas de log relevantes para una IP concreta sin usar shell.
func IPDetail(ctx context.Context, ip string) (string, error) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("invalid IP address: %q", ip)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("=== RESUMEN DE LOGS PARA %s ===\n\n", ip))

	sb.WriteString("--- Postfix / Dovecot / Panel Web (journalctl) ---\n")
	if out, err := runQuick(ctx, 6*time.Second, "journalctl", "-u", "postfix", "-u", "dovecot", "-u", "servermail-server", "--grep", ip, "-n", "25", "--no-pager", "-o", "short-iso"); err == nil && strings.TrimSpace(out) != "" {
		sb.WriteString(strings.TrimSpace(out) + "\n")
	} else {
		sb.WriteString("(sin coincidencias recientes en Postfix/Dovecot/Panel)\n")
	}

	sb.WriteString("\n--- Historial Fail2Ban (/var/log/fail2ban.log) ---\n")
	if lines := grepFileTail("/var/log/fail2ban.log", ip, 25); len(lines) > 0 {
		sb.WriteString(strings.Join(lines, "\n") + "\n")
	} else {
		sb.WriteString("(sin entradas en /var/log/fail2ban.log)\n")
	}

	sb.WriteString("\n--- Nginx (/var/log/nginx/access.log y error.log) ---\n")
	nginxLines := append(grepFileTail("/var/log/nginx/access.log", ip, 12), grepFileTail("/var/log/nginx/error.log", ip, 12)...)
	if len(nginxLines) > 0 {
		sb.WriteString(strings.Join(nginxLines, "\n") + "\n")
	} else {
		sb.WriteString("(sin entradas en Nginx)\n")
	}

	return sb.String(), nil
}

func parseJailList(out string) []string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Jail list:") {
			parts := strings.SplitN(line, "Jail list:", 2)
			if len(parts) < 2 {
				continue
			}
			var jails []string
			for _, item := range strings.Split(parts[1], ",") {
				j := strings.TrimSpace(item)
				if j != "" {
					jails = append(jails, j)
				}
			}
			return jails
		}
	}
	return nil
}

func parseJailStatus(name, out string) agentproto.Fail2BanJailStatus {
	st := agentproto.Fail2BanJailStatus{Name: name, BannedIPs: []string{}}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.Contains(line, "Currently failed:"):
			st.CurrentlyFailed = extractLastInt(line)
		case strings.Contains(line, "Total failed:"):
			st.TotalFailed = extractLastInt(line)
		case strings.Contains(line, "Currently banned:"):
			st.CurrentlyBanned = extractLastInt(line)
		case strings.Contains(line, "Total banned:"):
			st.TotalBanned = extractLastInt(line)
		case strings.Contains(line, "Banned IP list:"):
			parts := strings.SplitN(line, "Banned IP list:", 2)
			if len(parts) == 2 {
				for _, ip := range strings.Fields(parts[1]) {
					if ip != "" {
						st.BannedIPs = append(st.BannedIPs, ip)
					}
				}
			}
		}
	}
	return st
}

func extractLastInt(line string) int {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(fields[len(fields)-1])
	return n
}

func readFail2BanLogs(ctx context.Context) (history []string, recent []string) {
	f, err := os.Open("/var/log/fail2ban.log")
	if err == nil {
		defer f.Close()
		var all []string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(line, " Found ") || strings.Contains(line, " Ban ") || strings.Contains(line, " Unban ") || strings.Contains(line, "NOTICE") || strings.Contains(line, "WARNING") {
				all = append(all, line)
			}
		}
		if len(all) > 500 {
			all = all[len(all)-500:]
		}
		for _, l := range all {
			if strings.Contains(l, " Found ") || strings.Contains(l, " Ban ") || strings.Contains(l, " Unban ") {
				history = append(history, l)
			}
		}
		if len(all) > 40 {
			recent = all[len(all)-40:]
		} else {
			recent = all
		}
		return history, recent
	}

	if out, jErr := runQuick(ctx, 5*time.Second, "journalctl", "-u", "fail2ban", "-n", "120", "--no-pager"); jErr == nil {
		for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
			if strings.TrimSpace(l) != "" {
				recent = append(recent, l)
			}
		}
	}
	return history, recent
}

func grepFileTail(path, needle string, maxLines int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var matches []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		l := sc.Text()
		if strings.Contains(l, needle) {
			matches = append(matches, l)
		}
	}
	if len(matches) > maxLines {
		matches = matches[len(matches)-maxLines:]
	}
	return matches
}

func runQuick(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(c, name, args...).CombinedOutput()
	return string(out), err
}

package syshealth

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// StackServiceVersion registra la versión instalada de un componente del stack de correo.
type StackServiceVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ConfigCheckResult registra el resultado de validar la sintaxis de configuración de un servicio.
type ConfigCheckResult struct {
	Service string `json:"service"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail,omitempty"`
}

// DiskUsage representa el uso de un punto de montaje (df -hP).
type DiskUsage struct {
	Filesystem  string  `json:"filesystem"`
	MountPoint  string  `json:"mount_point"`
	Size        string  `json:"size"`
	Used        string  `json:"used"`
	Available   string  `json:"available"`
	UsedPercent float64 `json:"used_percent"`
}

// SystemMetrics agrupa las métricas de salud del VPS al estilo NOC.
type SystemMetrics struct {
	CollectedAt        string      `json:"collected_at"`
	Hostname           string      `json:"hostname"`
	OSPrettyName       string      `json:"os_pretty_name"`
	Kernel             string      `json:"kernel"`
	Architecture       string      `json:"architecture"`
	UptimeSeconds      int64       `json:"uptime_seconds"`
	UptimeHuman        string      `json:"uptime_human"`
	CPUCores           int         `json:"cpu_cores"`
	CPUUsagePercent    float64     `json:"cpu_usage_percent"`
	Load1              float64     `json:"load1"`
	Load5              float64     `json:"load5"`
	Load15             float64     `json:"load15"`
	MemTotalMB         int64       `json:"mem_total_mb"`
	MemUsedMB          int64       `json:"mem_used_mb"`
	MemAvailableMB     int64       `json:"mem_available_mb"`
	MemUsedPercent     float64     `json:"mem_used_percent"`
	SwapTotalMB        int64       `json:"swap_total_mb"`
	SwapUsedMB         int64       `json:"swap_used_mb"`
	SwapUsedPercent    float64     `json:"swap_used_percent"`
	Disks              []DiskUsage `json:"disks"`
	PackageManager     string      `json:"package_manager,omitempty"` // apt | dnf
	UpdatesAvailable   int                   `json:"updates_available"`
	SecurityUpdates    int                   `json:"security_updates"`
	SamplePackages     []string              `json:"sample_packages"`
	CriticalUpdates    []string              `json:"critical_updates,omitempty"`
	StackVersions      []StackServiceVersion `json:"stack_versions,omitempty"`
	RebootRequired     bool                  `json:"reboot_required"`
	UnattendedUpgrades string                `json:"unattended_upgrades"` // active | inactive | not_installed
}

// Collect inspecciona el host Linux local y devuelve las métricas completas en ~250ms.
func Collect(ctx context.Context) SystemMetrics {
	host, _ := os.Hostname()
	m := SystemMetrics{
		CollectedAt:        time.Now().UTC().Format(time.RFC3339),
		Hostname:           host,
		OSPrettyName:       readOSPrettyName(),
		Kernel:             readKernel(ctx),
		Architecture:       runtime.GOARCH,
		CPUCores:           runtime.NumCPU(),
		Disks:              []DiskUsage{},
		SamplePackages:     []string{},
		UnattendedUpgrades: "not_installed",
	}

	m.UptimeSeconds, m.UptimeHuman = readUptime()
	m.Load1, m.Load5, m.Load15 = readLoadAvg()
	m.CPUUsagePercent = sampleCPUUsage(200 * time.Millisecond)

	if memRaw, err := os.ReadFile("/proc/meminfo"); err == nil {
		ParseMemInfo(string(memRaw), &m)
	}

	if dfOut, err := runShortCmd(ctx, 4*time.Second, "df", "-hP"); err == nil {
		m.Disks = ParseDFOutput(dfOut)
	}

	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		m.RebootRequired = true
	} else if _, err := exec.LookPath("needs-restarting"); err == nil {
		// Fedora / RHEL: código de salida 1 indica que requiere reinicio
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		cmdErr := exec.CommandContext(cctx, "needs-restarting", "-r").Run()
		cancel()
		if exitErr, ok := cmdErr.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			m.RebootRequired = true
		}
	}

	m.UnattendedUpgrades = inspectUnattendedUpgrades(ctx)
	if _, err := exec.LookPath("apt"); err == nil {
		m.PackageManager = "apt"
	} else if _, err := exec.LookPath("dnf"); err == nil {
		m.PackageManager = "dnf"
	}
	m.UpdatesAvailable, m.SecurityUpdates, m.SamplePackages, m.CriticalUpdates = inspectUpdates(ctx)
	m.StackVersions = CollectStackVersions(ctx)
	return m
}

func readOSPrettyName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return "Linux"
}

func readKernel(ctx context.Context) string {
	out, err := runShortCmd(ctx, 2*time.Second, "uname", "-r")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func readUptime() (int64, string) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, "—"
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, "—"
	}
	secsFloat, _ := strconv.ParseFloat(fields[0], 64)
	secs := int64(secsFloat)
	return secs, FormatUptime(secs)
}

// FormatUptime formatea segundos en "Xd Yh Zm".
func FormatUptime(secs int64) string {
	if secs <= 0 {
		return "0m"
	}
	days := secs / 86400
	hours := (secs % 86400) / 3600
	mins := (secs % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func readLoadAvg() (float64, float64, float64) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(f[0], 64)
	l5, _ := strconv.ParseFloat(f[1], 64)
	l15, _ := strconv.ParseFloat(f[2], 64)
	return l1, l5, l15
}

func readProcStatTotals() (idle, total uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	return ParseProcStatLine(strings.SplitN(string(b), "\n", 2)[0])
}

// ParseProcStatLine extrae ticks idle y totales de la primera línea "cpu ..." de /proc/stat.
func ParseProcStatLine(line string) (idle, total uint64, ok bool) {
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	var vals []uint64
	for _, s := range f[1:] {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			continue
		}
		vals = append(vals, v)
		total += v
	}
	if len(vals) < 4 {
		return 0, 0, false
	}
	idle = vals[3]
	if len(vals) > 4 {
		idle += vals[4] // iowait
	}
	return idle, total, true
}

func sampleCPUUsage(wait time.Duration) float64 {
	i1, t1, ok1 := readProcStatTotals()
	if !ok1 {
		return 0
	}
	time.Sleep(wait)
	i2, t2, ok2 := readProcStatTotals()
	if !ok2 || t2 <= t1 {
		return 0
	}
	dt := float64(t2 - t1)
	di := float64(i2 - i1)
	pct := (1.0 - di/dt) * 100.0
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return float64(int(pct*10+0.5)) / 10.0
}

// ParseMemInfo rellena las métricas de RAM y Swap a partir del contenido de /proc/meminfo.
func ParseMemInfo(raw string, m *SystemMetrics) {
	kv := make(map[string]int64)
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		f := strings.Fields(parts[1])
		if len(f) == 0 {
			continue
		}
		if v, err := strconv.ParseInt(f[0], 10, 64); err == nil {
			kv[strings.TrimSpace(parts[0])] = v // KiB
		}
	}
	memTotal := kv["MemTotal"] / 1024
	memAvail := kv["MemAvailable"] / 1024
	if memAvail == 0 && memTotal > 0 {
		memAvail = (kv["MemFree"] + kv["Buffers"] + kv["Cached"]) / 1024
	}
	memUsed := memTotal - memAvail
	if memUsed < 0 {
		memUsed = 0
	}
	m.MemTotalMB = memTotal
	m.MemAvailableMB = memAvail
	m.MemUsedMB = memUsed
	if memTotal > 0 {
		m.MemUsedPercent = float64(int((float64(memUsed)/float64(memTotal)*100.0)*10+0.5)) / 10.0
	}

	swapTotal := kv["SwapTotal"] / 1024
	swapFree := kv["SwapFree"] / 1024
	swapUsed := swapTotal - swapFree
	if swapUsed < 0 {
		swapUsed = 0
	}
	m.SwapTotalMB = swapTotal
	m.SwapUsedMB = swapUsed
	if swapTotal > 0 {
		m.SwapUsedPercent = float64(int((float64(swapUsed)/float64(swapTotal)*100.0)*10+0.5)) / 10.0
	}
}

// ParseDFOutput analiza la salida de "df -hP" filtrando filesystems virtuales.
func ParseDFOutput(out string) []DiskUsage {
	lines := strings.Split(out, "\n")
	var disks []DiskUsage
	seenMount := make(map[string]bool)
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		fs := f[0]
		mount := strings.Join(f[5:], " ")
		if !strings.HasPrefix(fs, "/dev/") && fs != "zfs" && !strings.Contains(fs, ":") {
			continue
		}
		if strings.HasPrefix(mount, "/snap/") || strings.HasPrefix(mount, "/boot/efi") || seenMount[mount] {
			continue
		}
		seenMount[mount] = true
		pctStr := strings.TrimSuffix(f[4], "%")
		pct, _ := strconv.ParseFloat(pctStr, 64)
		disks = append(disks, DiskUsage{
			Filesystem:  fs,
			Size:        f[1],
			Used:        f[2],
			Available:   f[3],
			UsedPercent: pct,
			MountPoint:  mount,
		})
	}
	return disks
}

func inspectUnattendedUpgrades(ctx context.Context) string {
	// Debian / Ubuntu
	if _, err := os.Stat("/usr/bin/unattended-upgrade"); err == nil {
		out, err := runShortCmd(ctx, 2*time.Second, "systemctl", "is-active", "unattended-upgrades")
		if err == nil && strings.TrimSpace(out) == "active" {
			return "active"
		}
		return "inactive"
	}
	// Fedora / RHEL (dnf5-automatic o dnf-automatic)
	for _, unit := range []string{"dnf5-automatic.timer", "dnf-automatic.timer"} {
		out, err := runShortCmd(ctx, 2*time.Second, "systemctl", "is-active", unit)
		if err == nil && strings.TrimSpace(out) == "active" {
			return "active"
		}
	}
	if _, err := exec.LookPath("dnf-automatic"); err == nil {
		return "inactive"
	}
	return "not_installed"
}

func inspectUpdates(ctx context.Context) (total int, security int, sample []string, critical []string) {
	if _, err := exec.LookPath("apt"); err == nil {
		return inspectAptUpdates(ctx)
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return inspectDNFUpdates(ctx)
	}
	return 0, 0, []string{}, []string{}
}

func inspectAptUpdates(ctx context.Context) (total int, security int, sample []string, critical []string) {
	out, err := runShortCmd(ctx, 6*time.Second, "apt", "list", "--upgradable")
	if err != nil {
		return 0, 0, []string{}, []string{}
	}
	return parseAptUpgradableFull(out)
}

func inspectDNFUpdates(ctx context.Context) (total int, security int, sample []string, critical []string) {
	// dnf check-update devuelve exit code 100 cuando hay actualizaciones disponibles (no es un error real)
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, "dnf", "check-update", "-q", "--cacheonly").CombinedOutput()
	total, _, sample, critical = parseDNFCheckUpdateFull(string(out))
	if total > 0 {
		sctx, scancel := context.WithTimeout(ctx, 8*time.Second)
		defer scancel()
		secOut, _ := exec.CommandContext(sctx, "dnf", "check-update", "--security", "-q", "--cacheonly").CombinedOutput()
		security, _, _ = ParseDNFCheckUpdate(string(secOut))
	}
	return total, security, sample, critical
}

// ParseDNFCheckUpdate analiza la salida de "dnf check-update -q" (compatible con dnf4 y dnf5 en Fedora 45).
func ParseDNFCheckUpdate(out string) (total int, security int, sample []string) {
	total, security, sample, _ = parseDNFCheckUpdateFull(out)
	return total, security, sample
}

func parseDNFCheckUpdateFull(out string) (total int, security int, sample []string, critical []string) {
	sample = []string{}
	critical = []string{}
	seenCrit := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Updating") || strings.HasPrefix(line, "Obsoleting") || strings.HasPrefix(line, "Security:") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		// Formato típico: paquete.x86_64   1.2.3-1.fc45   updates
		if !strings.Contains(f[0], ".") {
			continue
		}
		total++
		pkg := strings.SplitN(f[0], ".", 2)[0]
		if len(sample) < 15 {
			sample = append(sample, pkg)
		}
		if IsMailStackPackage(pkg) && !seenCrit[pkg] {
			seenCrit[pkg] = true
			critical = append(critical, pkg)
		}
	}
	return total, security, sample, critical
}

// ParseAptUpgradable analiza la salida de "apt list --upgradable".
func ParseAptUpgradable(out string) (total int, security int, sample []string) {
	total, security, sample, _ = parseAptUpgradableFull(out)
	return total, security, sample
}

func parseAptUpgradableFull(out string) (total int, security int, sample []string, critical []string) {
	sample = []string{}
	critical = []string{}
	seenCrit := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Listing") || strings.HasPrefix(line, "Listando") || strings.HasPrefix(line, "WARNING") {
			continue
		}
		if !strings.Contains(line, "/") {
			continue
		}
		total++
		if strings.Contains(strings.ToLower(line), "security") {
			security++
		}
		pkg := strings.SplitN(line, "/", 2)[0]
		if len(sample) < 15 {
			sample = append(sample, pkg)
		}
		if IsMailStackPackage(pkg) && !seenCrit[pkg] {
			seenCrit[pkg] = true
			critical = append(critical, pkg)
		}
	}
	return total, security, sample, critical
}

var mailStackPkgPrefixes = []string{
	"postfix",
	"dovecot",
	"rspamd",
	"nginx",
	"mariadb",
	"mysql",
	"sogo",
	"sope",
	"roundcube",
	"fail2ban",
	"redis",
	"valkey",
	"certbot",
	"clamav",
	"unbound",
}

// IsMailStackPackage devuelve true si el paquete pertenece a los servicios gestionados por ServerMail.
func IsMailStackPackage(pkg string) bool {
	p := strings.ToLower(strings.TrimSpace(pkg))
	if p == "" {
		return false
	}
	for _, pref := range mailStackPkgPrefixes {
		if p == pref || strings.HasPrefix(p, pref+"-") || strings.HasPrefix(p, pref+".") || strings.HasPrefix(p, "python3-"+pref) {
			return true
		}
	}
	return false
}

var (
	reNginxVer   = regexp.MustCompile(`nginx/([0-9]+\.[0-9]+\.[0-9]+)`)
	reMariaDBVer = regexp.MustCompile(`(?:from\s+|Ver\s+[0-9.]+\s+Distrib\s+)([0-9]+\.[0-9]+\.[0-9]+)`)
	reGenericVer = regexp.MustCompile(`([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)

	stackVersMu        sync.Mutex
	stackVersCache     []StackServiceVersion
	stackVersCacheTime time.Time
)

// InvalidateStackVersionsCache fuerza la relectura de versiones instaladas tras aplicar actualizaciones.
func InvalidateStackVersionsCache() {
	stackVersMu.Lock()
	stackVersCache = nil
	stackVersCacheTime = time.Time{}
	stackVersMu.Unlock()
}

// CollectStackVersions devuelve las versiones instaladas del stack (cacheado 60s para polling ligero).
func CollectStackVersions(ctx context.Context) []StackServiceVersion {
	stackVersMu.Lock()
	if len(stackVersCache) > 0 && time.Since(stackVersCacheTime) < 60*time.Second {
		cp := make([]StackServiceVersion, len(stackVersCache))
		copy(cp, stackVersCache)
		stackVersMu.Unlock()
		return cp
	}
	stackVersMu.Unlock()

	vers := CollectStackVersionsFresh(ctx)
	stackVersMu.Lock()
	stackVersCache = vers
	stackVersCacheTime = time.Now()
	stackVersMu.Unlock()
	cp := make([]StackServiceVersion, len(vers))
	copy(cp, vers)
	return cp
}

// CollectStackVersionsFresh inspecciona las versiones instaladas de los servicios del stack sin caché.
func CollectStackVersionsFresh(ctx context.Context) []StackServiceVersion {
	vers := []StackServiceVersion{}
	if _, err := exec.LookPath("postconf"); err == nil {
		if out, err := runShortCmd(ctx, 2*time.Second, "postconf", "-h", "mail_version"); err == nil {
			if v := strings.TrimSpace(out); v != "" {
				vers = append(vers, StackServiceVersion{Name: "Postfix", Version: v})
			}
		}
	}
	if _, err := exec.LookPath("dovecot"); err == nil {
		if out, err := runShortCmd(ctx, 2*time.Second, "dovecot", "--version"); err == nil {
			if v := ParseDovecotVersion(out); v != "" {
				vers = append(vers, StackServiceVersion{Name: "Dovecot", Version: v})
			}
		}
	}
	if _, err := exec.LookPath("rspamd"); err == nil {
		if out, err := runShortCmd(ctx, 2*time.Second, "rspamd", "--version"); err == nil {
			if v := ParseRspamdVersion(out); v != "" {
				vers = append(vers, StackServiceVersion{Name: "Rspamd", Version: v})
			}
		}
	}
	if _, err := exec.LookPath("nginx"); err == nil {
		out, _ := runShortCmd(ctx, 2*time.Second, "nginx", "-v")
		if v := ParseNginxVersion(out); v != "" {
			vers = append(vers, StackServiceVersion{Name: "Nginx", Version: v})
		}
	}
	if bin, err := exec.LookPath("mariadb"); err == nil {
		if out, err := runShortCmd(ctx, 2*time.Second, bin, "--version"); err == nil {
			if v := ParseMariaDBVersion(out); v != "" {
				vers = append(vers, StackServiceVersion{Name: "MariaDB", Version: v})
			}
		}
	} else if bin, err := exec.LookPath("mysql"); err == nil {
		if out, err := runShortCmd(ctx, 2*time.Second, bin, "--version"); err == nil {
			if v := ParseMariaDBVersion(out); v != "" {
				vers = append(vers, StackServiceVersion{Name: "MariaDB", Version: v})
			}
		}
	}
	if _, err := exec.LookPath("fail2ban-client"); err == nil {
		if out, err := runShortCmd(ctx, 2*time.Second, "fail2ban-client", "--version"); err == nil {
			if v := ParseFail2BanVersion(out); v != "" {
				vers = append(vers, StackServiceVersion{Name: "Fail2ban", Version: v})
			}
		}
	}
	if _, err := os.Stat("/usr/sbin/sogod"); err == nil {
		var out string
		var err error
		if _, lp := exec.LookPath("dpkg-query"); lp == nil {
			out, err = runShortCmd(ctx, 2*time.Second, "dpkg-query", "-W", "-f=${Version}", "sogo")
		} else if _, lp := exec.LookPath("rpm"); lp == nil {
			out, err = runShortCmd(ctx, 2*time.Second, "rpm", "-q", "--qf", "%{VERSION}", "sogo")
		}
		if err == nil {
			if v := strings.TrimSpace(out); v != "" && !strings.Contains(v, "not installed") {
				vers = append(vers, StackServiceVersion{Name: "SOGo", Version: v})
			}
		}
	}
	return vers
}

// ParseDovecotVersion extrae la versión de "dovecot --version" (ej. "2.4.1-4 (7d8c0e5759)").
func ParseDovecotVersion(out string) string {
	f := strings.Fields(strings.TrimSpace(out))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// ParseRspamdVersion extrae la versión de "rspamd --version" (ej. "Rspamd daemon version 3.11.1").
func ParseRspamdVersion(out string) string {
	line := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
	if m := reGenericVer.FindStringSubmatch(line); len(m) == 2 {
		return m[1]
	}
	return ""
}

// ParseNginxVersion extrae la versión de "nginx -v" (ej. "nginx version: nginx/1.26.3").
func ParseNginxVersion(out string) string {
	if m := reNginxVer.FindStringSubmatch(out); len(m) == 2 {
		return m[1]
	}
	return ""
}

// ParseMariaDBVersion extrae la versión de "mariadb --version" o "mysql --version".
func ParseMariaDBVersion(out string) string {
	if m := reMariaDBVer.FindStringSubmatch(out); len(m) == 2 {
		return m[1]
	}
	if m := reGenericVer.FindStringSubmatch(out); len(m) == 2 {
		return m[1]
	}
	return ""
}

// ParseFail2BanVersion extrae la versión de "fail2ban-client --version" (ej. "Fail2Ban v1.1.0").
func ParseFail2BanVersion(out string) string {
	line := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
	if m := reGenericVer.FindStringSubmatch(line); len(m) == 2 {
		return m[1]
	}
	return ""
}

// RunStackConfigChecks valida la sintaxis de configuración de los servicios instalados
// (postfix check, doveconf -n, rspamadm configtest, nginx -t).
func RunStackConfigChecks(ctx context.Context) ([]ConfigCheckResult, bool) {
	results := []ConfigCheckResult{}
	allOK := true

	add := func(svc string, ok bool, detail string) {
		detail = strings.TrimSpace(detail)
		if len(detail) > 300 {
			detail = detail[:300] + "…"
		}
		if !ok {
			allOK = false
		}
		results = append(results, ConfigCheckResult{
			Service: svc,
			OK:      ok,
			Detail:  detail,
		})
	}

	if _, err := exec.LookPath("postfix"); err == nil {
		out, err := runShortCmd(ctx, 6*time.Second, "postfix", "check")
		if err == nil {
			detail := strings.TrimSpace(out)
			if detail == "" {
				detail = "OK"
			}
			add("postfix", true, detail)
		} else {
			add("postfix", false, firstNonEmpty(out, err.Error()))
		}
	}

	if _, err := exec.LookPath("doveconf"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		cmd := exec.CommandContext(cctx, "doveconf", "-n")
		var stderr strings.Builder
		cmd.Stderr = &stderr
		err := cmd.Run()
		cancel()
		errText := strings.TrimSpace(stderr.String())
		if err == nil {
			detail := "OK"
			if errText != "" {
				detail = "OK (avisos: " + singleLine(errText) + ")"
			}
			add("dovecot", true, detail)
		} else {
			add("dovecot", false, firstNonEmpty(singleLine(errText), err.Error()))
		}
	}

	if _, err := exec.LookPath("rspamadm"); err == nil {
		out, err := runShortCmd(ctx, 8*time.Second, "rspamadm", "configtest")
		if err == nil {
			add("rspamd", true, firstNonEmpty(singleLine(out), "syntax OK"))
		} else {
			add("rspamd", false, firstNonEmpty(singleLine(out), err.Error()))
		}
	}

	if _, err := exec.LookPath("nginx"); err == nil {
		out, err := runShortCmd(ctx, 6*time.Second, "nginx", "-t")
		if err == nil {
			detail := "syntax OK"
			if strings.Contains(strings.ToLower(out), "deprecated") {
				detail = "OK (con aviso deprecated)"
			}
			add("nginx", true, detail)
		} else {
			add("nginx", false, firstNonEmpty(singleLine(out), err.Error()))
		}
	}

	return results, allOK
}

func firstNonEmpty(a, b string) string {
	if s := strings.TrimSpace(a); s != "" {
		return s
	}
	return strings.TrimSpace(b)
}

func singleLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	var out []string
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, " | ")
}

func runShortCmd(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, name, args...).CombinedOutput()
	return string(out), err
}

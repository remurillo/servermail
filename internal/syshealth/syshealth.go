package syshealth

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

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
	UpdatesAvailable   int         `json:"updates_available"`
	SecurityUpdates    int         `json:"security_updates"`
	SamplePackages     []string    `json:"sample_packages"`
	RebootRequired     bool        `json:"reboot_required"`
	UnattendedUpgrades string      `json:"unattended_upgrades"` // active | inactive | not_installed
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
	m.UpdatesAvailable, m.SecurityUpdates, m.SamplePackages = inspectUpdates(ctx)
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

func inspectUpdates(ctx context.Context) (total int, security int, sample []string) {
	if _, err := exec.LookPath("apt"); err == nil {
		return inspectAptUpdates(ctx)
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return inspectDNFUpdates(ctx)
	}
	return 0, 0, []string{}
}

func inspectAptUpdates(ctx context.Context) (total int, security int, sample []string) {
	out, err := runShortCmd(ctx, 6*time.Second, "apt", "list", "--upgradable")
	if err != nil {
		return 0, 0, []string{}
	}
	return ParseAptUpgradable(out)
}

func inspectDNFUpdates(ctx context.Context) (total int, security int, sample []string) {
	// dnf check-update devuelve exit code 100 cuando hay actualizaciones disponibles (no es un error real)
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, "dnf", "check-update", "-q", "--cacheonly").CombinedOutput()
	total, _, sample = ParseDNFCheckUpdate(string(out))
	if total > 0 {
		sctx, scancel := context.WithTimeout(ctx, 8*time.Second)
		defer scancel()
		secOut, _ := exec.CommandContext(sctx, "dnf", "check-update", "--security", "-q", "--cacheonly").CombinedOutput()
		security, _, _ = ParseDNFCheckUpdate(string(secOut))
	}
	return total, security, sample
}

// ParseDNFCheckUpdate analiza la salida de "dnf check-update -q" (compatible con dnf4 y dnf5 en Fedora 45).
func ParseDNFCheckUpdate(out string) (total int, security int, sample []string) {
	sample = []string{}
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
		if len(sample) < 15 {
			pkg := strings.SplitN(f[0], ".", 2)[0]
			sample = append(sample, pkg)
		}
	}
	return total, security, sample
}

// ParseAptUpgradable analiza la salida de "apt list --upgradable".
func ParseAptUpgradable(out string) (total int, security int, sample []string) {
	sample = []string{}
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
		if len(sample) < 15 {
			pkg := strings.SplitN(line, "/", 2)[0]
			sample = append(sample, pkg)
		}
	}
	return total, security, sample
}

func runShortCmd(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, name, args...).CombinedOutput()
	return string(out), err
}

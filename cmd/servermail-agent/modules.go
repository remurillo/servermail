package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/distro"
	"servermail.es/servermail/internal/modules"
)

const (
	fail2banClientBinPath = "/usr/bin/fail2ban-client"
	fail2banFilterPath    = "/etc/fail2ban/filter.d/servermail.conf"
	fail2banJailLocalPath = "/etc/fail2ban/jail.d/servermail.local"
	logwatchBinPath       = "/usr/sbin/logwatch"
	logwatchConfPath      = "/etc/logwatch/conf/logwatch.conf"
	logwatchDailyCron     = "/etc/cron.daily/servermail-logwatch"
	logwatchWeeklyCron    = "/etc/cron.weekly/servermail-logwatch"
	logwatchDebianCron    = "/etc/cron.daily/00logwatch"
	netdataBinPath        = "/usr/sbin/netdata"
	netdataConfPath       = "/etc/netdata/netdata.conf"
	netdataCloudConfPath  = "/var/lib/netdata/cloud.d/cloud.conf"
	netdataOptOutPath     = "/etc/netdata/.opt-out-from-anonymous-statistics"
	netdataKeyringPath    = "/etc/apt/keyrings/netdata.gpg"
	netdataAptListPath    = "/etc/apt/sources.list.d/netdata-servermail.list"
	netdataYumRepoPath    = "/etc/yum.repos.d/netdata-servermail.repo"
	netdataGPGKeyURL      = "https://repo.netdata.cloud/netdatabot.gpg.key"
	netdataProxyURLPath    = "/servermail/netdata/"
	unboundBinPath           = "/usr/sbin/unbound"
	unboundDefaultEnvPath    = "/etc/default/unbound"
	unboundListenAddr        = "127.0.0.1:53"
	rspamdLocalOptionsPath   = "/etc/rspamd/local.d/options.inc"
	rspamdLocalAntivirusPath = "/etc/rspamd/local.d/antivirus.conf"
	clamdBinPath             = "/usr/sbin/clamd"
	servermailManagedTag     = "# Gestionado automáticamente por ServerMail"
	maxLogwatchPreviewLen  = 64 * 1024
)

func dpkgVersion(ctx context.Context, pkg string) (string, bool) {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		out, err := exec.CommandContext(cmdCtx, "dpkg-query", "-W", "-f=${Status}|${Version}", pkg).CombinedOutput()
		if err != nil {
			return "", false
		}
		parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
		if len(parts) != 2 || !strings.Contains(parts[0], "install ok installed") {
			return "", false
		}
		return strings.TrimSpace(parts[1]), true
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		out, err := exec.CommandContext(cmdCtx, "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", pkg).CombinedOutput()
		if err != nil {
			return "", false
		}
		return strings.TrimSpace(string(out)), true
	}
	return "", false
}

func systemdMemoryMB(ctx context.Context, unit string) float64 {
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "systemctl", "show", "-p", "MemoryCurrent", "--value", unit).CombinedOutput()
	if err != nil {
		return 0
	}
	raw := strings.TrimSpace(string(out))
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || val == 0 || val > (1<<50) {
		return 0
	}
	return float64(val) / (1024.0 * 1024.0)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func fail2banActiveJailsCount(ctx context.Context) int {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, fail2banClientBinPath, "status").CombinedOutput()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		l := strings.TrimSpace(line)
		if strings.Contains(l, "Number of jail:") {
			parts := strings.SplitN(l, ":", 2)
			if len(parts) == 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func inspectModulesStatus(ctx context.Context, cfg modules.Config) modules.Status {
	_ = modules.ValidateConfig(&cfg)

	f2bVer, f2bPkg := dpkgVersion(ctx, "fail2ban")
	f2bInstalled := f2bPkg || fileExists(fail2banClientBinPath)
	f2bActive := f2bInstalled && isSystemdActive(ctx, "fail2ban")
	f2bJails := 0
	if f2bActive {
		f2bJails = fail2banActiveJailsCount(ctx)
	}

	lwVer, lwPkg := dpkgVersion(ctx, "logwatch")
	lwInstalled := lwPkg || fileExists(logwatchBinPath)
	lwCron := fileExists(logwatchDailyCron) || fileExists(logwatchWeeklyCron)

	ndVer, ndPkg := dpkgVersion(ctx, "netdata")
	ndInstalled := ndPkg || fileExists(netdataBinPath)
	ndActive := ndInstalled && isSystemdActive(ctx, "netdata")
	ndMem := 0.0
	if ndActive {
		ndMem = systemdMemoryMB(ctx, "netdata")
	}

	ubVer, ubPkg := dpkgVersion(ctx, "unbound")
	ubInstalled := ubPkg || fileExists(unboundBinPath)
	ubActive := ubInstalled && isSystemdActive(ctx, "unbound")
	ubMem := 0.0
	if ubActive {
		ubMem = systemdMemoryMB(ctx, "unbound")
	}
	ubRspamd := false
	if b, err := os.ReadFile(rspamdLocalOptionsPath); err == nil && strings.Contains(string(b), "127.0.0.1:53") {
		ubRspamd = true
	}

	clamUnit, clamSock := detectClamAVUnitAndSocket()
	clamVer, clamPkg := dpkgVersion(ctx, "clamav-daemon")
	if !clamPkg {
		clamVer, clamPkg = dpkgVersion(ctx, "clamd")
	}
	clamInstalled := clamPkg || fileExists(clamdBinPath)
	clamActive := clamInstalled && isSystemdActive(ctx, clamUnit)
	clamMem := 0.0
	if clamActive {
		clamMem = systemdMemoryMB(ctx, clamUnit)
	}
	clamRspamd := false
	if b, err := os.ReadFile(rspamdLocalAntivirusPath); err == nil && strings.Contains(string(b), "clamav") {
		clamRspamd = true
	}

	return modules.Status{
		Fail2Ban: modules.Fail2BanStatus{
			Installed:     f2bInstalled,
			Enabled:       cfg.Fail2Ban.Enabled,
			ServiceActive: f2bActive,
			ActiveJails:   f2bJails,
			Version:       f2bVer,
			Config:        cfg.Fail2Ban,
		},
		Logwatch: modules.LogwatchStatus{
			Installed:  lwInstalled,
			Enabled:    cfg.Logwatch.Enabled,
			CronActive: lwCron,
			Version:    lwVer,
			Config:     cfg.Logwatch,
		},
		Netdata: modules.NetdataStatus{
			Installed:     ndInstalled,
			Enabled:       cfg.Netdata.Enabled,
			ServiceActive: ndActive,
			MemoryRSSMB:   ndMem,
			Version:       ndVer,
			URLPath:       netdataProxyURLPath,
			Config:        cfg.Netdata,
		},
		Unbound: modules.UnboundStatus{
			Installed:        ubInstalled,
			Enabled:          cfg.Unbound.Enabled,
			ServiceActive:    ubActive,
			RspamdIntegrated: ubRspamd,
			MemoryRSSMB:      ubMem,
			ListeningAddr:    unboundListenAddr,
			Version:          ubVer,
			Config:           cfg.Unbound,
		},
		ClamAV: modules.ClamAVStatus{
			Installed:        clamInstalled,
			Enabled:          cfg.ClamAV.Enabled,
			ServiceActive:    clamActive,
			RspamdIntegrated: clamRspamd,
			MemoryRSSMB:      clamMem,
			SocketPath:       clamSock,
			Version:          clamVer,
			Config:           cfg.ClamAV,
		},
	}
}

func detectClamAVUnitAndSocket() (unit, sock string) {
	if distro.Detect().IsRPM() {
		return "clamd@scan", "/run/clamd.scan/clamd.sock"
	}
	return "clamav-daemon", "/run/clamav/clamd.ctl"
}

func removeManagedRspamdAntivirus(ctx context.Context) {
	if b, err := os.ReadFile(rspamdLocalAntivirusPath); err == nil && strings.Contains(string(b), servermailManagedTag) {
		_ = os.Remove(rspamdLocalAntivirusPath)
		if err := runCmd(ctx, 15*time.Second, "systemctl", "reload", "rspamd"); err != nil {
			_ = runCmd(ctx, 20*time.Second, "systemctl", "restart", "rspamd")
		}
	}
}

func applyClamAVModule(ctx context.Context, cfg modules.ClamAVConfig) (modules.ClamAVStatus, error) {
	if err := modules.ValidateClamAVConfig(&cfg); err != nil {
		return modules.ClamAVStatus{}, err
	}
	unit, sock := detectClamAVUnitAndSocket()
	isRPM := distro.Detect().IsRPM()

	if cfg.Enabled {
		if !fileExists(clamdBinPath) {
			_ = aptUpdateNonInteractive(ctx)
			pkgs := []string{"clamav-daemon", "clamav-freshclam"}
			if isRPM {
				pkgs = []string{"clamd", "clamav-update"}
			}
			if err := aptInstallNonInteractive(ctx, pkgs...); err != nil {
				return modules.ClamAVStatus{}, err
			}
		}
		// Actualizar firmas iniciales si la base de datos de ClamAV aún está vacía
		if !fileExists("/var/lib/clamav/main.cvd") && !fileExists("/var/lib/clamav/main.cld") {
			_ = runCmd(ctx, 10*time.Second, "systemctl", "stop", "clamav-freshclam")
			_ = runCmd(ctx, 180*time.Second, "freshclam")
		}
		_ = runCmd(ctx, 20*time.Second, "systemctl", "enable", "--now", "clamav-freshclam")
		_ = runCmd(ctx, 20*time.Second, "systemctl", "enable", unit)
		if err := runCmd(ctx, 90*time.Second, "systemctl", "restart", unit); err != nil {
			return modules.ClamAVStatus{}, fmt.Errorf("restart %s (verifica RAM disponible >= 2 GB): %w", unit, err)
		}
		// Asegurar que _rspamd pueda acceder al socket local si el grupo clamav existe
		_ = runCmd(ctx, 5*time.Second, "usermod", "-aG", "clamav", "_rspamd")

		if cfg.IntegrateRspamd {
			if err := os.MkdirAll(filepath.Dir(rspamdLocalAntivirusPath), 0o755); err != nil {
				return modules.ClamAVStatus{}, fmt.Errorf("mkdir /etc/rspamd/local.d: %w", err)
			}
			if err := os.WriteFile(rspamdLocalAntivirusPath, []byte(modules.RenderRspamdAntivirusConf(cfg, sock)), 0o644); err != nil {
				return modules.ClamAVStatus{}, fmt.Errorf("write %s: %w", rspamdLocalAntivirusPath, err)
			}
			if _, err := exec.LookPath("rspamadm"); err == nil {
				if err := runCmd(ctx, 15*time.Second, "rspamadm", "configtest"); err != nil {
					_ = os.Remove(rspamdLocalAntivirusPath)
					return modules.ClamAVStatus{}, fmt.Errorf("rspamadm configtest tras configurar ClamAV: %w", err)
				}
			}
			if err := runCmd(ctx, 15*time.Second, "systemctl", "reload", "rspamd"); err != nil {
				_ = runCmd(ctx, 20*time.Second, "systemctl", "restart", "rspamd")
			}
		} else {
			removeManagedRspamdAntivirus(ctx)
		}
	} else {
		removeManagedRspamdAntivirus(ctx)
		if fileExists(clamdBinPath) {
			_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", unit)
			_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "clamav-freshclam")
		}
	}

	st := inspectModulesStatus(ctx, modules.Config{ClamAV: cfg})
	return st.ClamAV, nil
}

func aptUpdateNonInteractive(ctx context.Context) error {
	pm := distro.PackageManager()
	if pm == "" {
		return fmt.Errorf("no se encontró apt-get ni dnf/yum en este sistema")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	if pm == "apt-get" {
		cmd := exec.CommandContext(cmdCtx, "apt-get", "update", "-qq")
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("apt-get update: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	cmd := exec.CommandContext(cmdCtx, pm, "makecache", "-q")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s makecache: %v (%s)", pm, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func aptPurgeNonInteractive(ctx context.Context, pkgs ...string) error {
	pm := distro.PackageManager()
	if pm == "" {
		return fmt.Errorf("no se encontró apt-get ni dnf/yum en este sistema")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	if pm == "apt-get" {
		args := append([]string{"purge", "-y"}, pkgs...)
		cmd := exec.CommandContext(cmdCtx, "apt-get", args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("apt-get purge %v: %v (%s)", pkgs, err, strings.TrimSpace(string(out)))
		}
		autoCtx, autoCancel := context.WithTimeout(ctx, 90*time.Second)
		defer autoCancel()
		autoCmd := exec.CommandContext(autoCtx, "apt-get", "autoremove", "-y")
		autoCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		_, _ = autoCmd.CombinedOutput()
		return nil
	}
	args := append([]string{"remove", "-y"}, pkgs...)
	cmd := exec.CommandContext(cmdCtx, pm, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s remove %v: %v (%s)", pm, pkgs, err, strings.TrimSpace(string(out)))
	}
	autoCtx, autoCancel := context.WithTimeout(ctx, 90*time.Second)
	defer autoCancel()
	_, _ = exec.CommandContext(autoCtx, pm, "autoremove", "-y").CombinedOutput()
	return nil
}

func applyLogwatchModule(ctx context.Context, cfg modules.LogwatchConfig) (modules.LogwatchStatus, error) {
	if err := modules.ValidateLogwatchConfig(&cfg); err != nil {
		return modules.LogwatchStatus{}, err
	}

	if cfg.Enabled {
		if !fileExists(logwatchBinPath) {
			_ = aptUpdateNonInteractive(ctx)
			if err := aptInstallNonInteractive(ctx, "logwatch"); err != nil {
				return modules.LogwatchStatus{}, err
			}
		}
		if err := os.MkdirAll(filepath.Dir(logwatchConfPath), 0o755); err != nil {
			return modules.LogwatchStatus{}, fmt.Errorf("mkdir logwatch conf: %w", err)
		}
		if err := os.WriteFile(logwatchConfPath, []byte(modules.RenderLogwatchConfig(cfg)), 0o644); err != nil {
			return modules.LogwatchStatus{}, fmt.Errorf("write logwatch.conf: %w", err)
		}
		// Neutralizar el cron diario genérico de Debian para evitar correos duplicados
		if fileExists(logwatchDebianCron) {
			_ = os.Chmod(logwatchDebianCron, 0o644)
		}
		_ = os.Remove(logwatchDailyCron)
		_ = os.Remove(logwatchWeeklyCron)

		targetCron := logwatchDailyCron
		if cfg.Frequency == "weekly" {
			targetCron = logwatchWeeklyCron
		}
		if err := os.MkdirAll(filepath.Dir(targetCron), 0o755); err != nil {
			return modules.LogwatchStatus{}, fmt.Errorf("mkdir cron dir: %w", err)
		}
		if err := os.WriteFile(targetCron, []byte(modules.RenderLogwatchCron(cfg)), 0o755); err != nil {
			return modules.LogwatchStatus{}, fmt.Errorf("write logwatch cron: %w", err)
		}
	} else {
		_ = os.Remove(logwatchDailyCron)
		_ = os.Remove(logwatchWeeklyCron)
		if fileExists(logwatchDebianCron) {
			_ = os.Chmod(logwatchDebianCron, 0o644)
		}
		// Guardar igualmente la configuración si está instalado
		if fileExists(logwatchBinPath) {
			_ = os.MkdirAll(filepath.Dir(logwatchConfPath), 0o755)
			_ = os.WriteFile(logwatchConfPath, []byte(modules.RenderLogwatchConfig(cfg)), 0o644)
		}
	}

	st := inspectModulesStatus(ctx, modules.Config{Logwatch: cfg})
	return st.Logwatch, nil
}

func runLogwatchModule(ctx context.Context, p agentproto.ModulesRunLogwatchPayload) (agentproto.ModulesRunLogwatchResult, error) {
	if !fileExists(logwatchBinPath) {
		return agentproto.ModulesRunLogwatchResult{}, fmt.Errorf("Logwatch no está instalado todavía. Actívalo y pulsa «Guardar y aplicar» primero.")
	}
	cfg := modules.DefaultConfig().Logwatch
	if len(p.Config) > 0 {
		if err := json.Unmarshal(p.Config, &cfg); err != nil {
			return agentproto.ModulesRunLogwatchResult{}, fmt.Errorf("configuración Logwatch inválida: %w", err)
		}
	}
	if err := modules.ValidateLogwatchConfig(&cfg); err != nil {
		return agentproto.ModulesRunLogwatchResult{}, err
	}

	// Asegurar que logwatch.conf refleja los parámetros actuales
	_ = os.MkdirAll(filepath.Dir(logwatchConfPath), 0o755)
	_ = os.WriteFile(logwatchConfPath, []byte(modules.RenderLogwatchConfig(cfg)), 0o644)

	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	if mode == "" {
		mode = "mail"
	}
	if mode != "mail" && mode != "preview" {
		return agentproto.ModulesRunLogwatchResult{}, fmt.Errorf("modo inválido: %s (usa mail o preview)", mode)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	var args []string
	if mode == "preview" {
		args = []string{"--output", "stdout", "--format", "text", "--detail", cfg.Detail, "--range", cfg.Range}
		hasAll := false
		for _, s := range cfg.Services {
			if s == "all" {
				hasAll = true
				break
			}
		}
		if hasAll {
			args = append(args, "--service", "All")
		} else {
			for _, s := range cfg.Services {
				args = append(args, "--service", s)
			}
		}
	} else {
		args = []string{"--output", "mail"}
	}

	out, err := exec.CommandContext(cmdCtx, logwatchBinPath, args...).CombinedOutput()
	if err != nil {
		return agentproto.ModulesRunLogwatchResult{}, fmt.Errorf("logwatch (%s): %v (%s)", mode, err, strings.TrimSpace(string(out)))
	}
	text := string(out)
	if len(text) > maxLogwatchPreviewLen {
		text = text[:maxLogwatchPreviewLen] + "\n\n... [vista previa recortada a 64 KB]"
	}
	return agentproto.ModulesRunLogwatchResult{
		Mode:   mode,
		SentTo: cfg.MailTo,
		Output: text,
	}, nil
}

func detectOSRelease() (id, codename string) {
	id, codename = "debian", "trixie"
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return id, codename
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ID=") {
			id = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID="), `"'`))
		} else if strings.HasPrefix(line, "VERSION_CODENAME=") {
			codename = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), `"'`))
		}
	}
	if id != "debian" && id != "ubuntu" {
		id = "debian"
	}
	if codename == "" {
		codename = "trixie"
	}
	return id, codename
}

func aptHasCandidate(ctx context.Context, pkg string) bool {
	cmdCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if _, err := exec.LookPath("apt-cache"); err == nil {
		out, err := exec.CommandContext(cmdCtx, "apt-cache", "policy", pkg).CombinedOutput()
		if err != nil {
			return false
		}
		for _, line := range strings.Split(string(out), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "Candidate:") {
				cand := strings.TrimSpace(strings.TrimPrefix(l, "Candidate:"))
				return cand != "" && cand != "(none)"
			}
		}
		return false
	}
	pm := distro.PackageManager()
	if pm == "dnf" || pm == "yum" {
		err := exec.CommandContext(cmdCtx, pm, "info", "-q", pkg).Run()
		return err == nil
	}
	return false
}

func ensureNetdataOfficialRepo(ctx context.Context) error {
	d := distro.Detect()
	if d.IsRPM() {
		repoContent := fmt.Sprintf(`[netdata-servermail]
name=Netdata Stable (gestionado por ServerMail)
baseurl=%s
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=%s
`, d.NetdataRPMRepoURL(), netdataGPGKeyURL)
		if err := os.MkdirAll(filepath.Dir(netdataYumRepoPath), 0o755); err != nil {
			return fmt.Errorf("mkdir /etc/yum.repos.d: %w", err)
		}
		if err := os.WriteFile(netdataYumRepoPath, []byte(repoContent), 0o644); err != nil {
			return fmt.Errorf("write netdata yum repo: %w", err)
		}
		return aptUpdateNonInteractive(ctx)
	}

	if _, err := exec.LookPath("gpg"); err != nil {
		_ = aptInstallNonInteractive(ctx, "gnupg", "ca-certificates")
	}
	if err := os.MkdirAll(filepath.Dir(netdataKeyringPath), 0o755); err != nil {
		return fmt.Errorf("mkdir keyrings: %w", err)
	}

	httpClient := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, netdataGPGKeyURL, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("descargar clave GPG de Netdata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("descargar clave GPG de Netdata: HTTP %d", resp.StatusCode)
	}
	keyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return fmt.Errorf("leer clave GPG de Netdata: %w", err)
	}

	// Convertir clave armored a keyring binario con gpg --dearmor
	dearmorCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(dearmorCtx, "gpg", "--dearmor", "--yes", "-o", netdataKeyringPath)
	cmd.Stdin = strings.NewReader(string(keyBytes))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("gpg --dearmor clave Netdata: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(netdataKeyringPath, 0o644)

	distroID, codename := detectOSRelease()
	repoLine := fmt.Sprintf("# Repositorio oficial estable de Netdata (gestionado por ServerMail)\ndeb [signed-by=%s] https://repo.netdata.cloud/repos/stable/%s/ %s/\n",
		netdataKeyringPath, distroID, codename)
	if err := os.WriteFile(netdataAptListPath, []byte(repoLine), 0o644); err != nil {
		return fmt.Errorf("write netdata apt list: %w", err)
	}
	return aptUpdateNonInteractive(ctx)
}

func applyNetdataModule(ctx context.Context, cfg modules.NetdataConfig) (modules.NetdataStatus, error) {
	if err := modules.ValidateNetdataConfig(&cfg); err != nil {
		return modules.NetdataStatus{}, err
	}

	if cfg.Enabled {
		if !fileExists(netdataBinPath) {
			// Configurar siempre el repositorio oficial de Netdata (v2.x moderno en Debian 12/13, Ubuntu 22.04-26.04 y Fedora)
			// en lugar de depender de versiones antiguas (v1.37) de los repos base.
			if err := ensureNetdataOfficialRepo(ctx); err != nil && !aptHasCandidate(ctx, "netdata") {
				return modules.NetdataStatus{}, err
			}
			if err := aptInstallNonInteractive(ctx, "netdata"); err != nil {
				return modules.NetdataStatus{}, err
			}
		}

		// Escribir /etc/netdata/netdata.conf blindado solo en 127.0.0.1:19999
		if err := os.MkdirAll(filepath.Dir(netdataConfPath), 0o755); err != nil {
			return modules.NetdataStatus{}, fmt.Errorf("mkdir /etc/netdata: %w", err)
		}
		if err := os.WriteFile(netdataConfPath, []byte(modules.RenderNetdataConfig(cfg)), 0o644); err != nil {
			return modules.NetdataStatus{}, fmt.Errorf("write netdata.conf: %w", err)
		}

		// Opt-out de telemetría anónima
		if cfg.DisableTelemetry {
			_ = os.WriteFile(netdataOptOutPath, []byte("opt-out by servermail\n"), 0o644)
		} else {
			_ = os.Remove(netdataOptOutPath)
		}

		// Desactivar Netdata Cloud para mantener 100 % local
		if err := os.MkdirAll(filepath.Dir(netdataCloudConfPath), 0o755); err == nil {
			_ = os.WriteFile(netdataCloudConfPath, []byte(modules.RenderNetdataCloudConfig(cfg.DisableCloud)), 0o644)
		}

		_ = runCmd(ctx, 20*time.Second, "systemctl", "enable", "netdata")
		if err := runCmd(ctx, 30*time.Second, "systemctl", "restart", "netdata"); err != nil {
			return modules.NetdataStatus{}, fmt.Errorf("restart netdata: %w", err)
		}
	} else {
		if fileExists(netdataBinPath) {
			_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "netdata")
			// Guardar configuración para próxima activación
			if err := os.MkdirAll(filepath.Dir(netdataConfPath), 0o755); err == nil {
				_ = os.WriteFile(netdataConfPath, []byte(modules.RenderNetdataConfig(cfg)), 0o644)
			}
		}
	}

	st := inspectModulesStatus(ctx, modules.Config{Netdata: cfg})
	return st.Netdata, nil
}

func applyFail2BanModule(ctx context.Context, cfg modules.Fail2BanConfig) (modules.Fail2BanStatus, error) {
	if err := modules.ValidateFail2BanConfig(&cfg); err != nil {
		return modules.Fail2BanStatus{}, err
	}

	if cfg.Enabled {
		if !fileExists(fail2banClientBinPath) {
			_ = aptUpdateNonInteractive(ctx)
			if err := aptInstallNonInteractive(ctx, "fail2ban"); err != nil {
				return modules.Fail2BanStatus{}, err
			}
		}
		if err := os.MkdirAll(filepath.Dir(fail2banFilterPath), 0o755); err != nil {
			return modules.Fail2BanStatus{}, fmt.Errorf("mkdir filter.d: %w", err)
		}
		if err := os.WriteFile(fail2banFilterPath, []byte(modules.RenderFail2BanFilter()), 0o644); err != nil {
			return modules.Fail2BanStatus{}, fmt.Errorf("write filter servermail.conf: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(fail2banJailLocalPath), 0o755); err != nil {
			return modules.Fail2BanStatus{}, fmt.Errorf("mkdir jail.d: %w", err)
		}
		if err := os.WriteFile(fail2banJailLocalPath, []byte(modules.RenderFail2BanJailLocal(cfg)), 0o644); err != nil {
			return modules.Fail2BanStatus{}, fmt.Errorf("write servermail.local: %w", err)
		}
		_ = runCmd(ctx, 20*time.Second, "systemctl", "enable", "fail2ban")
		if err := runCmd(ctx, 30*time.Second, "systemctl", "restart", "fail2ban"); err != nil {
			return modules.Fail2BanStatus{}, fmt.Errorf("restart fail2ban: %w", err)
		}
	} else {
		if fileExists(fail2banClientBinPath) {
			_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "fail2ban")
			if err := os.MkdirAll(filepath.Dir(fail2banJailLocalPath), 0o755); err == nil {
				_ = os.WriteFile(fail2banJailLocalPath, []byte(modules.RenderFail2BanJailLocal(cfg)), 0o644)
			}
		}
	}

	st := inspectModulesStatus(ctx, modules.Config{Fail2Ban: cfg})
	return st.Fail2Ban, nil
}

func unboundConfDropInPath() string {
	if st, err := os.Stat("/etc/unbound/unbound.conf.d"); err == nil && st.IsDir() {
		return "/etc/unbound/unbound.conf.d/99-servermail.conf"
	}
	if distro.Detect().IsRPM() {
		return "/etc/unbound/conf.d/99-servermail.conf"
	}
	return "/etc/unbound/unbound.conf.d/99-servermail.conf"
}

func unboundMainHasInterface() bool {
	b, err := os.ReadFile("/etc/unbound/unbound.conf")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "interface:") {
			return true
		}
	}
	return false
}

func removeManagedRspamdDNSOptions(ctx context.Context) {
	b, err := os.ReadFile(rspamdLocalOptionsPath)
	if err != nil {
		return
	}
	if strings.Contains(string(b), servermailManagedTag) {
		_ = os.Remove(rspamdLocalOptionsPath)
		if err := runCmd(ctx, 15*time.Second, "systemctl", "reload", "rspamd"); err != nil {
			_ = runCmd(ctx, 20*time.Second, "systemctl", "restart", "rspamd")
		}
	}
}

func testUnboundLocalDNS(ctx context.Context) error {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			if network == "" {
				network = "udp"
			}
			d := &net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(dCtx, network, unboundListenAddr)
		},
	}
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := resolver.LookupHost(qCtx, "one.one.one.one")
		cancel()
		if err == nil && len(addrs) > 0 {
			return nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("Unbound arrancó pero no respondió a la prueba DNS local en %s: %v", unboundListenAddr, lastErr)
		case <-time.After(1 * time.Second):
		}
	}
	return fmt.Errorf("Unbound arrancó pero no respondió a la prueba DNS local en %s: %v", unboundListenAddr, lastErr)
}

func applyUnboundModule(ctx context.Context, cfg modules.UnboundConfig) (modules.UnboundStatus, error) {
	if err := modules.ValidateUnboundConfig(&cfg); err != nil {
		return modules.UnboundStatus{}, err
	}

	confPath := unboundConfDropInPath()
	if cfg.Enabled {
		if !fileExists(unboundBinPath) {
			_ = aptUpdateNonInteractive(ctx)
			pkgs := []string{"unbound", "dns-root-data"}
			if distro.Detect().IsRPM() {
				pkgs = []string{"unbound"}
			}
			if err := aptInstallNonInteractive(ctx, pkgs...); err != nil {
				return modules.UnboundStatus{}, err
			}
			confPath = unboundConfDropInPath()
		}

		if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
			return modules.UnboundStatus{}, fmt.Errorf("mkdir unbound conf dir: %w", err)
		}
		// En Debian/Ubuntu, desactivar el hook resolvconf+unbound para que Unbound resuelva
		// de forma recursiva directa (sin reenviar a los DNS compartidos del proveedor que bloquea Spamhaus)
		// y sin sobreescribir /etc/resolv.conf del sistema.
		if !distro.Detect().IsRPM() {
			if st, err := os.Stat("/etc/default"); err == nil && st.IsDir() {
				envContent := servermailManagedTag + " — Módulo Unbound (Resolver DNS Local)\n" +
					"USE_RESOLVCONF_FORWARDS=false\n" +
					"RESOLVCONF=false\n"
				_ = os.WriteFile(unboundDefaultEnvPath, []byte(envContent), 0o644)
			}
			_ = runCmd(ctx, 10*time.Second, "systemctl", "disable", "--now", "unbound-resolvconf")
			if _, err := exec.LookPath("resolvconf"); err == nil {
				_ = runCmd(ctx, 10*time.Second, "resolvconf", "-d", "lo.unbound")
			}
		}
		includeIface := !unboundMainHasInterface()
		if err := os.WriteFile(confPath, []byte(modules.RenderUnboundConfig(cfg, includeIface)), 0o644); err != nil {
			return modules.UnboundStatus{}, fmt.Errorf("write %s: %w", confPath, err)
		}

		if _, err := exec.LookPath("unbound-checkconf"); err == nil {
			if err := runCmd(ctx, 15*time.Second, "unbound-checkconf"); err != nil {
				_ = os.Remove(confPath)
				return modules.UnboundStatus{}, fmt.Errorf("validación unbound-checkconf fallida: %w", err)
			}
		}

		// En sistemas RPM recién instalados, asegurar el ancla DNSSEC antes del primer arranque en frío
		if distro.Detect().IsRPM() && !fileExists("/var/lib/unbound/root.key") {
			if _, err := exec.LookPath("unbound-anchor"); err == nil {
				_ = runCmd(ctx, 15*time.Second, "unbound-anchor", "-a", "/var/lib/unbound/root.key")
			}
		}

		_ = runCmd(ctx, 20*time.Second, "systemctl", "enable", "unbound")
		if err := runCmd(ctx, 30*time.Second, "systemctl", "restart", "unbound"); err != nil {
			return modules.UnboundStatus{}, fmt.Errorf("restart unbound: %w", err)
		}
		// Limpiar cualquier forwarder en memoria que hubiera inyectado resolvconf previamente
		if _, err := exec.LookPath("unbound-control"); err == nil {
			_ = runCmd(ctx, 10*time.Second, "unbound-control", "-q", "forward", "off")
		}

		// Verificar resolución real en 127.0.0.1:53 antes de integrar con Rspamd
		if err := testUnboundLocalDNS(ctx); err != nil {
			removeManagedRspamdDNSOptions(ctx)
			return modules.UnboundStatus{}, err
		}

		if cfg.IntegrateRspamd {
			if err := os.MkdirAll(filepath.Dir(rspamdLocalOptionsPath), 0o755); err != nil {
				return modules.UnboundStatus{}, fmt.Errorf("mkdir /etc/rspamd/local.d: %w", err)
			}
			if err := os.WriteFile(rspamdLocalOptionsPath, []byte(modules.RenderRspamdDNSOptions()), 0o644); err != nil {
				return modules.UnboundStatus{}, fmt.Errorf("write %s: %w", rspamdLocalOptionsPath, err)
			}
			if _, err := exec.LookPath("rspamadm"); err == nil {
				if err := runCmd(ctx, 15*time.Second, "rspamadm", "configtest"); err != nil {
					_ = os.Remove(rspamdLocalOptionsPath)
					return modules.UnboundStatus{}, fmt.Errorf("rspamadm configtest tras configurar Unbound: %w", err)
				}
			}
			if err := runCmd(ctx, 15*time.Second, "systemctl", "reload", "rspamd"); err != nil {
				_ = runCmd(ctx, 20*time.Second, "systemctl", "restart", "rspamd")
			}
		} else {
			removeManagedRspamdDNSOptions(ctx)
		}
	} else {
		removeManagedRspamdDNSOptions(ctx)
		if fileExists(unboundBinPath) {
			_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "unbound")
		}
	}

	st := inspectModulesStatus(ctx, modules.Config{Unbound: cfg})
	return st.Unbound, nil
}

func uninstallOptionalModule(ctx context.Context, modName string) error {
	switch strings.ToLower(strings.TrimSpace(modName)) {
	case "fail2ban":
		_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "fail2ban")
		_ = os.Remove(fail2banJailLocalPath)
		_ = os.Remove(fail2banFilterPath)
		if _, ok := dpkgVersion(ctx, "fail2ban"); ok {
			if err := aptPurgeNonInteractive(ctx, "fail2ban"); err != nil {
				return err
			}
		}
		return nil

	case "logwatch":
		_ = os.Remove(logwatchDailyCron)
		_ = os.Remove(logwatchWeeklyCron)
		_ = os.Remove(logwatchConfPath)
		if _, ok := dpkgVersion(ctx, "logwatch"); ok {
			if err := aptPurgeNonInteractive(ctx, "logwatch"); err != nil {
				return err
			}
		}
		return nil

	case "netdata":
		_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "netdata")
		pkgs := make([]string, 0, 3)
		for _, p := range []string{"netdata", "netdata-repo", "netdata-repo-edge"} {
			if _, ok := dpkgVersion(ctx, p); ok {
				pkgs = append(pkgs, p)
			}
		}
		if len(pkgs) > 0 {
			if err := aptPurgeNonInteractive(ctx, pkgs...); err != nil {
				return err
			}
		}
		_ = os.Remove(netdataAptListPath)
		_ = os.Remove(netdataKeyringPath)
		_ = os.Remove(netdataYumRepoPath)
		_ = os.Remove(netdataConfPath)
		_ = os.Remove(netdataOptOutPath)
		_ = aptUpdateNonInteractive(ctx)
		return nil

	case "unbound":
		removeManagedRspamdDNSOptions(ctx)
		_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "unbound")
		_ = runCmd(ctx, 10*time.Second, "systemctl", "disable", "--now", "unbound-resolvconf")
		if _, err := exec.LookPath("resolvconf"); err == nil {
			_ = runCmd(ctx, 10*time.Second, "resolvconf", "-d", "lo.unbound")
		}
		_ = os.Remove("/etc/unbound/unbound.conf.d/99-servermail.conf")
		_ = os.Remove("/etc/unbound/conf.d/99-servermail.conf")
		if b, err := os.ReadFile(unboundDefaultEnvPath); err == nil && strings.Contains(string(b), servermailManagedTag) {
			_ = os.Remove(unboundDefaultEnvPath)
		}
		if _, ok := dpkgVersion(ctx, "unbound"); ok {
			if err := aptPurgeNonInteractive(ctx, "unbound"); err != nil {
				return err
			}
		}
		return nil

	case "clamav":
		removeManagedRspamdAntivirus(ctx)
		unit, _ := detectClamAVUnitAndSocket()
		_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", unit)
		_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", "clamav-freshclam")
		var pkgs []string
		for _, p := range []string{"clamav-daemon", "clamav-freshclam", "clamd", "clamav-update"} {
			if _, ok := dpkgVersion(ctx, p); ok {
				pkgs = append(pkgs, p)
			}
		}
		if len(pkgs) > 0 {
			if err := aptPurgeNonInteractive(ctx, pkgs...); err != nil {
				return err
			}
		}
		return nil

	default:
		return fmt.Errorf("módulo no soportado: %q (usa fail2ban, logwatch, netdata, unbound o clamav)", modName)
	}
}

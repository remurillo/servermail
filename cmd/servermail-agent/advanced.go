package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/distro"
	"servermail.es/servermail/internal/ldapcfg"
	"servermail.es/servermail/internal/quarantine"
	"servermail.es/servermail/internal/rspamdpolicy"
	"servermail.es/servermail/internal/sysconfig"
	"servermail.es/servermail/internal/syshealth"
	"servermail.es/servermail/internal/webmail"
)

func syncRspamdPolicy(ctx context.Context, snap rspamdpolicy.PolicySnapshot) error {
	paths := rspamdpolicy.DefaultPaths()
	if err := rspamdpolicy.WriteAll(paths, snap); err != nil {
		return err
	}
	if u, err := user.Lookup("_rspamd"); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = filepath.Walk(paths.MapsDir, func(p string, _ os.FileInfo, err error) error {
			if err == nil {
				_ = os.Chown(p, uid, gid)
			}
			return nil
		})
	}
	// Gestionar cron de auto-limpieza Trash/Junk (doveadm expunge)
	const expungeCronPath = "/etc/cron.d/servermail-expunge"
	if cronBody := rspamdpolicy.RenderExpungeCron(snap.Global.TrashRetentionDays, snap.Global.JunkRetentionDays); cronBody != "" {
		if _, err := os.Stat("/etc/cron.d"); err == nil {
			_ = os.WriteFile(expungeCronPath, []byte(cronBody), 0o644)
		}
	} else {
		_ = os.Remove(expungeCronPath)
	}
	// Aplicar límites Postfix si están configurados en la política global
	if snap.Global.Throttle.Enabled {
		if snap.Global.Throttle.MaxMessageSizeMB > 0 {
			sizeBytes := uint64(snap.Global.Throttle.MaxMessageSizeMB) * 1024 * 1024
			_ = runCmd(ctx, 10*time.Second, "postconf", "-e", fmt.Sprintf("message_size_limit=%d", sizeBytes))
		}
		if snap.Global.Throttle.MaxRecipients > 0 {
			_ = runCmd(ctx, 10*time.Second, "postconf", "-e", fmt.Sprintf("smtpd_recipient_limit=%d", snap.Global.Throttle.MaxRecipients))
		}
		_ = reloadServices(ctx, []string{"postfix"})
	}
	if _, err := exec.LookPath("rspamadm"); err == nil {
		if err := runCmd(ctx, 15*time.Second, "rspamadm", "configtest"); err != nil {
			return fmt.Errorf("rspamadm configtest: %w", err)
		}
	}
	return reloadServices(ctx, []string{"rspamd"})
}

func writeSieveVacation(ctx context.Context, p agentproto.SieveVacationPayload) error {
	if p.Email == "" || !strings.Contains(p.Email, "@") || strings.ContainsAny(p.Email, " /\\..") {
		return fmt.Errorf("email inválido para sieve: %s", p.Email)
	}
	base := strings.TrimSpace(p.StorageBase)
	if base == "" {
		base = "/var/vmail"
	}
	// Garantizar que se escribe estrictamente dentro de /var/vmail
	absBase, err := filepath.Abs(base)
	if err != nil || absBase != "/var/vmail" {
		return fmt.Errorf("storage_base no permitido: %s", base)
	}
	maildir := strings.Trim(strings.TrimSpace(p.Maildir), "/")
	if maildir == "" || strings.Contains(maildir, "..") {
		parts := strings.SplitN(strings.ToLower(p.Email), "@", 2)
		maildir = filepath.Join(parts[1], parts[0])
	}
	homeDir := filepath.Clean(filepath.Join(absBase, maildir))
	rel, err := filepath.Rel(absBase, homeDir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("ruta maildir fuera de /var/vmail")
	}
	sieveDir := filepath.Join(homeDir, "sieve")
	scriptPath := filepath.Join(sieveDir, "servermail-vacation.sieve")
	activeLink := filepath.Join(homeDir, ".dovecot.sieve")

	if err := os.MkdirAll(sieveDir, 0o700); err != nil {
		return fmt.Errorf("mkdir sieve dir: %w", err)
	}
	if !p.Enabled {
		_ = os.Remove(scriptPath)
		if target, err := os.Readlink(activeLink); err == nil && strings.Contains(target, "servermail-vacation.sieve") {
			_ = os.Remove(activeLink)
		}
		return nil
	}
	if err := os.WriteFile(scriptPath, []byte(p.Script), 0o600); err != nil {
		return fmt.Errorf("write sieve script: %w", err)
	}
	_ = os.Remove(activeLink)
	_ = os.Symlink(scriptPath, activeLink)

	if u, err := user.Lookup("vmail"); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Chown(homeDir, uid, gid)
		_ = os.Chown(sieveDir, uid, gid)
		_ = os.Chown(scriptPath, uid, gid)
		_ = os.Lchown(activeLink, uid, gid)
	}
	if _, err := exec.LookPath("sievec"); err == nil {
		_ = runCmd(ctx, 10*time.Second, "sievec", scriptPath)
	}
	return nil
}

func getMailboxQuota(ctx context.Context, email string) (agentproto.QuotaGetResult, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\n\r/\\") {
		return agentproto.QuotaGetResult{}, fmt.Errorf("email inválido: %s", email)
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "doveadm", "-f", "tab", "quota", "get", "-u", email).CombinedOutput()
	if err != nil {
		return agentproto.QuotaGetResult{}, fmt.Errorf("doveadm quota get: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	res := agentproto.QuotaGetResult{Email: email}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) < 4 {
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(fields[1]))
		val, _ := strconv.ParseInt(strings.TrimSpace(fields[2]), 10, 64)
		lim, _ := strconv.ParseInt(strings.TrimSpace(fields[3]), 10, 64)
		switch kind {
		case "STORAGE":
			res.UsedBytes = val * 1024
			res.QuotaBytes = lim * 1024
		case "MESSAGE":
			res.Messages = val
		}
	}
	return res, nil
}

func releaseQuarantineFile(ctx context.Context, p agentproto.QuarantineReleasePayload) error {
	safePath, err := quarantine.ValidatePath(quarantine.DefaultDir, p.StoragePath)
	if err != nil {
		return err
	}
	rcpt := strings.TrimSpace(p.Recipient)
	if rcpt == "" || !strings.Contains(rcpt, "@") || strings.ContainsAny(rcpt, " \t\n\r") {
		return fmt.Errorf("destinatario inválido: %s", rcpt)
	}
	sender := strings.TrimSpace(p.Sender)
	if strings.ContainsAny(sender, " \t\n\r") {
		sender = ""
	}
	raw, err := os.ReadFile(safePath)
	if err != nil {
		return fmt.Errorf("leer correo en cuarentena: %w", err)
	}
	args := []string{"-i"}
	if sender != "" {
		args = append(args, "-f", sender)
	}
	args = append(args, "--", rcpt)

	cmdCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "sendmail", args...)
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sendmail release: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func deleteQuarantineFile(storagePath string) error {
	safePath, err := quarantine.ValidatePath(quarantine.DefaultDir, storagePath)
	if err != nil {
		return err
	}
	if err := os.Remove(safePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func detectPHPFPM() string {
	return distro.DetectPHPFPMSocket()
}

func isSystemdActive(ctx context.Context, unit string) bool {
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "systemctl", "is-active", unit).CombinedOutput()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

func startPHPFPM(ctx context.Context) {
	seen := make(map[string]bool)
	for _, pat := range []string{
		"/lib/systemd/system/php*-fpm.service",
		"/usr/lib/systemd/system/php*-fpm.service",
		"/usr/lib/systemd/system/php-fpm.service",
	} {
		services, _ := filepath.Glob(pat)
		for _, s := range services {
			unit := filepath.Base(s)
			if seen[unit] {
				continue
			}
			seen[unit] = true
			_ = runCmd(ctx, 20*time.Second, "systemctl", "enable", "--now", unit)
		}
	}
}

func pkgInstallNonInteractive(ctx context.Context, pkgs ...string) error {
	pm := distro.PackageManager()
	if pm == "" {
		return fmt.Errorf("no se encontró apt-get ni dnf/yum en este sistema")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 480*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if pm == "apt-get" {
		args := append([]string{
			"install", "-y", "--no-install-recommends",
			"-o", "Acquire::Retries=3",
			"-o", "Acquire::http::Timeout=60",
			"-o", "Acquire::https::Timeout=60",
		}, pkgs...)
		cmd = exec.CommandContext(cmdCtx, "apt-get", args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	} else {
		args := append([]string{"install", "-y", "--setopt=install_weak_deps=False"}, pkgs...)
		cmd = exec.CommandContext(cmdCtx, pm, args...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s install %v: %v (%s)", pm, pkgs, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func aptInstallNonInteractive(ctx context.Context, pkgs ...string) error {
	return pkgInstallNonInteractive(ctx, pkgs...)
}

func detectSOGoUnit() string {
	for _, unit := range []string{"sogod", "sogo"} {
		for _, dir := range []string{"/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system"} {
			if _, err := os.Stat(filepath.Join(dir, unit+".service")); err == nil {
				return unit
			}
		}
	}
	if distro.Detect().IsRPM() {
		return "sogod"
	}
	return "sogo"
}

func ensureSOGoRPMRepo(ctx context.Context) error {
	d := distro.Detect()
	if !d.IsRPM() {
		return nil
	}
	var repoPath, repoContent string
	if d.ID == "fedora" {
		repoPath = "/etc/yum.repos.d/servermail-sogo-fedora.repo"
		repoContent = `[copr:copr.fedorainfracloud.org:clang:sogo]
name=SOGo para Fedora (COPR clang/sogo)
baseurl=https://download.copr.fedorainfracloud.org/results/clang/sogo/fedora-$releasever-$basearch/
type=rpm-md
skip_if_unavailable=True
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/clang/sogo/pubkey.gpg
repo_gpgcheck=0
enabled=1
`
	} else {
		// En AlmaLinux / Rocky / RHEL, SOGo requiere libmemcached (provisto por libmemcached-awesome-tools en CRB).
		elMajor := strings.SplitN(d.VersionID, ".", 2)[0]
		if elMajor == "" {
			elMajor = "9"
		}
		if pm := distro.PackageManager(); pm != "" {
			_ = runCmd(ctx, 30*time.Second, pm, "install", "-y", "dnf-command(config-manager)")
			if d.ID == "ol" {
				_ = runCmd(ctx, 30*time.Second, pm, "config-manager", "--set-enabled", "ol"+elMajor+"_codeready_builder")
			} else {
				_ = runCmd(ctx, 30*time.Second, pm, "config-manager", "--set-enabled", "crb")
			}
		}
		// Comprobar si upstream packages.sogo.nu ya publica paquetes para esta versión mayor EL (p. ej. EL10).
		checkURL := fmt.Sprintf("https://packages.sogo.nu/nightly/5/rhel/%s/x86_64/repodata/repomd.xml", elMajor)
		client := &http.Client{Timeout: 10 * time.Second}
		if req, err := http.NewRequestWithContext(ctx, http.MethodHead, checkURL, nil); err == nil {
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusNotFound {
					return fmt.Errorf("SOGo todavía no publica paquetes RPM oficiales para RHEL/AlmaLinux %s en packages.sogo.nu (usa Roundcube o SnappyMail en EL%s, o AlmaLinux 9 para SOGo)", elMajor, elMajor)
				}
			}
		}
		repoPath = "/etc/yum.repos.d/servermail-sogo-el.repo"
		repoContent = `[sogo-servermail]
name=SOGo Repository (gestionado por ServerMail)
baseurl=https://packages.sogo.nu/nightly/5/rhel/$releasever/$basearch/
enabled=1
gpgcheck=0
`
	}
	if err := os.MkdirAll(filepath.Dir(repoPath), 0o755); err != nil {
		return fmt.Errorf("mkdir /etc/yum.repos.d: %w", err)
	}
	if err := os.WriteFile(repoPath, []byte(repoContent), 0o644); err != nil {
		return fmt.Errorf("write sogo repo: %w", err)
	}
	return aptUpdateNonInteractive(ctx)
}

func randomHexString(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "ServerMailRoundcubeKey24"
	}
	return hex.EncodeToString(b)
}

func applySELinuxRWContext(ctx context.Context, dir string) {
	if _, err := exec.LookPath("semanage"); err == nil {
		pattern := strings.TrimRight(dir, "/") + "(/.*)?"
		if err := runCmd(ctx, 15*time.Second, "semanage", "fcontext", "-a", "-t", "httpd_sys_rw_content_t", pattern); err != nil {
			_ = runCmd(ctx, 15*time.Second, "semanage", "fcontext", "-m", "-t", "httpd_sys_rw_content_t", pattern)
		}
	}
	if _, err := exec.LookPath("restorecon"); err == nil {
		_ = runCmd(ctx, 15*time.Second, "restorecon", "-RF", dir)
	}
}

const (
	sogoKeyringPath = "/etc/apt/keyrings/sogo.gpg"
	sogoAptListPath = "/etc/apt/sources.list.d/sogo-servermail.list"
)

// ensureSOGoAPTRepo configura el repositorio oficial firmado de SOGo (packages.sogo.nu)
// en Debian/Ubuntu cuando el paquete sogo no existe en los repos base (p. ej. Ubuntu 24.04 noble).
func ensureSOGoAPTRepo(ctx context.Context) error {
	if _, err := exec.LookPath("gpg"); err != nil {
		_ = aptInstallNonInteractive(ctx, "gnupg", "ca-certificates")
	}
	if err := os.MkdirAll(filepath.Dir(sogoKeyringPath), 0o755); err != nil {
		return fmt.Errorf("mkdir keyrings: %w", err)
	}

	keyURLs := []string{
		"https://keys.openpgp.org/vks/v1/by-fingerprint/74FFC6D72B925A34B5D356BDF8A27B36A6E2EAE9",
		"https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x74FFC6D72B925A34B5D356BDF8A27B36A6E2EAE9",
	}
	httpClient := &http.Client{Timeout: 30 * time.Second}
	var keyBytes []byte
	var lastErr error
	for _, u := range keyURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && readErr == nil && len(body) > 100 {
			keyBytes = body
			break
		}
		lastErr = fmt.Errorf("HTTP %d descargando clave GPG SOGo (%s)", resp.StatusCode, u)
	}
	if len(keyBytes) == 0 {
		return fmt.Errorf("descargar clave GPG oficial de SOGo: %v", lastErr)
	}

	dearmorCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(dearmorCtx, "gpg", "--dearmor", "--yes", "-o", sogoKeyringPath)
	cmd.Stdin = bytes.NewReader(keyBytes)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("gpg --dearmor clave SOGo: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(sogoKeyringPath, 0o644)

	distroID, codename := detectOSRelease()
	repoLine := fmt.Sprintf("# Repositorio oficial SOGo (gestionado por ServerMail)\ndeb [signed-by=%s] https://packages.sogo.nu/nightly/5/%s %s %s\n",
		sogoKeyringPath, distroID, codename, codename)
	if err := os.WriteFile(sogoAptListPath, []byte(repoLine), 0o644); err != nil {
		return fmt.Errorf("write sogo apt list: %w", err)
	}
	return aptUpdateNonInteractive(ctx)
}

func inspectWebmailStatus(ctx context.Context, cfg webmail.ServerConfig) webmail.ServerStatus {
	p := webmail.DefaultPaths()
	phpSock := detectPHPFPM()
	_, rcInstalled := os.Stat(filepath.Join(p.RoundcubeRoot, "index.php"))
	_, sogoInstalled := os.Stat("/usr/sbin/sogod")
	_, snappyInstalled := os.Stat(filepath.Join(p.SnappyMailRoot, "index.php"))

	allowed := cfg.AllowedIPs
	if allowed == nil {
		allowed = []string{}
	}
	return webmail.ServerStatus{
		DefaultEngine:      cfg.DefaultEngine,
		EnableFail2Ban:     cfg.EnableFail2Ban,
		SOGoIsolateDomains: cfg.SOGoIsolateDomains,
		RestrictByIP:       cfg.RestrictByIP,
		AllowedIPs:     allowed,
		PHPFPMDetected: phpSock,
		Roundcube: webmail.EngineStatus{
			Engine:        webmail.EngineRoundcube,
			Installed:     rcInstalled == nil,
			Enabled:       cfg.RoundcubeEnabled,
			ServiceActive: rcInstalled == nil && phpSock != "",
			PathHint:      "/webmail",
		},
		SOGo: webmail.EngineStatus{
			Engine:        webmail.EngineSOGo,
			Installed:     sogoInstalled == nil,
			Enabled:       cfg.SOGoEnabled,
			ServiceActive: isSystemdActive(ctx, detectSOGoUnit()),
			PathHint:      "/SOGo",
		},
		SnappyMail: webmail.EngineStatus{
			Engine:        webmail.EngineSnappyMail,
			Installed:     snappyInstalled == nil,
			Enabled:       cfg.SnappyMailEnabled,
			ServiceActive: snappyInstalled == nil && phpSock != "",
			PathHint:      "/webmail",
		},
	}
}

func configureWebmail(ctx context.Context, cfg webmail.ServerConfig) (webmail.ServerStatus, error) {
	if err := webmail.ValidateServerConfig(&cfg); err != nil {
		return webmail.ServerStatus{}, err
	}
	p := webmail.DefaultPaths()

	// 1. Roundcube (Debian/Ubuntu apt o Fedora/RHEL dnf + SQLite3 + tema Elastic + ManageSieve)
	isRPM := distro.Detect().IsRPM()
	if cfg.RoundcubeEnabled {
		if _, err := os.Stat(filepath.Join(p.RoundcubeRoot, "index.php")); os.IsNotExist(err) {
			var rcPkgs []string
			if isRPM {
				rcPkgs = []string{"roundcubemail", "php-fpm", "php-intl", "php-xml", "php-mbstring", "php-pdo", "php-zip"}
			} else {
				rcPkgs = []string{"roundcube-core", "roundcube-sqlite3", "roundcube-plugins", "php-fpm", "php-intl", "php-xml", "php-mbstring", "php-curl", "php-zip", "php-sqlite3"}
			}
			if err := pkgInstallNonInteractive(ctx, rcPkgs...); err != nil {
				return webmail.ServerStatus{}, err
			}
			p.RoundcubeRoot, p.RoundcubeConfDir = distro.RoundcubeDirs()
		}
		startPHPFPM(ctx)
		phpUser := distro.PHPFPMUser()
		if err := os.MkdirAll(filepath.Join(p.RoundcubeConfDir, "conf.d"), 0o755); err == nil {
			dropin := filepath.Join(p.RoundcubeConfDir, "conf.d", "99-servermail.php")
			_ = os.WriteFile(dropin, []byte(webmail.RenderRoundcubeConfig()), 0o640)
			if u, err := user.Lookup(phpUser); err == nil {
				gid, _ := strconv.Atoi(u.Gid)
				_ = os.Chown(dropin, 0, gid)
			}
			mainCfg := filepath.Join(p.RoundcubeConfDir, "config.inc.php")
			if b, err := os.ReadFile(mainCfg); err == nil {
				if !strings.Contains(string(b), "99-servermail.php") {
					incLine := fmt.Sprintf("\n// ServerMail auto-config\nif (file_exists('%s')) { require '%s'; }\n", dropin, dropin)
					_ = os.WriteFile(mainCfg, append(b, []byte(incLine)...), 0o640)
				}
			} else if os.IsNotExist(err) && isRPM {
				// En paquetes RPM/EPEL (AlmaLinux/Rocky/Fedora) roundcubemail solo incluye config.inc.php.sample.
				// Generamos config.inc.php con SQLite3 local y des_key aleatoria para arranque inmediato sin MySQL.
				rcDataDir := "/var/lib/roundcubemail"
				_ = os.MkdirAll(rcDataDir, 0o770)
				if u, err := user.Lookup(phpUser); err == nil {
					gid, _ := strconv.Atoi(u.Gid)
					_ = os.Chown(rcDataDir, 0, gid)
				}
				applySELinuxRWContext(ctx, rcDataDir)
				desKey := randomHexString(12)
				bootstrapCfg := fmt.Sprintf("<?php\n// Generado automáticamente por ServerMail (SQLite3 local)\n$config['db_dsnw'] = 'sqlite:////var/lib/roundcubemail/sqlite.db?mode=0640';\n$config['des_key'] = '%s';\nif (file_exists('%s')) { require '%s'; }\n", desKey, dropin, dropin)
				_ = os.WriteFile(mainCfg, []byte(bootstrapCfg), 0o640)
			}
			if u, err := user.Lookup(phpUser); err == nil {
				gid, _ := strconv.Atoi(u.Gid)
				_ = os.Chown(mainCfg, 0, gid)
			}
			if isRPM {
				if _, err := exec.LookPath("restorecon"); err == nil {
					_ = runCmd(ctx, 10*time.Second, "restorecon", "-RF", p.RoundcubeConfDir)
				}
			}
		}
		_ = os.MkdirAll("/var/log/roundcube", 0o750)
		if f, err := os.OpenFile("/var/log/roundcube/errors.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
			_ = f.Close()
			if u, err := user.Lookup(phpUser); err == nil {
				uid, _ := strconv.Atoi(u.Uid)
				gid, _ := strconv.Atoi(u.Gid)
				_ = os.Chown("/var/log/roundcube/errors.log", uid, gid)
			}
		}
	}

	// 2. SOGo (Debian/Ubuntu apt o Fedora/RHEL dnf + sogo-activesync + memcached + MariaDB sogo_view {SSHA512})
	if cfg.SOGoEnabled {
		if _, err := os.Stat("/usr/sbin/sogod"); os.IsNotExist(err) {
			if isRPM {
				if !aptHasCandidate(ctx, "sogo") {
					if err := ensureSOGoRPMRepo(ctx); err != nil {
						return webmail.ServerStatus{}, err
					}
				}
				sogoPkgs := []string{"sogo", "sope49-gdl1-mysql", "memcached"}
				if aptHasCandidate(ctx, "sogo-activesync") {
					sogoPkgs = append(sogoPkgs, "sogo-activesync")
				}
				if err := pkgInstallNonInteractive(ctx, sogoPkgs...); err != nil {
					return webmail.ServerStatus{}, err
				}
			} else {
				if !aptHasCandidate(ctx, "sogo") {
					if err := ensureSOGoAPTRepo(ctx); err != nil {
						return webmail.ServerStatus{}, err
					}
				}
				sogoPkgs := []string{"sogo", "memcached"}
				if aptHasCandidate(ctx, "sope4.9-gdl1-mysql") {
					sogoPkgs = append(sogoPkgs, "sope4.9-gdl1-mysql")
				}
				if aptHasCandidate(ctx, "sogo-activesync") {
					sogoPkgs = append(sogoPkgs, "sogo-activesync")
				}
				if err := pkgInstallNonInteractive(ctx, sogoPkgs...); err != nil {
					return webmail.ServerStatus{}, err
				}
			}
		} else if _, installed := dpkgVersion(ctx, "sogo-activesync"); !installed && aptHasCandidate(ctx, "sogo-activesync") {
			// Si SOGo ya estaba instalado de una versión previa, instalar el módulo Exchange ActiveSync
			_ = pkgInstallNonInteractive(ctx, "sogo-activesync")
		}
		if err := os.MkdirAll(filepath.Dir(p.SOGoConfFile), 0o755); err != nil {
			return webmail.ServerStatus{}, err
		}
		if err := os.WriteFile(p.SOGoConfFile, []byte(webmail.RenderSOGoConfigWithOptions(cfg.DBUser, cfg.DBPass, cfg.DBName, cfg.SOGoIsolateDomains)), 0o640); err != nil {
			return webmail.ServerStatus{}, fmt.Errorf("write sogo.conf: %w", err)
		}
		// Fijar PREFORK=15 en /etc/default/sogo (Debian/Ubuntu) o /etc/sysconfig/sogo (RHEL/Fedora)
		// para que la unidad systemd no limite sogod a 3 workers y bloquee Exchange ActiveSync.
		sogoEnvPath := "/etc/default/sogo"
		if isRPM {
			sogoEnvPath = "/etc/sysconfig/sogo"
		}
		_ = os.MkdirAll(filepath.Dir(sogoEnvPath), 0o755)
		_ = os.WriteFile(sogoEnvPath, []byte(webmail.RenderSOGoEnvFile(webmail.SOGoDefaultWorkers)), 0o644)
		// Activar cron de expiración de sesiones y alarmas por email de SOGo
		if _, err := os.Stat("/etc/cron.d"); err == nil {
			_ = os.WriteFile("/etc/cron.d/servermail-sogo", []byte(webmail.RenderSOGoCron()), 0o644)
		}
		_ = os.MkdirAll("/var/log/sogo", 0o750)
		if f, err := os.OpenFile("/var/log/sogo/sogo.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
			_ = f.Close()
		}
		if u, err := user.Lookup("sogo"); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(p.SOGoConfFile, 0, gid)
			_ = os.Chown("/var/log/sogo", uid, gid)
			_ = os.Chown("/var/log/sogo/sogo.log", uid, gid)
		}
		if _, err := exec.LookPath("restorecon"); err == nil {
			_ = runCmd(ctx, 10*time.Second, "restorecon", "-RF", "/etc/sogo", "/var/log/sogo")
		}
		_ = runCmd(ctx, 20*time.Second, "systemctl", "enable", "--now", "memcached")
		sogoUnit := detectSOGoUnit()
		if err := runCmd(ctx, 30*time.Second, "systemctl", "enable", sogoUnit); err == nil {
			if err := runCmd(ctx, 30*time.Second, "systemctl", "restart", sogoUnit); err != nil {
				return webmail.ServerStatus{}, fmt.Errorf("restart %s: %w", sogoUnit, err)
			}
		}
	} else if _, err := os.Stat("/usr/sbin/sogod"); err == nil {
		// Si SOGo está instalado pero desactivado (OFF), detener el servicio y retirar su cron
		_ = os.Remove("/etc/cron.d/servermail-sogo")
		_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", detectSOGoUnit())
	}

	// 3. SnappyMail (descarga oficial automática si falta + PHP-FPM)
	if cfg.SnappyMailEnabled {
		if detectPHPFPM() == "" {
			var phpPkgs []string
			if isRPM {
				phpPkgs = []string{"php-fpm", "php-mbstring", "php-xml", "php-zip", "curl", "tar"}
			} else {
				phpPkgs = []string{"php-fpm", "php-curl", "php-mbstring", "php-xml", "php-zip", "curl", "tar"}
			}
			if err := pkgInstallNonInteractive(ctx, phpPkgs...); err != nil {
				return webmail.ServerStatus{}, err
			}
		}
		startPHPFPM(ctx)
		if _, err := exec.LookPath("tar"); err != nil {
			_ = pkgInstallNonInteractive(ctx, "tar")
		}
		phpUser := distro.PHPFPMUser()
		if _, err := os.Stat(filepath.Join(p.SnappyMailRoot, "index.php")); os.IsNotExist(err) {
			if err := os.MkdirAll(p.SnappyMailRoot, 0o755); err != nil {
				return webmail.ServerStatus{}, err
			}
			dlCmd := fmt.Sprintf("curl -fsSL https://snappymail.eu/repository/latest.tar.gz | tar -xz -C %s", p.SnappyMailRoot)
			if err := runCmd(ctx, 90*time.Second, "bash", "-c", dlCmd); err != nil {
				return webmail.ServerStatus{}, fmt.Errorf("descargar snappymail: %w", err)
			}
			_ = os.MkdirAll(filepath.Join(p.SnappyMailRoot, "data/_data_/_default_/logs"), 0o750)
			if u, err := user.Lookup(phpUser); err == nil {
				uid, _ := strconv.Atoi(u.Uid)
				gid, _ := strconv.Atoi(u.Gid)
				_ = filepath.Walk(p.SnappyMailRoot, func(fp string, _ os.FileInfo, err error) error {
					if err == nil {
						_ = os.Chown(fp, uid, gid)
					}
					return nil
				})
			}
			if isRPM {
				applySELinuxRWContext(ctx, filepath.Join(p.SnappyMailRoot, "data"))
			}
		}
	}

	// 4. Regenerar todos los snippets Nginx de webmail (none, roundcube, sogo, snappymail) con control IP opcional
	p.SOGoResourcesDir = webmail.DetectSOGoResourcesDir()
	phpSock := detectPHPFPM()
	if err := webmail.WriteAllNginxSnippets(p, phpSock, cfg.RestrictByIP, cfg.AllowedIPs); err != nil {
		return webmail.ServerStatus{}, err
	}

	// Actualizar vhost base (sites-available en Debian/Ubuntu o conf.d en Fedora/RHEL) con el motor por defecto
	baseVhost := distro.NginxBaseVhostPath()
	if b, err := os.ReadFile(baseVhost); err == nil {
		lines := strings.Split(string(b), "\n")
		filtered := make([]string, 0, len(lines))
		for _, ln := range lines {
			if strings.Contains(ln, "servermail-webmail") {
				continue
			}
			filtered = append(filtered, ln)
		}
		s := strings.Join(filtered, "\n")
		if cfg.DefaultEngine != webmail.EngineNone {
			inc := fmt.Sprintf("    include /etc/nginx/snippets/%s;", webmail.SnippetFilename(cfg.DefaultEngine))
			if idx := strings.LastIndex(s, "}"); idx > 0 {
				s = s[:idx] + inc + "\n" + s[idx:]
			}
		}
		_ = os.WriteFile(baseVhost, []byte(s), 0o644)
	}

	// 5. Escribir filtros y jails Fail2Ban + validar Nginx + recargar servicios
	_ = webmail.WriteFail2BanConfigs(p, cfg)
	if err := runCmd(ctx, 10*time.Second, "nginx", "-t"); err != nil {
		return webmail.ServerStatus{}, fmt.Errorf("nginx -t tras configurar webmail: %w", err)
	}
	_ = reloadServices(ctx, []string{"nginx", "fail2ban"})
	return inspectWebmailStatus(ctx, cfg), nil
}

func uninstallWebmailEngine(ctx context.Context, engine string) error {
	p := webmail.DefaultPaths()
	isRPM := distro.Detect().IsRPM()
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case webmail.EngineRoundcube:
		var candidates []string
		if isRPM {
			candidates = []string{"roundcubemail"}
		} else {
			candidates = []string{"roundcube", "roundcube-core", "roundcube-sqlite3", "roundcube-plugins"}
		}
		var installed []string
		for _, pkg := range candidates {
			if _, ok := dpkgVersion(ctx, pkg); ok {
				installed = append(installed, pkg)
			}
		}
		if len(installed) > 0 {
			if err := aptPurgeNonInteractive(ctx, installed...); err != nil {
				return err
			}
		}
		_ = os.Remove("/etc/roundcube/conf.d/99-servermail.php")
		_ = os.Remove("/etc/roundcubemail/conf.d/99-servermail.php")
		_ = os.Remove("/var/log/roundcube/errors.log")
		return nil

	case webmail.EngineSOGo:
		_ = runCmd(ctx, 20*time.Second, "systemctl", "disable", "--now", detectSOGoUnit())
		var candidates []string
		if isRPM {
			candidates = []string{"sogo-activesync", "sogo", "sope49-gdl1-mysql"}
		} else {
			candidates = []string{"sogo-activesync", "sogo", "sope4.9-gdl1-mysql"}
		}
		var installed []string
		for _, pkg := range candidates {
			if _, ok := dpkgVersion(ctx, pkg); ok {
				installed = append(installed, pkg)
			}
		}
		if len(installed) > 0 {
			if err := aptPurgeNonInteractive(ctx, installed...); err != nil {
				return err
			}
		}
		_ = os.Remove(p.SOGoConfFile)
		_ = os.Remove("/etc/cron.d/servermail-sogo")
		_ = os.Remove("/etc/yum.repos.d/servermail-sogo-fedora.repo")
		_ = os.Remove("/etc/yum.repos.d/servermail-sogo-el.repo")
		_ = os.Remove(sogoAptListPath)
		_ = os.Remove(sogoKeyringPath)
		_ = os.Remove("/etc/yum.repos.d/servermail-sogo-el.repo")
		return nil

	case webmail.EngineSnappyMail:
		// Eliminar estrictamente /var/lib/snappymail
		if filepath.Clean(p.SnappyMailRoot) == "/var/lib/snappymail" {
			if err := os.RemoveAll(p.SnappyMailRoot); err != nil {
				return fmt.Errorf("remove snappymail dir: %w", err)
			}
		}
		return nil

	default:
		return fmt.Errorf("motor webmail no soportado para desinstalar: %q (usa roundcube, sogo o snappymail)", engine)
	}
}

var safeEmailLocalRe = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+$`)

func validateMailboxEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	parts := strings.Split(email, "@")
	if len(parts) != 2 || len(parts[0]) == 0 || len(parts[0]) > 64 || !safeEmailLocalRe.MatchString(parts[0]) {
		return "", fmt.Errorf("email inválido: %q", email)
	}
	if err := sysconfig.ValidateHostname(parts[1]); err != nil {
		return "", fmt.Errorf("dominio inválido en email %q: %w", email, err)
	}
	return email, nil
}

func runCmdAsUser(ctx context.Context, username string, timeout time.Duration, bin string, args ...string) (string, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return "", fmt.Errorf("usuario %s no encontrado: %w", username, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return "", err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return "", err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: uint32(uid),
			Gid: uint32(gid),
		},
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("%s: %w (%s)", bin, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// resetSOGo2FA desactiva el doble factor (TOTP) en SOGo mediante sogo-tool, limpia claves
// heredadas (SOGoGoogleAuthenticatorEnabled), reinicia memcached para invalidar la caché
// y consulta si existe algún bloqueo activo en el jail Fail2Ban servermail-sogo.
func resetSOGo2FA(ctx context.Context, rawEmail string) (agentproto.SOGoReset2FAResult, error) {
	email, err := validateMailboxEmail(rawEmail)
	if err != nil {
		return agentproto.SOGoReset2FAResult{}, err
	}
	res := agentproto.SOGoReset2FAResult{
		Email:  email,
		Method: "none",
	}
	_, sogodErr := os.Stat("/usr/sbin/sogod")
	_, sogoToolErr := os.Stat("/usr/sbin/sogo-tool")
	res.SOGoInstalled = sogodErr == nil || sogoToolErr == nil

	if sogoToolErr == nil {
		if _, err := runCmdAsUser(ctx, "sogo", 20*time.Second, "/usr/sbin/sogo-tool",
			"user-preferences", "set", "defaults", email, "SOGoTOTPEnabled", `{"SOGoTOTPEnabled":0}`); err == nil {
			res.SOGoReset = true
			res.Method = "sogo-tool"
			// Limpiar clave heredada de versiones antiguas para evitar avisos [WARN] en sogo.log
			_, _ = runCmdAsUser(ctx, "sogo", 15*time.Second, "/usr/sbin/sogo-tool",
				"user-preferences", "unset", "defaults", email, "SOGoGoogleAuthenticatorEnabled")
		}
	}

	if res.SOGoInstalled {
		if err := runCmd(ctx, 15*time.Second, "systemctl", "restart", "memcached"); err == nil {
			res.MemcachedRestarted = true
		}
	}

	// Comprobar (best-effort) si hay IPs bloqueadas actualmente en el jail servermail-sogo
	if out, err := runCmdOut(ctx, 5*time.Second, "fail2ban-client", "status", "servermail-sogo"); err == nil {
		for _, ln := range strings.Split(out, "\n") {
			if idx := strings.Index(ln, "Banned IP list:"); idx >= 0 {
				fields := strings.Fields(strings.TrimSpace(ln[idx+len("Banned IP list:"):]))
				if len(fields) > 0 {
					res.Fail2BanBannedIPs = fields
				}
				break
			}
		}
	}
	return res, nil
}

var dovecotLoginRe = regexp.MustCompile(`(?i)\b(imap|pop3|managesieve)-login:\s+Logged in:\s+user=<([^>]+)>.*?\brip=([0-9a-fA-F.:]+)`)

// collectLastLogins lee los accesos recientes en journalctl de Dovecot (sin depender de plugins dict SQL)
// y devuelve el último login por cuenta con protocolo e IP.
func collectLastLogins(ctx context.Context) agentproto.LastLoginsResult {
	out, err := runCmdOut(ctx, 10*time.Second, "journalctl", "-u", "dovecot", "--since", "2 hours ago", "-o", "short-iso", "--no-pager")
	if err != nil || strings.TrimSpace(out) == "" {
		return agentproto.LastLoginsResult{Events: []agentproto.LastLoginEvent{}}
	}
	latest := make(map[string]agentproto.LastLoginEvent)
	for _, ln := range strings.Split(out, "\n") {
		m := dovecotLoginRe.FindStringSubmatch(ln)
		if len(m) < 4 {
			continue
		}
		svc := strings.ToLower(m[1])
		email := strings.ToLower(strings.TrimSpace(m[2]))
		ip := strings.TrimSpace(m[3])
		if !strings.Contains(email, "@") {
			continue
		}
		ts := time.Now().UTC()
		if fields := strings.Fields(ln); len(fields) > 0 {
			if t, err := time.Parse("2006-01-02T15:04:05-0700", fields[0]); err == nil {
				ts = t.UTC()
			} else if t, err := time.Parse(time.RFC3339, fields[0]); err == nil {
				ts = t.UTC()
			}
		}
		prev, exists := latest[email]
		if !exists {
			latest[email] = agentproto.LastLoginEvent{Email: email, Service: svc, IP: ip, At: ts.Format(time.RFC3339)}
			continue
		}
		if prevT, err := time.Parse(time.RFC3339, prev.At); err != nil || ts.After(prevT) {
			latest[email] = agentproto.LastLoginEvent{Email: email, Service: svc, IP: ip, At: ts.Format(time.RFC3339)}
		}
	}
	events := make([]agentproto.LastLoginEvent, 0, len(latest))
	for _, ev := range latest {
		events = append(events, ev)
	}
	return agentproto.LastLoginsResult{Events: events}
}

var (
	safeRelayHostRe = regexp.MustCompile(`^\[?[a-zA-Z0-9.-]+\]?(:[0-9]{1,5})?$`)
	safeMasterUsrRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,48}$`)
)

// syncPostfixAuthRelays configura sender_dependent_relayhost_maps y smtp_sasl_password_maps en Postfix.
func syncPostfixAuthRelays(ctx context.Context, p agentproto.PostfixSyncRelaysPayload) error {
	const (
		relayMapPath = "/etc/postfix/sender_relay"
		saslMapPath  = "/etc/postfix/sasl_passwd"
	)
	if len(p.Rules) == 0 {
		_ = os.Remove(relayMapPath)
		_ = os.Remove(relayMapPath + ".db")
		_ = os.Remove(relayMapPath + ".lmdb")
		_ = os.Remove(saslMapPath)
		_ = os.Remove(saslMapPath + ".db")
		_ = os.Remove(saslMapPath + ".lmdb")
		_ = runCmd(ctx, 10*time.Second, "postconf", "-e",
			"sender_dependent_relayhost_maps=",
			"smtp_sasl_auth_enable=no",
			"smtp_sasl_password_maps=",
			"smtp_sender_dependent_authentication=no",
		)
		return reloadServices(ctx, []string{"postfix"})
	}

	var relaySB, saslSB strings.Builder
	relaySB.WriteString("# Gestionado automáticamente por ServerMail — Relays salientes por dominio\n")
	saslSB.WriteString("# Gestionado automáticamente por ServerMail — Credenciales SMTP SASL por dominio\n")
	hasAuth := false
	for _, r := range p.Rules {
		dom := strings.ToLower(strings.TrimSpace(r.Domain))
		if err := sysconfig.ValidateHostname(dom); err != nil {
			return fmt.Errorf("dominio inválido en relay: %q", r.Domain)
		}
		host := strings.TrimSpace(r.RelayHost)
		if !safeRelayHostRe.MatchString(host) {
			return fmt.Errorf("relay_host inválido (usa ej. [email-smtp.eu-west-1.amazonaws.com]:587): %q", host)
		}
		fmt.Fprintf(&relaySB, "@%s %s\n", dom, host)
		u := strings.TrimSpace(r.Username)
		pw := r.Password
		if strings.ContainsAny(u+pw, "\r\n") {
			return fmt.Errorf("credenciales relay contienen saltos de línea no permitidos")
		}
		if u != "" {
			fmt.Fprintf(&saslSB, "@%s %s:%s\n", dom, u, pw)
			hasAuth = true
		}
	}

	mapType := sysconfig.DetectPostfixMapType("sender_dependent_relayhost_maps")
	relaySpec := sysconfig.PostfixMapSpec(mapType, relayMapPath)
	saslSpec := sysconfig.PostfixMapSpec(mapType, saslMapPath)

	if err := os.WriteFile(relayMapPath, []byte(relaySB.String()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", relayMapPath, err)
	}
	if err := runCmd(ctx, 10*time.Second, "postmap", relaySpec); err != nil {
		return fmt.Errorf("postmap %s: %w", relaySpec, err)
	}
	if err := os.WriteFile(saslMapPath, []byte(saslSB.String()), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", saslMapPath, err)
	}
	if err := runCmd(ctx, 10*time.Second, "postmap", saslSpec); err != nil {
		return fmt.Errorf("postmap %s: %w", saslSpec, err)
	}
	_ = os.Chmod(sysconfig.PostfixMapArtifactPath(mapType, saslMapPath), 0o600)

	args := []string{
		"-e",
		"sender_dependent_relayhost_maps=" + relaySpec,
		"smtp_tls_security_level=may",
	}
	if hasAuth {
		args = append(args,
			"smtp_sasl_auth_enable=yes",
			"smtp_sasl_password_maps="+saslSpec,
			"smtp_sasl_security_options=noanonymous",
			"smtp_sender_dependent_authentication=yes",
		)
	} else {
		args = append(args,
			"smtp_sasl_auth_enable=no",
			"smtp_sasl_password_maps=",
			"smtp_sender_dependent_authentication=no",
		)
	}
	if err := runCmd(ctx, 10*time.Second, "postconf", args...); err != nil {
		return fmt.Errorf("postconf relays: %w", err)
	}
	return reloadServices(ctx, []string{"postfix"})
}

// applyDovecotMasterUser activa o desactiva un Master User en Dovecot (compatible 2.3 y 2.4+)
// para migraciones con imapsync o auditoría sin conocer contraseñas de usuarios.
func applyDovecotMasterUser(ctx context.Context, p agentproto.DovecotMasterUserPayload) (agentproto.DovecotMasterUserResult, error) {
	const (
		masterConf  = "/etc/dovecot/servermail.d/40-master-user.conf"
		masterUsers = "/etc/dovecot/master-users"
	)
	sep := strings.TrimSpace(p.Separator)
	if sep != "*" && sep != "#" && sep != "!" {
		sep = "*"
	}
	if !p.Enabled {
		_ = os.Remove(masterConf)
		_ = os.Remove(masterUsers)
		_ = reloadServices(ctx, []string{"dovecot"})
		return agentproto.DovecotMasterUserResult{Enabled: false, Separator: sep}, nil
	}

	usr := strings.TrimSpace(p.Username)
	if !safeMasterUsrRe.MatchString(usr) {
		return agentproto.DovecotMasterUserResult{}, fmt.Errorf("usuario master inválido (3-48 caracteres alfanuméricos, ., _, -): %q", usr)
	}
	if strings.TrimSpace(p.PasswordHash) != "" {
		if strings.ContainsAny(p.PasswordHash, "\r\n:") {
			return agentproto.DovecotMasterUserResult{}, fmt.Errorf("hash de contraseña master inválido")
		}
		line := fmt.Sprintf("%s:%s\n", usr, strings.TrimSpace(p.PasswordHash))
		if err := os.WriteFile(masterUsers, []byte(line), 0o640); err != nil {
			return agentproto.DovecotMasterUserResult{}, fmt.Errorf("write %s: %w", masterUsers, err)
		}
		if g, err := user.LookupGroup("dovecot"); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil {
				_ = os.Chown(masterUsers, 0, gid)
			}
		}
	} else if _, err := os.Stat(masterUsers); os.IsNotExist(err) {
		return agentproto.DovecotMasterUserResult{}, fmt.Errorf("indica una contraseña inicial para crear el Master User")
	}

	var confBody string
	if isDovecot24(ctx) {
		confBody = fmt.Sprintf(`# Gestionado automáticamente por ServerMail — Dovecot Master User (Dovecot 2.4+)
auth_master_user_separator = %s
passdb passwd-file {
  master = yes
  passwd_file_path = %s
  result_success = continue
}
`, sep, masterUsers)
	} else {
		confBody = fmt.Sprintf(`# Gestionado automáticamente por ServerMail — Dovecot Master User (Dovecot 2.3)
auth_master_user_separator = %s
passdb {
  driver = passwd-file
  args = %s
  master = yes
  pass = yes
}
`, sep, masterUsers)
	}
	if err := os.MkdirAll(filepath.Dir(masterConf), 0o755); err != nil {
		return agentproto.DovecotMasterUserResult{}, err
	}
	if err := os.WriteFile(masterConf, []byte(confBody), 0o644); err != nil {
		return agentproto.DovecotMasterUserResult{}, fmt.Errorf("write %s: %w", masterConf, err)
	}
	if err := runCmd(ctx, 10*time.Second, "doveconf", "-n"); err != nil {
		_ = os.Remove(masterConf)
		return agentproto.DovecotMasterUserResult{}, fmt.Errorf("validación doveconf fallida para Master User: %w", err)
	}
	if err := reloadServices(ctx, []string{"dovecot"}); err != nil {
		return agentproto.DovecotMasterUserResult{}, err
	}
	return agentproto.DovecotMasterUserResult{
		Enabled:   true,
		Username:  usr,
		Separator: sep,
	}, nil
}

// ensureSOGoActiveSyncAsync instala sogo-activesync en segundo plano al arrancar servermail-agent
// cuando SOGo ya estaba instalado (p. ej. tras actualizar desde v2.1.x), evitando el bloqueo de dpkg/dnf
// que impide ejecutar apt/dnf desde postinstall.sh.
func ensureSOGoActiveSyncAsync(ctx context.Context) {
	if _, err := os.Stat("/usr/sbin/sogod"); err != nil {
		return
	}
	if _, ok := dpkgVersion(ctx, "sogo-activesync"); ok {
		return
	}
	for attempt := 0; attempt < 6; attempt++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		if _, ok := dpkgVersion(ctx, "sogo-activesync"); ok {
			return
		}
		if !aptHasCandidate(ctx, "sogo-activesync") {
			return
		}
		installCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
		err := pkgInstallNonInteractive(installCtx, "sogo-activesync")
		cancel()
		if err == nil {
			sogoUnit := detectSOGoUnit()
			_ = runCmd(ctx, 30*time.Second, "systemctl", "restart", sogoUnit)
			return
		}
	}
}

func isDovecot24(ctx context.Context) bool {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "dovecot", "--version").Output()
	if err != nil {
		return false
	}
	v := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(v, ' '); idx > 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > 2 || (maj == 2 && min >= 4)
}

func ensureLDAPPackages(ctx context.Context) error {
	if distro.Detect().IsRPM() {
		if _, ok := dpkgVersion(ctx, "postfix-ldap"); !ok {
			if err := pkgInstallNonInteractive(ctx, "postfix-ldap"); err != nil {
				return fmt.Errorf("instalando postfix-ldap: %w", err)
			}
		}
		// En Fedora/RHEL dovecot incluye el módulo LDAP o está disponible en dovecot-ldap
		if _, ok := dpkgVersion(ctx, "dovecot-ldap"); !ok {
			_ = pkgInstallNonInteractive(ctx, "dovecot-ldap")
		}
		return nil
	}
	var missing []string
	for _, pkg := range []string{"dovecot-ldap", "postfix-ldap"} {
		if _, ok := dpkgVersion(ctx, pkg); !ok {
			missing = append(missing, pkg)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	_ = aptUpdateNonInteractive(ctx)
	if err := pkgInstallNonInteractive(ctx, missing...); err != nil {
		return fmt.Errorf("instalando paquetes LDAP (%s): %w", strings.Join(missing, ", "), err)
	}
	return nil
}

func syncPostfixLDAPVirtualMailboxMaps(ctx context.Context, mapPaths []string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "postconf", "-h", "virtual_mailbox_maps").Output()
	if err != nil {
		return fmt.Errorf("leyendo virtual_mailbox_maps en Postfix: %w", err)
	}
	cur := strings.TrimSpace(string(out))

	var kept []string
	for _, raw := range strings.Split(cur, ",") {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		// Eliminar mapas LDAP gestionados anteriormente por ServerMail
		if strings.HasPrefix(tok, "proxy:ldap:/etc/postfix/ldap/") || strings.HasPrefix(tok, "ldap:/etc/postfix/ldap/") {
			continue
		}
		kept = append(kept, tok)
	}
	for _, p := range mapPaths {
		kept = append(kept, "proxy:ldap:"+p)
	}
	newVal := strings.Join(kept, ", ")
	if err := runCmd(ctx, 10*time.Second, "postconf", "-e", "virtual_mailbox_maps="+newVal); err != nil {
		return fmt.Errorf("actualizando virtual_mailbox_maps en Postfix: %w", err)
	}
	return nil
}

func applyMultiLDAPConfig(ctx context.Context, mc ldapcfg.MultiConfig) error {
	dovDir := "/etc/dovecot"
	dovInc := "/etc/dovecot/servermail.d/90-ldap.conf"
	pfDir := "/etc/postfix/ldap"

	anyEnabled := false
	for _, d := range mc.Directories {
		if d.Enabled {
			anyEnabled = true
			break
		}
	}
	if anyEnabled {
		if err := ensureLDAPPackages(ctx); err != nil {
			return err
		}
	}

	dov24 := isDovecot24(ctx)
	res, err := ldapcfg.WriteMultiConfigsWithVersion(dovDir, dovInc, pfDir, mc, dov24)
	if err != nil {
		return err
	}

	if res.ActiveCount > 0 {
		if u, err := user.Lookup("dovecot"); err == nil {
			gid, _ := strconv.Atoi(u.Gid)
			if res.DovecotIncludePath != "" {
				_ = os.Chown(res.DovecotIncludePath, 0, gid)
			}
			for _, ep := range res.DovecotExtPaths {
				_ = os.Chown(ep, 0, gid)
			}
		}
		if u, err := user.Lookup("postfix"); err == nil {
			gid, _ := strconv.Atoi(u.Gid)
			for _, pm := range res.PostfixMapPaths {
				_ = os.Chown(pm, 0, gid)
			}
		}
		// Validar sintaxis de Dovecot antes de recargar para no romper el servicio
		vctx, vcancel := context.WithTimeout(ctx, 10*time.Second)
		vout, verr := exec.CommandContext(vctx, "doveconf", "-n").CombinedOutput()
		vcancel()
		if verr != nil {
			_ = os.Remove(dovInc)
			for _, ep := range res.DovecotExtPaths {
				_ = os.Remove(ep)
			}
			return fmt.Errorf("configuración LDAP rechazada por Dovecot (revertida): %v — %s", verr, strings.TrimSpace(string(vout)))
		}
	}

	if err := syncPostfixLDAPVirtualMailboxMaps(ctx, res.PostfixMapPaths); err != nil {
		return err
	}

	if err := reloadServices(ctx, []string{"dovecot", "postfix"}); err != nil {
		return fmt.Errorf("recargando Dovecot/Postfix tras aplicar LDAP: %w", err)
	}
	return nil
}

func applySystemUpdates(ctx context.Context) (agentproto.SystemUpdatesApplyResult, error) {
	pm := distro.PackageManager()
	if pm == "" {
		return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("no se encontró apt-get ni dnf/yum en este sistema")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	if pm == "apt-get" {
		cmd = exec.CommandContext(cmdCtx, "bash", "-c", "apt-get update -qq && apt-get upgrade -y -o Dpkg::Options::='--force-confold'")
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	} else {
		cmd = exec.CommandContext(cmdCtx, pm, "upgrade", "-y")
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if len(text) > 4000 {
		text = text[len(text)-4000:]
	}
	if err != nil {
		return agentproto.SystemUpdatesApplyResult{OK: false, Output: text}, fmt.Errorf("%s upgrade failed: %v", pm, err)
	}

	// Validación automática post-actualización: detecta al instante si una nueva versión
	// de Postfix, Dovecot, Rspamd o Nginx rompió la sintaxis de configuración.
	syshealth.InvalidateStackVersionsCache()
	checks, allOK := syshealth.RunStackConfigChecks(ctx)
	vers := syshealth.CollectStackVersionsFresh(ctx)
	if len(checks) > 0 {
		var sb strings.Builder
		sb.WriteString("\n\n--- Validación de configuración post-actualización ---\n")
		for _, c := range checks {
			status := "OK"
			if !c.OK {
				status = "ERROR"
			}
			fmt.Fprintf(&sb, "[%s] %s: %s\n", status, c.Service, c.Detail)
		}
		text += sb.String()
	}
	return agentproto.SystemUpdatesApplyResult{
		OK:            true,
		Output:        text,
		ConfigOK:      allOK,
		ConfigChecks:  checks,
		StackVersions: vers,
	}, nil
}

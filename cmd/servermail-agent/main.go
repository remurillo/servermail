// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Robert Eduardo Murillo Orellana

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/backups"
	"servermail.es/servermail/internal/distro"
	"servermail.es/servermail/internal/dkim"
	"servermail.es/servermail/internal/fail2ban"
	"servermail.es/servermail/internal/ldapcfg"
	"servermail.es/servermail/internal/modules"
	"servermail.es/servermail/internal/quarantine"
	"servermail.es/servermail/internal/rspamdpolicy"
	"servermail.es/servermail/internal/shield"
	"servermail.es/servermail/internal/sysconfig"
	"servermail.es/servermail/internal/syshealth"
	"servermail.es/servermail/internal/webmail"
)

const version = "2.2.9"

var managedServices = []string{
	"postfix",
	"dovecot",
	"rspamd",
	distro.RedisServiceName(),
	"nginx",
	"mariadb",
	"fail2ban",
}

var allowedReloadServices = map[string]bool{
	"postfix":  true,
	"dovecot":  true,
	"rspamd":   true,
	"nginx":    true,
	"fail2ban": true,
}

var allowedRestartServices = map[string]bool{
	"postfix":      true,
	"dovecot":      true,
	"rspamd":       true,
	"redis-server": true,
	"valkey":       true,
	"redis":        true,
	"nginx":        true,
	"mariadb":      true,
	"fail2ban":     true,
	"sogo":         true,
	"sogod":        true,
	"memcached":    true,
}

var allowedToggleServices = map[string]bool{
	"fail2ban": true,
}

var sysPaths = sysconfig.DefaultPaths()

func main() {
	socketPath := flag.String("socket", "/run/servermail/agent.sock", "Unix socket path for servermail-agent")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Reaplicar escudo de puertos nftables al arrancar si estaba activado
	if scfg, err := shield.Load(shield.DefaultConfigPath); err == nil && scfg.FirewallEnabled {
		if err := shield.ApplyNFT(ctx, scfg, shield.DefaultNFTPath); err != nil {
			log.Printf("warning: reaplicar shield nftables al arranque: %v", err)
		} else {
			log.Printf("servermail-agent: escudo nftables (inet servermail_shield) reaplicado")
		}
	}

	// Si SOGo ya estaba instalado de una versión previa (< 2.2), asegurar sogo-activesync fuera del lock de dpkg/dnf
	go ensureSOGoActiveSyncAsync(ctx)

	srv := agentproto.NewServer(*socketPath, 0o660, handleRequest)
	log.Printf("servermail-agent %s listening on unix://%s", version, *socketPath)
	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("agent server error: %v", err)
	}
	log.Println("servermail-agent stopped")
}

func handleRequest(ctx context.Context, req agentproto.Request) agentproto.Response {
	switch req.Action {
	case agentproto.ActionPing:
		return okJSON(agentproto.PingResult{Version: version, Status: "ok"})

	case agentproto.ActionServiceStatus:
		return okJSON(collectServiceStatus(ctx))

	case agentproto.ActionServiceReload:
		var payload agentproto.ServiceReloadPayload
		if err := json.Unmarshal(req.Payload, &payload); err != nil || len(payload.Services) == 0 {
			return errResp("invalid services payload")
		}
		if err := reloadServices(ctx, payload.Services); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionServiceRestart:
		var payload agentproto.ServiceRestartPayload
		if err := json.Unmarshal(req.Payload, &payload); err != nil || payload.Service == "" {
			return errResp("invalid service restart payload")
		}
		if !allowedRestartServices[payload.Service] {
			return errResp("service not allowed for restart: " + payload.Service)
		}
		svcUnit := payload.Service
		if svcUnit == "sogo" || svcUnit == "sogod" {
			svcUnit = detectSOGoUnit()
		}
		if err := runCmd(ctx, 35*time.Second, "systemctl", "restart", svcUnit); err != nil {
			return errResp(fmt.Sprintf("restart %s failed: %v", svcUnit, err))
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionSystemMetrics:
		return okJSON(syshealth.Collect(ctx))

	case agentproto.ActionSystemUpdatesApply:
		res, err := applySystemUpdates(ctx)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionSystemUpdatesStatus:
		res, err := getSystemUpdatesStatus(ctx)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionSystemConfigCheck:
		checks, allOK := syshealth.RunStackConfigChecks(ctx)
		vers := syshealth.CollectStackVersionsFresh(ctx)
		return okJSON(agentproto.SystemConfigCheckResult{
			CheckedAt:     time.Now().UTC().Format(time.RFC3339),
			AllOK:         allOK,
			Checks:        checks,
			StackVersions: vers,
		})

	case agentproto.ActionServiceToggle:
		var payload agentproto.ServiceTogglePayload
		if err := json.Unmarshal(req.Payload, &payload); err != nil {
			return errResp("invalid service toggle payload")
		}
		if !allowedToggleServices[payload.Service] {
			return errResp("service cannot be toggled: " + payload.Service)
		}
		sub := "disable"
		if payload.Enabled {
			sub = "enable"
		}
		if err := runCmd(ctx, 20*time.Second, "systemctl", sub, "--now", payload.Service); err != nil {
			return errResp(fmt.Sprintf("%s %s failed: %v", sub, payload.Service, err))
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionDomainGenerateDKIM:
		var p agentproto.DomainDKIMPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid dkim payload")
		}
		if err := sysconfig.ValidateHostname(p.Domain); err != nil {
			return errResp(err.Error())
		}
		if p.Selector == "" {
			p.Selector = "dkim"
		}
		kp, err := dkim.GenerateRSA2048()
		if err != nil {
			return errResp(err.Error())
		}
		keyPath, err := writeDKIMForRspamd(p.Domain, p.Selector, kp.PrivateKeyPEM)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(agentproto.DKIMResult{
			Domain:       p.Domain,
			Selector:     p.Selector,
			PublicKeyB64: kp.PublicKeyB64,
			TXTRecord:    kp.TXTRecord,
			KeyPath:      keyPath,
		})

	case agentproto.ActionDomainImportDKIM:
		var p agentproto.DomainDKIMPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid dkim import payload")
		}
		if err := sysconfig.ValidateHostname(p.Domain); err != nil {
			return errResp(err.Error())
		}
		if p.Selector == "" {
			p.Selector = "dkim"
		}
		kp, err := dkim.ParsePrivateKeyPEM(p.PrivateKeyPEM)
		if err != nil {
			return errResp(err.Error())
		}
		keyPath, err := writeDKIMForRspamd(p.Domain, p.Selector, kp.PrivateKeyPEM)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(agentproto.DKIMResult{
			Domain:       p.Domain,
			Selector:     p.Selector,
			PublicKeyB64: kp.PublicKeyB64,
			TXTRecord:    kp.TXTRecord,
			KeyPath:      keyPath,
		})

	case agentproto.ActionDomainApplyConfig:
		var p agentproto.DomainApplyPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid domain apply payload")
		}
		if err := applyDomainConfig(ctx, p.Domain, p.MailHostname, p.HasSSL, p.WebmailEngine); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionDomainIssueSSL:
		var p agentproto.DomainIssueSSLPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid issue ssl payload")
		}
		res, err := issueDomainSSL(ctx, p)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionDomainInspectSSL:
		var p agentproto.DomainInspectSSLPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid inspect ssl payload")
		}
		res, err := inspectDomainSSL(p.MailHostname)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionDomainInstallCustomSSL:
		var p agentproto.DomainInstallCustomSSLPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid custom ssl payload")
		}
		res, err := installCustomDomainSSL(ctx, p)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionDomainDeleteSSL:
		var p agentproto.DomainDeleteSSLPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid delete ssl payload")
		}
		if err := deleteDomainSSL(ctx, p); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionDomainRemoveConfig:
		var p agentproto.DomainRemovePayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid remove payload")
		}
		if err := removeDomainConfig(ctx, p); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionMailQueueList:
		res, err := listMailQueue(ctx)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionMailQueueFlush:
		if err := runCmd(ctx, 15*time.Second, "postqueue", "-f"); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionLogsTail:
		var p agentproto.LogsTailPayload
		_ = json.Unmarshal(req.Payload, &p)
		res, err := tailServiceLogs(ctx, p)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionFail2BanStatus:
		res, err := fail2ban.Inspect(ctx)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionFail2BanBan:
		var p agentproto.Fail2BanTargetPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid ban payload")
		}
		if err := fail2ban.Ban(ctx, p.Jail, p.Target); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionFail2BanBanAll:
		var p agentproto.Fail2BanBanAllPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil || len(p.Targets) == 0 {
			return errResp("invalid ban_all payload")
		}
		res := agentproto.Fail2BanBanAllResult{}
		for _, t := range p.Targets {
			if err := fail2ban.Ban(ctx, t.Jail, t.Target); err != nil {
				res.Errors = append(res.Errors, err.Error())
			} else {
				res.BannedCount++
			}
		}
		return okJSON(res)

	case agentproto.ActionFail2BanUnban:
		var p agentproto.Fail2BanTargetPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid unban payload")
		}
		if err := fail2ban.Unban(ctx, p.Jail, p.Target); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionFail2BanIPDetail:
		var p agentproto.Fail2BanIPDetailPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid ip detail payload")
		}
		out, err := fail2ban.IPDetail(ctx, p.IP)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(agentproto.Fail2BanIPDetailResult{IP: p.IP, Output: out})

	case agentproto.ActionSystemReboot:
		go func() {
			time.Sleep(2 * time.Second)
			_ = exec.Command("systemctl", "reboot").Run()
		}()
		return okJSON(map[string]any{"ok": true, "message": "reinicio programado en 2 segundos"})

	case agentproto.ActionBackupConfigApply:
		var bcfg backups.Config
		if err := json.Unmarshal(req.Payload, &bcfg); err != nil {
			return errResp("invalid backup config payload")
		}
		if err := backups.Validate(&bcfg); err != nil {
			return errResp(err.Error())
		}
		if err := backups.Save(backups.DefaultConfigPath, bcfg); err != nil {
			return errResp("save backup.json: " + err.Error())
		}
		if err := os.MkdirAll(bcfg.LocalDir, 0o750); err != nil {
			return errResp("mkdir local_dir: " + err.Error())
		}
		if u, err := user.Lookup("servermail"); err == nil {
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(bcfg.LocalDir, 0, gid)
		}
		cliBin := "/usr/local/bin/servermail"
		if _, err := os.Stat(cliBin); err != nil {
			cliBin = "/usr/bin/servermail"
		}
		if err := backups.WriteCron(backups.DefaultCronPath, bcfg, cliBin); err != nil {
			return errResp("write cron: " + err.Error())
		}
		return okJSON(map[string]any{"ok": true})

	case agentproto.ActionBackupList:
		var p struct {
			LocalDir string `json:"local_dir"`
		}
		_ = json.Unmarshal(req.Payload, &p)
		if p.LocalDir == "" {
			if cfg, err := backups.Load(backups.DefaultConfigPath); err == nil {
				p.LocalDir = cfg.LocalDir
			}
		}
		entries, err := backups.ListLocal(p.LocalDir)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(map[string]any{"entries": entries, "local_dir": p.LocalDir})

	case agentproto.ActionBackupRun:
		var bcfg backups.Config
		if len(req.Payload) > 0 {
			_ = json.Unmarshal(req.Payload, &bcfg)
		}
		if bcfg.LocalDir == "" {
			if loaded, err := backups.Load(backups.DefaultConfigPath); err == nil {
				bcfg = loaded
			}
		}
		res, err := backups.Run(ctx, bcfg)
		if err != nil {
			return errResp(err.Error())
		}
		if u, err := user.Lookup("servermail"); err == nil {
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(bcfg.LocalDir, 0, gid)
			_ = os.Chown(res.Path, 0, gid)
		}
		return okJSON(res)

	case agentproto.ActionBackupDelete:
		var p struct {
			LocalDir string `json:"local_dir"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid backup delete payload")
		}
		if err := backups.ValidateFilename(p.Name); err != nil {
			return errResp(err.Error())
		}
		if p.LocalDir == "" {
			p.LocalDir = backups.DefaultLocalDir
		}
		if err := os.Remove(filepath.Join(p.LocalDir, p.Name)); err != nil {
			return errResp(err.Error())
		}
		return okJSON(map[string]any{"deleted": p.Name})

	case agentproto.ActionBackupUpload:
		var p struct {
			LocalDir string `json:"local_dir"`
			TempPath string `json:"temp_path"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid backup upload payload")
		}
		if err := backups.ValidateFilename(p.Name); err != nil {
			return errResp(err.Error())
		}
		if !strings.HasPrefix(p.TempPath, "/tmp/servermail-bkp-upload-") || strings.Contains(p.TempPath, "..") {
			return errResp("ruta temporal de subida no permitida")
		}
		defer os.Remove(p.TempPath)
		if err := backups.ValidateArchive(ctx, p.TempPath); err != nil {
			return errResp(err.Error())
		}
		if p.LocalDir == "" {
			p.LocalDir = backups.DefaultLocalDir
		}
		if err := os.MkdirAll(p.LocalDir, 0o750); err != nil {
			return errResp("mkdir local_dir: " + err.Error())
		}
		dstPath := filepath.Join(p.LocalDir, p.Name)
		if err := copyFileAtomic(p.TempPath, dstPath, 0o640); err != nil {
			return errResp("guardar backup subido: " + err.Error())
		}
		if u, err := user.Lookup("servermail"); err == nil {
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(p.LocalDir, 0, gid)
			_ = os.Chown(dstPath, 0, gid)
		}
		st, _ := os.Stat(dstPath)
		sz := int64(0)
		if st != nil {
			sz = st.Size()
		}
		return okJSON(map[string]any{"name": p.Name, "size_bytes": sz})

	case agentproto.ActionBackupRestore:
		var opts backups.RestoreOptions
		if err := json.Unmarshal(req.Payload, &opts); err != nil {
			return errResp("invalid backup restore payload")
		}
		if opts.LocalDir == "" {
			if loaded, err := backups.Load(backups.DefaultConfigPath); err == nil {
				opts.LocalDir = loaded.LocalDir
				if opts.Config.LocalDir == "" {
					opts.Config = loaded
				}
			}
		}
		res, err := backups.Restore(ctx, opts)
		if err != nil {
			return errResp(err.Error())
		}
		// Asegurar permisos correctos tras restaurar
		if u, err := user.Lookup("servermail"); err == nil {
			gid, _ := strconv.Atoi(u.Gid)
			if res.SafetyBackupFile != "" {
				_ = os.Chown(filepath.Join(opts.LocalDir, res.SafetyBackupFile), 0, gid)
			}
			_ = exec.CommandContext(ctx, "chgrp", "-R", "servermail", "/etc/servermail").Run()
		}
		for _, rspUser := range []string{"_rspamd", "rspamd"} {
			if _, err := user.Lookup(rspUser); err == nil {
				_ = exec.CommandContext(ctx, "chown", "-R", rspUser+":"+rspUser, "/var/lib/rspamd/dkim").Run()
				break
			}
		}
		if opts.IncludeMaildir {
			if _, err := user.Lookup("vmail"); err == nil {
				_ = exec.CommandContext(ctx, "chown", "-R", "vmail:vmail", "/var/vmail").Run()
			}
		}
		_ = reloadServices(ctx, []string{"postfix", "dovecot", "rspamd", "nginx"})
		return okJSON(res)

	case agentproto.ActionShieldStatus:
		scfg, err := shield.Load(shield.DefaultConfigPath)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(map[string]any{
			"config":     scfg,
			"nft_active": shield.IsNFTActive(ctx),
		})

	case agentproto.ActionShieldApply:
		var scfg shield.Config
		if err := json.Unmarshal(req.Payload, &scfg); err != nil {
			return errResp("invalid shield config payload")
		}
		if err := shield.Validate(&scfg); err != nil {
			return errResp(err.Error())
		}
		if err := shield.Save(shield.DefaultConfigPath, scfg); err != nil {
			return errResp("save shield.json: " + err.Error())
		}
		if u, err := user.Lookup("servermail"); err == nil {
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(shield.DefaultConfigPath, 0, gid)
		}
		if err := shield.ApplyNFT(ctx, scfg, shield.DefaultNFTPath); err != nil {
			return errResp(err.Error())
		}
		return okJSON(map[string]any{
			"config":     scfg,
			"nft_active": shield.IsNFTActive(ctx),
		})

	case agentproto.ActionRspamdSyncPolicy:
		var snap rspamdpolicy.PolicySnapshot
		if err := json.Unmarshal(req.Payload, &snap); err != nil {
			return errResp("invalid rspamd policy payload")
		}
		if err := syncRspamdPolicy(ctx, snap); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionSieveWriteVacation:
		var p agentproto.SieveVacationPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid sieve vacation payload")
		}
		if err := writeSieveVacation(ctx, p); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionQuotaGet:
		var p agentproto.QuotaGetPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid quota payload")
		}
		res, err := getMailboxQuota(ctx, p.Email)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionQuarantinePreview:
		var p agentproto.QuarantineFilePayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid quarantine preview payload")
		}
		prev, err := quarantine.ReadPreviewFile(quarantine.DefaultDir, p.StoragePath)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(prev)

	case agentproto.ActionQuarantineRelease:
		var p agentproto.QuarantineReleasePayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid quarantine release payload")
		}
		if err := releaseQuarantineFile(ctx, p); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionQuarantineDelete:
		var p agentproto.QuarantineFilePayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid quarantine delete payload")
		}
		if err := deleteQuarantineFile(p.StoragePath); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionWebmailStatus:
		var cfg webmail.ServerConfig
		_ = json.Unmarshal(req.Payload, &cfg)
		return okJSON(inspectWebmailStatus(ctx, cfg))

	case agentproto.ActionWebmailConfigure:
		var cfg webmail.ServerConfig
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("invalid webmail payload")
		}
		st, err := configureWebmail(ctx, cfg)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(st)

	case agentproto.ActionWebmailUninstall:
		var p agentproto.WebmailUninstallPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid webmail uninstall payload")
		}
		if err := uninstallWebmailEngine(ctx, p.Engine); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionSOGoReset2FA:
		var p agentproto.SOGoReset2FAPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid sogo reset 2fa payload")
		}
		res, err := resetSOGo2FA(ctx, p.Email)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionLDAPApply:
		mc := ldapcfg.ParseMultiConfig(string(req.Payload))
		if err := applyMultiLDAPConfig(ctx, mc); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionModulesStatus:
		cfg := modules.DefaultConfig()
		_ = json.Unmarshal(req.Payload, &cfg)
		return okJSON(inspectModulesStatus(ctx, cfg))

	case agentproto.ActionModulesApplyFail2Ban:
		var cfg modules.Fail2BanConfig
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("invalid fail2ban config payload")
		}
		st, err := applyFail2BanModule(ctx, cfg)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(st)

	case agentproto.ActionModulesApplyLogwatch:
		var cfg modules.LogwatchConfig
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("invalid logwatch config payload")
		}
		st, err := applyLogwatchModule(ctx, cfg)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(st)

	case agentproto.ActionModulesRunLogwatch:
		var p agentproto.ModulesRunLogwatchPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid logwatch run payload")
		}
		res, err := runLogwatchModule(ctx, p)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionModulesApplyNetdata:
		var cfg modules.NetdataConfig
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("invalid netdata config payload")
		}
		st, err := applyNetdataModule(ctx, cfg)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(st)

	case agentproto.ActionModulesApplyUnbound:
		var cfg modules.UnboundConfig
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("invalid unbound config payload")
		}
		st, err := applyUnboundModule(ctx, cfg)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(st)

	case agentproto.ActionModulesApplyClamAV:
		var cfg modules.ClamAVConfig
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("invalid clamav config payload")
		}
		st, err := applyClamAVModule(ctx, cfg)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(st)

	case agentproto.ActionLastLoginsCollect:
		return okJSON(collectLastLogins(ctx))

	case agentproto.ActionPostfixSyncRelays:
		var p agentproto.PostfixSyncRelaysPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid postfix relays payload")
		}
		if err := syncPostfixAuthRelays(ctx, p); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	case agentproto.ActionDovecotMasterUser:
		var p agentproto.DovecotMasterUserPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid dovecot master user payload")
		}
		res, err := applyDovecotMasterUser(ctx, p)
		if err != nil {
			return errResp(err.Error())
		}
		return okJSON(res)

	case agentproto.ActionModulesUninstall:
		var p agentproto.ModulesUninstallPayload
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("invalid uninstall module payload")
		}
		if err := uninstallOptionalModule(ctx, p.Module); err != nil {
			return errResp(err.Error())
		}
		return agentproto.Response{OK: true}

	default:
		return errResp("action not implemented: " + string(req.Action))
	}
}

func writeDKIMForRspamd(domainName, selector, privateKeyPEM string) (string, error) {
	keyPath, err := dkim.WriteKeyFile(sysPaths.RspamdDKIMDir, domainName, selector, privateKeyPEM)
	if err != nil {
		return "", err
	}
	if u, err := user.Lookup("_rspamd"); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Chown(keyPath, uid, gid)
	}
	return keyPath, nil
}

func applyDomainConfig(ctx context.Context, domainName, mailHostname string, hasSSL bool, webmailEngine string) error {
	if err := sysconfig.ValidateHostname(domainName); err != nil {
		return err
	}
	if err := sysconfig.ValidateHostname(mailHostname); err != nil {
		return err
	}

	// Asegurar que existen los snippets Nginx de webmail solo si aún no se han generado
	wmPaths := webmail.DefaultPaths()
	if _, err := os.Stat(filepath.Join(wmPaths.SnippetsDir, webmail.SnippetFilename(webmailEngine))); os.IsNotExist(err) {
		_ = webmail.WriteAllNginxSnippets(wmPaths, detectPHPFPM(), false, nil)
	}

	if _, err := sysconfig.WriteNginxDomainVhostWithWebmail(sysPaths, domainName, mailHostname, hasSSL, webmailEngine); err != nil {
		return fmt.Errorf("write nginx vhost: %w", err)
	}

	toReload := []string{"nginx"}
	if hasSSL {
		if _, err := sysconfig.WriteDovecotSNI(sysPaths, mailHostname); err != nil {
			return fmt.Errorf("write dovecot sni: %w", err)
		}
		hosts, err := sysconfig.ListConfiguredSNIHostnames(sysPaths)
		if err != nil {
			return fmt.Errorf("list sni hosts: %w", err)
		}
		if err := rebuildAndCompilePostfixSNIMap(ctx, hosts); err != nil {
			return err
		}
		// Promover certificado real como fallback global en Postfix y Dovecot si aún usan snakeoil
		// (evita "certificado no confiable" en clientes que conectan sin SNI, como Samsung Mail).
		promoteDefaultFallbackCert(ctx, mailHostname)
		toReload = append(toReload, "postfix", "dovecot")
	}

	if err := runCmd(ctx, 10*time.Second, "nginx", "-t"); err != nil {
		return fmt.Errorf("nginx -t failed: %w", err)
	}
	return reloadServices(ctx, toReload)
}

func rebuildAndCompilePostfixSNIMap(ctx context.Context, hosts []string) error {
	if err := sysconfig.RebuildPostfixSNIMap(sysPaths, hosts); err != nil {
		return fmt.Errorf("rebuild postfix sni map: %w", err)
	}
	mapType := sysconfig.DetectPostfixMapType("tls_server_sni_maps")
	spec := sysconfig.PostfixMapSpec(mapType, sysPaths.PostfixSNIMap)
	if err := runCmd(ctx, 15*time.Second, "postmap", "-F", spec); err != nil {
		return fmt.Errorf("postmap -F %s: %w", spec, err)
	}
	if cur, err := runCmdOut(ctx, 5*time.Second, "postconf", "-h", "tls_server_sni_maps"); err == nil {
		if strings.TrimSpace(cur) != spec {
			_ = runCmd(ctx, 10*time.Second, "postconf", "-e", "tls_server_sni_maps="+spec)
		}
	}
	return nil
}

func promoteDefaultFallbackCert(ctx context.Context, mailHostname string) {
	fullchain, privkey, _ := sysconfig.ResolveCertFiles(sysPaths, mailHostname)
	if _, err := os.Stat(fullchain); err != nil {
		return
	}
	if _, err := os.Stat(privkey); err != nil {
		return
	}
	if out, err := runCmdOut(ctx, 5*time.Second, "postconf", "-h", "smtpd_tls_cert_file"); err == nil {
		cur := strings.TrimSpace(out)
		if cur == "" || strings.Contains(cur, "ssl-cert-snakeoil") {
			_ = runCmd(ctx, 10*time.Second, "postconf", "-e",
				"smtpd_tls_cert_file="+fullchain,
				"smtpd_tls_key_file="+privkey,
			)
		}
	}
	_, _ = sysconfig.UpdateDovecotDefaultCert(sysPaths, fullchain, privkey, true)
}

func reassignDefaultFallbackAfterRemoval(ctx context.Context, removedHost string, remainingHosts []string) {
	newFull := "/etc/ssl/certs/ssl-cert-snakeoil.pem"
	newKey := "/etc/ssl/private/ssl-cert-snakeoil.key"
	for _, h := range remainingHosts {
		fc, pk, _ := sysconfig.ResolveCertFiles(sysPaths, h)
		if _, err1 := os.Stat(fc); err1 == nil {
			if _, err2 := os.Stat(pk); err2 == nil {
				newFull, newKey = fc, pk
				break
			}
		}
	}
	if out, err := runCmdOut(ctx, 5*time.Second, "postconf", "-h", "smtpd_tls_cert_file"); err == nil {
		if strings.Contains(out, "/"+removedHost+"/") {
			_ = runCmd(ctx, 10*time.Second, "postconf", "-e",
				"smtpd_tls_cert_file="+newFull,
				"smtpd_tls_key_file="+newKey,
			)
		}
	}
	if sysconfig.DovecotDefaultCertPointsTo(sysPaths, removedHost) {
		_, _ = sysconfig.UpdateDovecotDefaultCert(sysPaths, newFull, newKey, false)
	}
}

func inspectDomainSSL(mailHostname string) (agentproto.SSLResult, error) {
	if err := sysconfig.ValidateHostname(mailHostname); err != nil {
		return agentproto.SSLResult{}, err
	}
	fullchain, _, provider := sysconfig.ResolveCertFiles(sysPaths, mailHostname)
	meta, err := sysconfig.ReadCertMetadata(fullchain)
	if err != nil {
		return agentproto.SSLResult{
			MailHostname: mailHostname,
			Active:       false,
		}, nil
	}
	return agentproto.SSLResult{
		MailHostname: mailHostname,
		Provider:     provider,
		Issuer:       meta.Issuer,
		ExpiresAt:    meta.ExpiresAt.Format(time.RFC3339),
		DNSNames:     meta.DNSNames,
		Active:       true,
	}, nil
}

// resolveCertDomainsForIssue devuelve mailHostname más autoconfig.<domain> y autodiscover.<domain>
// siempre que estos últimos resuelvan en DNS hacia la misma IP que mailHostname.
func resolveCertDomainsForIssue(ctx context.Context, domainName, mailHostname string) []string {
	domains := []string{mailHostname}
	dnsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	mailAddrs, err := net.DefaultResolver.LookupIPAddr(dnsCtx, mailHostname)
	if err != nil || len(mailAddrs) == 0 {
		return domains
	}
	mailIPs := make(map[string]struct{}, len(mailAddrs))
	for _, a := range mailAddrs {
		mailIPs[a.IP.String()] = struct{}{}
	}

	candidates := []string{"autoconfig." + domainName, "autodiscover." + domainName}
	for _, cand := range candidates {
		cand = strings.ToLower(strings.TrimSpace(cand))
		if cand == mailHostname || sysconfig.ValidateHostname(cand) != nil {
			continue
		}
		cCtx, cCancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(cCtx, cand)
		cCancel()
		if err != nil {
			continue
		}
		matched := false
		for _, a := range addrs {
			if _, ok := mailIPs[a.IP.String()]; ok {
				matched = true
				break
			}
		}
		if matched {
			domains = append(domains, cand)
		}
	}
	return domains
}

func issueDomainSSL(ctx context.Context, p agentproto.DomainIssueSSLPayload) (agentproto.SSLResult, error) {
	if err := sysconfig.ValidateHostname(p.Domain); err != nil {
		return agentproto.SSLResult{}, err
	}
	if err := sysconfig.ValidateHostname(p.MailHostname); err != nil {
		return agentproto.SSLResult{}, err
	}

	// Asegurar vhost Nginx con /.well-known/acme-challenge/ en puerto 80 sin tumbar HTTPS si ya existe cert válido
	existingFull, existingKey, _ := sysconfig.ResolveCertFiles(sysPaths, p.MailHostname)
	_, errF := os.Stat(existingFull)
	_, errK := os.Stat(existingKey)
	hasExistingCert := errF == nil && errK == nil
	prepWM := "none"
	if hasExistingCert {
		prepWM = p.WebmailEngine
	}
	if err := applyDomainConfig(ctx, p.Domain, p.MailHostname, hasExistingCert, prepWM); err != nil {
		if hasExistingCert {
			if err2 := applyDomainConfig(ctx, p.Domain, p.MailHostname, false, "none"); err2 != nil {
				return agentproto.SSLResult{}, fmt.Errorf("prepare http vhost: %w", err2)
			}
		} else {
			return agentproto.SSLResult{}, fmt.Errorf("prepare http vhost: %w", err)
		}
	}

	certDomains := resolveCertDomainsForIssue(ctx, p.Domain, p.MailHostname)
	buildCertbotArgs := func(doms []string) []string {
		args := []string{
			"certonly",
			"--webroot", "-w", "/var/www/html",
			"--non-interactive",
			"--agree-tos",
			"--cert-name", p.MailHostname,
			"--expand",
			"--keep-until-expiring",
		}
		for _, d := range doms {
			args = append(args, "-d", d)
		}
		if strings.TrimSpace(p.Email) != "" {
			args = append(args, "--email", strings.TrimSpace(p.Email))
		} else {
			args = append(args, "--register-unsafely-without-email")
		}
		return args
	}

	if err := runCmd(ctx, 90*time.Second, "certbot", buildCertbotArgs(certDomains)...); err != nil {
		// Si falló intentando incluir autoconfig/autodiscover (p. ej. proxy/CDN), reintentar solo con mailHostname
		if len(certDomains) > 1 {
			if err2 := runCmd(ctx, 90*time.Second, "certbot", buildCertbotArgs([]string{p.MailHostname})...); err2 != nil {
				return agentproto.SSLResult{}, fmt.Errorf("certbot failed: %w", err2)
			}
		} else {
			return agentproto.SSLResult{}, fmt.Errorf("certbot failed: %w", err)
		}
	}

	// Si existía un certificado personalizado previo, retirarlo para pasar a Let's Encrypt automático
	_ = sysconfig.RemoveCustomCert(sysPaths, p.MailHostname)

	fullchain := filepath.Join(sysPaths.LetsEncryptLive, p.MailHostname, "fullchain.pem")
	meta, err := sysconfig.ReadCertMetadata(fullchain)
	if err != nil {
		return agentproto.SSLResult{}, fmt.Errorf("read cert metadata: %w", err)
	}

	if err := applyDomainConfig(ctx, p.Domain, p.MailHostname, true, p.WebmailEngine); err != nil {
		return agentproto.SSLResult{}, fmt.Errorf("activate ssl & sni: %w", err)
	}

	issuer := meta.Issuer
	if issuer == "" {
		issuer = "Let's Encrypt"
	}
	return agentproto.SSLResult{
		MailHostname: p.MailHostname,
		Provider:     "letsencrypt",
		Issuer:       issuer,
		ExpiresAt:    meta.ExpiresAt.Format(time.RFC3339),
		DNSNames:     meta.DNSNames,
		Active:       true,
	}, nil
}

func installCustomDomainSSL(ctx context.Context, p agentproto.DomainInstallCustomSSLPayload) (agentproto.SSLResult, error) {
	if err := sysconfig.ValidateHostname(p.Domain); err != nil {
		return agentproto.SSLResult{}, err
	}
	fullchain, privkey, meta, err := sysconfig.ValidateAndAssembleCustomCert(p.MailHostname, p.CertPEM, p.ChainPEM, p.KeyPEM)
	if err != nil {
		return agentproto.SSLResult{}, err
	}
	if err := sysconfig.WriteCustomCert(sysPaths, p.MailHostname, fullchain, privkey); err != nil {
		return agentproto.SSLResult{}, fmt.Errorf("guardar certificado personalizado: %w", err)
	}
	if err := applyDomainConfig(ctx, p.Domain, p.MailHostname, true, p.WebmailEngine); err != nil {
		return agentproto.SSLResult{}, fmt.Errorf("activar ssl y sni: %w", err)
	}
	// Si había un certificado Let's Encrypt anterior para este host, retirarlo de Certbot para que no intente renovarlo
	_ = runCmd(ctx, 20*time.Second, "certbot", "delete", "--non-interactive", "--cert-name", p.MailHostname)
	return agentproto.SSLResult{
		MailHostname: p.MailHostname,
		Provider:     "custom",
		Issuer:       meta.Issuer,
		ExpiresAt:    meta.ExpiresAt.Format(time.RFC3339),
		DNSNames:     meta.DNSNames,
		Active:       true,
	}, nil
}

func deleteDomainSSL(ctx context.Context, p agentproto.DomainDeleteSSLPayload) error {
	if err := sysconfig.ValidateHostname(p.Domain); err != nil {
		return err
	}
	if err := sysconfig.ValidateHostname(p.MailHostname); err != nil {
		return err
	}

	// 1. Retirar SNI de Dovecot y reconstruir mapa SNI de Postfix antes de borrar los ficheros PEM
	if err := sysconfig.RemoveDovecotSNI(sysPaths, p.MailHostname); err != nil {
		return fmt.Errorf("remove dovecot sni: %w", err)
	}
	hosts, err := sysconfig.ListConfiguredSNIHostnames(sysPaths)
	if err != nil {
		return fmt.Errorf("list sni hosts: %w", err)
	}
	if err := rebuildAndCompilePostfixSNIMap(ctx, hosts); err != nil {
		return err
	}

	// 2. Si el certificado global por defecto de Postfix o Dovecot apuntaba a este hostname,
	//    reasignarlo a otro dominio SSL activo o volver a snakeoil si no queda ninguno.
	reassignDefaultFallbackAfterRemoval(ctx, p.MailHostname, hosts)

	// 3. Devolver el vhost de Nginx a modo solo HTTP (mantiene /.well-known/acme-challenge/ para futuras emisiones)
	if _, err := sysconfig.WriteNginxDomainVhostWithWebmail(sysPaths, p.Domain, p.MailHostname, false, "none"); err != nil {
		return fmt.Errorf("write http nginx vhost: %w", err)
	}
	if err := runCmd(ctx, 10*time.Second, "nginx", "-t"); err != nil {
		return fmt.Errorf("nginx -t failed: %w", err)
	}
	if err := reloadServices(ctx, []string{"postfix", "dovecot", "nginx"}); err != nil {
		return fmt.Errorf("reload services: %w", err)
	}

	// 4. Eliminar el certificado personalizado (si existe) y el de Let's Encrypt mediante Certbot
	_ = sysconfig.RemoveCustomCert(sysPaths, p.MailHostname)
	_ = runCmd(ctx, 30*time.Second, "certbot", "delete", "--non-interactive", "--cert-name", p.MailHostname)
	leRoot := filepath.Dir(sysPaths.LetsEncryptLive)
	_ = os.RemoveAll(filepath.Join(sysPaths.LetsEncryptLive, p.MailHostname))
	_ = os.RemoveAll(filepath.Join(leRoot, "archive", p.MailHostname))
	_ = os.Remove(filepath.Join(leRoot, "renewal", p.MailHostname+".conf"))
	return nil
}

func removeDomainConfig(ctx context.Context, p agentproto.DomainRemovePayload) error {
	if err := sysconfig.ValidateHostname(p.Domain); err != nil {
		return err
	}
	if err := sysconfig.ValidateHostname(p.MailHostname); err != nil {
		return err
	}
	_ = sysconfig.RemoveNginxDomainVhost(sysPaths, p.MailHostname)
	_ = sysconfig.RemoveDovecotSNI(sysPaths, p.MailHostname)

	if !p.KeepDKIM {
		selector := p.Selector
		if selector == "" {
			selector = "dkim"
		}
		_ = os.Remove(filepath.Join(sysPaths.RspamdDKIMDir, fmt.Sprintf("%s.%s.key", p.Domain, selector)))
	}

	hosts, err := sysconfig.ListConfiguredSNIHostnames(sysPaths)
	if err == nil {
		_ = rebuildAndCompilePostfixSNIMap(ctx, hosts)
	}
	if p.PurgeSSL {
		reassignDefaultFallbackAfterRemoval(ctx, p.MailHostname, hosts)
	}
	_ = reloadServices(ctx, []string{"postfix", "dovecot", "nginx"})
	if p.PurgeSSL {
		_ = sysconfig.RemoveCustomCert(sysPaths, p.MailHostname)
		_ = runCmd(ctx, 30*time.Second, "certbot", "delete", "--non-interactive", "--cert-name", p.MailHostname)
		leRoot := filepath.Dir(sysPaths.LetsEncryptLive)
		_ = os.RemoveAll(filepath.Join(sysPaths.LetsEncryptLive, p.MailHostname))
		_ = os.RemoveAll(filepath.Join(leRoot, "archive", p.MailHostname))
		_ = os.Remove(filepath.Join(leRoot, "renewal", p.MailHostname+".conf"))
	}
	return nil
}

func reloadServices(ctx context.Context, services []string) error {
	for _, svc := range services {
		if !allowedReloadServices[svc] {
			return fmt.Errorf("service not allowed for reload: %s", svc)
		}
	}
	for _, svc := range services {
		if err := runCmd(ctx, 15*time.Second, "systemctl", "reload-or-restart", svc); err != nil {
			return fmt.Errorf("reload %s: %w", svc, err)
		}
	}
	return nil
}

func runCmd(ctx context.Context, timeout time.Duration, name string, args ...string) error {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runCmdOut(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func collectServiceStatus(ctx context.Context) agentproto.ServiceStatusResult {
	services := append([]string{}, managedServices...)
	if _, err := os.Stat("/usr/sbin/sogod"); err == nil {
		services = append(services, detectSOGoUnit())
	}
	out := make([]agentproto.ServiceInfo, 0, len(services))
	for _, svc := range services {
		cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		raw, err := exec.CommandContext(cmdCtx, "systemctl", "is-active", svc).CombinedOutput()
		cancel()
		state := strings.TrimSpace(string(raw))
		if state == "" {
			if err != nil {
				state = "unknown"
			} else {
				state = "active"
			}
		}
		out = append(out, agentproto.ServiceInfo{
			Name:   svc,
			Active: err == nil && state == "active",
			State:  state,
		})
	}
	return agentproto.ServiceStatusResult{Services: out}
}

func okJSON(v any) agentproto.Response {
	data, _ := json.Marshal(v)
	return agentproto.Response{OK: true, Data: data}
}

func errResp(msg string) agentproto.Response {
	return agentproto.Response{OK: false, Error: msg}
}

func listMailQueue(ctx context.Context) (agentproto.MailQueueResult, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "postqueue", "-j").CombinedOutput()
	if err != nil {
		return agentproto.MailQueueResult{}, fmt.Errorf("postqueue -j: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	type rawRecip struct {
		Address     string `json:"address"`
		DelayReason string `json:"delay_reason"`
	}
	type rawItem struct {
		QueueID     string     `json:"queue_id"`
		QueueName   string     `json:"queue_name"`
		ArrivalTime int64      `json:"arrival_time"`
		MessageSize int64      `json:"message_size"`
		Sender      string     `json:"sender"`
		Recipients  []rawRecip `json:"recipients"`
	}

	items := []agentproto.MailQueueItem{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r rawItem
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		recips := make([]string, 0, len(r.Recipients))
		reason := ""
		for _, rc := range r.Recipients {
			recips = append(recips, rc.Address)
			if reason == "" && rc.DelayReason != "" {
				reason = rc.DelayReason
			}
		}
		items = append(items, agentproto.MailQueueItem{
			QueueID:     r.QueueID,
			QueueName:   r.QueueName,
			ArrivalTime: r.ArrivalTime,
			MessageSize: r.MessageSize,
			Sender:      r.Sender,
			Recipients:  recips,
			DelayReason: reason,
		})
	}
	return agentproto.MailQueueResult{Count: len(items), Items: items}, nil
}

func tailServiceLogs(ctx context.Context, p agentproto.LogsTailPayload) (agentproto.LogsTailResult, error) {
	unit := strings.TrimSpace(p.Unit)
	if unit == "" {
		unit = "postfix"
	}
	lines := p.Lines
	if lines <= 0 {
		lines = 80
	}
	if lines > 300 {
		lines = 300
	}

	args := []string{"--no-pager", "-n", strconv.Itoa(lines), "-o", "short-iso"}
	switch unit {
	case "all":
		args = append(args, "-u", "postfix", "-u", "dovecot", "-u", "rspamd")
	case "postfix", "dovecot", "rspamd", "nginx", "fail2ban", "servermail-server", "servermail-agent":
		args = append(args, "-u", unit)
	default:
		return agentproto.LogsTailResult{}, fmt.Errorf("unit not allowed: %s", unit)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "journalctl", args...).CombinedOutput()
	if err != nil {
		return agentproto.LogsTailResult{}, fmt.Errorf("journalctl: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	rawLines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(rawLines) == 1 && rawLines[0] == "" {
		rawLines = []string{}
	}
	return agentproto.LogsTailResult{Unit: unit, Lines: rawLines}, nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".bkp-up-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, dst)
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Robert Eduardo Murillo Orellana

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"servermail.es/servermail/internal/backups"
	"servermail.es/servermail/internal/config"
	"servermail.es/servermail/internal/dkim"
	"servermail.es/servermail/internal/domain"
	"servermail.es/servermail/internal/migrate"
	"servermail.es/servermail/internal/shield"
	"servermail.es/servermail/internal/store/mariadb"
)

const cliVersion = "2.2.1"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Printf("servermail %s\n", cliVersion)
	case "migrate":
		if len(os.Args) < 3 {
			printUsage()
			os.Exit(1)
		}
		switch os.Args[2] {
		case "iredmail":
			runMigrateIRedMail(os.Args[3:])
		case "vps":
			runMigrateVPS(os.Args[3:])
		default:
			printUsage()
			os.Exit(1)
		}
	case "backup":
		if len(os.Args) < 3 {
			printUsage()
			os.Exit(1)
		}
		switch os.Args[2] {
		case "export":
			runBackupExport(os.Args[3:])
		case "restore":
			runBackupRestore(os.Args[3:])
		case "run-scheduled":
			runBackupScheduled()
		default:
			printUsage()
			os.Exit(1)
		}
	case "shield":
		if len(os.Args) < 3 {
			printUsage()
			os.Exit(1)
		}
		runShieldCLI(os.Args[2], os.Args[3:])
	case "auth":
		if len(os.Args) < 4 || os.Args[2] != "reset-2fa" {
			fmt.Println("Uso: servermail auth reset-2fa <usuario_o_email> [--config /etc/servermail/config.json]")
			os.Exit(1)
		}
		runAuthReset2FA(os.Args[3:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`ServerMail CLI (v` + cliVersion + `) — Gestión de servidores de correo
Uso:
  servermail migrate iredmail --sql <vmail.sql> [--dkim-dir /var/lib/dkim] [--config /etc/servermail/config.json]
  servermail migrate vps      --from <root@IP_VIEJA> [--final-sync] [--mail-only]
  servermail backup export    --out <servermail-backup.tar.gz> [--no-maildir]
  servermail backup restore   --in  <servermail-backup.tar.gz>
  servermail backup run-scheduled          (ejecuta el backup programado según /etc/servermail/backup.json)
  servermail shield status                 (ver estado del escudo de panel y puertos)
  servermail shield unlock-panel           (EMERGENCIA: desbloquear acceso IP al panel web)
  servermail shield allow-ip <IP/CIDR>     (EMERGENCIA: añadir IP permitida a panel y SSH)
  servermail shield off                    (EMERGENCIA: desactivar por completo el escudo nftables y bloqueo panel)
  servermail auth reset-2fa <cuenta>       (EMERGENCIA: desactivar 2FA TOTP de un admin o buzón)
  servermail version
`)
}

func runMigrateIRedMail(args []string) {
	fs := flag.NewFlagSet("migrate iredmail", flag.ExitOnError)
	sqlPath := fs.String("sql", "", "Ruta al dump SQL de la BD vmail de iRedMail")
	dkimDir := fs.String("dkim-dir", "", "Directorio con claves .pem de iRedMail (ej. /var/lib/dkim)")
	rspamdDir := fs.String("rspamd-dkim-dir", "/var/lib/rspamd/dkim", "Directorio destino DKIM de Rspamd")
	cfgPath := fs.String("config", "/etc/servermail/config.json", "Ruta a config.json de ServerMail")
	dryRun := fs.Bool("dry-run", false, "Solo analiza el dump sin escribir en MariaDB")
	_ = fs.Parse(args)

	if *sqlPath == "" {
		log.Fatal("se requiere --sql <vmail.sql>")
	}
	f, err := os.Open(*sqlPath)
	if err != nil {
		log.Fatalf("abrir dump SQL: %v", err)
	}
	defer f.Close()

	bundle, err := migrate.ParseIRedMailSQL(f)
	if err != nil {
		log.Fatalf("parsear dump iRedMail: %v", err)
	}
	fmt.Printf("Analizado dump iRedMail: %d dominios, %d buzones, %d reenvíos/alias.\n",
		len(bundle.Domains), len(bundle.Mailboxes), len(bundle.Forwardings))
	if *dryRun {
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil || cfg.DBDSN == "" {
		log.Fatalf("cargar config %s (db_dsn requerido): %v", *cfgPath, err)
	}
	ms, err := mariadb.Open(cfg.DBDSN)
	if err != nil {
		log.Fatalf("conectar MariaDB: %v", err)
	}
	defer ms.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// 1. Dominios + importación de claves DKIM existentes (conservando selector 'dkim')
	for i := range bundle.Domains {
		d := &bundle.Domains[i]
		if *dkimDir != "" {
			pemPath := filepath.Join(*dkimDir, d.Domain+".pem")
			if pemBytes, err := os.ReadFile(pemPath); err == nil {
				if kp, err := dkim.ParsePrivateKeyPEM(string(pemBytes)); err == nil {
					if _, err := dkim.WriteKeyFile(*rspamdDir, d.Domain, "dkim", kp.PrivateKeyPEM); err == nil {
						d.DKIMPublicKey = kp.TXTRecord
						fmt.Printf("  [DKIM] Importada clave existente de %s -> Rspamd (sin cambios en DNS)\n", d.Domain)
					}
				}
			}
		}
		if err := ms.CreateDomain(ctx, d); err != nil {
			fmt.Printf("  [Dominio] %s omitido/existente: %v\n", d.Domain, err)
		} else {
			fmt.Printf("  [Dominio] %s importado\n", d.Domain)
		}
	}

	// 2. Buzones (conservando hashes Dovecot intactos)
	importedBoxes := 0
	for i := range bundle.Mailboxes {
		m := &bundle.Mailboxes[i]
		if err := ms.CreateMailbox(ctx, m); err != nil {
			fmt.Printf("  [Buzón] %s omitido/existente: %v\n", m.Email, err)
		} else {
			importedBoxes++
		}
	}
	fmt.Printf("Buzones importados (contraseñas preservadas): %d/%d\n", importedBoxes, len(bundle.Mailboxes))

	// 3. Reenvíos y alias agrupados por dirección origen
	byAddr := make(map[string]*domain.Alias)
	for _, fw := range bundle.Forwardings {
		al, ok := byAddr[fw.Address]
		if !ok {
			al = &domain.Alias{
				Address: fw.Address,
				Domain:  fw.Domain,
				Active:  fw.Active,
			}
			byAddr[fw.Address] = al
		}
		al.Destinations = append(al.Destinations, fw.Forwarding)
	}
	for _, al := range byAddr {
		if err := ms.UpsertAlias(ctx, al); err != nil {
			fmt.Printf("  [Alias] %s error: %v\n", al.Address, err)
		}
	}
	fmt.Printf("Alias/reenvíos importados: %d direcciones.\n", len(byAddr))
	if _, err := exec.LookPath("doveadm"); err == nil {
		if err := exec.Command("doveadm", "acl", "recalc", "-A").Run(); err == nil {
			fmt.Println("Índice de carpetas compartidas IMAP ACL (/var/vmail/shared-mailboxes.db) recalculado.")
		}
	}
	fmt.Println("Migración de metadatos iRedMail completada. Si sincronizas /var/vmail después con rsync y había carpetas compartidas, ejecuta: doveadm acl recalc -A")
}

func runMigrateVPS(args []string) {
	fs := flag.NewFlagSet("migrate vps", flag.ExitOnError)
	from := fs.String("from", "", "Servidor origen SSH (ej. root@1.2.3.4)")
	finalSync := fs.Bool("final-sync", false, "Parar Postfix/Dovecot en origen y hacer sincronización final rápida")
	mailOnly := fs.Bool("mail-only", false, "Sincronizar únicamente /var/vmail (útil tras 24-48h de gracia)")
	_ = fs.Parse(args)

	if *from == "" {
		log.Fatal("se requiere --from root@IP_VPS_VIEJO")
	}

	if *finalSync {
		fmt.Println("-> Deteniendo Postfix y Dovecot en VPS origen para congelar buzón…")
		mustRun("ssh", *from, "systemctl stop postfix dovecot")
	}

	if !*mailOnly {
		fmt.Println("-> Sincronizando claves DKIM de Rspamd, configuración y certificados Let's Encrypt…")
		mustRun("rsync", "-az", "--delete", *from+":/var/lib/rspamd/dkim/", "/var/lib/rspamd/dkim/")
		mustRun("rsync", "-az", *from+":/etc/servermail/", "/etc/servermail/")
		mustRun("rsync", "-az", *from+":/etc/letsencrypt/", "/etc/letsencrypt/")

		fmt.Println("-> Volcando e importando base de datos MariaDB 'servermail'…")
		dumpCmd := fmt.Sprintf("ssh %s 'mysqldump --single-transaction servermail' | mariadb servermail", shellEscape(*from))
		mustRun("bash", "-c", dumpCmd)
	}

	fmt.Println("-> Sincronizando buzones /var/vmail/ con rsync…")
	mustRun("rsync", "-az", "--info=progress2", *from+":/var/vmail/", "/var/vmail/")
	mustRun("chown", "-R", "vmail:vmail", "/var/vmail")

	fmt.Println("-> Recargando servicios en el nuevo VPS…")
	_ = exec.Command("systemctl", "reload", "postfix", "dovecot", "rspamd", "nginx").Run()
	fmt.Println("Traslado VPS -> VPS completado.")
}

func runBackupExport(args []string) {
	fs := flag.NewFlagSet("backup export", flag.ExitOnError)
	outPath := fs.String("out", "/root/servermail-backup.tar.gz", "Ruta del archivo de backup .tar.gz")
	noMaildir := fs.Bool("no-maildir", false, "Excluir /var/vmail (solo BD, DKIM, config y certificados)")
	_ = fs.Parse(args)

	tmpDir, err := os.MkdirTemp("", "servermail-bkp-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	sqlOut := filepath.Join(tmpDir, "servermail.sql")
	fmt.Println("-> Exportando base de datos MariaDB…")
	mustRun("bash", "-c", fmt.Sprintf("mysqldump --single-transaction servermail > %s", shellEscape(sqlOut)))

	tarArgs := []string{"-czf", *outPath, "-C", tmpDir, "servermail.sql"}
	for _, p := range []string{"/etc/servermail", "/var/lib/rspamd/dkim", "/etc/letsencrypt"} {
		if _, err := os.Stat(p); err == nil {
			tarArgs = append(tarArgs, "-C", "/", strings.TrimPrefix(p, "/"))
		}
	}
	if !*noMaildir {
		if _, err := os.Stat("/var/vmail"); err == nil {
			tarArgs = append(tarArgs, "-C", "/", "var/vmail")
		}
	}
	fmt.Printf("-> Generando backup en %s…\n", *outPath)
	mustRun("tar", tarArgs...)
	_ = os.Chmod(*outPath, 0o600)
	fmt.Printf("Backup creado con permisos 0600: %s\n", *outPath)
}

func runBackupRestore(args []string) {
	fs := flag.NewFlagSet("backup restore", flag.ExitOnError)
	inPath := fs.String("in", "", "Archivo .tar.gz creado con servermail backup export")
	_ = fs.Parse(args)
	if *inPath == "" {
		log.Fatal("se requiere --in <archivo.tar.gz>")
	}

	tmpDir, err := os.MkdirTemp("", "servermail-rst-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	fmt.Printf("-> Extrayendo %s…\n", *inPath)
	mustRun("tar", "-xzf", *inPath, "-C", tmpDir)

	sqlFile := filepath.Join(tmpDir, "servermail.sql")
	if _, err := os.Stat(sqlFile); err == nil {
		fmt.Println("-> Restaurando base de datos MariaDB 'servermail'…")
		mustRun("bash", "-c", fmt.Sprintf("mariadb servermail < %s", shellEscape(sqlFile)))
	}
	for _, rel := range []string{"etc/servermail", "var/lib/rspamd/dkim", "etc/letsencrypt", "var/vmail"} {
		src := filepath.Join(tmpDir, rel)
		if _, err := os.Stat(src); err == nil {
			fmt.Printf("-> Restaurando /%s…\n", rel)
			mustRun("rsync", "-a", src+"/", "/"+rel+"/")
		}
	}
	fmt.Println("Restauración completada. Recarga los servicios con: systemctl reload postfix dovecot rspamd nginx")
}

func runBackupScheduled() {
	cfg, err := backups.Load(backups.DefaultConfigPath)
	if err != nil {
		log.Fatalf("cargar %s: %v", backups.DefaultConfigPath, err)
	}
	res, err := backups.Run(context.Background(), cfg)
	if err != nil {
		log.Fatalf("backup programado fallido: %v", err)
	}
	fmt.Printf("[%s] Backup completado: %s (%d bytes, pruned=%d, sftp=%v/%s, s3=%v/%s, %dms)\n",
		time.Now().UTC().Format(time.RFC3339), res.File, res.SizeBytes, res.Pruned, res.SFTPOK, res.SFTPError, res.S3OK, res.S3Error, res.DurationMs)
}

func mustRun(name string, args ...string) {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatalf("comando fallido (%s %v): %v", name, args, err)
	}
}

func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func runShieldCLI(sub string, args []string) {
	ctx := context.Background()
	cfg, err := shield.Load(shield.DefaultConfigPath)
	if err != nil {
		log.Fatalf("cargar %s: %v", shield.DefaultConfigPath, err)
	}
	switch sub {
	case "status":
		fmt.Printf("Bloqueo IP Panel Web: %v (IPs permitidas: %v)\n", cfg.PanelRestrictEnabled, cfg.PanelAllowedIPs)
		fmt.Printf("Escudo Puertos nftables: config=%v, kernel_activo=%v\n", cfg.FirewallEnabled, shield.IsNFTActive(ctx))
		fmt.Printf("IPs en lista negra permanente: %v\n", cfg.BlockedIPs)
	case "unlock-panel":
		cfg.PanelRestrictEnabled = false
		if err := shield.Save(shield.DefaultConfigPath, cfg); err != nil {
			log.Fatalf("guardar shield.json: %v", err)
		}
		_ = exec.Command("systemctl", "restart", "servermail-server").Run()
		fmt.Println("OK: Restricción por IP del panel web DESACTIVADA. Ya puedes acceder desde cualquier IP.")
	case "off":
		cfg.PanelRestrictEnabled = false
		cfg.FirewallEnabled = false
		if err := shield.Save(shield.DefaultConfigPath, cfg); err != nil {
			log.Fatalf("guardar shield.json: %v", err)
		}
		_ = shield.ApplyNFT(ctx, cfg, shield.DefaultNFTPath)
		_ = exec.Command("systemctl", "restart", "servermail-server").Run()
		fmt.Println("OK: Escudo de puertos (nftables) y bloqueo del panel DESACTIVADOS por completo.")
	case "allow-ip":
		if len(args) < 1 {
			log.Fatal("Uso: servermail shield allow-ip <IP o CIDR>")
		}
		ip := strings.TrimSpace(args[0])
		cfg.PanelAllowedIPs = append(cfg.PanelAllowedIPs, ip)
		for i := range cfg.Ports {
			if cfg.Ports[i].Port == 22 && cfg.Ports[i].Mode == shield.ModeAllowIPs {
				cfg.Ports[i].AllowedIPs = append(cfg.Ports[i].AllowedIPs, ip)
			}
		}
		if err := shield.Validate(&cfg); err != nil {
			log.Fatalf("IP inválida: %v", err)
		}
		if err := shield.Save(shield.DefaultConfigPath, cfg); err != nil {
			log.Fatalf("guardar shield.json: %v", err)
		}
		if cfg.FirewallEnabled {
			if err := shield.ApplyNFT(ctx, cfg, shield.DefaultNFTPath); err != nil {
				log.Fatalf("aplicar nft: %v", err)
			}
		}
		_ = exec.Command("systemctl", "restart", "servermail-server").Run()
		fmt.Printf("OK: %s añadida a la lista blanca del panel (y SSH si estaba restringido).\n", ip)
	default:
		printUsage()
		os.Exit(1)
	}
}

func runAuthReset2FA(args []string) {
	account := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("auth reset-2fa", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/servermail/config.json", "Ruta a config.json de ServerMail")
	_ = fs.Parse(args[1:])
	if account == "" {
		log.Fatal("indica el usuario admin o email (ej. servermail auth reset-2fa admin)")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil || cfg.DBDSN == "" {
		log.Fatalf("cargar config %s: %v", *cfgPath, err)
	}
	ms, err := mariadb.Open(cfg.DBDSN)
	if err != nil {
		log.Fatalf("conectar MariaDB: %v", err)
	}
	defer ms.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := ms.DisableTOTP(ctx, account); err != nil {
		log.Fatalf("desactivar 2FA para %s: %v", account, err)
	}
	if strings.Contains(account, "@") {
		if updated, err := ms.ResetSOGoTOTP(ctx, account); err == nil && updated {
			_ = exec.Command("systemctl", "restart", "memcached").Run()
			fmt.Printf("OK: 2FA (TOTP) de SOGo desactivado en MariaDB y caché memcached limpiada para '%s'.\n", account)
		}
	}
	fmt.Printf("OK: 2FA (TOTP) desactivado para '%s'. Ya puedes iniciar sesión con tu contraseña.\n", account)
}

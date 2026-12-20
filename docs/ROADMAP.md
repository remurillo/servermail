# Roadmap y Funcionalidades — ServerMail

## Completado en v2.2.0

- **Exchange ActiveSync (EAS) de serie con SOGo**: paquete `sogo-activesync`, proxy Nginx `/Microsoft-Server-ActiveSync` (timeouts `3600s`), `PREFORK=15` en `/etc/default/sogo` (`/etc/sysconfig/sogo`), `OCSCacheFolderURL`, cron de expiración de sesiones y alarmas (`sogo-ealarms-notify` por loopback SMTP con firma DKIM), cuentas IMAP auxiliares (`SOGoMailAuxiliaryUserAccountsEnabled = YES`), `/principals` CalDAV/CardDAV y Autodiscover `MobileSync`.
- **SSL automático con `autoconfig` y `autodiscover` + eliminación de `snakeoil`**: expansión automática con Certbot `--expand --cert-name`, indicador y botón «Ampliar SSL» en el panel, ruta `/mail/config-v1.1.xml` y promoción automática del certificado global por defecto en Dovecot y Postfix.
- **Resetear 2FA (TOTP) por buzón** (ServerMail + SOGo vía `sogo-tool` + fallback MariaDB + reinicio `memcached` + aviso Fail2Ban `servermail-sogo`) desde el panel (`Reset 2FA`) y el CLI (`servermail auth reset-2fa`).
- **Aprendizaje automático Spam/Ham (`imapsieve` → `rspamc`)** en Dovecot 2.3 y 2.4+.
- **Auto-limpieza periódica de `Trash` y `Junk`** (`doveadm expunge`) configurable desde la política global.
- **Bloqueo configurable de adjuntos peligrosos** en Rspamd (`SERVERMAIL_BLOCKED_EXTENSIONS`).
- **Módulo opcional Antivirus ClamAV** integrado con Rspamd desde **Ajustes → Módulos** (con aviso RAM ≥ 2 GB).
- **Last Login Tracking por buzón** (último acceso IMAP/POP3/Sieve/Portal con fecha, protocolo e IP).
- **Relays SMTP autenticados por dominio** (`sender_dependent_relayhost_maps` + `smtp_sasl_password_maps`).
- **Política de contraseñas por buzón** (forzar cambio en portal + fecha de caducidad) y **Dovecot Master User** opcional para `imapsync`.
- **Aislamiento opcional del directorio global de SOGo entre dominios** (`isAddressBook = NO`, sin alterar UIDs existentes).

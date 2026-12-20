# Funcionalidades Avanzadas — ServerMail

ServerMail incluye de forma nativa capacidades avanzadas de administración de correo construidas directamente sobre **Postfix + Dovecot + Rspamd/Redis + MariaDB** (sin daemons intermedios extra como `iredapd`).

---

## 1. Administración Delegada y Autoservicio (RBAC)

### Domain-Level Admins (Administradores por dominio)
- Modelo de permisos en 3 niveles:
  - **`global_admin`**: control total del servidor, servicios, SSL, migración y todos los dominios.
  - **`domain_admin`**: acceso restringido únicamente a los dominios asignados (clientes/organizaciones), con límites opcionales configurables por dominio (máx. buzones, máx. alias, cuota total asignable).
  - **`mailbox_user`**: acceso al portal de autoservicio de su propia cuenta.

### User Self-Service (Portal de autoservicio para usuarios)
Acceso del usuario final con su email y contraseña en una vista simplificada del mismo panel:
- **Cambio de contraseña** (respetando política mínima de complejidad) y contraseñas de aplicación.
- **Reenvío de correo (Forwarding)** con opción de conservar o no copia local, y **respuesta automática / vacaciones** (reglas Sieve en Dovecot).
- **Whitelists y Blacklists personales** (por dirección o dominio, sincronizadas en tiempo real con Rspamd/Redis).
- **Política antispam personalizada**: activar/desactivar filtro, umbrales de spam (marcar asunto, mover a *Junk*, cuarentena o rechazar).

---

## 2. Perfiles Avanzados de Dominio

| Funcionalidad | Implementación técnica |
| :--- | :--- |
| **Listas de correo y Alias ilimitados** | Tablas `aliases` y `mailing_lists` en MariaDB consultadas por Postfix (`virtual_alias_maps`), con política de acceso opcional (pública, solo dominio, solo miembros, moderada). |
| **Forwarding de dominio** | Reglas en `virtual_alias_maps` para reenvío a nivel de dominio. |
| **BCC de dominio (entrante y saliente)** | `sender_bcc_maps` y `recipient_bcc_maps` en Postfix consultando MariaDB. |
| **Relay / Transporte personalizado y Relays SASL** | `transport_maps` para correo entrante y `sender_dependent_relayhost_maps` + `smtp_sasl_password_maps` para relays salientes autenticados por dominio (Amazon SES, Brevo, Mailgun…). |
| **Alias Domain** | Tabla `alias_domains` (`dominio-alias.com` → `dominio-principal.com`) en Postfix, evitando duplicar buzones. |
| **Catch-all** | Entrada `@dominio.com` en `virtual_alias_maps` hacia el buzón designado (con aviso de seguridad sobre spam). |

---

## 3. Perfiles Avanzados de Usuario

| Funcionalidad | Implementación técnica |
| :--- | :--- |
| **Forwarding individual** | Reenvío a una o varias direcciones externas/internas + flag `keep_local_copy`. |
| **Copia automática en Enviados (SMTP/PHP)** | Flag `auto_save_sent` por buzón: Postfix (`sender_bcc_maps` + `recipient_delimiter = +`) inyecta una copia interna hacia `+servermail-sent` (bloqueado desde SMTP externo) y un script global Dovecot Sieve (`sieve_before`) la deposita en `Sent` ya marcada como leída (`\Seen`), sin disparar vacaciones ni reenvíos. |
| **BCC individual (entrante y saliente)** | `sender_bcc_maps` y `recipient_bcc_maps` por usuario en Postfix. |
| **Relay por usuario** | `transport_maps` específico de usuario en Postfix. |
| **Alias addresses** | Múltiples direcciones adicionales apuntando al mismo buzón (y permitidas como remitente en `smtpd_sender_login_maps`). |
| **Informe de cuota y último acceso (*Last Login*)** | Dovecot `dict` SQL (`used_quota`) + `doveadm quota get` con alertas al 80% / 95%, más registro automático del último acceso (fecha, protocolo IMAP/POP3/Sieve/Portal e IP). |
| **Seguridad de buzón (2FA y política de contraseña)** | Botón **Reset 2FA** en 1 clic (ServerMail + SOGo vía `sogo-tool`/MariaDB + `memcached` + aviso Fail2Ban), opción de forzar cambio de contraseña al entrar en el portal y fecha de caducidad opcional. |
| **Exchange ActiveSync (SOGo) y Master User** | ActiveSync nativo (`sogo-activesync`, `PREFORK=15`, `OCSCacheFolderURL`, Autodiscover `MobileSync`, recordatorios por email y aislamiento opcional multi-dominio) y Dovecot Master User opcional para migraciones `imapsync`. |

---

## 4. Control de Tráfico, Antispam y Seguridad

### Greylisting (global, por dominio y por usuario)
- Gestionado de forma nativa por el módulo **`greylist` de Rspamd** (respaldado en Redis), configurable globalmente, por dominio o por usuario, con lista blanca automática de servidores conocidos.

### Throttling / Rate Limiting (global, por dominio y por usuario)
- Control de volumen de envío y recepción (mensajes por minuto/hora/día, número máximo de destinatarios, tamaño máximo de mensaje).
- Implementado mediante el módulo **`ratelimit` de Rspamd** + límites en Postfix (`message_size_limit`, `smtpd_recipient_limit`) y alertas en el panel si una cuenta dispara picos sospechosos (detección temprana de cuentas comprometidas).

### Aprendizaje automático Spam/Ham, adjuntos, auto-limpieza y Antivirus ClamAV
- **`imapsieve` → Rspamd**: Dovecot 2.3 y 2.4+ entrenan automáticamente `rspamc learn_spam` / `learn_ham` al mover correos hacia o desde `Junk` (`mail_max_userip_connections = 50`).
- **Bloqueo de adjuntos peligrosos**: lista configurable de extensiones en Rspamd (`SERVERMAIL_BLOCKED_EXTENSIONS`).
- **Auto-limpieza de `Trash` y `Junk`**: cron diario opcional con `doveadm expunge` por días de retención.
- **Módulo opcional ClamAV**: escaneo antivirus de adjuntos integrado con Rspamd (`antivirus.conf`) activable en 1 clic desde **Ajustes → Módulos** (recomendado con ≥ 2–4 GB RAM).

### Restricciones de servicio por dominio y por usuario
Flags booleanos independientes (heredables de dominio a usuario, con override por usuario):
- `enable_smtp` / `enable_smtp_secured` (submission/SMTPS)
- `enable_imap` / `enable_imap_secured`
- `enable_pop3` / `enable_pop3_secured`
- `enable_sieve` / `enable_managesieve`
- `enable_webmail` (Roundcube/SOGo)
- `enable_activesync` (SOGo)
- `internal_only` (solo enviar/recibir correo dentro de dominios locales)

Aplicado directamente en las consultas SQL de **Dovecot** (`password_query` / `user_query` filtrando por `%s` servicio) y en **Postfix** (`smtpd_sender_restrictions` / `check_sender_access`).

---

## 5. Monitorización, Auditoría y Cuarentena

### Registro básico de correos enviados y recibidos
- Vista filtrable en el panel (por dominio, usuario, fecha, estado y dirección):
  - Remitente, destinatario, tamaño, fecha/hora, puntuación Rspamd, acción (`entregado`, `diferido`, `rebotado`, `rechazado`, `cuarentena`).
- Alimentado de forma eficiente mediante `metadata_exporter` de Rspamd y/o lector ligero de eventos de Postfix en `servermail-agent`, con política de retención automática (p. ej. 30/90 días) para no inflar la BD.

### Gestión de correos en cuarentena (Quarantine)
- Retención de correos marcados como spam alto, phishing o adjuntos peligrosos.
- Panel de cuarentena (global para admins y opcionalmente personal para usuarios/domain admins):
  - Listado con remitente, asunto, puntuación y motivo de Rspamd.
  - Vista previa segura (texto/HTML sanitizado sin cargar recursos remotos).
  - Acciones: **Liberar (Release)** al buzón destino, **Eliminar**, **Añadir remitente a Whitelist**.

---

## 6. Claves de Arquitectura

1. **Esquema MariaDB unificado**: columnas nativas para `role`, `domain_admins`, flags de servicios (`enable_imap`, `enable_smtp`, `enable_pop3`, etc.), `used_quota`, `alias_domains`, `bcc` y `transport`.
2. **Rspamd + Redis como motor único**: centraliza DKIM, Greylisting, Throttling, Whitelist/Blacklist, políticas antispam por usuario y exportación de metadatos/cuarentena sin añadir daemons externos adicionales.
3. **Middleware RBAC en la API Go**: cada ruta REST aplica la autorización correspondiente para `global_admin`, `domain_admin` y `mailbox_user`.

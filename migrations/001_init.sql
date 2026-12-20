-- ServerMail — Esquema inicial MariaDB (v0.1)
-- Compatible con hashes Dovecot ({BLF-CRYPT}, {SSHA512}, etc.) y migración desde iRedMail.
-- Preparado desde Fase 0 para RBAC (3 niveles), cuotas en tiempo real, BCC/relay/alias domains y flags de servicio.

SET NAMES utf8mb4;
SET time_zone = '+00:00';

-- ---------------------------------------------------------------------------
-- 1. Configuración global del servidor
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS server_settings (
    setting_key   VARCHAR(128) NOT NULL,
    setting_value TEXT         NOT NULL,
    updated_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (setting_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 2. Administradores del panel (Global Admin y Domain-Level Admin)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS admins (
    id                   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    username             VARCHAR(191)    NOT NULL,
    password_hash        VARCHAR(255)    NOT NULL,
    role                 ENUM('global_admin', 'domain_admin') NOT NULL DEFAULT 'domain_admin',
    totp_secret          VARCHAR(128)    DEFAULT NULL,
    totp_enabled         TINYINT(1)      NOT NULL DEFAULT 0,
    must_change_password TINYINT(1)      NOT NULL DEFAULT 1,
    active               TINYINT(1)      NOT NULL DEFAULT 1,
    last_login_at        TIMESTAMP       NULL DEFAULT NULL,
    created_at           TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at           TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_admins_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 3. Dominios de correo
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS domains (
    domain                VARCHAR(255)    NOT NULL,
    mail_hostname         VARCHAR(255)    NOT NULL, -- p. ej. mail.example.com
    description           VARCHAR(255)    NOT NULL DEFAULT '',
    transport             VARCHAR(255)    NOT NULL DEFAULT 'lmtp:unix:private/dovecot-lmtp',
    max_quota_mb          BIGINT UNSIGNED NOT NULL DEFAULT 0,    -- 0 = ilimitado
    default_user_quota_mb BIGINT UNSIGNED NOT NULL DEFAULT 2048, -- 2 GB por defecto
    max_users             INT UNSIGNED    NOT NULL DEFAULT 0,    -- 0 = ilimitado
    max_aliases           INT UNSIGNED    NOT NULL DEFAULT 0,    -- 0 = ilimitado

    -- DKIM / SSL / DMARC
    dkim_selector         VARCHAR(64)     NOT NULL DEFAULT 'dkim',
    dkim_public_key       TEXT            DEFAULT NULL,
    ssl_status            ENUM('pending', 'active', 'expiring', 'error') NOT NULL DEFAULT 'pending',
    ssl_expires_at        TIMESTAMP       NULL DEFAULT NULL,
    dmarc_policy          ENUM('none', 'quarantine', 'reject') NOT NULL DEFAULT 'none',
    dmarc_rua             VARCHAR(255)    DEFAULT NULL,
    dmarc_ruf             VARCHAR(255)    DEFAULT NULL,
    dmarc_stage_since     TIMESTAMP       NULL DEFAULT NULL,

    -- Antispam / tráfico
    greylisting_enabled   TINYINT(1)      NOT NULL DEFAULT 1,
    throttle_config_json  TEXT            DEFAULT NULL,

    -- Restricciones de servicio heredables a usuarios
    enable_smtp           TINYINT(1)      NOT NULL DEFAULT 1,
    enable_smtp_secured   TINYINT(1)      NOT NULL DEFAULT 1,
    enable_imap           TINYINT(1)      NOT NULL DEFAULT 1,
    enable_imap_secured   TINYINT(1)      NOT NULL DEFAULT 1,
    enable_pop3           TINYINT(1)      NOT NULL DEFAULT 1,
    enable_pop3_secured   TINYINT(1)      NOT NULL DEFAULT 1,
    enable_sieve          TINYINT(1)      NOT NULL DEFAULT 1,
    enable_webmail        TINYINT(1)      NOT NULL DEFAULT 1,
    enable_activesync     TINYINT(1)      NOT NULL DEFAULT 1,

    active                TINYINT(1)      NOT NULL DEFAULT 1,
    created_at            TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (domain),
    KEY idx_domains_active (active),
    KEY idx_domains_mail_hostname (mail_hostname)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Relación Domain-Level Admins <-> Dominios
CREATE TABLE IF NOT EXISTS domain_admins (
    admin_id   BIGINT UNSIGNED NOT NULL,
    domain     VARCHAR(255)    NOT NULL,
    created_at TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (admin_id, domain),
    CONSTRAINT fk_domain_admins_admin  FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE,
    CONSTRAINT fk_domain_admins_domain FOREIGN KEY (domain)   REFERENCES domains(domain) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Alias de dominio (dominio-alias.com -> dominio-principal.com)
CREATE TABLE IF NOT EXISTS alias_domains (
    alias_domain  VARCHAR(255) NOT NULL,
    target_domain VARCHAR(255) NOT NULL,
    active        TINYINT(1)   NOT NULL DEFAULT 1,
    created_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (alias_domain),
    KEY idx_alias_domains_target (target_domain),
    CONSTRAINT fk_alias_domains_target FOREIGN KEY (target_domain) REFERENCES domains(domain) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 4. Buzones (Mailboxes) y cuotas en tiempo real (Dovecot SQL dict)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mailboxes (
    email               VARCHAR(255)    NOT NULL,
    domain              VARCHAR(255)    NOT NULL,
    local_part          VARCHAR(191)    NOT NULL,
    password_hash       VARCHAR(255)    NOT NULL, -- Formato Dovecot: {BLF-CRYPT}$2y$... o {SSHA512}...
    display_name        VARCHAR(255)    NOT NULL DEFAULT '',
    quota_mb            BIGINT UNSIGNED NOT NULL DEFAULT 2048,
    storage_base        VARCHAR(255)    NOT NULL DEFAULT '/var/vmail',
    maildir             VARCHAR(255)    NOT NULL,
    transport           VARCHAR(255)    NOT NULL DEFAULT '', -- vacío = usa transport del dominio

    -- Preferencias autoservicio / antispam
    spam_policy         ENUM('default', 'relaxed', 'strict', 'disabled') NOT NULL DEFAULT 'default',
    greylisting_override TINYINT(1)     DEFAULT NULL, -- NULL = hereda del dominio
    throttle_config_json TEXT           DEFAULT NULL,

    -- Restricciones de servicio por usuario
    enable_smtp         TINYINT(1)      NOT NULL DEFAULT 1,
    enable_smtp_secured TINYINT(1)      NOT NULL DEFAULT 1,
    enable_imap         TINYINT(1)      NOT NULL DEFAULT 1,
    enable_imap_secured TINYINT(1)      NOT NULL DEFAULT 1,
    enable_pop3         TINYINT(1)      NOT NULL DEFAULT 1,
    enable_pop3_secured TINYINT(1)      NOT NULL DEFAULT 1,
    enable_sieve        TINYINT(1)      NOT NULL DEFAULT 1,
    enable_webmail      TINYINT(1)      NOT NULL DEFAULT 1,
    enable_activesync   TINYINT(1)      NOT NULL DEFAULT 1,
    internal_only       TINYINT(1)      NOT NULL DEFAULT 0,
    auto_save_sent      TINYINT(1)      NOT NULL DEFAULT 0,

    active              TINYINT(1)      NOT NULL DEFAULT 1,
    last_login_at       TIMESTAMP       NULL DEFAULT NULL,
    created_at          TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (email),
    KEY idx_mailboxes_domain (domain),
    KEY idx_mailboxes_active (active),
    CONSTRAINT fk_mailboxes_domain FOREIGN KEY (domain) REFERENCES domains(domain) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Tabla estándar de cuota usada en tiempo real por Dovecot dict
CREATE TABLE IF NOT EXISTS used_quota (
    email      VARCHAR(255)    NOT NULL,
    bytes      BIGINT          NOT NULL DEFAULT 0,
    messages   BIGINT          NOT NULL DEFAULT 0,
    updated_at TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (email),
    CONSTRAINT fk_used_quota_mailbox FOREIGN KEY (email) REFERENCES mailboxes(email) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 5. Alias, Listas de correo, Forwardings y BCC
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS aliases (
    address         VARCHAR(255) NOT NULL, -- soporta catch-all '@dominio.com'
    domain          VARCHAR(255) NOT NULL,
    name            VARCHAR(255) NOT NULL DEFAULT '',
    is_mailing_list TINYINT(1)   NOT NULL DEFAULT 0,
    access_policy   ENUM('public', 'domain', 'members', 'moderators') NOT NULL DEFAULT 'public',
    active          TINYINT(1)   NOT NULL DEFAULT 1,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (address),
    KEY idx_aliases_domain (domain),
    CONSTRAINT fk_aliases_domain FOREIGN KEY (domain) REFERENCES domains(domain) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS forwardings (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    address         VARCHAR(255)    NOT NULL, -- origen (buzón, alias, lista o @dominio)
    forwarding      VARCHAR(255)    NOT NULL, -- destino
    domain          VARCHAR(255)    NOT NULL,
    dest_domain     VARCHAR(255)    NOT NULL DEFAULT '',
    keep_local_copy TINYINT(1)      NOT NULL DEFAULT 1,
    is_list_member  TINYINT(1)      NOT NULL DEFAULT 0,
    is_moderator    TINYINT(1)      NOT NULL DEFAULT 0,
    active          TINYINT(1)      NOT NULL DEFAULT 1,
    created_at      TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_forwarding_pair (address, forwarding),
    KEY idx_forwardings_address (address),
    KEY idx_forwardings_domain (domain),
    CONSTRAINT fk_forwardings_domain FOREIGN KEY (domain) REFERENCES domains(domain) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS bcc_maps (
    id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    direction      ENUM('sender', 'recipient') NOT NULL,
    scope          ENUM('domain', 'user')      NOT NULL,
    source_address VARCHAR(255)                NOT NULL, -- dominio o email
    target_address VARCHAR(255)                NOT NULL, -- email destino BCC
    active         TINYINT(1)                  NOT NULL DEFAULT 1,
    created_at     TIMESTAMP                   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_bcc_entry (direction, source_address, target_address),
    KEY idx_bcc_lookup (direction, source_address, active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 6. Verificaciones DNS, Whitelist/Blacklist, Logs y Cuarentena
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dns_checks (
    id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    domain         VARCHAR(255)    NOT NULL,
    record_type    VARCHAR(16)     NOT NULL, -- A, MX, SPF, DKIM, DMARC, AUTODISCOVER, AUTOCONFIG, PTR
    host           VARCHAR(255)    NOT NULL,
    expected_value TEXT            NOT NULL,
    observed_value TEXT            DEFAULT NULL,
    status         ENUM('ok', 'warn', 'fail', 'pending') NOT NULL DEFAULT 'pending',
    checked_at     TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_dns_check (domain, record_type),
    CONSTRAINT fk_dns_checks_domain FOREIGN KEY (domain) REFERENCES domains(domain) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS access_lists (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    owner      VARCHAR(255)    NOT NULL, -- '@global', '@dominio.com' o 'user@dominio.com'
    list_type  ENUM('whitelist', 'blacklist') NOT NULL,
    sender     VARCHAR(255)    NOT NULL, -- email, @dominio o IP/CIDR
    created_at TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_access_list (owner, list_type, sender),
    KEY idx_access_lists_owner (owner)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mail_logs (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    direction   ENUM('inbound', 'outbound') NOT NULL,
    sender      VARCHAR(255)    NOT NULL,
    recipient   VARCHAR(255)    NOT NULL,
    domain      VARCHAR(255)    NOT NULL,
    size_bytes  BIGINT UNSIGNED NOT NULL DEFAULT 0,
    spam_score  DECIMAL(6,2)    DEFAULT NULL,
    action      VARCHAR(32)     NOT NULL DEFAULT 'delivered',
    status_msg  VARCHAR(255)    NOT NULL DEFAULT '',
    logged_at   TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_mail_logs_domain_date (domain, logged_at),
    KEY idx_mail_logs_logged_at (logged_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS quarantine (
    id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    mail_id      VARCHAR(128)    NOT NULL,
    sender       VARCHAR(255)    NOT NULL,
    recipient    VARCHAR(255)    NOT NULL,
    domain       VARCHAR(255)    NOT NULL,
    subject      VARCHAR(512)    NOT NULL DEFAULT '',
    spam_score   DECIMAL(6,2)    NOT NULL DEFAULT 0.00,
    reason       VARCHAR(255)    NOT NULL DEFAULT '',
    storage_path VARCHAR(512)    NOT NULL,
    status       ENUM('quarantined', 'released', 'deleted') NOT NULL DEFAULT 'quarantined',
    received_at  TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_quarantine_mail_id (mail_id),
    KEY idx_quarantine_domain_status (domain, status, received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
    id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    actor        VARCHAR(255)    NOT NULL,
    action       VARCHAR(128)    NOT NULL,
    target       VARCHAR(255)    NOT NULL DEFAULT '',
    details_json TEXT            DEFAULT NULL,
    ip_address   VARCHAR(64)     NOT NULL DEFAULT '',
    created_at   TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_audit_logs_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 7. Respuesta automática / Vacaciones (Dovecot Sieve — Fase 5)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mailbox_vacations (
    email       VARCHAR(255) NOT NULL,
    enabled     TINYINT(1)   NOT NULL DEFAULT 0,
    subject     VARCHAR(255) NOT NULL DEFAULT '',
    body        TEXT         NOT NULL,
    start_date  VARCHAR(32)  NOT NULL DEFAULT '',
    end_date    VARCHAR(32)  NOT NULL DEFAULT '',
    updated_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (email),
    CONSTRAINT fk_mailbox_vacations_mailbox FOREIGN KEY (email) REFERENCES mailboxes(email) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 8. Doble factor 2FA (TOTP RFC 6238 + códigos de recuperación — admins y buzones)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_totp (
    account             VARCHAR(255) NOT NULL,
    totp_secret         VARCHAR(128) NOT NULL,
    totp_enabled        TINYINT(1)   NOT NULL DEFAULT 0,
    recovery_codes_json TEXT         DEFAULT NULL,
    updated_at          TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (account)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- 9. Webmail por dominio (Roundcube / SOGo / SnappyMail) + Vista SQL para SOGo
-- ---------------------------------------------------------------------------
ALTER TABLE domains ADD COLUMN IF NOT EXISTS webmail_engine VARCHAR(32) NOT NULL DEFAULT 'inherit';
ALTER TABLE domains ADD COLUMN IF NOT EXISTS deleted_at DATETIME NULL DEFAULT NULL;
ALTER TABLE domains ADD COLUMN IF NOT EXISTS ssl_provider VARCHAR(32) NOT NULL DEFAULT 'letsencrypt';
ALTER TABLE domains ADD COLUMN IF NOT EXISTS ssl_issuer VARCHAR(255) DEFAULT NULL;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS auto_save_sent TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS last_login_service VARCHAR(32) DEFAULT NULL;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS last_login_ip VARCHAR(64) DEFAULT NULL;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS must_change_password TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS password_expires_at DATETIME DEFAULT NULL;

-- Tabla de caché SOGo (requerida por Exchange ActiveSync en MariaDB con modo estricto)
CREATE TABLE IF NOT EXISTS sogo_cache_folder (
    c_uid          VARCHAR(255)      NOT NULL DEFAULT '',
    c_path         VARCHAR(255)      NOT NULL,
    c_parent_path  VARCHAR(255)               DEFAULT NULL,
    c_type         TINYINT UNSIGNED  NOT NULL DEFAULT 0,
    c_creationdate INT(11)           NOT NULL DEFAULT 0,
    c_lastmodified INT(11)           NOT NULL DEFAULT 0,
    c_version      INT(11)           NOT NULL DEFAULT 0,
    c_deleted      TINYINT(4)        NOT NULL DEFAULT 0,
    c_content      LONGTEXT,
    PRIMARY KEY (c_uid, c_path)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;
ALTER TABLE sogo_cache_folder MODIFY c_uid VARCHAR(255) NOT NULL DEFAULT '';

CREATE OR REPLACE VIEW sogo_view AS
SELECT
    email AS c_uid,
    email AS c_name,
    password_hash AS c_password,
    COALESCE(NULLIF(display_name, ''), local_part) AS c_cn,
    email AS mail,
    domain AS domain
FROM mailboxes
WHERE active = 1 AND enable_webmail = 1;

-- ---------------------------------------------------------------------------
-- 10. API Keys con permisos acotados (v1.4)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS api_keys (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name            VARCHAR(128)    NOT NULL,
    key_prefix      VARCHAR(32)     NOT NULL,
    key_hash        CHAR(64)        NOT NULL,
    scopes          VARCHAR(512)    NOT NULL DEFAULT 'domains:read',
    allowed_domains TEXT            NOT NULL,
    created_by      VARCHAR(255)    NOT NULL DEFAULT 'admin',
    active          TINYINT(1)      NOT NULL DEFAULT 1,
    expires_at      DATETIME        DEFAULT NULL,
    last_used_at    DATETIME        DEFAULT NULL,
    created_at      TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_api_keys_hash (key_hash),
    KEY idx_api_keys_active (active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

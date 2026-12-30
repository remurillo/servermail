package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// Config define la configuración completa de alertas automáticas de ServerMail.
type Config struct {
	Enabled          bool `json:"enabled"`
	CheckIntervalMin int  `json:"check_interval_min"`
	CooldownMin      int  `json:"cooldown_min"`

	AlertOnServiceDown bool `json:"alert_on_service_down"`
	DiskThresholdPct   int  `json:"disk_threshold_pct"`
	RAMThresholdPct    int  `json:"ram_threshold_pct"`
	QueueThreshold     int  `json:"queue_threshold"`
	AlertOnRBL         bool `json:"alert_on_rbl"`
	SSLExpiryWarnDays  int  `json:"ssl_expiry_warn_days"` // 0 = desactivado, por defecto 30 días antes de caducar

	TelegramEnabled  bool   `json:"telegram_enabled"`
	TelegramBotToken string `json:"telegram_bot_token,omitempty"`
	TelegramChatID   string `json:"telegram_chat_id,omitempty"`
	TelegramBaseURL  string `json:"telegram_base_url,omitempty"`

	WebhookEnabled bool   `json:"webhook_enabled"`
	WebhookURL     string `json:"webhook_url,omitempty"`
	WebhookSecret  string `json:"webhook_secret,omitempty"`

	EmailEnabled bool   `json:"email_enabled"`
	EmailTo      string `json:"email_to,omitempty"`
	EmailFrom    string `json:"email_from,omitempty"`
	SMTPAddr     string `json:"smtp_addr,omitempty"`
}

// DefaultConfig devuelve una configuración segura por defecto (desactivada hasta que se configure).
func DefaultConfig() Config {
	return Config{
		Enabled:            false,
		CheckIntervalMin:   5,
		CooldownMin:        60,
		AlertOnServiceDown: true,
		DiskThresholdPct:   85,
		RAMThresholdPct:    90,
		QueueThreshold:     50,
		AlertOnRBL:         true,
		SSLExpiryWarnDays:  30,
		SMTPAddr:           "127.0.0.1:25",
	}
}

// Validate normaliza y valida la configuración de alertas.
func Validate(cfg *Config) error {
	if cfg.CheckIntervalMin < 1 {
		cfg.CheckIntervalMin = 5
	}
	if cfg.CheckIntervalMin > 1440 {
		cfg.CheckIntervalMin = 1440
	}
	if cfg.CooldownMin < 1 {
		cfg.CooldownMin = 60
	}
	if cfg.DiskThresholdPct < 0 || cfg.DiskThresholdPct > 100 {
		return errors.New("umbral de disco debe estar entre 0 y 100")
	}
	if cfg.RAMThresholdPct < 0 || cfg.RAMThresholdPct > 100 {
		return errors.New("umbral de RAM debe estar entre 0 y 100")
	}
	if cfg.QueueThreshold < 0 {
		return errors.New("umbral de cola no puede ser negativo")
	}
	if cfg.SSLExpiryWarnDays < 0 || cfg.SSLExpiryWarnDays > 365 {
		return errors.New("aviso de caducidad SSL debe estar entre 0 y 365 días")
	}
	cfg.TelegramBotToken = strings.TrimSpace(cfg.TelegramBotToken)
	cfg.TelegramChatID = strings.TrimSpace(cfg.TelegramChatID)
	cfg.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	cfg.WebhookSecret = strings.TrimSpace(cfg.WebhookSecret)
	cfg.EmailTo = strings.TrimSpace(cfg.EmailTo)
	cfg.EmailFrom = strings.TrimSpace(cfg.EmailFrom)
	cfg.SMTPAddr = strings.TrimSpace(cfg.SMTPAddr)
	if cfg.SMTPAddr == "" {
		cfg.SMTPAddr = "127.0.0.1:25"
	}

	if cfg.TelegramEnabled && (cfg.TelegramBotToken == "" || cfg.TelegramChatID == "") {
		return errors.New("Telegram activado: indica Bot Token y Chat ID")
	}
	if cfg.WebhookEnabled {
		u, err := url.Parse(cfg.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("Webhook URL inválida (debe empezar por http:// o https://)")
		}
	}
	if cfg.EmailEnabled && !strings.Contains(cfg.EmailTo, "@") {
		return errors.New("Email de alertas inválido")
	}
	return nil
}

// Event representa una incidencia detectada, una recuperación o una prueba manual.
type Event struct {
	Key       string    `json:"key"`
	Severity  string    `json:"severity"` // critical | warning | info | resolved
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Hostname  string    `json:"hostname"`
	Timestamp time.Time `json:"timestamp"`
}

// ChannelResult resume el envío a un canal concreto.
type ChannelResult struct {
	Channel string `json:"channel"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// HistoryEntry guarda el registro de una alerta despachada.
type HistoryEntry struct {
	Event   Event           `json:"event"`
	Results []ChannelResult `json:"results"`
}

// Dispatcher envía notificaciones por Telegram, Webhook y Email.
type Dispatcher struct {
	HTTPClient *http.Client
}

// NewDispatcher crea un Dispatcher con timeout seguro.
func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		HTTPClient: &http.Client{Timeout: 12 * time.Second},
	}
}

// Send despacha un evento por todos los canales activados en cfg.
func (d *Dispatcher) Send(ctx context.Context, cfg Config, ev Event) []ChannelResult {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "warning"
	}
	var results []ChannelResult

	if cfg.TelegramEnabled && cfg.TelegramBotToken != "" && cfg.TelegramChatID != "" {
		err := d.sendTelegram(ctx, cfg, ev)
		res := ChannelResult{Channel: "telegram", OK: err == nil}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	if cfg.WebhookEnabled && cfg.WebhookURL != "" {
		err := d.sendWebhook(ctx, cfg, ev)
		res := ChannelResult{Channel: "webhook", OK: err == nil}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	if cfg.EmailEnabled && cfg.EmailTo != "" {
		err := d.sendEmail(ctx, cfg, ev)
		res := ChannelResult{Channel: "email", OK: err == nil}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	return results
}

func severityIcon(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "🚨"
	case "resolved", "ok", "recovery":
		return "✅"
	case "info":
		return "ℹ️"
	default:
		return "⚠️"
	}
}

func (d *Dispatcher) sendTelegram(ctx context.Context, cfg Config, ev Event) error {
	base := strings.TrimRight(cfg.TelegramBaseURL, "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	text := fmt.Sprintf("%s [ServerMail · %s]\n%s\n\n%s\nUTC: %s",
		severityIcon(ev.Severity), ev.Hostname, ev.Title, ev.Message, ev.Timestamp.UTC().Format("2006-01-02 15:04:05"))
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  cfg.TelegramChatID,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, cfg.TelegramBotToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("telegram HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (d *Dispatcher) sendWebhook(ctx context.Context, cfg Config, ev Event) error {
	summary := fmt.Sprintf("%s [ServerMail · %s] %s — %s", severityIcon(ev.Severity), ev.Hostname, ev.Title, ev.Message)
	payload := map[string]any{
		"source":    "servermail",
		"key":       ev.Key,
		"severity":  ev.Severity,
		"hostname":  ev.Hostname,
		"title":     ev.Title,
		"message":   ev.Message,
		"timestamp": ev.Timestamp.UTC().Format(time.RFC3339),
		// Compatibilidad directa con Slack/Mattermost ("text") y Discord ("content")
		"text":    summary,
		"content": summary,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ServerMail-Alerts/1.4")
	if cfg.WebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.WebhookSecret))
		mac.Write(body)
		req.Header.Set("X-ServerMail-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := d.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("webhook HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func extractEnvelopeAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if parsed, err := mail.ParseAddress(raw); err == nil && parsed.Address != "" {
		return parsed.Address
	}
	return raw
}

func sanitizeHeaderValue(v string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(v))
}

func (d *Dispatcher) sendEmail(ctx context.Context, cfg Config, ev Event) error {
	fromHeader := sanitizeHeaderValue(cfg.EmailFrom)
	if fromHeader == "" {
		host := sanitizeHeaderValue(ev.Hostname)
		if host == "" {
			host = "localhost"
		}
		fromHeader = "servermail@" + host
	}
	fromAddr := extractEnvelopeAddr(fromHeader)

	var toHeaders, rcptAddrs []string
	for _, r := range strings.Split(cfg.EmailTo, ",") {
		if t := sanitizeHeaderValue(r); t != "" {
			toHeaders = append(toHeaders, t)
			rcptAddrs = append(rcptAddrs, extractEnvelopeAddr(t))
		}
	}
	if len(rcptAddrs) == 0 {
		return errors.New("sin destinatarios de email")
	}

	addr := strings.TrimSpace(cfg.SMTPAddr)
	if addr == "" {
		addr = "127.0.0.1:25"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("dirección SMTP inválida %q: %w", addr, err)
	}

	subj := sanitizeHeaderValue(fmt.Sprintf("[ServerMail %s] %s (%s)", strings.ToUpper(ev.Severity), ev.Title, ev.Hostname))
	encSubj := mime.QEncoding.Encode("utf-8", subj)
	bodyText := strings.ReplaceAll(strings.ReplaceAll(ev.Message, "\r\n", "\n"), "\n", "\r\n")
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nServidor: %s\r\nSeveridad: %s\r\nFecha UTC: %s\r\n\r\n%s\r\n",
		fromHeader,
		strings.Join(toHeaders, ", "),
		encSubj,
		ev.Timestamp.UTC().Format(time.RFC1123Z),
		ev.Hostname,
		ev.Severity,
		ev.Timestamp.UTC().Format(time.RFC3339),
		bodyText,
	)

	loopback := isLoopbackHost(host)
	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	if loopback {
		// En loopback (127.0.0.1 / ::1 / localhost), el certificado de Postfix suele
		// estar emitido para el FQDN del servidor (o ser snakeoil) y no incluye IP SAN 127.0.0.1.
		if h := sanitizeHeaderValue(ev.Hostname); h != "" && net.ParseIP(h) == nil {
			tlsCfg.ServerName = h
		}
		tlsCfg.InsecureSkipVerify = true
	}

	if ctx == nil {
		ctx = context.Background()
	}
	dialer := &net.Dialer{Timeout: 12 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}

	var (
		conn   net.Conn
		client *smtp.Client
	)
	if port == "465" {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(deadline)
		client, err = smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return err
		}
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(deadline)
		client, err = smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return err
		}
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				_ = client.Close()
				return err
			}
		}
	}
	defer client.Close()

	if err := client.Mail(fromAddr); err != nil {
		return err
	}
	for _, rcpt := range rcptAddrs {
		if err := client.Rcpt(rcpt); err != nil {
			return err
		}
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return client.Quit()
}

package alerts

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDispatchTelegramAndSignedWebhook(t *testing.T) {
	tgCalled := false
	whCalled := false
	whSig := ""

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/bot123:ABC/sendMessage") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["chat_id"] != "-100999" {
			t.Errorf("unexpected chat_id: %v", body["chat_id"])
		}
		tgCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		whSig = r.Header.Get("X-ServerMail-Signature")
		whCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.TelegramEnabled = true
	cfg.TelegramBotToken = "123:ABC"
	cfg.TelegramChatID = "-100999"
	cfg.TelegramBaseURL = tgSrv.URL
	cfg.WebhookEnabled = true
	cfg.WebhookURL = whSrv.URL
	cfg.WebhookSecret = "supersecret"

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	d := NewDispatcher()
	results := d.Send(context.Background(), cfg, Event{
		Key:      "test",
		Severity: "info",
		Title:    "Prueba",
		Message:  "Todo OK",
		Hostname: "mail.ejemplo.com",
	})
	if len(results) != 2 || !results[0].OK || !results[1].OK {
		t.Fatalf("unexpected results: %+v", results)
	}
	if !tgCalled || !whCalled || !strings.HasPrefix(whSig, "sha256=") {
		t.Fatalf("expected telegram and signed webhook calls: tg=%v wh=%v sig=%s", tgCalled, whCalled, whSig)
	}
}

func generateSelfSignedCertNoIPSAN(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

type mockSMTPResult struct {
	usedStartTLS bool
	sni          string
	mailFrom     string
	rcptTo       []string
	data         string
}

func startMockSMTPServer(t *testing.T, tlsCert *tls.Certificate) (string, <-chan mockSMTPResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ch := make(chan mockSMTPResult, 1)
	go func() {
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var res mockSMTPResult
		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		writeLine := func(s string) {
			_, _ = rw.WriteString(s + "\r\n")
			_ = rw.Flush()
		}
		writeLine("220 mail.ejemplo.com ESMTP Postfix")
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				break
			}
			line = strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"):
				if tlsCert != nil && !res.usedStartTLS {
					writeLine("250-mail.ejemplo.com")
					writeLine("250 STARTTLS")
				} else {
					writeLine("250 mail.ejemplo.com")
				}
			case upper == "STARTTLS" && tlsCert != nil:
				writeLine("220 2.0.0 Ready to start TLS")
				tlsConn := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{*tlsCert},
				})
				if err := tlsConn.Handshake(); err != nil {
					ch <- res
					return
				}
				res.usedStartTLS = true
				res.sni = tlsConn.ConnectionState().ServerName
				conn = tlsConn
				rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
			case strings.HasPrefix(upper, "MAIL FROM:"):
				res.mailFrom = strings.TrimSpace(line[len("MAIL FROM:"):])
				writeLine("250 2.1.0 Ok")
			case strings.HasPrefix(upper, "RCPT TO:"):
				res.rcptTo = append(res.rcptTo, strings.TrimSpace(line[len("RCPT TO:"):]))
				writeLine("250 2.1.5 Ok")
			case upper == "DATA":
				writeLine("354 End data with <CR><LF>.<CR><LF>")
				var sb strings.Builder
				for {
					dl, err := rw.ReadString('\n')
					if err != nil {
						break
					}
					if strings.TrimRight(dl, "\r\n") == "." {
						break
					}
					sb.WriteString(dl)
				}
				res.data = sb.String()
				writeLine("250 2.0.0 Ok: queued")
			case upper == "QUIT":
				writeLine("221 2.0.0 Bye")
				ch <- res
				return
			default:
				writeLine("250 Ok")
			}
		}
		ch <- res
	}()
	return ln.Addr().String(), ch
}

func TestDispatchEmailLoopbackStartTLSWithoutIPSAN(t *testing.T) {
	cert := generateSelfSignedCertNoIPSAN(t, "mail.ejemplo.com")
	addr, resCh := startMockSMTPServer(t, &cert)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.EmailEnabled = true
	cfg.EmailFrom = "ServerMail <alertas@ejemplo.com>"
	cfg.EmailTo = "admin@ejemplo.com, ops@ejemplo.com"
	cfg.SMTPAddr = addr

	d := NewDispatcher()
	results := d.Send(context.Background(), cfg, Event{
		Key:      "test",
		Severity: "info",
		Title:    "Prueba de alerta",
		Message:  "Notificación de prueba",
		Hostname: "mail.ejemplo.com",
	})
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("expected email dispatch OK, got: %+v", results)
	}

	got := <-resCh
	if !got.usedStartTLS {
		t.Fatalf("expected STARTTLS to be negotiated on loopback")
	}
	if got.sni != "mail.ejemplo.com" {
		t.Fatalf("expected SNI mail.ejemplo.com, got %q", got.sni)
	}
	if got.mailFrom != "<alertas@ejemplo.com>" {
		t.Fatalf("unexpected MAIL FROM: %q", got.mailFrom)
	}
	if len(got.rcptTo) != 2 || got.rcptTo[0] != "<admin@ejemplo.com>" || got.rcptTo[1] != "<ops@ejemplo.com>" {
		t.Fatalf("unexpected RCPT TO: %+v", got.rcptTo)
	}
	if !strings.Contains(got.data, "Servidor: mail.ejemplo.com") {
		t.Fatalf("unexpected email body: %q", got.data)
	}
}

func TestDispatchEmailLoopbackPlainSMTP(t *testing.T) {
	addr, resCh := startMockSMTPServer(t, nil)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.EmailEnabled = true
	cfg.EmailTo = "admin@ejemplo.com"
	cfg.SMTPAddr = addr

	d := NewDispatcher()
	results := d.Send(context.Background(), cfg, Event{
		Key:      "test",
		Severity: "warning",
		Title:    "Cola elevada",
		Message:  "55 mensajes",
		Hostname: "mail.ejemplo.com",
	})
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("expected plain loopback email OK, got: %+v", results)
	}

	got := <-resCh
	if got.usedStartTLS {
		t.Fatalf("did not expect STARTTLS on plain mock server")
	}
	if got.mailFrom != "<servermail@mail.ejemplo.com>" {
		t.Fatalf("unexpected default MAIL FROM: %q", got.mailFrom)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":       true,
		"127.0.1.1":       true,
		"::1":             true,
		"localhost":       true,
		"LOCALHOST":       true,
		"mail.ejemplo.es": false,
		"192.168.1.10":    false,
		"8.8.8.8":         false,
	}
	for host, want := range cases {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestResolvedSeverityIconAndDispatch(t *testing.T) {
	if got := severityIcon("resolved"); got != "✅" {
		t.Fatalf("expected ✅ for resolved severity, got %q", got)
	}

	var gotTGText string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotTGText, _ = body["text"].(string)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	var gotWH map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotWH)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	smtpAddr, smtpCh := startMockSMTPServer(t, nil)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.TelegramEnabled = true
	cfg.TelegramBotToken = "123:ABC"
	cfg.TelegramChatID = "-100999"
	cfg.TelegramBaseURL = tgSrv.URL
	cfg.WebhookEnabled = true
	cfg.WebhookURL = whSrv.URL
	cfg.EmailEnabled = true
	cfg.EmailTo = "admin@ejemplo.com"
	cfg.SMTPAddr = smtpAddr

	d := NewDispatcher()
	results := d.Send(context.Background(), cfg, Event{
		Key:      "service:rspamd",
		Severity: "resolved",
		Title:    "Servicio recuperado: rspamd",
		Message:  "El servicio rspamd vuelve a estar activo ('active') tras 5 min de incidencia.",
		Hostname: "mail.ejemplo.com",
	})
	if len(results) != 3 {
		t.Fatalf("expected 3 channel results, got %+v", results)
	}
	for _, r := range results {
		if !r.OK {
			t.Fatalf("expected channel %s OK, got error: %s", r.Channel, r.Error)
		}
	}
	if !strings.HasPrefix(gotTGText, "✅ [ServerMail · mail.ejemplo.com]") {
		t.Fatalf("unexpected telegram text: %q", gotTGText)
	}
	if gotWH["severity"] != "resolved" {
		t.Fatalf("unexpected webhook severity: %v", gotWH["severity"])
	}
	email := <-smtpCh
	if !strings.Contains(email.data, "Severidad: resolved") || !strings.Contains(email.data, "RESOLVED") {
		t.Fatalf("unexpected resolved email payload: %q", email.data)
	}
}

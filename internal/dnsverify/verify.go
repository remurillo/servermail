package dnsverify

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"servermail.es/servermail/internal/domain"
)

// ExpectedRecord representa un registro DNS que el usuario debe añadir a su dominio.
type ExpectedRecord struct {
	RecordType    string `json:"record_type"` // A, MX, SPF, DKIM, DMARC, AUTODISCOVER, AUTOCONFIG, PTR
	DNSType       string `json:"dns_type"`    // A, MX, TXT, CNAME, PTR
	Host          string `json:"host"`
	FQDN          string `json:"fqdn"`
	Priority      int    `json:"priority,omitempty"`
	ExpectedValue string `json:"expected_value"`
	ObservedValue string `json:"observed_value,omitempty"`
	Status        string `json:"status"` // ok, warn, fail, pending
	Note          string `json:"note,omitempty"`
}

// BuildExpectedRecords genera la tabla completa de registros DNS para un dominio.
func BuildExpectedRecords(d *domain.Domain, publicIP, serverHostname string) []ExpectedRecord {
	mailHost := d.MailHostname
	if mailHost == "" {
		mailHost = "mail." + d.Domain
	}
	sub := strings.TrimSuffix(mailHost, "."+d.Domain)
	if sub == mailHost {
		sub = "mail"
	}
	selector := d.DKIMSelector
	if selector == "" {
		selector = "dkim"
	}

	spfVal := fmt.Sprintf("v=spf1 a:%s -all", mailHost)
	if publicIP != "" {
		spfVal = fmt.Sprintf("v=spf1 a:%s ip4:%s -all", mailHost, publicIP)
	}
	spfNote := "Autoriza tu servidor de correo para enviar en nombre del dominio."
	if serverHostname != "" && !strings.EqualFold(serverHostname, mailHost) {
		if publicIP != "" {
			spfNote = fmt.Sprintf("Autoriza tu servidor para enviar por este dominio. Se sugiere a:%s para que cada dominio sea independiente; si prefieres centralizar en el hostname principal del servidor (a:%s ip4:%s), también es 100%% válido y ServerMail lo marcará OK.", mailHost, serverHostname, publicIP)
		} else {
			spfNote = fmt.Sprintf("Autoriza tu servidor para enviar por este dominio. Se sugiere a:%s para que cada dominio sea independiente; si prefieres centralizar en el hostname principal del servidor (a:%s), también es 100%% válido y ServerMail lo marcará OK.", mailHost, serverHostname)
		}
	}

	dkimVal := d.DKIMPublicKey
	if dkimVal != "" && !strings.HasPrefix(dkimVal, "v=DKIM1") {
		dkimVal = "v=DKIM1; k=rsa; p=" + dkimVal
	}

	dmarcPolicy := string(d.DMARCPolicy)
	if dmarcPolicy == "" {
		dmarcPolicy = "none"
	}
	dmarcVal := fmt.Sprintf("v=DMARC1; p=%s", dmarcPolicy)
	if d.DMARCRua != "" {
		dmarcVal += fmt.Sprintf("; rua=mailto:%s", d.DMARCRua)
	}
	if d.DMARCRuf != "" {
		dmarcVal += fmt.Sprintf("; ruf=mailto:%s", d.DMARCRuf)
	}

	ptrExpected := serverHostname
	ptrNote := "Se configura una sola vez en tu proveedor VPS (ej. Hetzner → Networking / Primary IPs → Edit Reverse DNS) usando el subdominio de correo (ej. " + mailHost + "). Debe coincidir exactamente con el registro A y el myhostname de Postfix."
	if ptrExpected == "" || strings.EqualFold(ptrExpected, d.Domain) {
		ptrExpected = mailHost
		if strings.EqualFold(serverHostname, d.Domain) {
			ptrNote = "Recomendado usar el subdominio " + mailHost + " (no el dominio raíz " + d.Domain + "). Configúralo en Hetzner → Edit Reverse DNS y alinea myhostname en Postfix con " + mailHost + "."
		}
	}

	return []ExpectedRecord{
		{
			RecordType:    "A",
			DNSType:       "A",
			Host:          sub,
			FQDN:          mailHost,
			ExpectedValue: publicIP,
			Status:        "pending",
			Note:          "Necesario antes de emitir el certificado SSL Let's Encrypt.",
		},
		{
			RecordType:    "MX",
			DNSType:       "MX",
			Host:          "@",
			FQDN:          d.Domain,
			Priority:      10,
			ExpectedValue: mailHost,
			Status:        "pending",
			Note:          "Enrutador principal de correo entrante.",
		},
		{
			RecordType:    "SPF",
			DNSType:       "TXT",
			Host:          "@",
			FQDN:          d.Domain,
			ExpectedValue: spfVal,
			Status:        "pending",
			Note:          spfNote,
		},
		{
			RecordType:    "DKIM",
			DNSType:       "TXT",
			Host:          selector + "._domainkey",
			FQDN:          fmt.Sprintf("%s._domainkey.%s", selector, d.Domain),
			ExpectedValue: dkimVal,
			Status:        "pending",
			Note:          "Firma digital gestionada automáticamente por Rspamd.",
		},
		{
			RecordType:    "DMARC",
			DNSType:       "TXT",
			Host:          "_dmarc",
			FQDN:          "_dmarc." + d.Domain,
			ExpectedValue: dmarcVal,
			Status:        "pending",
			Note:          "Progresivo: p=none (48h) -> p=quarantine (48h) -> p=reject.",
		},
		{
			RecordType:    "AUTODISCOVER",
			DNSType:       "CNAME",
			Host:          "autodiscover",
			FQDN:          "autodiscover." + d.Domain,
			ExpectedValue: mailHost,
			Status:        "pending",
			Note:          "Autoconfiguración para Outlook / iOS.",
		},
		{
			RecordType:    "AUTOCONFIG",
			DNSType:       "CNAME",
			Host:          "autoconfig",
			FQDN:          "autoconfig." + d.Domain,
			ExpectedValue: mailHost,
			Status:        "pending",
			Note:          "Autoconfiguración para Thunderbird.",
		},
		{
			RecordType:    "PTR",
			DNSType:       "PTR",
			Host:          publicIP,
			FQDN:          publicIP,
			ExpectedValue: ptrExpected,
			Status:        "pending",
			Note:          ptrNote,
		},
	}
}

// newPublicResolver crea un resolver DNS que consulta servidores públicos (1.1.1.1 / 8.8.8.8)
// para comprobar exactamente lo que ve Internet (MX, TXT, CNAME, PTR).
func newPublicResolver(ns string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", ns)
		},
	}
}

// buildDNSQueryA construye un paquete DNS RFC 1035 estándar para consulta tipo A (IN).
func buildDNSQueryA(id uint16, fqdn string) ([]byte, error) {
	fqdn = strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if fqdn == "" {
		return nil, fmt.Errorf("fqdn vacío")
	}
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1 (recursion desired)
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(fqdn, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("etiqueta DNS inválida: %q", label)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0) // root label
	buf = binary.BigEndian.AppendUint16(buf, 1) // QTYPE=A
	buf = binary.BigEndian.AppendUint16(buf, 1) // QCLASS=IN
	return buf, nil
}

// skipDNSName salta un nombre DNS (incluyendo punteros de compresión 0xC0) y devuelve el siguiente offset.
func skipDNSName(pkt []byte, off int) (int, error) {
	for jumped := 0; jumped < 64; jumped++ {
		if off >= len(pkt) {
			return 0, fmt.Errorf("nombre DNS truncado")
		}
		l := int(pkt[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, fmt.Errorf("puntero DNS truncado")
			}
			return off + 2, nil
		}
		off += 1 + l
	}
	return 0, fmt.Errorf("bucle en nombre DNS")
}

// parseDNSResponseA extrae todas las direcciones IPv4 (registros tipo A) de una respuesta DNS RFC 1035.
func parseDNSResponseA(pkt []byte, expectedID uint16) ([]string, error) {
	if len(pkt) < 12 {
		return nil, fmt.Errorf("respuesta DNS demasiado corta")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != expectedID {
		return nil, fmt.Errorf("ID de respuesta DNS no coincide")
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	for i := 0; i < qdCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil || off+4 > len(pkt) {
			return nil, fmt.Errorf("sección Question DNS inválida")
		}
		off += 4 // QTYPE + QCLASS
	}
	var addrs []string
	for i := 0; i < anCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil || off+10 > len(pkt) {
			break
		}
		rType := binary.BigEndian.Uint16(pkt[off : off+2])
		rClass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			break
		}
		if rType == 1 && rClass == 1 && rdLen == 4 {
			ip := net.IPv4(pkt[off], pkt[off+1], pkt[off+2], pkt[off+3]).String()
			addrs = append(addrs, ip)
		}
		off += rdLen
	}
	return addrs, nil
}

// lookupPublicA consulta directamente registros A en DNS públicos (1.1.1.1 y 8.8.8.8),
// evitando que /etc/hosts (p. ej. 127.0.1.1) enmascare el dominio principal del propio servidor.
func lookupPublicA(ctx context.Context, fqdn string) ([]string, error) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	qid := binary.BigEndian.Uint16(idBytes[:])
	query, err := buildDNSQueryA(qid, fqdn)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, ns := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		d := net.Dialer{Timeout: 2500 * time.Millisecond}
		conn, err := d.DialContext(ctx, "udp", ns)
		if err != nil {
			lastErr = err
			continue
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			deadline = time.Now().Add(2500 * time.Millisecond)
		}
		_ = conn.SetDeadline(deadline)
		if _, err := conn.Write(query); err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		resp := make([]byte, 1500)
		n, err := conn.Read(resp)
		_ = conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		addrs, err := parseDNSResponseA(resp[:n], qid)
		if err != nil {
			lastErr = err
			continue
		}
		return addrs, nil
	}

	// Fallback al resolver del sistema (filtrando 127.0.0.0/8 si existen IPs reales)
	addrs, err := (&net.Resolver{}).LookupHost(ctx, fqdn)
	if err != nil {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, err
	}
	var nonLoopback []string
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && !ip.IsLoopback() {
			nonLoopback = append(nonLoopback, a)
		}
	}
	if len(nonLoopback) > 0 {
		return nonLoopback, nil
	}
	return addrs, nil
}

// VerifyDomain ejecuta consultas DNS en vivo contra los registros esperados.
func VerifyDomain(ctx context.Context, d *domain.Domain, publicIP, serverHostname string) []ExpectedRecord {
	records := BuildExpectedRecords(d, publicIP, serverHostname)
	resolver := newPublicResolver("1.1.1.1:53")

	for i := range records {
		qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		rec := &records[i]

		switch rec.RecordType {
		case "A":
			addrs, err := lookupPublicA(qCtx, rec.FQDN)
			if err != nil || len(addrs) == 0 {
				rec.Status = "fail"
				rec.ObservedValue = "sin registro A"
			} else {
				rec.ObservedValue = strings.Join(addrs, ", ")
				if publicIP == "" || containsExact(addrs, publicIP) {
					rec.Status = "ok"
				} else {
					rec.Status = "fail"
				}
			}

		case "MX":
			mxs, err := resolver.LookupMX(qCtx, rec.FQDN)
			if err != nil || len(mxs) == 0 {
				rec.Status = "fail"
				rec.ObservedValue = "sin registro MX"
			} else {
				hosts := make([]string, 0, len(mxs))
				matched := false
				for _, mx := range mxs {
					h := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
					hosts = append(hosts, fmt.Sprintf("%s (prio %d)", h, mx.Pref))
					if h == strings.ToLower(rec.ExpectedValue) {
						matched = true
					}
				}
				rec.ObservedValue = strings.Join(hosts, ", ")
				if matched {
					rec.Status = "ok"
				} else {
					rec.Status = "fail"
				}
			}

		case "SPF":
			txts, err := resolver.LookupTXT(qCtx, rec.FQDN)
			found := ""
			if err == nil {
				for _, t := range txts {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
						found = t
						break
					}
				}
			}
			if found == "" {
				rec.Status = "fail"
				rec.ObservedValue = "sin registro SPF"
			} else {
				rec.ObservedValue = found
				mailHost := d.MailHostname
				if mailHost == "" {
					mailHost = "mail." + d.Domain
				}
				if evaluateSPFMatch(found, publicIP, mailHost, serverHostname) {
					rec.Status = "ok"
				} else {
					rec.Status = "warn"
				}
			}

		case "DKIM":
			txts, err := resolver.LookupTXT(qCtx, rec.FQDN)
			joined := strings.ReplaceAll(strings.Join(txts, ""), " ", "")
			if err != nil || joined == "" {
				rec.Status = "fail"
				rec.ObservedValue = "sin registro DKIM"
			} else {
				rec.ObservedValue = strings.Join(txts, "")
				expectedKey := extractDKIMP(rec.ExpectedValue)
				observedKey := extractDKIMP(joined)
				if expectedKey != "" && expectedKey == observedKey {
					rec.Status = "ok"
				} else {
					rec.Status = "fail"
				}
			}

		case "DMARC":
			txts, err := resolver.LookupTXT(qCtx, rec.FQDN)
			found := ""
			if err == nil {
				for _, t := range txts {
					if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(t)), "V=DMARC1") {
						found = t
						break
					}
				}
			}
			if found == "" {
				rec.Status = "fail"
				rec.ObservedValue = "sin registro DMARC"
			} else {
				rec.ObservedValue = found
				if strings.Contains(strings.ToLower(found), "p=none") {
					rec.Status = "warn"
					rec.Note = "WARN normal al inicio: p=none solo monitoriza (recomendado 48h mientras propagan SPF/rDNS). Cuando tus correos entren bien en Inbox, sube a p=quarantine (24–48h) y finalmente a p=reject."
				} else if strings.Contains(strings.ToLower(found), "p=quarantine") {
					rec.Status = "ok"
					rec.Note = "p=quarantine activo (envía fallos a spam). Tras 24–48h sin incidencias puedes subir a p=reject."
				} else {
					rec.Status = "ok"
					rec.Note = "p=reject activo: máxima protección frente a suplantación (spoofing)."
				}
			}

		case "AUTODISCOVER", "AUTOCONFIG":
			cname, err := resolver.LookupCNAME(qCtx, rec.FQDN)
			clean := strings.TrimSuffix(strings.ToLower(cname), ".")
			if err != nil || clean == "" || clean == strings.ToLower(rec.FQDN) {
				rec.Status = "warn"
				rec.ObservedValue = "no configurado (opcional)"
			} else {
				rec.ObservedValue = clean
				if clean == strings.ToLower(rec.ExpectedValue) {
					rec.Status = "ok"
				} else {
					rec.Status = "warn"
				}
			}

		case "PTR":
			if publicIP == "" {
				rec.Status = "warn"
				rec.ObservedValue = "IP pública no definida en config"
			} else {
				names, err := resolver.LookupAddr(qCtx, publicIP)
				if err != nil || len(names) == 0 {
					rec.Status = "fail"
					rec.ObservedValue = "sin registro PTR / rDNS"
				} else {
					clean := strings.TrimSuffix(strings.ToLower(names[0]), ".")
					rec.ObservedValue = clean
					if clean == strings.ToLower(rec.ExpectedValue) {
						rec.Status = "ok"
					} else {
						rec.Status = "warn"
					}
				}
			}
		}

		cancel()
	}
	return records
}

func evaluateSPFMatch(found, publicIP, mailHostname, serverHostname string) bool {
	lower := strings.ToLower(found)
	if publicIP != "" && strings.Contains(lower, strings.ToLower(publicIP)) {
		return true
	}
	if mailHostname != "" && strings.Contains(lower, strings.ToLower(mailHostname)) {
		return true
	}
	if serverHostname != "" && strings.Contains(lower, strings.ToLower(serverHostname)) {
		return true
	}
	return false
}

func containsExact(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func extractDKIMP(txt string) string {
	clean := strings.ReplaceAll(txt, " ", "")
	for _, part := range strings.Split(clean, ";") {
		if strings.HasPrefix(part, "p=") {
			return strings.TrimPrefix(part, "p=")
		}
	}
	return ""
}

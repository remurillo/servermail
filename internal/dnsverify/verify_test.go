package dnsverify

import (
	"encoding/binary"
	"testing"
)

func TestBuildAndParseDNSQueryA(t *testing.T) {
	qid := uint16(0x1234)
	q, err := buildDNSQueryA(qid, "mail.example.com")
	if err != nil {
		t.Fatalf("buildDNSQueryA failed: %v", err)
	}
	// Construir respuesta sintética copiando Question y añadiendo Answer A = 198.51.100.10
	resp := append([]byte{}, q...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
	// Answer: puntero comprimido a offset 12 (0xC00C), TYPE=1, CLASS=1, TTL=300, RDLENGTH=4, IP=198.51.100.10
	resp = append(resp, 0xC0, 0x0C)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, 300)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, 198, 51, 100, 10)

	addrs, err := parseDNSResponseA(resp, qid)
	if err != nil {
		t.Fatalf("parseDNSResponseA failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != "198.51.100.10" {
		t.Fatalf("expected [198.51.100.10], got %v", addrs)
	}
}

func TestEvaluateSPFMatchMultiDomain(t *testing.T) {
	if !evaluateSPFMatch("v=spf1 a:mail.example.org ip4:198.51.100.10 -all", "198.51.100.10", "mail.example.org", "mail.example.com") {
		t.Fatal("expected match by domain mail_hostname + ip4")
	}
	if !evaluateSPFMatch("v=spf1 a:mail.example.com -all", "198.51.100.10", "mail.example.org", "mail.example.com") {
		t.Fatal("expected match by serverHostname even without ip4")
	}
	if evaluateSPFMatch("v=spf1 a:mail.otro.com ip4:1.2.3.4 -all", "198.51.100.10", "mail.example.org", "mail.example.com") {
		t.Fatal("expected mismatch for unrelated SPF")
	}
}

package dnsprovider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"servermail.es/servermail/internal/dnsverify"
)

func TestCloudflareSyncDomainRecords(t *testing.T) {
	created := 0
	updated := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"unauthorized"}]}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones") && !strings.Contains(r.URL.Path, "dns_records"):
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone-1","name":"ejemplo.com"}]}`))
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "dns_records"):
			if r.URL.Query().Get("type") == "A" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"rec-a1","type":"A","name":"mail.ejemplo.com","content":"1.1.1.1"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			}
		case r.Method == http.MethodPut:
			var rec cfRecord
			_ = json.NewDecoder(r.Body).Decode(&rec)
			if rec.Proxied == nil || *rec.Proxied {
				t.Errorf("expected proxied=false for mail record, got %+v", rec.Proxied)
			}
			updated++
			_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
		case r.Method == http.MethodPost:
			created++
			_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
		}
	}))
	defer srv.Close()

	cf := NewCloudflare("test-token", srv.URL)
	expected := []dnsverify.ExpectedRecord{
		{RecordType: "A", DNSType: "A", Host: "mail.ejemplo.com", ExpectedValue: "203.0.113.10"},
		{RecordType: "MX", DNSType: "MX", Host: "ejemplo.com", ExpectedValue: "mail.ejemplo.com", Priority: 10},
		{RecordType: "SPF", DNSType: "TXT", Host: "ejemplo.com", ExpectedValue: "v=spf1 ip4:203.0.113.10 -all"},
		{RecordType: "PTR", DNSType: "PTR", Host: "203.0.113.10", ExpectedValue: "mail.ejemplo.com"},
	}
	res, err := cf.SyncDomainRecords(context.Background(), "ejemplo.com", expected)
	if err != nil {
		t.Fatalf("SyncDomainRecords: %v", err)
	}
	if res.ZoneID != "zone-1" || updated != 1 || created != 2 {
		t.Fatalf("unexpected sync result: zone=%s updated=%d created=%d items=%+v", res.ZoneID, updated, created, res.Items)
	}
}

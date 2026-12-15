package dnsprovider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"servermail.es/servermail/internal/dnsverify"
)

func sampleExpectedRecords() []dnsverify.ExpectedRecord {
	return []dnsverify.ExpectedRecord{
		{RecordType: "A", DNSType: "A", Host: "mail.ejemplo.com", ExpectedValue: "203.0.113.10"},
		{RecordType: "MX", DNSType: "MX", Host: "ejemplo.com", ExpectedValue: "mail.ejemplo.com", Priority: 10},
		{RecordType: "SPF", DNSType: "TXT", Host: "ejemplo.com", ExpectedValue: "v=spf1 ip4:203.0.113.10 -all"},
		{RecordType: "PTR", DNSType: "PTR", Host: "203.0.113.10", ExpectedValue: "mail.ejemplo.com"},
	}
}

func TestHetznerSyncDomainRecords(t *testing.T) {
	created, updated := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Auth-API-Token") != "hz-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones"):
			_, _ = w.Write([]byte(`{"zones":[{"id":"hz-z1","name":"ejemplo.com"}]}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/records"):
			_, _ = w.Write([]byte(`{"records":[{"id":"hz-r1","zone_id":"hz-z1","type":"A","name":"mail","value":"1.1.1.1"}]}`))
		case r.Method == http.MethodPut:
			updated++
			_, _ = w.Write([]byte(`{"record":{"id":"hz-r1"}}`))
		case r.Method == http.MethodPost:
			created++
			_, _ = w.Write([]byte(`{"record":{"id":"hz-new"}}`))
		}
	}))
	defer srv.Close()

	p, err := NewFromConfig(Config{Provider: "hetzner", APIToken: "hz-tok", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFromConfig hetzner: %v", err)
	}
	res, err := p.SyncDomainRecords(context.Background(), "ejemplo.com", sampleExpectedRecords())
	if err != nil {
		t.Fatalf("Hetzner sync failed: %v", err)
	}
	if res.Provider != "hetzner" || updated != 1 || created != 2 {
		t.Fatalf("unexpected hetzner sync: %+v updated=%d created=%d", res, updated, created)
	}
}

func TestDigitalOceanSyncDomainRecords(t *testing.T) {
	created, updated := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer do-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"domain_records":[{"id":99,"type":"TXT","name":"@","data":"v=spf1 ip4:1.1.1.1 -all"}]}`))
		case http.MethodPut:
			updated++
			_, _ = w.Write([]byte(`{"domain_record":{"id":99}}`))
		case http.MethodPost:
			created++
			_, _ = w.Write([]byte(`{"domain_record":{"id":100}}`))
		}
	}))
	defer srv.Close()

	p, err := NewFromConfig(Config{Provider: "digitalocean", APIToken: "do-tok", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFromConfig digitalocean: %v", err)
	}
	res, err := p.SyncDomainRecords(context.Background(), "ejemplo.com", sampleExpectedRecords())
	if err != nil {
		t.Fatalf("DO sync failed: %v", err)
	}
	if res.Provider != "digitalocean" || updated != 1 || created != 2 {
		t.Fatalf("unexpected DO sync: %+v updated=%d created=%d", res, updated, created)
	}
}

func TestOVHSyncDomainRecords(t *testing.T) {
	created, updated, refreshed := 0, 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Ovh-Application") != "ak" || !strings.HasPrefix(r.Header.Get("X-Ovh-Signature"), "$1$") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/refresh"):
			refreshed++
			_, _ = w.Write([]byte(`null`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/record"):
			if r.URL.Query().Get("fieldType") == "A" {
				_, _ = w.Write([]byte(`[555]`))
			} else {
				_, _ = w.Write([]byte(`[]`))
			}
		case r.Method == http.MethodPut:
			updated++
			_, _ = w.Write([]byte(`null`))
		case r.Method == http.MethodPost:
			created++
			_, _ = w.Write([]byte(`{"id":777}`))
		}
	}))
	defer srv.Close()

	p, err := NewFromConfig(Config{
		Provider:    "ovh",
		AppKey:      "ak",
		AppSecret:   "as",
		ConsumerKey: "ck",
		BaseURL:     srv.URL,
	})
	if err != nil {
		t.Fatalf("NewFromConfig ovh: %v", err)
	}
	res, err := p.SyncDomainRecords(context.Background(), "ejemplo.com", sampleExpectedRecords())
	if err != nil {
		t.Fatalf("OVH sync failed: %v", err)
	}
	if res.Provider != "ovh" || updated != 1 || created != 2 || refreshed != 1 {
		t.Fatalf("unexpected OVH sync: %+v updated=%d created=%d refreshed=%d", res, updated, created, refreshed)
	}
}

func TestNamecheapSyncDomainRecords(t *testing.T) {
	var setCalled bool
	var gotEmailType string
	var keptWebA bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		cmd := r.FormValue("Command")
		if r.FormValue("ApiUser") != "ncuser" || r.FormValue("ApiKey") != "nckey" || r.FormValue("ClientIp") != "203.0.113.10" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.FormValue("SLD") != "ejemplo" || r.FormValue("TLD") != "co.uk" {
			t.Errorf("unexpected SLD/TLD: %s / %s", r.FormValue("SLD"), r.FormValue("TLD"))
		}
		switch cmd {
		case "namecheap.domains.dns.getHosts":
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK">
  <Errors />
  <CommandResponse Type="namecheap.domains.dns.getHosts">
    <DomainDNSGetHostsResult Domain="ejemplo.co.uk" EmailType="NONE">
      <host HostId="1" Name="@" Type="A" Address="198.51.100.5" MXPref="10" TTL="1800" />
      <host HostId="2" Name="mail" Type="A" Address="1.1.1.1" MXPref="10" TTL="300" />
    </DomainDNSGetHostsResult>
  </CommandResponse>
</ApiResponse>`))
		case "namecheap.domains.dns.setHosts":
			setCalled = true
			gotEmailType = r.FormValue("EmailType")
			for i := 1; i <= 10; i++ {
				if r.FormValue("HostName"+string(rune('0'+i))) == "@" && r.FormValue("RecordType"+string(rune('0'+i))) == "A" && r.FormValue("Address"+string(rune('0'+i))) == "198.51.100.5" {
					keptWebA = true
				}
			}
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK">
  <Errors />
  <CommandResponse Type="namecheap.domains.dns.setHosts">
    <DomainDNSSetHostsResult Domain="ejemplo.co.uk" IsSuccess="true" />
  </CommandResponse>
</ApiResponse>`))
		default:
			t.Errorf("unexpected Namecheap command: %s", cmd)
		}
	}))
	defer srv.Close()

	p, err := NewFromConfig(Config{
		Provider: "namecheap",
		APIUser:  "ncuser",
		APIKey:   "nckey",
		ClientIP: "203.0.113.10",
		BaseURL:  srv.URL,
	})
	if err != nil {
		t.Fatalf("NewFromConfig namecheap: %v", err)
	}
	res, err := p.SyncDomainRecords(context.Background(), "ejemplo.co.uk", []dnsverify.ExpectedRecord{
		{RecordType: "A", DNSType: "A", Host: "mail.ejemplo.co.uk", ExpectedValue: "203.0.113.10"},
		{RecordType: "MX", DNSType: "MX", Host: "ejemplo.co.uk", ExpectedValue: "mail.ejemplo.co.uk", Priority: 10},
		{RecordType: "SPF", DNSType: "TXT", Host: "ejemplo.co.uk", ExpectedValue: "v=spf1 ip4:203.0.113.10 -all"},
		{RecordType: "PTR", DNSType: "PTR", Host: "203.0.113.10", ExpectedValue: "mail.ejemplo.co.uk"},
	})
	if err != nil {
		t.Fatalf("Namecheap sync failed: %v", err)
	}
	if !setCalled || gotEmailType != "MX" || !keptWebA || res.Provider != "namecheap" {
		t.Fatalf("unexpected Namecheap sync: set=%v emailType=%s keptWebA=%v res=%+v", setCalled, gotEmailType, keptWebA, res)
	}
}

func TestGoDaddySyncDomainRecords(t *testing.T) {
	puts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "sso-key gdkey:gdsec" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet {
			if strings.Contains(r.URL.Path, "/TXT/") {
				_, _ = w.Write([]byte(`[{"data":"google-site-verification=abc","ttl":600},{"data":"v=spf1 ip4:1.1.1.1 -all","ttl":600}]`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
			return
		}
		if r.Method == http.MethodPut {
			puts++
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	p, err := NewFromConfig(Config{Provider: "godaddy", APIKey: "gdkey", APISecret: "gdsec", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFromConfig godaddy: %v", err)
	}
	res, err := p.SyncDomainRecords(context.Background(), "ejemplo.com", sampleExpectedRecords())
	if err != nil {
		t.Fatalf("GoDaddy sync failed: %v", err)
	}
	if res.Provider != "godaddy" || puts != 3 {
		t.Fatalf("unexpected GoDaddy sync: puts=%d res=%+v", puts, res)
	}
}

func TestPorkbunSyncDomainRecords(t *testing.T) {
	created, updated := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/dns/retrieve/"):
			_, _ = w.Write([]byte(`{"status":"SUCCESS","records":[{"id":"42","name":"mail.ejemplo.com","type":"A","content":"1.1.1.1","ttl":"600"}]}`))
		case strings.Contains(r.URL.Path, "/dns/edit/"):
			updated++
			_, _ = w.Write([]byte(`{"status":"SUCCESS"}`))
		case strings.Contains(r.URL.Path, "/dns/create/"):
			created++
			_, _ = w.Write([]byte(`{"status":"SUCCESS","id":"43"}`))
		}
	}))
	defer srv.Close()

	p, err := NewFromConfig(Config{Provider: "porkbun", APIKey: "pk1", APISecret: "sk1", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFromConfig porkbun: %v", err)
	}
	res, err := p.SyncDomainRecords(context.Background(), "ejemplo.com", sampleExpectedRecords())
	if err != nil {
		t.Fatalf("Porkbun sync failed: %v", err)
	}
	if res.Provider != "porkbun" || updated != 1 || created != 2 {
		t.Fatalf("unexpected Porkbun sync: updated=%d created=%d res=%+v", updated, created, res)
	}
}

func TestIONOSSyncDomainRecords(t *testing.T) {
	created, updated := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "pub.sec" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_, _ = w.Write([]byte(`[{"id":"z-1","name":"ejemplo.com"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z-1":
			_, _ = w.Write([]byte(`{"id":"z-1","name":"ejemplo.com","records":[{"id":"r-1","name":"mail.ejemplo.com","type":"A","content":"1.1.1.1","ttl":300}]}`))
		case r.Method == http.MethodPut:
			updated++
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost:
			created++
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer srv.Close()

	p, err := NewFromConfig(Config{Provider: "ionos", APIToken: "pub.sec", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFromConfig ionos: %v", err)
	}
	res, err := p.SyncDomainRecords(context.Background(), "ejemplo.com", sampleExpectedRecords())
	if err != nil {
		t.Fatalf("IONOS sync failed: %v", err)
	}
	if res.Provider != "ionos" || updated != 1 || created != 2 {
		t.Fatalf("unexpected IONOS sync: updated=%d created=%d res=%+v", updated, created, res)
	}
}

func TestParseMultiConfigLegacyAndMulti(t *testing.T) {
	legacy := ParseMultiConfig(`{"provider":"cloudflare","api_token":"tok-cf"}`)
	if legacy.DefaultProvider != "cloudflare" || len(legacy.ConfiguredProviders()) != 1 {
		t.Fatalf("legacy migration failed: %+v", legacy)
	}
	cfg, err := legacy.Resolve("")
	if err != nil || cfg.Provider != "cloudflare" || cfg.APIToken != "tok-cf" {
		t.Fatalf("resolve legacy failed: err=%v cfg=%+v", err, cfg)
	}

	multi := ParseMultiConfig(`{
		"default_provider":"cloudflare",
		"providers":{
			"cloudflare":{"provider":"cloudflare","api_token":"tok-cf"},
			"namecheap":{"provider":"namecheap","api_user":"user1","api_key":"key1"}
		}
	}`)
	if len(multi.ConfiguredProviders()) != 2 {
		t.Fatalf("expected 2 configured providers, got %+v", multi.ConfiguredProviders())
	}
	ncCfg, err := multi.Resolve("namecheap")
	if err != nil || ncCfg.Provider != "namecheap" || ncCfg.APIUser != "user1" {
		t.Fatalf("resolve namecheap failed: err=%v cfg=%+v", err, ncCfg)
	}
}

package dnsprovider

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/dnsverify"
)

// Provider define la interfaz común de sincronización DNS multi-proveedor.
type Provider interface {
	SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error)
}

// SupportedProviders devuelve la lista de proveedores DNS admitidos.
func SupportedProviders() []string {
	return []string{"none", "cloudflare", "namecheap", "hetzner", "digitalocean", "ovh", "godaddy", "porkbun", "ionos"}
}

// IsSupported indica si el nombre de proveedor está soportado.
func IsSupported(p string) bool {
	p = strings.ToLower(strings.TrimSpace(p))
	for _, s := range SupportedProviders() {
		if p == s {
			return true
		}
	}
	return false
}

// HasCredentials indica si la configuración tiene las credenciales mínimas del proveedor activo.
func (c Config) HasCredentials() bool {
	switch strings.ToLower(strings.TrimSpace(c.Provider)) {
	case "cloudflare", "hetzner", "digitalocean", "ionos":
		return strings.TrimSpace(c.APIToken) != ""
	case "namecheap":
		return strings.TrimSpace(c.APIUser) != "" && strings.TrimSpace(c.APIKey) != ""
	case "godaddy", "porkbun":
		return strings.TrimSpace(c.APIKey) != "" && strings.TrimSpace(c.APISecret) != ""
	case "ovh":
		return strings.TrimSpace(c.AppKey) != "" &&
			strings.TrimSpace(c.AppSecret) != "" &&
			strings.TrimSpace(c.ConsumerKey) != ""
	default:
		return false
	}
}

// NewFromConfig instancia el cliente DNS correspondiente según Config.
func NewFromConfig(cfg Config) (Provider, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
	case "cloudflare":
		if strings.TrimSpace(cfg.APIToken) == "" {
			return nil, errors.New("falta Cloudflare API Token")
		}
		return NewCloudflare(cfg.APIToken, cfg.BaseURL), nil
	case "namecheap":
		if strings.TrimSpace(cfg.APIUser) == "" || strings.TrimSpace(cfg.APIKey) == "" {
			return nil, errors.New("faltan credenciales Namecheap (API User y API Key)")
		}
		return NewNamecheap(cfg.APIUser, cfg.APIKey, cfg.ClientIP, cfg.Endpoint, cfg.BaseURL), nil
	case "hetzner":
		if strings.TrimSpace(cfg.APIToken) == "" {
			return nil, errors.New("falta Hetzner DNS API Token")
		}
		return NewHetzner(cfg.APIToken, cfg.BaseURL), nil
	case "digitalocean":
		if strings.TrimSpace(cfg.APIToken) == "" {
			return nil, errors.New("falta DigitalOcean API Token")
		}
		return NewDigitalOcean(cfg.APIToken, cfg.BaseURL), nil
	case "ovh":
		if strings.TrimSpace(cfg.AppKey) == "" || strings.TrimSpace(cfg.AppSecret) == "" || strings.TrimSpace(cfg.ConsumerKey) == "" {
			return nil, errors.New("faltan credenciales OVH (App Key, App Secret y Consumer Key)")
		}
		return NewOVH(cfg.AppKey, cfg.AppSecret, cfg.ConsumerKey, cfg.Endpoint, cfg.BaseURL), nil
	case "godaddy":
		if strings.TrimSpace(cfg.APIKey) == "" || strings.TrimSpace(cfg.APISecret) == "" {
			return nil, errors.New("faltan credenciales GoDaddy (API Key y API Secret)")
		}
		return NewGoDaddy(cfg.APIKey, cfg.APISecret, cfg.Endpoint, cfg.BaseURL), nil
	case "porkbun":
		if strings.TrimSpace(cfg.APIKey) == "" || strings.TrimSpace(cfg.APISecret) == "" {
			return nil, errors.New("faltan credenciales Porkbun (API Key y Secret API Key)")
		}
		return NewPorkbun(cfg.APIKey, cfg.APISecret, cfg.BaseURL), nil
	case "ionos":
		if strings.TrimSpace(cfg.APIToken) == "" {
			return nil, errors.New("falta IONOS API Key (publicprefix.secret)")
		}
		return NewIONOS(cfg.APIToken, cfg.BaseURL), nil
	default:
		return nil, fmt.Errorf("proveedor DNS no configurado o no soportado: %s", cfg.Provider)
	}
}

// toRelativeName convierte un host/FQDN a nombre relativo respecto al dominio ("@" o subdominio).
func toRelativeName(host, domainName string) string {
	fqdn := toFQDN(host, domainName)
	d := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(domainName), "."))
	if fqdn == d {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+d)
}

func ensureTrailingDot(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.HasSuffix(v, ".") {
		return v
	}
	return v + "."
}

// ===================== HETZNER DNS =====================

type HetznerClient struct {
	Token      string
	BaseURL    string
	HTTPClient *http.Client
}

func NewHetzner(token, baseURL string) *HetznerClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://dns.hetzner.com/api/v1"
	}
	return &HetznerClient{
		Token:      strings.TrimSpace(token),
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 20 * time.Second},
	}
}

type hetznerZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type hetznerRecord struct {
	ID     string `json:"id,omitempty"`
	ZoneID string `json:"zone_id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Value  string `json:"value"`
	TTL    int    `json:"ttl,omitempty"`
}

func (c *HetznerClient) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Auth-API-Token", c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hetzner DNS HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (c *HetznerClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	rawZones, err := c.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(strings.ToLower(domainName)), nil)
	if err != nil {
		return nil, err
	}
	var zResp struct {
		Zones []hetznerZone `json:"zones"`
	}
	if err := json.Unmarshal(rawZones, &zResp); err != nil {
		return nil, err
	}
	if len(zResp.Zones) == 0 {
		return nil, fmt.Errorf("zona DNS no encontrada en Hetzner para %s", domainName)
	}
	zoneID := zResp.Zones[0].ID

	rawRecs, err := c.do(ctx, http.MethodGet, "/records?zone_id="+url.QueryEscape(zoneID), nil)
	if err != nil {
		return nil, err
	}
	var rResp struct {
		Records []hetznerRecord `json:"records"`
	}
	_ = json.Unmarshal(rawRecs, &rResp)

	out := &SyncResult{Provider: "hetzner", ZoneID: zoneID, Domain: domainName, Items: []SyncRecordResult{}}
	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: rec.Host, Action: "skipped", Detail: "PTR se configura en el panel de red/VPS"})
			continue
		}
		relName := toRelativeName(rec.Host, domainName)
		val := strings.TrimSpace(rec.ExpectedValue)
		switch rec.DNSType {
		case "MX":
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			val = fmt.Sprintf("%d %s", p, ensureTrailingDot(val))
		case "CNAME":
			val = ensureTrailingDot(val)
		}

		matchID := ""
		for _, ex := range rResp.Records {
			if !strings.EqualFold(ex.Type, rec.DNSType) || !strings.EqualFold(ex.Name, relName) {
				continue
			}
			if rec.DNSType != "TXT" || sameTXTKind(ex.Value, rec.ExpectedValue) {
				matchID = ex.ID
				break
			}
		}

		payload := hetznerRecord{
			ZoneID: zoneID,
			Type:   rec.DNSType,
			Name:   relName,
			Value:  val,
			TTL:    300,
		}
		fqdn := toFQDN(rec.Host, domainName)
		if matchID != "" {
			if _, err := c.do(ctx, http.MethodPut, "/records/"+url.PathEscape(matchID), payload); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "updated"})
			}
		} else {
			if _, err := c.do(ctx, http.MethodPost, "/records", payload); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "created"})
			}
		}
	}
	return out, nil
}

// ===================== DIGITALOCEAN DNS =====================

type DigitalOceanClient struct {
	Token      string
	BaseURL    string
	HTTPClient *http.Client
}

func NewDigitalOcean(token, baseURL string) *DigitalOceanClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.digitalocean.com/v2"
	}
	return &DigitalOceanClient{
		Token:      strings.TrimSpace(token),
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 20 * time.Second},
	}
}

type doRecord struct {
	ID       int64  `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Data     string `json:"data"`
	Priority *int   `json:"priority,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
}

func (c *DigitalOceanClient) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("digitalocean DNS HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (c *DigitalOceanClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	dom := strings.ToLower(strings.TrimSpace(domainName))
	rawList, err := c.do(ctx, http.MethodGet, "/domains/"+url.PathEscape(dom)+"/records?per_page=200", nil)
	if err != nil {
		return nil, err
	}
	var listResp struct {
		DomainRecords []doRecord `json:"domain_records"`
	}
	if err := json.Unmarshal(rawList, &listResp); err != nil {
		return nil, err
	}

	out := &SyncResult{Provider: "digitalocean", ZoneID: dom, Domain: domainName, Items: []SyncRecordResult{}}
	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: rec.Host, Action: "skipped", Detail: "PTR se configura en el panel de red/VPS"})
			continue
		}
		relName := toRelativeName(rec.Host, domainName)
		data := strings.TrimSpace(rec.ExpectedValue)
		payload := doRecord{
			Type: rec.DNSType,
			Name: relName,
			Data: data,
			TTL:  300,
		}
		if rec.DNSType == "MX" {
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			payload.Priority = &p
			payload.Data = ensureTrailingDot(data)
		} else if rec.DNSType == "CNAME" {
			payload.Data = ensureTrailingDot(data)
		}

		var matchID int64
		for _, ex := range listResp.DomainRecords {
			if !strings.EqualFold(ex.Type, rec.DNSType) || !strings.EqualFold(ex.Name, relName) {
				continue
			}
			if rec.DNSType != "TXT" || sameTXTKind(ex.Data, rec.ExpectedValue) {
				matchID = ex.ID
				break
			}
		}

		fqdn := toFQDN(rec.Host, domainName)
		if matchID > 0 {
			if _, err := c.do(ctx, http.MethodPut, fmt.Sprintf("/domains/%s/records/%d", url.PathEscape(dom), matchID), payload); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "updated"})
			}
		} else {
			if _, err := c.do(ctx, http.MethodPost, "/domains/"+url.PathEscape(dom)+"/records", payload); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "created"})
			}
		}
	}
	return out, nil
}

// ===================== OVH DNS (API v1) =====================

type OVHClient struct {
	AppKey      string
	AppSecret   string
	ConsumerKey string
	BaseURL     string
	HTTPClient  *http.Client
}

func ovhEndpointURL(endpoint string) string {
	switch strings.ToLower(strings.TrimSpace(endpoint)) {
	case "ovh-us":
		return "https://api.us.ovhcloud.com/1.0"
	case "ovh-ca":
		return "https://ca.api.ovh.com/1.0"
	default:
		return "https://eu.api.ovh.com/1.0"
	}
}

func NewOVH(appKey, appSecret, consumerKey, endpoint, baseURL string) *OVHClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = ovhEndpointURL(endpoint)
	}
	return &OVHClient{
		AppKey:      strings.TrimSpace(appKey),
		AppSecret:   strings.TrimSpace(appSecret),
		ConsumerKey: strings.TrimSpace(consumerKey),
		BaseURL:     strings.TrimRight(baseURL, "/"),
		HTTPClient:  &http.Client{Timeout: 20 * time.Second},
	}
}

type ovhRecord struct {
	ID        int64  `json:"id,omitempty"`
	FieldType string `json:"fieldType"`
	SubDomain string `json:"subDomain"`
	Target    string `json:"target"`
	TTL       int    `json:"ttl,omitempty"`
}

func (c *OVHClient) sign(method, fullURL, body, ts string) string {
	raw := fmt.Sprintf("%s+%s+%s+%s+%s+%s", c.AppSecret, c.ConsumerKey, method, fullURL, body, ts)
	sum := sha1.Sum([]byte(raw))
	return "$1$" + hex.EncodeToString(sum[:])
}

func (c *OVHClient) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	fullURL := c.BaseURL + path
	bodyStr := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyStr = string(b)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	var r io.Reader
	if bodyStr != "" {
		r = strings.NewReader(bodyStr)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Ovh-Application", c.AppKey)
	req.Header.Set("X-Ovh-Consumer", c.ConsumerKey)
	req.Header.Set("X-Ovh-Timestamp", ts)
	req.Header.Set("X-Ovh-Signature", c.sign(method, fullURL, bodyStr, ts))
	if bodyStr != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("OVH DNS HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (c *OVHClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	zone := strings.ToLower(strings.TrimSpace(domainName))
	out := &SyncResult{Provider: "ovh", ZoneID: zone, Domain: domainName, Items: []SyncRecordResult{}}
	changed := false

	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: rec.Host, Action: "skipped", Detail: "PTR se configura en el panel de red/VPS"})
			continue
		}
		sub := toRelativeName(rec.Host, domainName)
		if sub == "@" {
			sub = ""
		}
		target := strings.TrimSpace(rec.ExpectedValue)
		switch rec.DNSType {
		case "MX":
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			target = fmt.Sprintf("%d %s", p, ensureTrailingDot(target))
		case "CNAME":
			target = ensureTrailingDot(target)
		}

		q := fmt.Sprintf("/domain/zone/%s/record?fieldType=%s&subDomain=%s",
			url.PathEscape(zone), url.QueryEscape(rec.DNSType), url.QueryEscape(sub))
		rawIDs, err := c.do(ctx, http.MethodGet, q, nil)
		if err != nil {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: toFQDN(rec.Host, domainName), Action: "error", Detail: err.Error()})
			continue
		}
		var ids []int64
		_ = json.Unmarshal(rawIDs, &ids)

		var matchID int64
		for _, id := range ids {
			if rec.DNSType != "TXT" {
				matchID = id
				break
			}
			rawDet, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/domain/zone/%s/record/%d", url.PathEscape(zone), id), nil)
			if err != nil {
				continue
			}
			var ex ovhRecord
			if json.Unmarshal(rawDet, &ex) == nil && sameTXTKind(ex.Target, rec.ExpectedValue) {
				matchID = id
				break
			}
		}

		fqdn := toFQDN(rec.Host, domainName)
		if matchID > 0 {
			upd := map[string]any{"subDomain": sub, "target": target, "ttl": 300}
			if _, err := c.do(ctx, http.MethodPut, fmt.Sprintf("/domain/zone/%s/record/%d", url.PathEscape(zone), matchID), upd); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				changed = true
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "updated"})
			}
		} else {
			cre := ovhRecord{FieldType: rec.DNSType, SubDomain: sub, Target: target, TTL: 300}
			if _, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/domain/zone/%s/record", url.PathEscape(zone)), cre); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				changed = true
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "created"})
			}
		}
	}

	if changed {
		if _, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/domain/zone/%s/refresh", url.PathEscape(zone)), nil); err != nil {
			out.Items = append(out.Items, SyncRecordResult{Type: "ZONE", Name: zone, Action: "error", Detail: "refresh zona OVH: " + err.Error()})
		}
	}
	return out, nil
}

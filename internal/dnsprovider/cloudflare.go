package dnsprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"servermail.es/servermail/internal/dnsverify"
)

// Config almacena las credenciales de una integración DNS externa.
// Soporta: none | cloudflare | namecheap | hetzner | digitalocean | ovh | godaddy | porkbun | ionos.
type Config struct {
	Provider    string `json:"provider"`               // none | cloudflare | namecheap | hetzner | digitalocean | ovh | godaddy | porkbun | ionos
	APIToken    string `json:"api_token,omitempty"`    // Cloudflare, Hetzner, DigitalOcean, IONOS
	APIUser     string `json:"api_user,omitempty"`     // Namecheap API User / Username
	APIKey      string `json:"api_key,omitempty"`      // Namecheap API Key, GoDaddy Key, Porkbun API Key
	APISecret   string `json:"api_secret,omitempty"`   // GoDaddy Secret, Porkbun Secret Key
	ClientIP    string `json:"client_ip,omitempty"`    // Namecheap ClientIp (opcional: usa public_ip del servidor si vacío)
	AppKey      string `json:"app_key,omitempty"`      // OVH Application Key
	AppSecret   string `json:"app_secret,omitempty"`   // OVH Application Secret
	ConsumerKey string `json:"consumer_key,omitempty"` // OVH Consumer Key
	Endpoint    string `json:"endpoint,omitempty"`     // OVH (ovh-eu/ca/us), Namecheap (prod/sandbox), GoDaddy (prod/ote)
	BaseURL     string `json:"base_url,omitempty"`     // override opcional de URL base
}

// MultiConfig almacena credenciales simultáneas para varios proveedores DNS
// y permite elegir qué API usar al publicar registros de cada dominio.
type MultiConfig struct {
	DefaultProvider string            `json:"default_provider,omitempty"`
	Providers       map[string]Config `json:"providers,omitempty"`
}

// ParseMultiConfig lee dns_provider_config tanto en el formato multi-proveedor nuevo
// como en el formato legado de proveedor único (migración transparente en memoria).
func ParseMultiConfig(raw string) MultiConfig {
	mc := MultiConfig{
		DefaultProvider: "none",
		Providers:       map[string]Config{},
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return mc
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &probe); err != nil {
		return mc
	}
	if _, hasMap := probe["providers"]; hasMap {
		var parsed MultiConfig
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			if parsed.Providers == nil {
				parsed.Providers = map[string]Config{}
			}
			clean := map[string]Config{}
			for k, v := range parsed.Providers {
				pk := strings.ToLower(strings.TrimSpace(k))
				if pk == "" || pk == "none" || !IsSupported(pk) {
					continue
				}
				v.Provider = pk
				clean[pk] = v
			}
			parsed.Providers = clean
			dp := strings.ToLower(strings.TrimSpace(parsed.DefaultProvider))
			if dp == "" {
				dp = "none"
			}
			parsed.DefaultProvider = dp
			return parsed
		}
		return mc
	}
	// Formato legado: un solo Config
	var legacy Config
	if err := json.Unmarshal([]byte(raw), &legacy); err == nil {
		prov := strings.ToLower(strings.TrimSpace(legacy.Provider))
		if prov != "" && prov != "none" && IsSupported(prov) {
			legacy.Provider = prov
			mc.DefaultProvider = prov
			mc.Providers[prov] = legacy
		}
	}
	return mc
}

// ConfiguredProviders devuelve la lista ordenada de proveedores con credenciales válidas.
func (mc MultiConfig) ConfiguredProviders() []string {
	out := make([]string, 0, len(mc.Providers))
	for _, p := range SupportedProviders() {
		if p == "none" {
			continue
		}
		if cfg, ok := mc.Providers[p]; ok && cfg.HasCredentials() {
			out = append(out, p)
		}
	}
	return out
}

// Resolve devuelve la configuración para un proveedor específico (o el proveedor por defecto si requested está vacío).
func (mc MultiConfig) Resolve(requested string) (Config, error) {
	p := strings.ToLower(strings.TrimSpace(requested))
	if p == "" {
		p = strings.ToLower(strings.TrimSpace(mc.DefaultProvider))
	}
	if p == "" || p == "none" {
		configured := mc.ConfiguredProviders()
		if len(configured) == 1 {
			p = configured[0]
		} else if len(configured) > 1 {
			return Config{}, errors.New("selecciona qué proveedor DNS deseas usar")
		} else {
			return Config{}, errors.New("no hay ningún proveedor DNS configurado")
		}
	}
	if !IsSupported(p) || p == "none" {
		return Config{}, fmt.Errorf("proveedor DNS no soportado: %s", p)
	}
	cfg, ok := mc.Providers[p]
	if !ok || !cfg.HasCredentials() {
		return Config{}, fmt.Errorf("el proveedor DNS %s no tiene credenciales guardadas", p)
	}
	cfg.Provider = p
	return cfg, nil
}

// SyncResult resume cada registro DNS creado o actualizado vía API.
type SyncResult struct {
	Provider string             `json:"provider"`
	ZoneID   string             `json:"zone_id"`
	Domain   string             `json:"domain"`
	Items    []SyncRecordResult `json:"items"`
}

// SyncRecordResult detalla el resultado de un registro DNS individual.
type SyncRecordResult struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	Action string `json:"action"` // created | updated | skipped | error
	Detail string `json:"detail,omitempty"`
}

// CloudflareClient implementa la sincronización de registros DNS usando Cloudflare API v4.
type CloudflareClient struct {
	Token      string
	BaseURL    string
	HTTPClient *http.Client
}

// NewCloudflare crea un cliente Cloudflare API v4.
func NewCloudflare(token, baseURL string) *CloudflareClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.cloudflare.com/client/v4"
	}
	return &CloudflareClient{
		Token:   strings.TrimSpace(token),
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

type cfResponse struct {
	Success bool            `json:"success"`
	Errors  []cfError       `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfRecord struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority *int   `json:"priority,omitempty"`
	Proxied  *bool  `json:"proxied,omitempty"`
}

func (c *CloudflareClient) do(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	if c.Token == "" {
		return nil, errors.New("falta Cloudflare API Token")
	}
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
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	var parsed cfResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("cloudflare HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if !parsed.Success {
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if len(parsed.Errors) > 0 {
			msg = parsed.Errors[0].Message
		}
		return nil, fmt.Errorf("cloudflare API error: %s", msg)
	}
	return parsed.Result, nil
}

// FindZoneID localiza la zona de Cloudflare correspondiente al dominio.
func (c *CloudflareClient) FindZoneID(ctx context.Context, domainName string) (string, error) {
	res, err := c.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(strings.ToLower(domainName)), nil)
	if err != nil {
		return "", err
	}
	var zones []cfZone
	if err := json.Unmarshal(res, &zones); err != nil {
		return "", err
	}
	if len(zones) == 0 {
		return "", fmt.Errorf("zona DNS no encontrada en Cloudflare para %s", domainName)
	}
	return zones[0].ID, nil
}

// SyncDomainRecords crea o actualiza en Cloudflare todos los registros esperados de ServerMail (excepto PTR).
func (c *CloudflareClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	zoneID, err := c.FindZoneID(ctx, domainName)
	if err != nil {
		return nil, err
	}

	out := &SyncResult{
		Provider: "cloudflare",
		ZoneID:   zoneID,
		Domain:   domainName,
		Items:    []SyncRecordResult{},
	}

	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{
				Type:   rec.DNSType,
				Name:   rec.Host,
				Action: "skipped",
				Detail: "PTR se configura en el proveedor VPS, no en Cloudflare",
			})
			continue
		}

		fqdn := toFQDN(rec.Host, domainName)
		listPath := fmt.Sprintf("/zones/%s/dns_records?type=%s&name=%s", zoneID, url.QueryEscape(rec.DNSType), url.QueryEscape(fqdn))
		rawList, err := c.do(ctx, http.MethodGet, listPath, nil)
		if err != nil {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			continue
		}
		var existing []cfRecord
		_ = json.Unmarshal(rawList, &existing)

		payload := cfRecord{
			Type:    rec.DNSType,
			Name:    fqdn,
			Content: rec.ExpectedValue,
			TTL:     300,
		}
		if rec.DNSType == "A" || rec.DNSType == "CNAME" {
			f := false
			payload.Proxied = &f // SIEMPRE DNS Only (nube gris) para correo y ACME
		}
		if rec.DNSType == "MX" {
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			payload.Priority = &p
		}

		// Para TXT buscamos si ya existe uno del mismo prefijo (ej. v=spf1, v=DKIM1, v=DMARC1)
		matchID := ""
		for _, ex := range existing {
			if rec.DNSType != "TXT" {
				matchID = ex.ID
				break
			}
			if sameTXTKind(ex.Content, rec.ExpectedValue) {
				matchID = ex.ID
				break
			}
		}

		if matchID != "" {
			_, err = c.do(ctx, http.MethodPut, fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, matchID), payload)
			if err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "updated"})
			}
		} else {
			_, err = c.do(ctx, http.MethodPost, fmt.Sprintf("/zones/%s/dns_records", zoneID), payload)
			if err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "created"})
			}
		}
	}

	return out, nil
}

func toFQDN(host, domainName string) string {
	h := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(host), "."))
	d := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(domainName), "."))
	if h == "" || h == "@" {
		return d
	}
	if h == d || strings.HasSuffix(h, "."+d) {
		return h
	}
	return h + "." + d
}

func sameTXTKind(a, b string) bool {
	a = strings.Trim(strings.ToLower(strings.TrimSpace(a)), `"`)
	b = strings.Trim(strings.ToLower(strings.TrimSpace(b)), `"`)
	for _, pref := range []string{"v=spf1", "v=dkim1", "v=dmarc1"} {
		if strings.HasPrefix(a, pref) && strings.HasPrefix(b, pref) {
			return true
		}
	}
	return a == b
}

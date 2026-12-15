package dnsprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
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

// ===================== NAMECHEAP DNS API =====================

type NamecheapClient struct {
	APIUser    string
	APIKey     string
	ClientIP   string
	BaseURL    string
	HTTPClient *http.Client
}

func namecheapEndpointURL(endpoint string) string {
	switch strings.ToLower(strings.TrimSpace(endpoint)) {
	case "sandbox", "namecheap-sandbox":
		return "https://api.sandbox.namecheap.com/xml.response"
	default:
		return "https://api.namecheap.com/xml.response"
	}
}

func NewNamecheap(apiUser, apiKey, clientIP, endpoint, baseURL string) *NamecheapClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = namecheapEndpointURL(endpoint)
	}
	return &NamecheapClient{
		APIUser:    strings.TrimSpace(apiUser),
		APIKey:     strings.TrimSpace(apiKey),
		ClientIP:   strings.TrimSpace(clientIP),
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 25 * time.Second},
	}
}

// multiPartTLDs recoge los TLD compuestos más frecuentes para separar SLD y TLD en Namecheap.
var multiPartTLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "me.uk": true, "ac.uk": true, "gov.uk": true, "net.uk": true,
	"com.es": true, "nom.es": true, "org.es": true, "gob.es": true, "edu.es": true,
	"com.mx": true, "org.mx": true, "net.mx": true, "gob.mx": true,
	"com.ar": true, "org.ar": true, "net.ar": true,
	"com.br": true, "org.br": true, "net.br": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.co": true, "org.co": true, "net.co": true,
	"co.nz": true, "org.nz": true, "net.nz": true,
	"co.jp": true, "or.jp": true, "ne.jp": true,
	"com.pt": true, "org.pt": true,
	"com.pe": true, "com.ve": true, "com.uy": true, "com.ec": true, "com.cl": true,
	"com.tr": true, "co.za": true, "co.il": true, "co.in": true, "com.sg": true, "com.hk": true,
}

func splitDomainSLDTLD(domainName string) (sld, tld string, err error) {
	dom := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domainName, ".")))
	parts := strings.Split(dom, ".")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("dominio inválido para Namecheap: %s", domainName)
	}
	if len(parts) >= 3 {
		lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if multiPartTLDs[lastTwo] {
			return parts[len(parts)-3], lastTwo, nil
		}
	}
	return parts[len(parts)-2], parts[len(parts)-1], nil
}

type ncAPIResponse struct {
	Status          string          `xml:"Status,attr"`
	Errors          []ncAPIError    `xml:"Errors>Error"`
	CommandResponse ncCommandResult `xml:"CommandResponse"`
}

type ncAPIError struct {
	Number  string `xml:"Number,attr"`
	Message string `xml:",chardata"`
}

type ncCommandResult struct {
	GetHosts ncGetHostsResult `xml:"DomainDNSGetHostsResult"`
	SetHosts ncSetHostsResult `xml:"DomainDNSSetHostsResult"`
}

type ncGetHostsResult struct {
	Domain    string   `xml:"Domain,attr"`
	EmailType string   `xml:"EmailType,attr"`
	Hosts     []ncHost `xml:"host"`
}

type ncSetHostsResult struct {
	Domain    string `xml:"Domain,attr"`
	IsSuccess string `xml:"IsSuccess,attr"`
}

type ncHost struct {
	HostID  string `xml:"HostId,attr"`
	Name    string `xml:"Name,attr"`
	Type    string `xml:"Type,attr"`
	Address string `xml:"Address,attr"`
	MXPref  string `xml:"MXPref,attr"`
	TTL     string `xml:"TTL,attr"`
}

func (c *NamecheapClient) call(ctx context.Context, method string, params url.Values) (*ncAPIResponse, error) {
	clientIP := c.ClientIP
	if clientIP == "" {
		return nil, errors.New("falta Client IP autorizada en Namecheap (indica la IP pública del servidor en Ajustes → Integraciones)")
	}
	params.Set("ApiUser", c.APIUser)
	params.Set("ApiKey", c.APIKey)
	params.Set("UserName", c.APIUser)
	params.Set("ClientIp", clientIP)

	var req *http.Request
	var err error
	if method == http.MethodPost {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL, strings.NewReader(params.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"?"+params.Encode(), nil)
		if err != nil {
			return nil, err
		}
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("Namecheap HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed ncAPIResponse
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("Namecheap XML inválido: %w", err)
	}
	if !strings.EqualFold(parsed.Status, "OK") {
		if len(parsed.Errors) > 0 {
			return nil, fmt.Errorf("Namecheap API error (%s): %s", parsed.Errors[0].Number, strings.TrimSpace(parsed.Errors[0].Message))
		}
		return nil, fmt.Errorf("Namecheap API devolvió estado %q", parsed.Status)
	}
	return &parsed, nil
}

func (c *NamecheapClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	sld, tld, err := splitDomainSLDTLD(domainName)
	if err != nil {
		return nil, err
	}

	// 1. Leer todos los registros existentes (setHosts sobrescribe toda la zona, por lo que debemos preservar los demás registros)
	getParams := url.Values{}
	getParams.Set("Command", "namecheap.domains.dns.getHosts")
	getParams.Set("SLD", sld)
	getParams.Set("TLD", tld)
	getResp, err := c.call(ctx, http.MethodGet, getParams)
	if err != nil {
		return nil, err
	}

	hosts := append([]ncHost{}, getResp.CommandResponse.GetHosts.Hosts...)
	out := &SyncResult{Provider: "namecheap", ZoneID: sld + "." + tld, Domain: domainName, Items: []SyncRecordResult{}}
	hasMX := false
	for _, h := range hosts {
		if strings.EqualFold(h.Type, "MX") {
			hasMX = true
		}
	}

	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: rec.Host, Action: "skipped", Detail: "PTR se configura en el panel de red/VPS"})
			continue
		}
		relName := toRelativeName(rec.Host, domainName)
		addr := strings.TrimSpace(rec.ExpectedValue)
		mxPref := "10"
		switch rec.DNSType {
		case "MX":
			hasMX = true
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			mxPref = strconv.Itoa(p)
			addr = ensureTrailingDot(addr)
		case "CNAME":
			addr = ensureTrailingDot(addr)
		}

		matchIdx := -1
		for i, ex := range hosts {
			if !strings.EqualFold(ex.Type, rec.DNSType) || !strings.EqualFold(ex.Name, relName) {
				continue
			}
			if rec.DNSType != "TXT" || sameTXTKind(ex.Address, rec.ExpectedValue) {
				matchIdx = i
				break
			}
		}

		fqdn := toFQDN(rec.Host, domainName)
		if matchIdx >= 0 {
			hosts[matchIdx].Address = addr
			hosts[matchIdx].TTL = "300"
			if rec.DNSType == "MX" {
				hosts[matchIdx].MXPref = mxPref
			}
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "updated"})
		} else {
			nh := ncHost{
				Name:    relName,
				Type:    rec.DNSType,
				Address: addr,
				TTL:     "300",
			}
			if rec.DNSType == "MX" {
				nh.MXPref = mxPref
			}
			hosts = append(hosts, nh)
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "created"})
		}
	}

	// 2. Publicar el conjunto completo fusionado con setHosts
	setParams := url.Values{}
	setParams.Set("Command", "namecheap.domains.dns.setHosts")
	setParams.Set("SLD", sld)
	setParams.Set("TLD", tld)
	if hasMX {
		setParams.Set("EmailType", "MX")
	} else if et := strings.TrimSpace(getResp.CommandResponse.GetHosts.EmailType); et != "" {
		setParams.Set("EmailType", et)
	}
	for i, h := range hosts {
		idx := strconv.Itoa(i + 1)
		setParams.Set("HostName"+idx, h.Name)
		setParams.Set("RecordType"+idx, h.Type)
		setParams.Set("Address"+idx, h.Address)
		if strings.EqualFold(h.Type, "MX") {
			pref := strings.TrimSpace(h.MXPref)
			if pref == "" {
				pref = "10"
			}
			setParams.Set("MXPref"+idx, pref)
		}
		ttl := strings.TrimSpace(h.TTL)
		if ttl == "" {
			ttl = "300"
		}
		setParams.Set("TTL"+idx, ttl)
	}

	if _, err := c.call(ctx, http.MethodPost, setParams); err != nil {
		return nil, err
	}
	return out, nil
}

// ===================== GODADDY DNS API v1 =====================

type GoDaddyClient struct {
	APIKey     string
	APISecret  string
	BaseURL    string
	HTTPClient *http.Client
}

func goDaddyEndpointURL(endpoint string) string {
	switch strings.ToLower(strings.TrimSpace(endpoint)) {
	case "ote", "sandbox":
		return "https://api.ote-godaddy.com/v1"
	default:
		return "https://api.godaddy.com/v1"
	}
}

func NewGoDaddy(apiKey, apiSecret, endpoint, baseURL string) *GoDaddyClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = goDaddyEndpointURL(endpoint)
	}
	return &GoDaddyClient{
		APIKey:     strings.TrimSpace(apiKey),
		APISecret:  strings.TrimSpace(apiSecret),
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 20 * time.Second},
	}
}

type gdRecord struct {
	Type     string `json:"type,omitempty"`
	Name     string `json:"name,omitempty"`
	Data     string `json:"data"`
	TTL      int    `json:"ttl"`
	Priority *int   `json:"priority,omitempty"`
}

func (c *GoDaddyClient) do(ctx context.Context, method, path string, body any) ([]byte, error) {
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
	req.Header.Set("Authorization", "sso-key "+c.APIKey+":"+c.APISecret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GoDaddy DNS HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (c *GoDaddyClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	dom := strings.ToLower(strings.TrimSpace(domainName))
	out := &SyncResult{Provider: "godaddy", ZoneID: dom, Domain: domainName, Items: []SyncRecordResult{}}

	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: rec.Host, Action: "skipped", Detail: "PTR se configura en el panel de red/VPS"})
			continue
		}
		relName := toRelativeName(rec.Host, domainName)
		fqdn := toFQDN(rec.Host, domainName)
		path := fmt.Sprintf("/domains/%s/records/%s/%s", url.PathEscape(dom), url.PathEscape(rec.DNSType), url.PathEscape(relName))

		rawEx, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			continue
		}
		var existing []gdRecord
		_ = json.Unmarshal(rawEx, &existing)

		val := strings.TrimSpace(rec.ExpectedValue)
		newRec := gdRecord{
			Data: val,
			TTL:  600, // GoDaddy exige mínimo 600 s
		}
		if rec.DNSType == "MX" {
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			newRec.Priority = &p
		}

		action := "created"
		var payload []gdRecord
		if rec.DNSType == "TXT" {
			replaced := false
			for _, ex := range existing {
				if sameTXTKind(ex.Data, rec.ExpectedValue) {
					if !replaced {
						payload = append(payload, newRec)
						replaced = true
						action = "updated"
					}
					continue
				}
				ttl := ex.TTL
				if ttl < 600 {
					ttl = 600
				}
				payload = append(payload, gdRecord{Data: ex.Data, TTL: ttl})
			}
			if !replaced {
				payload = append(payload, newRec)
			}
		} else {
			if len(existing) > 0 {
				action = "updated"
			}
			payload = []gdRecord{newRec}
		}

		if _, err := c.do(ctx, http.MethodPut, path, payload); err != nil {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
		} else {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: action})
		}
	}

	return out, nil
}

// ===================== PORKBUN DNS API v3 =====================

type PorkbunClient struct {
	APIKey     string
	APISecret  string
	BaseURL    string
	HTTPClient *http.Client
}

func NewPorkbun(apiKey, apiSecret, baseURL string) *PorkbunClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.porkbun.com/api/json/v3"
	}
	return &PorkbunClient{
		APIKey:     strings.TrimSpace(apiKey),
		APISecret:  strings.TrimSpace(apiSecret),
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 20 * time.Second},
	}
}

type pbRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     string `json:"ttl"`
	Prio    string `json:"prio"`
}

func (c *PorkbunClient) do(ctx context.Context, path string, payload map[string]any) ([]byte, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	payload["apikey"] = c.APIKey
	payload["secretapikey"] = c.APISecret
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	var st struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &st)
	if resp.StatusCode >= 300 || !strings.EqualFold(st.Status, "SUCCESS") {
		msg := strings.TrimSpace(st.Message)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return nil, fmt.Errorf("Porkbun DNS HTTP %d: %s", resp.StatusCode, msg)
	}
	return raw, nil
}

func (c *PorkbunClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	dom := strings.ToLower(strings.TrimSpace(domainName))
	rawList, err := c.do(ctx, "/dns/retrieve/"+url.PathEscape(dom), nil)
	if err != nil {
		return nil, err
	}
	var listResp struct {
		Records []pbRecord `json:"records"`
	}
	if err := json.Unmarshal(rawList, &listResp); err != nil {
		return nil, err
	}

	out := &SyncResult{Provider: "porkbun", ZoneID: dom, Domain: domainName, Items: []SyncRecordResult{}}
	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: rec.Host, Action: "skipped", Detail: "PTR se configura en el panel de red/VPS"})
			continue
		}
		fqdn := toFQDN(rec.Host, domainName)
		sub := toRelativeName(rec.Host, domainName)
		if sub == "@" {
			sub = ""
		}

		matchID := ""
		for _, ex := range listResp.Records {
			if !strings.EqualFold(ex.Type, rec.DNSType) || !strings.EqualFold(strings.TrimSuffix(ex.Name, "."), fqdn) {
				continue
			}
			if rec.DNSType != "TXT" || sameTXTKind(ex.Content, rec.ExpectedValue) {
				matchID = ex.ID
				break
			}
		}

		payload := map[string]any{
			"name":    sub,
			"type":    rec.DNSType,
			"content": strings.TrimSpace(rec.ExpectedValue),
			"ttl":     "600",
		}
		if rec.DNSType == "MX" {
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			payload["prio"] = strconv.Itoa(p)
		}

		if matchID != "" {
			if _, err := c.do(ctx, fmt.Sprintf("/dns/edit/%s/%s", url.PathEscape(dom), url.PathEscape(matchID)), payload); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "updated"})
			}
		} else {
			if _, err := c.do(ctx, "/dns/create/"+url.PathEscape(dom), payload); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "created"})
			}
		}
	}

	return out, nil
}

// ===================== IONOS DNS API v1 =====================

type IONOSClient struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
}

func NewIONOS(apiKey, baseURL string) *IONOSClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.hosting.ionos.com/dns/v1"
	}
	return &IONOSClient{
		APIKey:     strings.TrimSpace(apiKey),
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 20 * time.Second},
	}
}

type ionosZone struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Records []ionosRecord `json:"records,omitempty"`
}

type ionosRecord struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Prio    int    `json:"prio,omitempty"`
}

func (c *IONOSClient) do(ctx context.Context, method, path string, body any) ([]byte, error) {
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
	req.Header.Set("X-API-Key", c.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("IONOS DNS HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (c *IONOSClient) SyncDomainRecords(ctx context.Context, domainName string, expected []dnsverify.ExpectedRecord) (*SyncResult, error) {
	rawZones, err := c.do(ctx, http.MethodGet, "/zones", nil)
	if err != nil {
		return nil, err
	}
	var zones []ionosZone
	if err := json.Unmarshal(rawZones, &zones); err != nil {
		return nil, err
	}
	dom := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domainName, ".")))
	zoneID := ""
	for _, z := range zones {
		if strings.EqualFold(strings.TrimSuffix(z.Name, "."), dom) {
			zoneID = z.ID
			break
		}
	}
	if zoneID == "" {
		return nil, fmt.Errorf("zona DNS no encontrada en IONOS para %s", domainName)
	}

	rawZone, err := c.do(ctx, http.MethodGet, "/zones/"+url.PathEscape(zoneID), nil)
	if err != nil {
		return nil, err
	}
	var zoneDetail ionosZone
	_ = json.Unmarshal(rawZone, &zoneDetail)

	out := &SyncResult{Provider: "ionos", ZoneID: zoneID, Domain: domainName, Items: []SyncRecordResult{}}
	for _, rec := range expected {
		if rec.DNSType == "PTR" || strings.TrimSpace(rec.ExpectedValue) == "" {
			out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: rec.Host, Action: "skipped", Detail: "PTR se configura en el panel de red/VPS"})
			continue
		}
		fqdn := toFQDN(rec.Host, domainName)
		payload := ionosRecord{
			Name:    fqdn,
			Type:    rec.DNSType,
			Content: strings.TrimSpace(rec.ExpectedValue),
			TTL:     300,
		}
		if rec.DNSType == "MX" {
			p := rec.Priority
			if p == 0 {
				p = 10
			}
			payload.Prio = p
		}

		matchID := ""
		for _, ex := range zoneDetail.Records {
			if !strings.EqualFold(ex.Type, rec.DNSType) || !strings.EqualFold(strings.TrimSuffix(ex.Name, "."), fqdn) {
				continue
			}
			if rec.DNSType != "TXT" || sameTXTKind(ex.Content, rec.ExpectedValue) {
				matchID = ex.ID
				break
			}
		}

		if matchID != "" {
			upd := map[string]any{"content": payload.Content, "ttl": payload.TTL, "prio": payload.Prio, "disabled": false}
			if _, err := c.do(ctx, http.MethodPut, fmt.Sprintf("/zones/%s/records/%s", url.PathEscape(zoneID), url.PathEscape(matchID)), upd); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "updated"})
			}
		} else {
			if _, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/zones/%s/records", url.PathEscape(zoneID)), []ionosRecord{payload}); err != nil {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "error", Detail: err.Error()})
			} else {
				out.Items = append(out.Items, SyncRecordResult{Type: rec.DNSType, Name: fqdn, Action: "created"})
			}
		}
	}

	return out, nil
}

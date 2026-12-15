package rbl

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// DefaultLists define las principales listas negras DNSBL para auditoría de IP de correo.
var DefaultLists = []string{
	"zen.spamhaus.org",
	"b.barracudacentral.org",
	"bl.spamcop.net",
	"cbl.abuseat.org",
	"psbl.surriel.com",
}

// CheckResult representa el resultado de comprobar una IP frente a una lista RBL.
type CheckResult struct {
	List   string `json:"list"`
	Listed bool   `json:"listed"`
	Detail string `json:"detail,omitempty"`
}

// Report agrupa el resultado completo de reputación RBL para una IP.
type Report struct {
	IP           string        `json:"ip"`
	Clean        bool          `json:"clean"`
	ListedCount  int           `json:"listed_count"`
	CheckedAt    string        `json:"checked_at"`
	ResolverUsed string        `json:"resolver_used,omitempty"`
	Results      []CheckResult `json:"results"`
}

// ReverseIPv4 invierte los octetos de una dirección IPv4 (1.2.3.4 -> 4.3.2.1).
func ReverseIPv4(ipStr string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", fmt.Errorf("invalid IP address: %q", ipStr)
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", fmt.Errorf("only IPv4 RBL lookup is supported: %q", ipStr)
	}
	return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0]), nil
}

// CheckIP consulta en paralelo las listas RBL para la IPv4 indicada usando el DNS del sistema.
func CheckIP(ctx context.Context, ipStr string, lists []string) (*Report, error) {
	return CheckIPWithDNS(ctx, ipStr, lists, "")
}

// CheckIPWithDNS consulta en paralelo las listas RBL; si dnsAddr (ej. "127.0.0.1:53") está activo,
// envía las consultas a ese resolver recursivo local para evitar límites de resolvers públicos.
func CheckIPWithDNS(ctx context.Context, ipStr string, lists []string, dnsAddr string) (*Report, error) {
	rev, err := ReverseIPv4(ipStr)
	if err != nil {
		return nil, err
	}
	if len(lists) == 0 {
		lists = DefaultLists
	}

	resolver := &net.Resolver{}
	resolverLabel := "sistema"
	dnsAddr = strings.TrimSpace(dnsAddr)
	if dnsAddr != "" {
		if conn, dialErr := net.DialTimeout("tcp", dnsAddr, 400*time.Millisecond); dialErr == nil {
			_ = conn.Close()
			target := dnsAddr
			resolver = &net.Resolver{
				PreferGo: true,
				Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
					d := &net.Dialer{Timeout: 3 * time.Second}
					return d.DialContext(dCtx, "udp", target)
				},
			}
			resolverLabel = "local (" + target + ")"
		}
	}

	results := make([]CheckResult, len(lists))
	var wg sync.WaitGroup

	for i, list := range lists {
		wg.Add(1)
		go func(idx int, rblHost string) {
			defer wg.Done()
			qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()

			query := rev + "." + rblHost
			addrs, err := resolver.LookupHost(qCtx, query)
			if err != nil || len(addrs) == 0 {
				results[idx] = CheckResult{List: rblHost, Listed: false, Detail: "limpia"}
				return
			}
			// Spamhaus devuelve 127.255.255.254/255 si se consulta desde resolver público bloqueado
			if strings.HasPrefix(addrs[0], "127.255.255.") {
				results[idx] = CheckResult{List: rblHost, Listed: false, Detail: "consulta limitada por DNS público (" + addrs[0] + ")"}
				return
			}
			results[idx] = CheckResult{List: rblHost, Listed: true, Detail: strings.Join(addrs, ", ")}
		}(i, list)
	}
	wg.Wait()

	listedCount := 0
	for _, r := range results {
		if r.Listed {
			listedCount++
		}
	}
	return &Report{
		IP:           strings.TrimSpace(ipStr),
		Clean:        listedCount == 0,
		ListedCount:  listedCount,
		CheckedAt:    time.Now().UTC().Format(time.RFC3339),
		ResolverUsed: resolverLabel,
		Results:      results,
	}, nil
}

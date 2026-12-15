package ldapcfg

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMultiConfigLegacyAndMulti(t *testing.T) {
	legacy := `{"enabled":true,"url":"ldap://127.0.0.1:389","base_dn":"dc=example,dc=org","bind_dn":"cn=ro,dc=example,dc=org"}`
	mc := ParseMultiConfig(legacy)
	if len(mc.Directories) != 1 || mc.Directories[0].ID != "ldap1" || !mc.Directories[0].Enabled {
		t.Fatalf("unexpected legacy migration: %+v", mc)
	}

	multi := `{"directories":[
		{"id":"corp","name":"Corp AD","enabled":true,"url":"ldaps://ad1.local:636","base_dn":"dc=corp,dc=local","domains":["Empresa1.ES","empresa1.es"]},
		{"name":"OpenLDAP 2","enabled":true,"url":"ldap://10.0.0.5:389","base_dn":"dc=c2,dc=net","domains":["empresa2.com"]}
	]}`
	mc2 := ParseMultiConfig(multi)
	if len(mc2.Directories) != 2 {
		t.Fatalf("expected 2 dirs, got %d", len(mc2.Directories))
	}
	if len(mc2.Directories[0].Domains) != 1 || mc2.Directories[0].Domains[0] != "empresa1.es" {
		t.Fatalf("domains not normalized: %+v", mc2.Directories[0].Domains)
	}
	if !MatchesDomain(mc2.Directories[0], "empresa1.es") || MatchesDomain(mc2.Directories[0], "empresa2.com") {
		t.Fatalf("MatchesDomain failed for dir 0")
	}
}

func TestWriteMultiConfigs23And24(t *testing.T) {
	dir := t.TempDir()
	dovDir := filepath.Join(dir, "dovecot")
	dovInc := filepath.Join(dir, "dovecot/servermail.d/90-ldap.conf")
	pfDir := filepath.Join(dir, "postfix/ldap")

	mc := MultiConfig{
		Directories: []Config{
			{
				ID:           "emp1",
				Name:         "LDAP Empresa 1",
				Enabled:      true,
				URL:          "ldaps://ldap1.empresa.com:636",
				BaseDN:       "dc=emp1,dc=com",
				BindDN:       "cn=readonly,dc=emp1,dc=com",
				BindPassword: "s1",
				UserFilter:   "(&(objectClass=inetOrgPerson)(mail=%u))",
				Domains:      []string{"emp1.com", "emp1.es"},
			},
			{
				ID:           "emp2",
				Name:         "LDAP Empresa 2",
				Enabled:      true,
				URL:          "ldap://10.0.0.2:389",
				BaseDN:       "dc=emp2,dc=net",
				BindDN:       "cn=ro,dc=emp2,dc=net",
				BindPassword: "s2",
				UseStartTLS:  true,
			},
		},
	}

	// Dovecot 2.4 multi-LDAP
	res24, err := WriteMultiConfigsWithVersion(dovDir, dovInc, pfDir, mc, true)
	if err != nil {
		t.Fatalf("WriteMulti 2.4: %v", err)
	}
	if res24.ActiveCount != 2 || len(res24.PostfixMapPaths) != 2 {
		t.Fatalf("unexpected res24: %+v", res24)
	}
	inc24Bytes, _ := os.ReadFile(dovInc)
	s24 := string(inc24Bytes)
	if !strings.Contains(s24, "passdb ldap_emp1 {") ||
		!strings.Contains(s24, "username_filter = *@emp1.com *@emp1.es") ||
		!strings.Contains(s24, "ldap_connection_group = ldap_emp1") ||
		!strings.Contains(s24, "passdb ldap_emp2 {") ||
		!strings.Contains(s24, "ldap_starttls = yes") {
		t.Fatalf("unexpected Dovecot 2.4 multi config:\n%s", s24)
	}
	pf1Bytes, _ := os.ReadFile(filepath.Join(pfDir, "ldap-emp1.cf"))
	if !strings.Contains(string(pf1Bytes), "domain = emp1.com, emp1.es") || !strings.Contains(string(pf1Bytes), "(mail=%s)") {
		t.Fatalf("unexpected Postfix map 1:\n%s", string(pf1Bytes))
	}
	pf2Bytes, _ := os.ReadFile(filepath.Join(pfDir, "ldap-emp2.cf"))
	if strings.Contains(string(pf2Bytes), "domain =") || !strings.Contains(string(pf2Bytes), "start_tls = yes") {
		t.Fatalf("unexpected Postfix map 2:\n%s", string(pf2Bytes))
	}

	// Dovecot 2.3 multi-LDAP
	res23, err := WriteMultiConfigsWithVersion(dovDir, dovInc, pfDir, mc, false)
	if err != nil {
		t.Fatalf("WriteMulti 2.3: %v", err)
	}
	if len(res23.DovecotExtPaths) != 2 {
		t.Fatalf("expected 2 ext files in 2.3, got %v", res23.DovecotExtPaths)
	}
	inc23Bytes, _ := os.ReadFile(dovInc)
	if !strings.Contains(string(inc23Bytes), "dovecot-ldap-emp1.conf.ext") ||
		!strings.Contains(string(inc23Bytes), "username_filter = *@emp1.com *@emp1.es") {
		t.Fatalf("unexpected Dovecot 2.3 include:\n%s", string(inc23Bytes))
	}

	// Disable all -> cleans everything
	mc.Directories[0].Enabled = false
	mc.Directories[1].Enabled = false
	resOff, err := WriteMultiConfigsWithVersion(dovDir, dovInc, pfDir, mc, true)
	if err != nil || resOff.ActiveCount != 0 {
		t.Fatalf("expected clean disable, got %+v err=%v", resOff, err)
	}
	if _, err := os.Stat(dovInc); !os.IsNotExist(err) {
		t.Fatalf("expected 90-ldap.conf removed")
	}
	if matches, _ := filepath.Glob(filepath.Join(pfDir, "ldap-*.cf")); len(matches) != 0 {
		t.Fatalf("expected all postfix ldap maps removed, left: %v", matches)
	}
}

func TestEncodeLDAPFilter(t *testing.T) {
	cases := []string{
		"(&(objectClass=inetOrgPerson)(mail=*))",
		"(|(mail=ana@test.com)(uid=ana*))",
		"(!(objectClass=computer))",
		"(mail=*@example.org)",
	}
	for _, c := range cases {
		b, err := encodeLDAPFilter(c)
		if err != nil || len(b) < 4 {
			t.Fatalf("encodeLDAPFilter(%q) failed: %v", c, err)
		}
	}
}

func TestConnectionAndListUsersMockLDAP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					msg, err := berReadElement(conn)
					if err != nil {
						return
					}
					parts, err := berSplitChildren(msg.data)
					if err != nil || len(parts) < 2 {
						return
					}
					id := berDecodeInt(parts[0].data)
					op := parts[1]
					switch op.tag {
					case 0x60: // BindRequest
						bindParts, _ := berSplitChildren(op.data)
						pw := ""
						if len(bindParts) >= 3 {
							pw = string(bindParts[2].data)
						}
						code := 0
						if pw != "goodpass" {
							code = 49
						}
						var resp bytes.Buffer
						resp.Write(berEnum(code))
						resp.Write(berOctetString(""))
						resp.Write(berOctetString(""))
						_, _ = conn.Write(berLDAPMessage(id, berWrap(0x61, resp.Bytes())))
					case 0x63: // SearchRequest
						mkEntry := func(dn, mail, cn, uid string) []byte {
							attrs := berSeq(
								berSeq(berOctetString("mail"), berWrap(0x31, berOctetString(mail))),
								berSeq(berOctetString("cn"), berWrap(0x31, berOctetString(cn))),
								berSeq(berOctetString("uid"), berWrap(0x31, berOctetString(uid))),
							)
							return berWrap(0x64, append(berOctetString(dn), attrs...))
						}
						_, _ = conn.Write(berLDAPMessage(id, mkEntry("uid=ana,dc=example,dc=org", "ana@example.org", "Ana Garcia", "ana")))
						_, _ = conn.Write(berLDAPMessage(id, mkEntry("uid=otro,dc=example,dc=org", "otro@otrodom.com", "Otro Dom", "otro")))
						var done bytes.Buffer
						done.Write(berEnum(0))
						done.Write(berOctetString(""))
						done.Write(berOctetString(""))
						_, _ = conn.Write(berLDAPMessage(id, berWrap(0x65, done.Bytes())))
					case 0x42: // Unbind
						return
					}
				}
			}(c)
		}
	}()

	cfg := Config{
		ID:           "ldap1",
		Name:         "OpenLDAP Test",
		Enabled:      true,
		URL:          "ldap://" + ln.Addr().String(),
		BaseDN:       "dc=example,dc=org",
		BindDN:       "cn=readonly,dc=example,dc=org",
		BindPassword: "goodpass",
		UserFilter:   "(&(objectClass=inetOrgPerson)(mail=%u))",
	}

	res, err := TestConnectionDetailed(context.Background(), cfg)
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	if res.MatchedCount != 2 {
		t.Fatalf("unexpected test result: %+v", res)
	}

	users, err := ListUsersForDomain(context.Background(), cfg, "example.org", 100)
	if err != nil {
		t.Fatalf("ListUsersForDomain: %v", err)
	}
	if len(users) != 1 || users[0].Email != "ana@example.org" || users[0].DisplayName != "Ana Garcia" || users[0].DirectoryName != "OpenLDAP Test" {
		t.Fatalf("unexpected domain users: %+v", users)
	}

	cfg.BindPassword = "wrong"
	_, err = TestConnectionDetailed(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "49") {
		t.Fatalf("expected LDAP 49 error, got: %v", err)
	}
}

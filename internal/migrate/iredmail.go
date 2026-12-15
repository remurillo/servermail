package migrate

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"servermail.es/servermail/internal/domain"
)

// IRedMailBundle contiene las entidades extraídas de un dump SQL `vmail` de iRedMail.
type IRedMailBundle struct {
	Domains     []domain.Domain
	Mailboxes   []domain.Mailbox
	Forwardings []ForwardingRow
}

// ForwardingRow representa un reenvío/alias importado de `vmail.forwardings`.
type ForwardingRow struct {
	Address    string
	Forwarding string
	Domain     string
	Active     bool
}

// ParseIRedMailSQL extrae `domain`, `mailbox` (con hashes Dovecot intactos) y `forwardings`
// de un dump SQL generado con mysqldump de la base de datos `vmail` de iRedMail.
func ParseIRedMailSQL(r io.Reader) (*IRedMailBundle, error) {
	bundle := &IRedMailBundle{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 128*1024), 16*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(strings.ToUpper(line), "INSERT INTO ") {
			continue
		}
		table, cols, valuesPart, ok := parseInsertHeader(line)
		if !ok {
			continue
		}
		tuples := splitSQLTuples(valuesPart)
		switch table {
		case "domain":
			for _, fields := range tuples {
				if d, ok := buildDomain(cols, fields); ok {
					bundle.Domains = append(bundle.Domains, d)
				}
			}
		case "mailbox":
			for _, fields := range tuples {
				if m, ok := buildMailbox(cols, fields); ok {
					bundle.Mailboxes = append(bundle.Mailboxes, m)
				}
			}
		case "forwardings":
			for _, fields := range tuples {
				if f, ok := buildForwarding(cols, fields); ok {
					bundle.Forwardings = append(bundle.Forwardings, f)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read sql dump: %w", err)
	}
	return bundle, nil
}

func parseInsertHeader(line string) (table string, cols []string, values string, ok bool) {
	upper := strings.ToUpper(line)
	vIdx := strings.Index(upper, " VALUES ")
	if vIdx == -1 {
		return "", nil, "", false
	}
	head := strings.TrimSpace(line[len("INSERT INTO "):vIdx])
	values = strings.TrimSpace(strings.TrimSuffix(line[vIdx+len(" VALUES "):], ";"))

	if pIdx := strings.Index(head, "("); pIdx != -1 {
		table = strings.Trim(strings.TrimSpace(head[:pIdx]), "`\" ")
		colList := strings.TrimSuffix(strings.TrimSpace(head[pIdx+1:]), ")")
		for _, c := range strings.Split(colList, ",") {
			cols = append(cols, strings.Trim(strings.TrimSpace(c), "`\" "))
		}
	} else {
		table = strings.Trim(head, "`\" ")
	}
	return strings.ToLower(table), cols, values, table != ""
}

func fieldByName(cols, fields []string, name string, fallbackIdx int) string {
	for i, c := range cols {
		if strings.EqualFold(c, name) && i < len(fields) {
			return fields[i]
		}
	}
	if len(cols) == 0 && fallbackIdx >= 0 && fallbackIdx < len(fields) {
		return fields[fallbackIdx]
	}
	return ""
}

func buildDomain(cols, fields []string) (domain.Domain, bool) {
	dom := strings.ToLower(strings.TrimSpace(fieldByName(cols, fields, "domain", 0)))
	if dom == "" {
		return domain.Domain{}, false
	}
	desc := fieldByName(cols, fields, "description", 1)
	active := fieldByName(cols, fields, "active", -1) != "0"
	return domain.Domain{
		Domain:             dom,
		MailHostname:       "mail." + dom,
		Description:        desc,
		DefaultUserQuotaMB: 2048,
		DKIMSelector:       "dkim",
		SSLStatus:          domain.SSLStatusPending,
		DMARCPolicy:        domain.DMARCNone,
		DMARCRua:           "postmaster@" + dom,
		GreylistingEnabled: true,
		Services:           domain.DefaultServiceFlags(),
		Active:             active,
	}, true
}

func buildMailbox(cols, fields []string) (domain.Mailbox, bool) {
	email := strings.ToLower(strings.TrimSpace(fieldByName(cols, fields, "username", 0)))
	if !strings.Contains(email, "@") {
		return domain.Mailbox{}, false
	}
	parts := strings.SplitN(email, "@", 2)
	pwHash := fieldByName(cols, fields, "password", 1)
	name := fieldByName(cols, fields, "name", 2)
	storageBase := strings.TrimRight(strings.TrimSpace(fieldByName(cols, fields, "storagebasedirectory", -1)), "/")
	if storageBase == "" {
		storageBase = "/var/vmail"
	}
	storageNode := strings.Trim(strings.TrimSpace(fieldByName(cols, fields, "storagenode", -1)), "/")
	maildir := strings.Trim(strings.TrimSpace(fieldByName(cols, fields, "maildir", 6)), "/")
	if storageNode != "" && maildir != "" && !strings.HasPrefix(maildir, storageNode+"/") {
		maildir = storageNode + "/" + maildir
	}
	quotaStr := fieldByName(cols, fields, "quota", 7)
	quotaMB, _ := strconv.ParseUint(quotaStr, 10, 64)
	if quotaMB == 0 {
		quotaMB = 2048
	}
	active := fieldByName(cols, fields, "active", -1) != "0"
	return domain.Mailbox{
		Email:        email,
		Domain:       parts[1],
		LocalPart:    parts[0],
		PasswordHash: pwHash,
		DisplayName:  name,
		QuotaMB:      quotaMB,
		StorageBase:  storageBase,
		Maildir:      maildir,
		SpamPolicy:   "default",
		Services:     domain.DefaultServiceFlags(),
		Active:       active,
	}, true
}

func buildForwarding(cols, fields []string) (ForwardingRow, bool) {
	addr := strings.ToLower(strings.TrimSpace(fieldByName(cols, fields, "address", 1)))
	fwd := strings.ToLower(strings.TrimSpace(fieldByName(cols, fields, "forwarding", 2)))
	dom := strings.ToLower(strings.TrimSpace(fieldByName(cols, fields, "domain", 3)))
	if addr == "" || fwd == "" || addr == fwd {
		return ForwardingRow{}, false
	}
	if dom == "" && strings.Contains(addr, "@") {
		dom = strings.SplitN(addr, "@", 2)[1]
	}
	active := fieldByName(cols, fields, "active", -1) != "0"
	return ForwardingRow{
		Address:    addr,
		Forwarding: fwd,
		Domain:     dom,
		Active:     active,
	}, true
}

// splitSQLTuples divide "(...), (...)" respetando comillas simples y escapes.
func splitSQLTuples(s string) [][]string {
	var tuples [][]string
	var curTuple []string
	var curVal strings.Builder
	inTuple := false
	inQuote := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			curVal.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '\'' {
			if inQuote && i+1 < len(s) && s[i+1] == '\'' {
				curVal.WriteByte('\'')
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if inQuote {
			curVal.WriteByte(ch)
			continue
		}
		switch ch {
		case '(':
			inTuple = true
			curTuple = nil
			curVal.Reset()
		case ',':
			if inTuple {
				curTuple = append(curTuple, normalizeSQLToken(curVal.String()))
				curVal.Reset()
			}
		case ')':
			if inTuple {
				curTuple = append(curTuple, normalizeSQLToken(curVal.String()))
				tuples = append(tuples, curTuple)
				inTuple = false
				curVal.Reset()
			}
		default:
			if inTuple {
				curVal.WriteByte(ch)
			}
		}
	}
	return tuples
}

func normalizeSQLToken(raw string) string {
	t := strings.TrimSpace(raw)
	if strings.EqualFold(t, "NULL") {
		return ""
	}
	return t
}

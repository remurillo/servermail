package migrate

import (
	"strings"
	"testing"
)

func TestParseIRedMailSQL(t *testing.T) {
	sample := `
INSERT INTO ` + "`domain`" + ` (` + "`domain`, `description`, `active`" + `) VALUES ('example.com','Dominio principal',1),('example.net','TV',1);
INSERT INTO ` + "`mailbox`" + ` (` + "`username`, `password`, `name`, `storagebasedirectory`, `storagenode`, `maildir`, `quota`, `active`" + `) VALUES ('info@example.com','{SSHA512}abc123==','Info','/var/vmail','vmail1','example.com/i/n/f/info/',4096,1);
INSERT INTO ` + "`forwardings`" + ` (` + "`address`, `forwarding`, `domain`, `active`" + `) VALUES ('ventas@example.com','info@example.com','example.com',1),('info@example.com','info@example.com','example.com',1);
`
	bundle, err := ParseIRedMailSQL(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseIRedMailSQL failed: %v", err)
	}
	if len(bundle.Domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(bundle.Domains))
	}
	if len(bundle.Mailboxes) != 1 || bundle.Mailboxes[0].PasswordHash != "{SSHA512}abc123==" || bundle.Mailboxes[0].QuotaMB != 4096 || bundle.Mailboxes[0].Maildir != "vmail1/example.com/i/n/f/info" {
		t.Fatalf("unexpected mailbox parsed: %+v", bundle.Mailboxes)
	}
	// La auto-entrada info->info de iRedMail se ignora automáticamente
	if len(bundle.Forwardings) != 1 || bundle.Forwardings[0].Address != "ventas@example.com" {
		t.Fatalf("unexpected forwardings parsed: %+v", bundle.Forwardings)
	}
}

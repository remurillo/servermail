package quarantine

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatePathBlocksTraversal(t *testing.T) {
	base := t.TempDir()
	if _, err := ValidatePath(base, "../../etc/passwd"); err == nil {
		t.Fatal("expected traversal to be blocked")
	}
	okPath, err := ValidatePath(base, "msg-001.eml")
	if err != nil {
		t.Fatalf("valid relative path failed: %v", err)
	}
	if okPath != filepath.Join(base, "msg-001.eml") {
		t.Fatalf("unexpected resolved path: %s", okPath)
	}
}

func TestParseAndSanitizeStripsScriptsAndRemoteImages(t *testing.T) {
	raw := "From: spammer@evil.test\r\n" +
		"To: ana@ejemplo.com\r\n" +
		"Subject: Premio urgente\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		`<div>Hola <b onclick="alert(1)">cliente</b><script>evil()</script><img src="https://tracker.evil/pixel.png"><a href="javascript:steal()">Pulsa</a></div>`

	prev, err := ParseAndSanitize([]byte(raw))
	if err != nil {
		t.Fatalf("ParseAndSanitize error: %v", err)
	}
	if prev.Subject != "Premio urgente" {
		t.Fatalf("unexpected subject: %q", prev.Subject)
	}
	lower := strings.ToLower(prev.SafeHTML)
	for _, forbidden := range []string{"<script", "onclick", "tracker.evil", "javascript:"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("sanitized html still contains %q: %s", forbidden, prev.SafeHTML)
		}
	}
	if !strings.Contains(prev.SafeHTML, "Hola") {
		t.Fatalf("safe text lost: %s", prev.SafeHTML)
	}
}

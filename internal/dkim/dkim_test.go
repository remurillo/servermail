package dkim

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndImportDKIM(t *testing.T) {
	kp, err := GenerateRSA2048()
	if err != nil {
		t.Fatalf("GenerateRSA2048 failed: %v", err)
	}
	if !strings.HasPrefix(kp.TXTRecord, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("unexpected TXT record: %s", kp.TXTRecord)
	}

	imported, err := ParsePrivateKeyPEM(kp.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM failed: %v", err)
	}
	if imported.PublicKeyB64 != kp.PublicKeyB64 {
		t.Fatalf("public key mismatch after import")
	}

	path, err := WriteKeyFile(t.TempDir(), "ejemplo.com", "dkim", kp.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("WriteKeyFile failed: %v", err)
	}
	if filepath.Base(path) != "ejemplo.com.dkim.key" {
		t.Fatalf("unexpected filename: %s", path)
	}
}

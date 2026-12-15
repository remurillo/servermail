package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestRFC6238TestVector(t *testing.T) {
	// RFC 6238 Appendix B SHA1 secret "12345678901234567890" at T = 59s -> last 6 digits of 94287082 = 287082
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	code, err := GenerateCode(secret, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if code != "287082" {
		t.Fatalf("expected RFC 6238 code 287082, got %s", code)
	}
}

func TestSecretVerifySkewAndQR(t *testing.T) {
	sec, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	now := time.Now().UTC()
	code, err := GenerateCode(sec, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if !VerifyCode(sec, code, now) {
		t.Fatal("expected current code to verify")
	}
	// Tolerancia ±30s
	if !VerifyCode(sec, code, now.Add(25*time.Second)) {
		t.Fatal("expected skew within 1 step to verify")
	}
	if VerifyCode(sec, "000000", now) && code != "000000" {
		t.Fatal("expected wrong code to fail")
	}

	uri := BuildOTPAuthURI("ServerMail", "admin", sec)
	if !strings.HasPrefix(uri, "otpauth://totp/ServerMail") {
		t.Fatalf("unexpected uri: %s", uri)
	}
	qr, err := GenerateQRDataURL(uri)
	if err != nil || !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("unexpected QR result: err=%v prefix=%q", err, qr[:min(30, len(qr))])
	}
}

func TestRecoveryCodesConsumeOnce(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("GenerateRecoveryCodes failed: err=%v len=%d", err, len(plain))
	}
	ok, rem := VerifyAndConsumeRecoveryCode(hashes, plain[2])
	if !ok || len(rem) != 7 {
		t.Fatalf("expected recovery code to match once, ok=%v rem=%d", ok, len(rem))
	}
	ok2, _ := VerifyAndConsumeRecoveryCode(rem, plain[2])
	if ok2 {
		t.Fatal("expected consumed recovery code not to match twice")
	}
}

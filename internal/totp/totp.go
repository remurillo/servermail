package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const (
	PeriodSeconds = 30
	Digits        = 6
)

// GenerateSecret crea un secreto aleatorio de 160 bits codificado en Base32 sin relleno (RFC 4648).
func GenerateSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// BuildOTPAuthURI genera la URI estándar otpauth:// compatible con Google Authenticator, Authy, 1Password, Bitwarden, etc.
func BuildOTPAuthURI(issuer, account, secret string) string {
	if strings.TrimSpace(issuer) == "" {
		issuer = "ServerMail"
	}
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// GenerateQRDataURL genera un código QR PNG en base64 localmente (sin servicios externos).
func GenerateQRDataURL(uri string) (string, error) {
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

// GenerateCode calcula el código TOTP de 6 dígitos (RFC 6238 / RFC 4226, SHA1, 30s) para un instante dado.
func GenerateCode(secret string, at time.Time) (string, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		// Reintentar con padding estándar si se pasó con '='
		key, err = base32.StdEncoding.DecodeString(clean)
		if err != nil {
			return "", fmt.Errorf("invalid base32 secret: %w", err)
		}
	}
	if len(key) == 0 {
		return "", errors.New("empty secret")
	}

	counter := uint64(at.UTC().Unix() / PeriodSeconds)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp), nil
}

// VerifyCode valida un código TOTP de 6 dígitos con tolerancia de ±1 intervalo (±30s).
func VerifyCode(secret, code string, now time.Time) bool {
	norm := normalizeCode(code)
	if len(norm) != Digits {
		return false
	}
	for _, delta := range []time.Duration{0, -PeriodSeconds * time.Second, PeriodSeconds * time.Second} {
		expected, err := GenerateCode(secret, now.Add(delta))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(norm), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

// GenerateRecoveryCodes genera N códigos de recuperación de un solo uso (formato XXXX-XXXX) y sus hashes SHA-256.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = 8
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	for i := 0; i < count; i++ {
		b := make([]byte, 4)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		hx := strings.ToUpper(hex.EncodeToString(b))
		code := hx[:4] + "-" + hx[4:]
		plain = append(plain, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return plain, hashes, nil
}

// HashRecoveryCode devuelve el SHA-256 hexadecimal normalizado de un código de recuperación.
func HashRecoveryCode(code string) string {
	norm := strings.ToUpper(normalizeCode(code))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// VerifyAndConsumeRecoveryCode valida y consume un código de recuperación de un solo uso.
func VerifyAndConsumeRecoveryCode(storedHashes []string, code string) (bool, []string) {
	norm := normalizeCode(code)
	if len(norm) < 8 {
		return false, storedHashes
	}
	cand := HashRecoveryCode(norm)
	idx := -1
	for i, h := range storedHashes {
		if subtle.ConstantTimeCompare([]byte(cand), []byte(strings.ToLower(strings.TrimSpace(h)))) == 1 {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, storedHashes
	}
	remaining := make([]string, 0, len(storedHashes)-1)
	remaining = append(remaining, storedHashes[:idx]...)
	remaining = append(remaining, storedHashes[idx+1:]...)
	return true, remaining
}

func normalizeCode(code string) string {
	r := strings.NewReplacer(" ", "", "-", "", "\t", "", "\n", "", "\r", "")
	return r.Replace(strings.TrimSpace(code))
}

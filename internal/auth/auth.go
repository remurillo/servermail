package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"servermail.es/servermail/internal/domain"
)

const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_"

// GenerateRandomPassword genera una contraseña criptográficamente aleatoria.
func GenerateRandomPassword(length int) (string, error) {
	if length < 12 {
		length = 20
	}
	out := make([]byte, length)
	max := big.NewInt(int64(len(passwordAlphabet)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

// GenerateRandomHex genera nBytes aleatorios codificados en hexadecimal.
func GenerateRandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// HashSSHA512 genera un hash {SSHA512} 100% compatible con Dovecot e iRedMail.
func HashSSHA512(password string) (string, error) {
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := sha512.New()
	h.Write([]byte(password))
	h.Write(salt)
	sum := h.Sum(nil)
	raw := append(sum, salt...)
	return "{SSHA512}" + base64.StdEncoding.EncodeToString(raw), nil
}

const (
	pbkdf2Prefix     = "{PBKDF2-SHA512}"
	pbkdf2Iterations = 210000
	pbkdf2SaltLen    = 16
	pbkdf2KeyLen     = 32
)

// pbkdf2HMACSHA512 implementa RFC 2898 PBKDF2 con HMAC-SHA512 usando únicamente stdlib.
func pbkdf2HMACSHA512(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha512.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

// HashPortalPassword genera un hash lento PBKDF2-HMAC-SHA512 (210.000 iteraciones, OWASP) para cuentas del portal web.
func HashPortalPassword(password string) (string, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2HMACSHA512([]byte(password), salt, pbkdf2Iterations, pbkdf2KeyLen)
	return fmt.Sprintf("%s$%d$%s$%s",
		pbkdf2Prefix,
		pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// NeedsPasswordRehash indica si un hash del portal web usa un esquema legado ({SSHA512}) y conviene migrarlo a PBKDF2-SHA512.
func NeedsPasswordRehash(storedHash string) bool {
	if !strings.HasPrefix(storedHash, pbkdf2Prefix+"$") {
		return true
	}
	parts := strings.Split(storedHash, "$")
	if len(parts) != 4 {
		return true
	}
	iter, err := strconv.Atoi(parts[1])
	return err != nil || iter < pbkdf2Iterations
}

// VerifyPassword valida una contraseña en texto plano frente a {PBKDF2-SHA512} o {SSHA512}.
func VerifyPassword(storedHash, password string) bool {
	if strings.HasPrefix(storedHash, pbkdf2Prefix+"$") {
		parts := strings.Split(storedHash, "$")
		if len(parts) != 4 {
			return false
		}
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter < 10000 || iter > 2000000 {
			return false
		}
		salt, err := base64.RawStdEncoding.DecodeString(parts[2])
		if err != nil || len(salt) < 8 {
			return false
		}
		expected, err := base64.RawStdEncoding.DecodeString(parts[3])
		if err != nil || len(expected) < 16 {
			return false
		}
		actual := pbkdf2HMACSHA512([]byte(password), salt, iter, len(expected))
		return subtle.ConstantTimeCompare(expected, actual) == 1
	}
	if strings.HasPrefix(storedHash, "{SSHA512}") {
		encoded := strings.TrimPrefix(storedHash, "{SSHA512}")
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(raw) <= sha512.Size {
			return false
		}
		expectedSum := raw[:sha512.Size]
		salt := raw[sha512.Size:]

		h := sha512.New()
		h.Write([]byte(password))
		h.Write(salt)
		actualSum := h.Sum(nil)
		return subtle.ConstantTimeCompare(expectedSum, actualSum) == 1
	}
	return false
}

// RememberSessionTTL es la duración de las sesiones marcadas con "Mantener sesión iniciada".
// Combinado con la renovación automática deslizante (/api/v1/auth/refresh), mantiene la sesión activa sin caducidad inesperada.
const RememberSessionTTL = 365 * 24 * time.Hour

// Claims representa el payload de un token de sesión JWT (HS256) o de una API Key autenticada.
type Claims struct {
	Sub                string      `json:"sub"`
	AdminID            uint64      `json:"aid,omitempty"`
	Role               domain.Role `json:"role"`
	ManagedDomains     []string    `json:"doms,omitempty"`
	MustChangePassword bool        `json:"mcp,omitempty"`
	Pending2FA         bool        `json:"p2fa,omitempty"`
	TwoFAVerified      bool        `json:"t2fa,omitempty"`
	RememberMe         bool        `json:"rem,omitempty"`
	TokenVersion       int         `json:"tv,omitempty"`
	IsAPIKey           bool        `json:"apikey,omitempty"`
	APIKeyID           uint64      `json:"akid,omitempty"`
	APIScopes          []string    `json:"scopes,omitempty"`
	IssuedAt           int64       `json:"iat"`
	ExpiresAt          int64       `json:"exp"`
}

// TokenManager emite y verifica tokens JWT firmados con HMAC-SHA256.
type TokenManager struct {
	secret      []byte
	ttl         time.Duration
	rememberTTL time.Duration
}

// NewTokenManager inicializa un gestor de tokens HS256.
func NewTokenManager(secret string, ttl time.Duration) *TokenManager {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	remTTL := RememberSessionTTL
	if ttl > remTTL {
		remTTL = ttl
	}
	return &TokenManager{
		secret:      []byte(secret),
		ttl:         ttl,
		rememberTTL: remTTL,
	}
}

func (tm *TokenManager) ttlFor(rememberMe bool) time.Duration {
	if rememberMe {
		return tm.rememberTTL
	}
	return tm.ttl
}

// Issue firma y devuelve un token JWT compacto para un administrador.
func (tm *TokenManager) Issue(admin *domain.Admin) (string, error) {
	return tm.IssueWithOptions(admin, false, false)
}

// IssueWith2FA firma un JWT de administrador indicando si la sesión pasó verificación 2FA.
func (tm *TokenManager) IssueWith2FA(admin *domain.Admin, twoFAVerified bool) (string, error) {
	return tm.IssueWithOptions(admin, twoFAVerified, false)
}

// IssueWithOptions firma un JWT de administrador con soporte para 2FA y sesión persistente (rememberMe).
func (tm *TokenManager) IssueWithOptions(admin *domain.Admin, twoFAVerified, rememberMe bool) (string, error) {
	return tm.IssueWithPortalOptions(admin, twoFAVerified, rememberMe, 0)
}

// IssueWithPortalOptions firma un JWT incluyendo tokenVersion para permitir revocación inmediata de sesiones.
func (tm *TokenManager) IssueWithPortalOptions(admin *domain.Admin, twoFAVerified, rememberMe bool, tokenVersion int) (string, error) {
	return tm.issueClaims(Claims{
		Sub:                admin.Username,
		AdminID:            admin.ID,
		Role:               admin.Role,
		ManagedDomains:     admin.ManagedDomains,
		MustChangePassword: admin.MustChangePassword,
		TwoFAVerified:      twoFAVerified,
		RememberMe:         rememberMe,
		TokenVersion:       tokenVersion,
	}, tm.ttlFor(rememberMe))
}

// IssueMailbox firma y devuelve un token JWT compacto para un usuario final (User Self-Service).
func (tm *TokenManager) IssueMailbox(mb *domain.Mailbox) (string, error) {
	return tm.IssueMailboxWithOptions(mb, false, false)
}

// IssueMailboxWith2FA firma un JWT de buzón indicando si la sesión pasó verificación 2FA.
func (tm *TokenManager) IssueMailboxWith2FA(mb *domain.Mailbox, twoFAVerified bool) (string, error) {
	return tm.IssueMailboxWithOptions(mb, twoFAVerified, false)
}

// MailboxMustChangePassword indica si el buzón tiene pendiente cambio obligatorio o contraseña caducada.
func MailboxMustChangePassword(mb *domain.Mailbox, now time.Time) bool {
	if mb == nil {
		return false
	}
	return mb.MustChangePassword || (mb.PasswordExpiresAt != nil && now.UTC().After(mb.PasswordExpiresAt.UTC()))
}

// IssueMailboxWithOptions firma un JWT de buzón con soporte para 2FA y sesión persistente (rememberMe).
func (tm *TokenManager) IssueMailboxWithOptions(mb *domain.Mailbox, twoFAVerified, rememberMe bool) (string, error) {
	return tm.issueClaims(Claims{
		Sub:                mb.Email,
		Role:               domain.RoleMailboxUser,
		ManagedDomains:     []string{mb.Domain},
		MustChangePassword: MailboxMustChangePassword(mb, time.Now().UTC()),
		TwoFAVerified:      twoFAVerified,
		RememberMe:         rememberMe,
	}, tm.ttlFor(rememberMe))
}

// Issue2FAChallenge emite un token temporal de 5 minutos válido ÚNICAMENTE para completar /api/v1/auth/login-2fa.
func (tm *TokenManager) Issue2FAChallenge(sub string, adminID uint64, role domain.Role) (string, error) {
	return tm.Issue2FAChallengeWithRemember(sub, adminID, role, false)
}

// Issue2FAChallengeWithRemember emite un desafío 2FA temporal preservando la preferencia de sesión persistente.
func (tm *TokenManager) Issue2FAChallengeWithRemember(sub string, adminID uint64, role domain.Role, rememberMe bool) (string, error) {
	return tm.issueClaims(Claims{
		Sub:        sub,
		AdminID:    adminID,
		Role:       role,
		Pending2FA: true,
		RememberMe: rememberMe,
	}, 5*time.Minute)
}

// IssueWithTTL emite un JWT firmado con un TTL personalizado (p. ej. cookie/ticket de sesión Netdata).
func (tm *TokenManager) IssueWithTTL(c Claims, ttl time.Duration) (string, error) {
	return tm.issueClaims(c, ttl)
}

func (tm *TokenManager) issueClaims(c Claims, ttl time.Duration) (string, error) {
	if len(tm.secret) == 0 {
		return "", errors.New("empty jwt secret")
	}
	now := time.Now().UTC()
	c.IssuedAt = now.Unix()
	c.ExpiresAt = now.Add(ttl).Unix()
	headerJSON := []byte(`{"alg":"HS256","typ":"JWT"}`)
	claimsJSON, err := json.Marshal(c)
	if err != nil {
		return "", err
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(claimsJSON)
	sig := tm.sign(signingInput)
	return signingInput + "." + enc.EncodeToString(sig), nil
}

// Verify comprueba firma y expiración de un token JWT.
func (tm *TokenManager) Verify(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	signingInput := parts[0] + "." + parts[1]
	enc := base64.RawURLEncoding
	gotSig, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid token signature encoding")
	}
	expectedSig := tm.sign(signingInput)
	if !hmac.Equal(gotSig, expectedSig) {
		return nil, errors.New("invalid token signature")
	}
	claimsBytes, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid token payload")
	}
	var claims Claims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}
	if time.Now().UTC().Unix() > claims.ExpiresAt {
		return nil, errors.New("token expired")
	}
	return &claims, nil
}

func (tm *TokenManager) sign(input string) []byte {
	mac := hmac.New(sha256.New, tm.secret)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}

package dkim

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// KeyPair contiene la clave privada PEM y el valor DNS TXT listo para publicar.
type KeyPair struct {
	PrivateKeyPEM string
	PublicKeyB64  string
	TXTRecord     string
}

// GenerateRSA2048 genera una clave DKIM RSA de 2048 bits en Go puro.
func GenerateRSA2048() (*KeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}
	privDER := x509.MarshalPKCS1PrivateKey(priv)
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privDER,
	})
	return fromRSAPrivateKey(priv, string(privPEM))
}

// ParsePrivateKeyPEM valida e importa una clave privada PEM existente (p. ej. migrada de iRedMail).
func ParsePrivateKeyPEM(pemData string) (*KeyPair, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemData)))
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	if priv, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return fromRSAPrivateKey(priv, strings.TrimSpace(pemData)+"\n")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	priv, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("only RSA private keys are supported for DKIM")
	}
	return fromRSAPrivateKey(priv, strings.TrimSpace(pemData)+"\n")
}

func fromRSAPrivateKey(priv *rsa.PrivateKey, privPEM string) (*KeyPair, error) {
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pubDER)
	return &KeyPair{
		PrivateKeyPEM: privPEM,
		PublicKeyB64:  pubB64,
		TXTRecord:     "v=DKIM1; k=rsa; p=" + pubB64,
	}, nil
}

// WriteKeyFile guarda la clave privada en <dir>/<domain>.<selector>.key con permisos 0400.
func WriteKeyFile(baseDir, domainName, selector, privateKeyPEM string) (string, error) {
	if selector == "" {
		selector = "dkim"
	}
	if err := os.MkdirAll(baseDir, 0o750); err != nil {
		return "", err
	}
	target := filepath.Join(baseDir, fmt.Sprintf("%s.%s.key", domainName, selector))
	// Permitir sobrescritura segura si ya existía con 0400
	_ = os.Chmod(target, 0o600)
	if err := os.WriteFile(target, []byte(privateKeyPEM), 0o400); err != nil {
		return "", err
	}
	return target, nil
}

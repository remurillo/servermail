package quarantine

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultDir es el directorio raíz donde se almacenan los ficheros .eml en cuarentena.
const DefaultDir = "/var/lib/servermail/quarantine"

// Preview contiene una vista previa sanitizada y segura de un correo en cuarentena.
type Preview struct {
	From        string   `json:"from"`
	To          string   `json:"to"`
	Subject     string   `json:"subject"`
	Date        string   `json:"date"`
	TextBody    string   `json:"text_body"`
	SafeHTML    string   `json:"safe_html,omitempty"`
	Attachments []string `json:"attachments,omitempty"`
}

// ValidatePath garantiza que storagePath esté estrictamente contenido dentro de baseDir (anti path-traversal).
func ValidatePath(baseDir, storagePath string) (string, error) {
	if strings.TrimSpace(storagePath) == "" {
		return "", errors.New("empty quarantine path")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	target := storagePath
	if !filepath.IsAbs(target) {
		target = filepath.Join(absBase, target)
	}
	absTarget, err := filepath.Abs(filepath.Clean(target))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path fuera del directorio de cuarentena: %s", storagePath)
	}
	return absTarget, nil
}

// ReadPreviewFile lee un fichero .eml en cuarentena y devuelve su vista previa sanitizada.
func ReadPreviewFile(baseDir, storagePath string) (*Preview, error) {
	safePath, err := ValidatePath(baseDir, storagePath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(safePath)
	if err != nil {
		return nil, err
	}
	return ParseAndSanitize(raw)
}

// ParseAndSanitize parsea un mensaje RFC 5322 y sanitiza HTML para no ejecutar scripts ni cargar recursos remotos.
func ParseAndSanitize(raw []byte) (*Preview, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse mime message: %w", err)
	}
	dec := new(mime.WordDecoder)
	decodeHdr := func(h string) string {
		if d, err := dec.DecodeHeader(h); err == nil {
			return d
		}
		return h
	}
	prev := &Preview{
		From:    decodeHdr(msg.Header.Get("From")),
		To:      decodeHdr(msg.Header.Get("To")),
		Subject: decodeHdr(msg.Header.Get("Subject")),
		Date:    msg.Header.Get("Date"),
	}

	ct := msg.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
	}

	if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(msg.Body, params["boundary"])
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				break
			}
			partBody, _ := io.ReadAll(io.LimitReader(part, 256*1024))
			if fn := part.FileName(); fn != "" {
				prev.Attachments = append(prev.Attachments, fn)
				continue
			}
			pct := strings.ToLower(part.Header.Get("Content-Type"))
			switch {
			case strings.HasPrefix(pct, "text/html") && prev.SafeHTML == "":
				prev.SafeHTML = SanitizeHTML(string(partBody))
			case (strings.HasPrefix(pct, "text/plain") || pct == "") && prev.TextBody == "":
				prev.TextBody = strings.TrimSpace(string(partBody))
			}
		}
	} else {
		bodyBytes, _ := io.ReadAll(io.LimitReader(msg.Body, 256*1024))
		if strings.HasPrefix(strings.ToLower(mediaType), "text/html") {
			prev.SafeHTML = SanitizeHTML(string(bodyBytes))
		} else {
			prev.TextBody = strings.TrimSpace(string(bodyBytes))
		}
	}

	if prev.TextBody == "" && prev.SafeHTML != "" {
		prev.TextBody = strings.TrimSpace(reAllTags.ReplaceAllString(prev.SafeHTML, " "))
		prev.TextBody = html.UnescapeString(prev.TextBody)
	}
	return prev, nil
}

var (
	reDangerousBlocks = []*regexp.Regexp{
		regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`),
		regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`),
		regexp.MustCompile(`(?is)<iframe[^>]*>.*?</iframe>`),
		regexp.MustCompile(`(?is)<object[^>]*>.*?</object>`),
		regexp.MustCompile(`(?is)<embed[^>]*>.*?</embed>`),
		regexp.MustCompile(`(?is)<form[^>]*>.*?</form>`),
		regexp.MustCompile(`(?is)<svg[^>]*>.*?</svg>`),
	}
	reDangerousVoid = regexp.MustCompile(`(?is)</?(script|style|iframe|object|embed|form|svg|meta|link|base|img|input|button)[^>]*/?>`)
	reEventAttrs    = regexp.MustCompile(`(?i)\s+on[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reJSURL         = regexp.MustCompile(`(?i)(href|src)\s*=\s*["']?\s*(javascript|data|vbscript):[^"'\s>]*["']?`)
	reAllTags       = regexp.MustCompile(`<[^>]+>`)
)

// SanitizeHTML elimina scripts, iframes, imágenes remotas y manejadores de eventos.
func SanitizeHTML(in string) string {
	out := in
	for _, re := range reDangerousBlocks {
		out = re.ReplaceAllString(out, "")
	}
	out = reDangerousVoid.ReplaceAllString(out, "")
	out = reEventAttrs.ReplaceAllString(out, "")
	out = reJSURL.ReplaceAllString(out, `$1="#"`)
	return strings.TrimSpace(out)
}

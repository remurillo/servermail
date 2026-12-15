package i18n

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"servermail.es/servermail/idiomas"
)

// DefaultExternalDir es la carpeta donde el administrador puede añadir/editar idiomas/*.conf sin recompilar.
const DefaultExternalDir = "/etc/servermail/idiomas"

// DefaultLang es el idioma por defecto de ServerMail.
const DefaultLang = "es"

// LangInfo describe un idioma detectado en tiempo de ejecución.
type LangInfo struct {
	Code   string `json:"code"`
	Name   string `json:"name"`
	Source string `json:"source"` // builtin | external
}

// Bundle agrupa los idiomas disponibles y el diccionario resuelto (con fallback a es.conf).
type Bundle struct {
	Lang      string            `json:"lang"`
	Default   string            `json:"default"`
	Available []LangInfo        `json:"available"`
	Messages  map[string]string `json:"messages"`
}

// ParseConf analiza un fichero plano "clave = valor" ignorando comentarios (# o ;) y líneas vacías.
func ParseConf(content string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// Manager descubre y carga diccionarios combinando idiomas embebidos y externos en tiempo de ejecución.
type Manager struct {
	ExternalDir string
}

// NewManager crea un gestor apuntando a externalDir (o DefaultExternalDir si está vacío).
func NewManager(externalDir string) *Manager {
	if strings.TrimSpace(externalDir) == "" {
		externalDir = DefaultExternalDir
	}
	return &Manager{ExternalDir: externalDir}
}

// Load resuelve todos los idiomas disponibles y devuelve el diccionario de lang con fallback automático a es.conf.
func (m *Manager) Load(lang string) Bundle {
	lang = sanitizeCode(lang)
	if lang == "" {
		lang = DefaultLang
	}

	dicts := make(map[string]map[string]string)
	sources := make(map[string]string)

	// 1. Cargar idiomas embebidos (es.conf, en.conf)
	if entries, err := fs.ReadDir(idiomas.Defaults, "."); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			code := sanitizeCode(strings.TrimSuffix(e.Name(), ".conf"))
			if code == "" {
				continue
			}
			if raw, err := fs.ReadFile(idiomas.Defaults, e.Name()); err == nil {
				dicts[code] = ParseConf(string(raw))
				sources[code] = "builtin"
			}
		}
	}

	// 2. Superponer y autodetectar ficheros externos (*.conf) sin recompilar
	if m.ExternalDir != "" {
		if entries, err := os.ReadDir(m.ExternalDir); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
					continue
				}
				code := sanitizeCode(strings.TrimSuffix(e.Name(), ".conf"))
				if code == "" {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(m.ExternalDir, e.Name()))
				if err != nil {
					continue
				}
				parsed := ParseConf(string(raw))
				if base, ok := dicts[code]; ok {
					for k, v := range parsed {
						base[k] = v
					}
				} else {
					dicts[code] = parsed
				}
				sources[code] = "external"
			}
		}
	}

	// Construir lista ordenada (es primero, en segundo, resto alfabético)
	codes := make([]string, 0, len(dicts))
	for c := range dicts {
		codes = append(codes, c)
	}
	sort.Slice(codes, func(i, j int) bool {
		if codes[i] == DefaultLang {
			return true
		}
		if codes[j] == DefaultLang {
			return false
		}
		if codes[i] == "en" {
			return true
		}
		if codes[j] == "en" {
			return false
		}
		return codes[i] < codes[j]
	})

	avail := make([]LangInfo, 0, len(codes))
	for _, c := range codes {
		name := dicts[c]["_meta.name"]
		if name == "" {
			name = strings.ToUpper(c)
		}
		avail = append(avail, LangInfo{
			Code:   c,
			Name:   name,
			Source: sources[c],
		})
	}

	// Fallback automático a es.conf para cualquier clave ausente
	if _, ok := dicts[lang]; !ok {
		lang = DefaultLang
	}
	merged := make(map[string]string)
	for k, v := range dicts[DefaultLang] {
		if !strings.HasPrefix(k, "_meta.") {
			merged[k] = v
		}
	}
	if lang != DefaultLang {
		for k, v := range dicts[lang] {
			if !strings.HasPrefix(k, "_meta.") && v != "" {
				merged[k] = v
			}
		}
	}

	return Bundle{
		Lang:      lang,
		Default:   DefaultLang,
		Available: avail,
		Messages:  merged,
	}
}

func sanitizeCode(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	if c == "" || len(c) > 16 {
		return ""
	}
	for _, r := range c {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return ""
		}
	}
	return c
}

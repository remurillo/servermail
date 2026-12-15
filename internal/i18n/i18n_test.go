package i18n

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManagerExternalAutodetectAndFallback(t *testing.T) {
	dir := t.TempDir()
	// Añadir idioma francés en caliente sin recompilar, omitiendo deliberadamente algunas claves
	frConf := `
# Français
_meta.code = fr
_meta.name = Français
login.submit = Connexion
nav.settings = Paramètres
`
	if err := os.WriteFile(filepath.Join(dir, "fr.conf"), []byte(frConf), 0o644); err != nil {
		t.Fatalf("write fr.conf: %v", err)
	}

	mgr := NewManager(dir)
	bundle := mgr.Load("fr")

	if bundle.Lang != "fr" {
		t.Fatalf("expected lang fr, got %s", bundle.Lang)
	}
	if len(bundle.Available) < 3 {
		t.Fatalf("expected at least 3 languages (es, en, fr), got %+v", bundle.Available)
	}
	if bundle.Messages["login.submit"] != "Connexion" {
		t.Fatalf("expected French login.submit, got %q", bundle.Messages["login.submit"])
	}
	// Fallback automático a es.conf
	if bundle.Messages["nav.overview"] != "Resumen & RBL" {
		t.Fatalf("expected Spanish fallback for missing key, got %q", bundle.Messages["nav.overview"])
	}
}

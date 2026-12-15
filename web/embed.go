package web

import (
	"embed"
	"io/fs"
)

//go:embed dist/*
var distFS embed.FS

// Assets devuelve el sistema de ficheros estático embebido del frontend.
func Assets() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}

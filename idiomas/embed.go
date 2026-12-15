package idiomas

import "embed"

// Defaults embebe es.conf y en.conf como fallback integrado; los ficheros externos
// en /etc/servermail/idiomas/*.conf siempre tienen prioridad en tiempo de ejecución.
//
//go:embed *.conf
var Defaults embed.FS

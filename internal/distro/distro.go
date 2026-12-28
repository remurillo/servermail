package distro

import (
	"bufio"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

const (
	FamilyDebian = "debian"
	FamilyRPM    = "rpm"
)

// Info describe la distribución Linux detectada en tiempo de ejecución.
type Info struct {
	Family    string // debian | rpm
	ID        string // debian, ubuntu, fedora, rocky, almalinux, rhel...
	VersionID string // 13, 24.04, 45, 9...
	Codename  string // trixie, bookworm, noble...
}

// ParseOSRelease analiza el contenido de /etc/os-release (puro para tests).
func ParseOSRelease(content string) Info {
	info := Info{Family: FamilyDebian, ID: "debian"}
	var idLike string
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
		switch k {
		case "ID":
			info.ID = v
		case "ID_LIKE":
			idLike = v
		case "VERSION_ID":
			info.VersionID = v
		case "VERSION_CODENAME":
			info.Codename = v
		}
	}

	switch info.ID {
	case "fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn":
		info.Family = FamilyRPM
	case "debian", "ubuntu", "linuxmint", "raspbian":
		info.Family = FamilyDebian
	default:
		if strings.Contains(idLike, "fedora") || strings.Contains(idLike, "rhel") || strings.Contains(idLike, "centos") {
			info.Family = FamilyRPM
		} else if strings.Contains(idLike, "debian") || strings.Contains(idLike, "ubuntu") {
			info.Family = FamilyDebian
		}
	}
	return info
}

// Detect lee /etc/os-release y comprueba el gestor de paquetes disponible.
func Detect() Info {
	var info Info
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		info = ParseOSRelease(string(b))
	} else {
		info = Info{Family: FamilyDebian, ID: "debian"}
	}
	if _, err := exec.LookPath("apt-get"); err == nil {
		info.Family = FamilyDebian
	} else if _, err := exec.LookPath("dnf"); err == nil {
		info.Family = FamilyRPM
	} else if _, err := exec.LookPath("yum"); err == nil {
		info.Family = FamilyRPM
	}
	return info
}

// IsRPM devuelve true en sistemas basados en Fedora / RHEL / Rocky / AlmaLinux.
func (i Info) IsRPM() bool {
	return i.Family == FamilyRPM
}

// PackageManager devuelve el binario del gestor de paquetes ("apt-get", "dnf", "yum").
func PackageManager() string {
	if _, err := exec.LookPath("apt-get"); err == nil {
		return "apt-get"
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return "dnf"
	}
	if _, err := exec.LookPath("yum"); err == nil {
		return "yum"
	}
	return ""
}

// NginxDirs devuelve (sites-available, sites-enabled) en Debian/Ubuntu o (/etc/nginx/conf.d, /etc/nginx/conf.d) en Fedora/RHEL.
func NginxDirs() (availDir, enabledDir string) {
	if st, err := os.Stat("/etc/nginx/sites-available"); err == nil && st.IsDir() {
		return "/etc/nginx/sites-available", "/etc/nginx/sites-enabled"
	}
	if Detect().IsRPM() {
		return "/etc/nginx/conf.d", "/etc/nginx/conf.d"
	}
	return "/etc/nginx/sites-available", "/etc/nginx/sites-enabled"
}

// NginxBaseVhostPath devuelve la ruta del vhost base servermail.conf en la distro actual.
func NginxBaseVhostPath() string {
	avail, _ := NginxDirs()
	return filepath.Join(avail, "servermail.conf")
}

// WebUser devuelve el usuario del servidor web/PHP (www-data en Debian/Ubuntu, nginx o apache en Fedora/RHEL).
func WebUser() string {
	for _, name := range []string{"www-data", "nginx", "apache"} {
		if _, err := user.Lookup(name); err == nil {
			return name
		}
	}
	if Detect().IsRPM() {
		return "nginx"
	}
	return "www-data"
}

// ParsePHPFPMUser extrae el usuario configurado en /etc/php-fpm.d/www.conf (puro para tests).
func ParsePHPFPMUser(content string) string {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == "user" {
			u := strings.TrimSpace(v)
			if u != "" {
				return u
			}
		}
	}
	return ""
}

// PHPFPMUser devuelve el usuario real con el que se ejecuta PHP-FPM
// (en AlmaLinux/RHEL/Fedora suele ser "apache" aunque Nginx corra como "nginx").
func PHPFPMUser() string {
	if b, err := os.ReadFile("/etc/php-fpm.d/www.conf"); err == nil {
		if u := ParsePHPFPMUser(string(b)); u != "" {
			if _, err := user.Lookup(u); err == nil {
				return u
			}
		}
	}
	return WebUser()
}

// RedisServiceName detecta el nombre real de la unidad systemd de Redis/Valkey según la distribución.
func RedisServiceName() string {
	candidates := []string{"redis-server", "valkey", "redis"}
	if Detect().IsRPM() {
		candidates = []string{"valkey", "redis", "redis-server"}
	}
	for _, unit := range candidates {
		for _, dir := range []string{"/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system"} {
			if _, err := os.Stat(filepath.Join(dir, unit+".service")); err == nil {
				return unit
			}
		}
	}
	if Detect().IsRPM() {
		return "valkey"
	}
	return "redis-server"
}

// RoundcubeDirs devuelve (rootDir, confDir) de Roundcube según la distribución.
func RoundcubeDirs() (rootDir, confDir string) {
	if _, err := os.Stat("/usr/share/roundcubemail/index.php"); err == nil {
		return "/usr/share/roundcubemail", "/etc/roundcubemail"
	}
	if _, err := os.Stat("/usr/share/roundcube/index.php"); err == nil {
		return "/usr/share/roundcube", "/etc/roundcube"
	}
	if Detect().IsRPM() {
		return "/usr/share/roundcubemail", "/etc/roundcubemail"
	}
	return "/usr/share/roundcube", "/etc/roundcube"
}

// DetectPHPFPMSocket localiza el socket Unix de PHP-FPM en Debian/Ubuntu o Fedora/RHEL.
func DetectPHPFPMSocket() string {
	if matches, _ := filepath.Glob("/run/php/php*-fpm.sock"); len(matches) > 0 {
		return "unix:" + matches[0]
	}
	for _, p := range []string{
		"/run/php/php-fpm.sock",
		"/run/php-fpm/www.sock",
		"/var/run/php-fpm/www.sock",
	} {
		if _, err := os.Stat(p); err == nil {
			return "unix:" + p
		}
	}
	return ""
}

// NetdataRPMRepoURL devuelve la URL base del repositorio oficial estable RPM de Netdata.
func (i Info) NetdataRPMRepoURL() string {
	if i.ID == "fedora" {
		return "https://repo.netdata.cloud/repos/stable/fedora/$releasever/$basearch/"
	}
	return "https://repo.netdata.cloud/repos/stable/el/$releasever/$basearch/"
}

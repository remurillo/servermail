package backups

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	DefaultConfigPath = "/etc/servermail/backup.json"
	DefaultCronPath   = "/etc/cron.d/servermail-backup"
	DefaultLocalDir   = "/var/backups/servermail"
)

var safeFilenameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+\.tar\.gz$`)

// Config define la programación, retención y destinos de los backups de ServerMail.
type Config struct {
	Enabled        bool   `json:"enabled"`
	Schedule       string `json:"schedule"` // daily | weekly
	Hour           int    `json:"hour"`     // 0..23
	Minute         int    `json:"minute"`   // 0..59
	Weekday        int    `json:"weekday"`  // 0..6 (0=domingo, solo si weekly)
	IncludeMaildir bool   `json:"include_maildir"`
	LocalDir       string `json:"local_dir"`
	RetentionCount int    `json:"retention_count"`

	// Destino remoto SFTP / rsync opcional
	SFTPEnabled   bool   `json:"sftp_enabled"`
	SFTPHost      string `json:"sftp_host,omitempty"`
	SFTPPort      int    `json:"sftp_port,omitempty"`
	SFTPUser      string `json:"sftp_user,omitempty"`
	SFTPRemoteDir string `json:"sftp_remote_dir,omitempty"`
	SFTPKeyPath   string `json:"sftp_key_path,omitempty"`

	// Destino S3 compatible opcional (AWS S3, Hetzner Object Storage, R2, MinIO, Wasabi)
	S3Enabled   bool   `json:"s3_enabled"`
	S3Endpoint  string `json:"s3_endpoint,omitempty"`
	S3Region    string `json:"s3_region,omitempty"`
	S3Bucket    string `json:"s3_bucket,omitempty"`
	S3Prefix    string `json:"s3_prefix,omitempty"`
	S3AccessKey string `json:"s3_access_key,omitempty"`
	S3SecretKey string `json:"s3_secret_key,omitempty"`
}

// DefaultConfig devuelve la configuración recomendada por defecto.
func DefaultConfig() Config {
	return Config{
		Enabled:        false,
		Schedule:       "daily",
		Hour:           3,
		Minute:         15,
		Weekday:        0,
		IncludeMaildir: true,
		LocalDir:       DefaultLocalDir,
		RetentionCount: 7,
		SFTPPort:       22,
		S3Region:       "us-east-1",
		S3Prefix:       "servermail/",
	}
}

// Entry describe un archivo de backup local disponible.
type Entry struct {
	Name      string    `json:"name"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

// RunResult resume la ejecución de un backup.
type RunResult struct {
	File       string `json:"file"`
	Path       string `json:"path"`
	SizeBytes  int64  `json:"size_bytes"`
	LocalOK    bool   `json:"local_ok"`
	SFTPOK     bool   `json:"sftp_ok,omitempty"`
	SFTPError  string `json:"sftp_error,omitempty"`
	S3OK       bool   `json:"s3_ok,omitempty"`
	S3Error    string `json:"s3_error,omitempty"`
	Pruned     int    `json:"pruned"`
	DurationMs int64  `json:"duration_ms"`
}

// Validate normaliza y valida la configuración de backups.
func Validate(cfg *Config) error {
	cfg.Schedule = strings.ToLower(strings.TrimSpace(cfg.Schedule))
	if cfg.Schedule == "" {
		cfg.Schedule = "daily"
	}
	if cfg.Schedule != "daily" && cfg.Schedule != "weekly" {
		return fmt.Errorf("frecuencia inválida: %s (usa daily o weekly)", cfg.Schedule)
	}
	if cfg.Hour < 0 || cfg.Hour > 23 {
		return errors.New("la hora debe estar entre 0 y 23")
	}
	if cfg.Minute < 0 || cfg.Minute > 59 {
		return errors.New("los minutos deben estar entre 0 y 59")
	}
	if cfg.Weekday < 0 || cfg.Weekday > 6 {
		return errors.New("día de la semana inválido (0-6)")
	}
	cfg.LocalDir = strings.TrimSpace(cfg.LocalDir)
	if cfg.LocalDir == "" {
		cfg.LocalDir = DefaultLocalDir
	}
	if !filepath.IsAbs(cfg.LocalDir) || strings.Contains(cfg.LocalDir, "..") {
		return errors.New("el directorio local debe ser una ruta absoluta segura")
	}
	if cfg.RetentionCount < 1 {
		cfg.RetentionCount = 7
	}
	if cfg.RetentionCount > 365 {
		cfg.RetentionCount = 365
	}
	if cfg.SFTPPort <= 0 || cfg.SFTPPort > 65535 {
		cfg.SFTPPort = 22
	}
	cfg.SFTPHost = strings.TrimSpace(cfg.SFTPHost)
	cfg.SFTPUser = strings.TrimSpace(cfg.SFTPUser)
	cfg.SFTPRemoteDir = strings.TrimSpace(cfg.SFTPRemoteDir)
	cfg.SFTPKeyPath = strings.TrimSpace(cfg.SFTPKeyPath)
	if cfg.SFTPEnabled {
		if cfg.SFTPHost == "" || cfg.SFTPUser == "" || cfg.SFTPRemoteDir == "" {
			return errors.New("SFTP/rsync activado: indica host, usuario y directorio remoto")
		}
		if strings.ContainsAny(cfg.SFTPHost+cfg.SFTPUser+cfg.SFTPRemoteDir+cfg.SFTPKeyPath, ";|&`$()<>'\n\r") {
			return errors.New("caracteres no permitidos en parámetros SFTP")
		}
	}

	cfg.S3Endpoint = strings.TrimRight(strings.TrimSpace(cfg.S3Endpoint), "/")
	cfg.S3Region = strings.TrimSpace(cfg.S3Region)
	if cfg.S3Region == "" {
		cfg.S3Region = "us-east-1"
	}
	cfg.S3Bucket = strings.TrimSpace(cfg.S3Bucket)
	cfg.S3Prefix = strings.TrimLeft(strings.TrimSpace(cfg.S3Prefix), "/")
	cfg.S3AccessKey = strings.TrimSpace(cfg.S3AccessKey)
	cfg.S3SecretKey = strings.TrimSpace(cfg.S3SecretKey)
	if cfg.S3Enabled {
		if cfg.S3Endpoint == "" || cfg.S3Bucket == "" || cfg.S3AccessKey == "" || cfg.S3SecretKey == "" {
			return errors.New("S3 activado: indica Endpoint, Bucket, Access Key y Secret Key")
		}
		u, err := url.Parse(cfg.S3Endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("S3 Endpoint inválido (debe empezar por https:// o http://)")
		}
	}
	return nil
}

// ValidateFilename valida que un nombre de backup sea seguro y sin path traversal.
func ValidateFilename(name string) error {
	if !safeFilenameRe.MatchString(name) || strings.Contains(name, "..") || strings.ContainsRune(name, '/') {
		return errors.New("nombre de archivo de backup inválido")
	}
	return nil
}

// Load lee backup.json desde disco.
func Load(path string) (Config, error) {
	if path == "" {
		path = DefaultConfigPath
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), nil
		}
		return DefaultConfig(), err
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(b, &cfg); err != nil {
		return DefaultConfig(), err
	}
	return cfg, nil
}

// Save persiste backup.json con permisos 0600 (puede contener credenciales S3).
func Save(path string, cfg Config) error {
	if path == "" {
		path = DefaultConfigPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o600)
}

// RenderCron genera el contenido de /etc/cron.d/servermail-backup.
func RenderCron(cfg Config, cliBin string) string {
	if !cfg.Enabled {
		return "# ServerMail backups programados desactivados desde el panel\n"
	}
	if cliBin == "" {
		cliBin = "/usr/local/bin/servermail"
	}
	dow := "*"
	if cfg.Schedule == "weekly" {
		dow = fmt.Sprintf("%d", cfg.Weekday)
	}
	return fmt.Sprintf("# Gestionado por ServerMail — NO editar manualmente\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n%d %d * * %s root %s backup run-scheduled >> /var/log/servermail-backup.log 2>&1\n",
		cfg.Minute, cfg.Hour, dow, cliBin)
}

// WriteCron guarda o elimina el archivo de cron programado.
func WriteCron(cronPath string, cfg Config, cliBin string) error {
	if cronPath == "" {
		cronPath = DefaultCronPath
	}
	if !cfg.Enabled {
		_ = os.Remove(cronPath)
		return nil
	}
	return os.WriteFile(cronPath, []byte(RenderCron(cfg, cliBin)), 0o644)
}

// ListLocal enumera los backups .tar.gz presentes en localDir ordenados del más reciente al más antiguo.
func ListLocal(localDir string) ([]Entry, error) {
	if localDir == "" {
		localDir = DefaultLocalDir
	}
	des, err := os.ReadDir(localDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Entry{}, nil
		}
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		if de.IsDir() || !safeFilenameRe.MatchString(de.Name()) {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		out = append(out, Entry{
			Name:      de.Name(),
			SizeBytes: info.Size(),
			CreatedAt: info.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// PruneLocal elimina los backups más antiguos que excedan retentionCount.
func PruneLocal(localDir string, retentionCount int) int {
	if retentionCount < 1 {
		return 0
	}
	entries, err := ListLocal(localDir)
	if err != nil || len(entries) <= retentionCount {
		return 0
	}
	pruned := 0
	for _, e := range entries[retentionCount:] {
		if os.Remove(filepath.Join(localDir, e.Name)) == nil {
			pruned++
		}
	}
	return pruned
}

// Run ejecuta un backup completo (MariaDB + DKIM + configs + certificados + opcional Maildir),
// aplica retención local y sube opcionalmente a SFTP/rsync y/o S3.
func Run(ctx context.Context, cfg Config) (*RunResult, error) {
	start := time.Now()
	if err := Validate(&cfg); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.LocalDir, 0o750); err != nil {
		return nil, fmt.Errorf("crear directorio local %s: %w", cfg.LocalDir, err)
	}

	tmpDir, err := os.MkdirTemp("", "servermail-bkp-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	// 1. Volcado MariaDB
	sqlOut := filepath.Join(tmpDir, "servermail.sql")
	dumpCmd := exec.CommandContext(ctx, "mysqldump", "--single-transaction", "servermail")
	sqlFile, err := os.OpenFile(sqlOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	dumpCmd.Stdout = sqlFile
	var dumpErr bytesBuffer
	dumpCmd.Stderr = &dumpErr
	err = dumpCmd.Run()
	_ = sqlFile.Close()
	if err != nil {
		return nil, fmt.Errorf("mysqldump: %v (%s)", err, strings.TrimSpace(dumpErr.String()))
	}

	// 2. Empaquetado tar.gz
	filename := fmt.Sprintf("servermail-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	outPath := filepath.Join(cfg.LocalDir, filename)
	tarArgs := []string{"-czf", outPath, "-C", tmpDir, "servermail.sql"}
	paths := []string{"/etc/servermail", "/var/lib/rspamd/dkim", "/etc/letsencrypt"}
	if cfg.IncludeMaildir {
		paths = append(paths, "/var/vmail")
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			tarArgs = append(tarArgs, "-C", "/", strings.TrimPrefix(p, "/"))
		}
	}
	if out, err := exec.CommandContext(ctx, "tar", tarArgs...).CombinedOutput(); err != nil {
		_ = os.Remove(outPath)
		return nil, fmt.Errorf("tar: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(outPath, 0o640)
	info, err := os.Stat(outPath)
	if err != nil {
		return nil, err
	}

	res := &RunResult{
		File:      filename,
		Path:      outPath,
		SizeBytes: info.Size(),
		LocalOK:   true,
	}

	// 3. Subida SFTP / rsync opcional
	if cfg.SFTPEnabled {
		if err := UploadSFTP(ctx, cfg, outPath); err != nil {
			res.SFTPError = err.Error()
		} else {
			res.SFTPOK = true
		}
	}

	// 4. Subida S3 compatible opcional
	if cfg.S3Enabled {
		if err := UploadS3(ctx, cfg, outPath, filename); err != nil {
			res.S3Error = err.Error()
		} else {
			res.S3OK = true
		}
	}

	// 5. Retención local
	res.Pruned = PruneLocal(cfg.LocalDir, cfg.RetentionCount)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

type bytesBuffer struct {
	b []byte
}

func (b *bytesBuffer) Write(p []byte) (int, error) {
	if len(b.b) < 8192 {
		b.b = append(b.b, p...)
	}
	return len(p), nil
}
func (b *bytesBuffer) String() string { return string(b.b) }

// UploadSFTP sube el archivo .tar.gz a un destino remoto vía rsync sobre SSH.
func UploadSFTP(ctx context.Context, cfg Config, localFile string) error {
	sshCmd := fmt.Sprintf("ssh -p %d -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15", cfg.SFTPPort)
	if cfg.SFTPKeyPath != "" {
		sshCmd += " -i " + cfg.SFTPKeyPath
	}
	remoteTarget := fmt.Sprintf("%s@%s:%s/", cfg.SFTPUser, cfg.SFTPHost, strings.TrimRight(cfg.SFTPRemoteDir, "/"))
	cmd := exec.CommandContext(ctx, "rsync", "-az", "--mkpath", "-e", sshCmd, localFile, remoteTarget)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("rsync/sftp: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UploadS3 sube el archivo a cualquier almacenamiento compatible S3 usando AWS Signature V4 en Go puro.
func UploadS3(ctx context.Context, cfg Config, localFile, filename string) error {
	f, err := os.Open(localFile)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}

	// Calcular SHA-256 del contenido para SigV4 estándar (compatible con AWS, R2, Hetzner, MinIO)
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	payloadHash := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}

	prefix := strings.Trim(cfg.S3Prefix, "/")
	objectKey := filename
	if prefix != "" {
		objectKey = prefix + "/" + filename
	}
	canonicalURI := "/" + strings.Trim(cfg.S3Bucket, "/") + "/" + objectKey
	fullURL := strings.TrimRight(cfg.S3Endpoint, "/") + canonicalURI

	u, err := url.Parse(fullURL)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fullURL, f)
	if err != nil {
		return err
	}
	req.ContentLength = info.Size()
	req.Host = u.Host
	req.Header.Set("Content-Type", "application/gzip")
	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Header.Set("x-amz-date", amzDate)

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", u.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		http.MethodPut,
		u.EscapedPath(),
		"",
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	crHash := sha256.Sum256([]byte(canonicalRequest))
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, cfg.S3Region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+cfg.S3SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, cfg.S3Region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cfg.S3AccessKey, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("S3 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// RestoreOptions controla la restauración segura de un archivo de backup local.
type RestoreOptions struct {
	LocalDir       string `json:"local_dir"`
	Name           string `json:"name"`
	IncludeMaildir bool   `json:"include_maildir"`
	SafetyBackup   bool   `json:"safety_backup"`
	Config         Config `json:"config"`
}

// RestoreResult detalla qué componentes se restauraron y la copia de seguridad previa creada.
type RestoreResult struct {
	RestoredFile     string   `json:"restored_file"`
	SafetyBackupFile string   `json:"safety_backup_file,omitempty"`
	RestoredItems    []string `json:"restored_items"`
	DurationMs       int64    `json:"duration_ms"`
}

// ValidateArchive inspecciona el índice de un .tar.gz verificando que no haya path traversal
// y que contenga al menos servermail.sql o etc/servermail/.
func ValidateArchive(ctx context.Context, archivePath string) error {
	st, err := os.Stat(archivePath)
	if err != nil {
		return fmt.Errorf("archivo de backup no encontrado: %w", err)
	}
	if st.IsDir() || st.Size() < 32 {
		return errors.New("archivo de backup inválido o vacío")
	}
	cmd := exec.CommandContext(ctx, "tar", "-tzf", archivePath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("archivo .tar.gz corrupto o inválido: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	hasValidRoot := false
	for _, raw := range strings.Split(string(out), "\n") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		clean := strings.TrimPrefix(entry, "./")
		if strings.HasPrefix(entry, "/") || strings.Contains(entry, "..") {
			return fmt.Errorf("archivo de backup rechazado por ruta insegura: %q", entry)
		}
		if clean == "servermail.sql" || strings.HasPrefix(clean, "etc/servermail/") {
			hasValidRoot = true
		}
	}
	if !hasValidRoot {
		return errors.New("el archivo .tar.gz no parece un backup válido de ServerMail (falta servermail.sql o etc/servermail/)")
	}
	return nil
}

// Restore restaura un backup local (opcionalmente creando un backup de seguridad local previo).
func Restore(ctx context.Context, opts RestoreOptions) (*RestoreResult, error) {
	start := time.Now()
	if err := ValidateFilename(opts.Name); err != nil {
		return nil, err
	}
	localDir := strings.TrimSpace(opts.LocalDir)
	if localDir == "" {
		localDir = DefaultLocalDir
	}
	if !filepath.IsAbs(localDir) || strings.Contains(localDir, "..") {
		return nil, errors.New("directorio local de backups inválido")
	}
	archivePath := filepath.Join(localDir, opts.Name)
	if err := ValidateArchive(ctx, archivePath); err != nil {
		return nil, err
	}

	res := &RestoreResult{
		RestoredFile:  opts.Name,
		RestoredItems: []string{},
	}

	// 1. Copia de seguridad local previa opcional antes de sobrescribir nada
	if opts.SafetyBackup {
		safetyCfg := opts.Config
		if safetyCfg.LocalDir == "" {
			safetyCfg.LocalDir = localDir
		}
		safetyCfg.SFTPEnabled = false
		safetyCfg.S3Enabled = false
		safetyCfg.IncludeMaildir = opts.IncludeMaildir
		if safetyCfg.RetentionCount < 2 {
			safetyCfg.RetentionCount = 7
		}
		// Aumentar temporalmente retención +1 para no purgar el archivo que vamos a restaurar
		safetyCfg.RetentionCount++
		sr, err := Run(ctx, safetyCfg)
		if err != nil {
			return nil, fmt.Errorf("error creando backup de seguridad previo (restauración abortada): %w", err)
		}
		res.SafetyBackupFile = sr.File
	}

	// 2. Extraer a directorio temporal seguro
	tmpDir, err := os.MkdirTemp("", "servermail-rst-*")
	if err != nil {
		return nil, fmt.Errorf("crear directorio temporal: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if out, err := exec.CommandContext(ctx, "tar", "-xzf", archivePath, "-C", tmpDir).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("extraer backup: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 3. Restaurar base de datos MariaDB
	sqlFile := filepath.Join(tmpDir, "servermail.sql")
	if _, err := os.Stat(sqlFile); err == nil {
		f, err := os.Open(sqlFile)
		if err != nil {
			return nil, fmt.Errorf("abrir servermail.sql: %w", err)
		}
		cmd := exec.CommandContext(ctx, "mariadb", "servermail")
		cmd.Stdin = f
		var errBuf bytesBuffer
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		_ = f.Close()
		if runErr != nil {
			return nil, fmt.Errorf("restaurar MariaDB: %v (%s)", runErr, strings.TrimSpace(errBuf.String()))
		}
		res.RestoredItems = append(res.RestoredItems, "MariaDB (servermail)")
	}

	// 4. Restaurar configuración, claves DKIM y certificados SSL
	syncTargets := []struct {
		rel   string
		label string
	}{
		{"etc/servermail", "/etc/servermail"},
		{"var/lib/rspamd/dkim", "/var/lib/rspamd/dkim"},
		{"etc/letsencrypt", "/etc/letsencrypt"},
	}
	if opts.IncludeMaildir {
		syncTargets = append(syncTargets, struct {
			rel   string
			label string
		}{"var/vmail", "/var/vmail"})
	}

	for _, t := range syncTargets {
		src := filepath.Join(tmpDir, t.rel)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := "/" + t.rel + "/"
		_ = os.MkdirAll("/"+t.rel, 0o755)
		if out, err := exec.CommandContext(ctx, "rsync", "-a", src+"/", dst).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("restaurar %s: %v (%s)", t.label, err, strings.TrimSpace(string(out)))
		}
		res.RestoredItems = append(res.RestoredItems, t.label)
	}

	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

package backups

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateCronPruneAndS3SigV4(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Schedule = "weekly"
	cfg.Hour = 4
	cfg.Minute = 30
	cfg.Weekday = 1
	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	cron := RenderCron(cfg, "/usr/local/bin/servermail")
	if !strings.Contains(cron, "30 4 * * 1 root /usr/local/bin/servermail backup run-scheduled") {
		t.Fatalf("unexpected cron: %s", cron)
	}

	// Test ListLocal + PruneLocal
	dir := t.TempDir()
	for i, name := range []string{"servermail-backup-1.tar.gz", "servermail-backup-2.tar.gz", "servermail-backup-3.tar.gz"} {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte("hello"), 0o600)
		mt := time.Now().Add(-time.Duration(3-i) * time.Hour)
		_ = os.Chtimes(p, mt, mt)
	}
	pruned := PruneLocal(dir, 2)
	if pruned != 1 {
		t.Fatalf("expected 1 pruned, got %d", pruned)
	}
	left, _ := ListLocal(dir)
	if len(left) != 2 || left[0].Name != "servermail-backup-3.tar.gz" {
		t.Fatalf("unexpected remaining backups: %+v", left)
	}

	// Test UploadS3 SigV4
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sampleFile := filepath.Join(dir, "servermail-backup-3.tar.gz")
	s3Cfg := Config{
		S3Enabled:   true,
		S3Endpoint:  srv.URL,
		S3Region:    "eu-central-1",
		S3Bucket:    "mail-bkp",
		S3Prefix:    "prod/",
		S3AccessKey: "AKIA123",
		S3SecretKey: "SECRET456",
	}
	if err := UploadS3(context.Background(), s3Cfg, sampleFile, "servermail-backup-3.tar.gz"); err != nil {
		t.Fatalf("UploadS3 failed: %v", err)
	}
	if gotPath != "/mail-bkp/prod/servermail-backup-3.tar.gz" || !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIA123/") {
		t.Fatalf("unexpected S3 request: path=%s auth=%s", gotPath, gotAuth)
	}
}

func TestValidateArchive(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	_ = os.WriteFile(filepath.Join(srcDir, "servermail.sql"), []byte("-- dump\nSELECT 1;\n"), 0o600)

	goodTar := filepath.Join(dir, "servermail-backup-ok.tar.gz")
	if out, err := exec.Command("tar", "-czf", goodTar, "-C", srcDir, "servermail.sql").CombinedOutput(); err != nil {
		t.Fatalf("tar create failed: %v (%s)", err, string(out))
	}
	if err := ValidateArchive(context.Background(), goodTar); err != nil {
		t.Fatalf("expected valid archive, got: %v", err)
	}

	// Archive without servermail.sql or etc/servermail/ must be rejected
	_ = os.WriteFile(filepath.Join(srcDir, "random.txt"), []byte("hello"), 0o600)
	badTar := filepath.Join(dir, "random.tar.gz")
	if out, err := exec.Command("tar", "-czf", badTar, "-C", srcDir, "random.txt").CombinedOutput(); err != nil {
		t.Fatalf("tar bad create failed: %v (%s)", err, string(out))
	}
	if err := ValidateArchive(context.Background(), badTar); err == nil {
		t.Fatalf("expected invalid archive error for non-servermail tar")
	}

	// Corrupt file must be rejected
	corrupt := filepath.Join(dir, "corrupt.tar.gz")
	_ = os.WriteFile(corrupt, []byte("not a valid gzip archive at all 1234567890"), 0o600)
	if err := ValidateArchive(context.Background(), corrupt); err == nil {
		t.Fatalf("expected error for corrupt archive")
	}
}

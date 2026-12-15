package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/auth"
	"servermail.es/servermail/internal/backups"
)

func (a *serverApp) loadBackupConfig(ctx context.Context) backups.Config {
	cfg := backups.DefaultConfig()
	if a.db != nil {
		if raw, err := a.db.GetSetting(ctx, "backup_config"); err == nil && strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &cfg)
		}
	}
	return cfg
}

// handleBackups gestiona /api/v1/backups[, /run, /download/{file}, /{file}] (solo global_admin).
func (a *serverApp) handleBackups(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	sub := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/backups"), "/")

	switch {
	case sub == "" && r.Method == http.MethodGet:
		cfg := a.loadBackupConfig(r.Context())
		var listRes struct {
			Entries  []backups.Entry `json:"entries"`
			LocalDir string          `json:"local_dir"`
		}
		_ = a.agentClient.Call(r.Context(), agentproto.ActionBackupList, map[string]string{"local_dir": cfg.LocalDir}, &listRes)
		if listRes.Entries == nil {
			listRes.Entries = []backups.Entry{}
		}
		hasS3Secret := cfg.S3SecretKey != ""
		cfg.S3SecretKey = ""
		var lastRun any
		if a.db != nil {
			if raw, err := a.db.GetSetting(r.Context(), "backup_last_run"); err == nil && raw != "" {
				_ = json.Unmarshal([]byte(raw), &lastRun)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config":        cfg,
			"has_s3_secret": hasS3Secret,
			"entries":       listRes.Entries,
			"last_run":      lastRun,
		})

	case sub == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		var incoming backups.Config
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		cur := a.loadBackupConfig(r.Context())
		if strings.TrimSpace(incoming.S3SecretKey) == "" {
			incoming.S3SecretKey = cur.S3SecretKey
		}
		if err := backups.Validate(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := a.agentClient.Call(r.Context(), agentproto.ActionBackupConfigApply, incoming, nil); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if a.db != nil {
			if b, err := json.Marshal(incoming); err == nil {
				_ = a.db.SetSetting(r.Context(), "backup_config", string(b))
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "backups.config", incoming.Schedule, map[string]any{
			"enabled": incoming.Enabled, "sftp": incoming.SFTPEnabled, "s3": incoming.S3Enabled,
		})
		incoming.S3SecretKey = ""
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": incoming})

	case sub == "run" && r.Method == http.MethodPost:
		cfg := a.loadBackupConfig(r.Context())
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
		defer cancel()
		var res backups.RunResult
		if err := a.agentClient.Call(ctx, agentproto.ActionBackupRun, cfg, &res); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if a.db != nil {
			rec := map[string]any{
				"at":     time.Now().UTC().Format(time.RFC3339),
				"by":     claims.Sub,
				"result": res,
			}
			if b, err := json.Marshal(rec); err == nil {
				_ = a.db.SetSetting(r.Context(), "backup_last_run", string(b))
			}
		}
		a.recordAudit(r.Context(), r, claims.Sub, "backups.run", res.File, res)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})

	case sub == "restore" && r.Method == http.MethodPost:
		var body struct {
			Name           string `json:"name"`
			IncludeMaildir *bool  `json:"include_maildir"`
			SafetyBackup   *bool  `json:"safety_backup"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if err := backups.ValidateFilename(body.Name); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cfg := a.loadBackupConfig(r.Context())
		incMaildir := true
		if body.IncludeMaildir != nil {
			incMaildir = *body.IncludeMaildir
		}
		safetyBkp := true
		if body.SafetyBackup != nil {
			safetyBkp = *body.SafetyBackup
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
		defer cancel()
		var res backups.RestoreResult
		opts := backups.RestoreOptions{
			LocalDir:       cfg.LocalDir,
			Name:           body.Name,
			IncludeMaildir: incMaildir,
			SafetyBackup:   safetyBkp,
			Config:         cfg,
		}
		if err := a.agentClient.Call(ctx, agentproto.ActionBackupRestore, opts, &res); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "backups.restore", body.Name, res)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})

	case sub == "upload" && r.Method == http.MethodPost:
		// Límite de subida de backup: 2 GB vía streaming multipart
		r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
		mr, err := r.MultipartReader()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "subida multipart inválida: " + err.Error()})
			return
		}
		var tmpPath, origName string
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "error leyendo archivo: " + err.Error()})
				return
			}
			if part.FormName() != "file" {
				_ = part.Close()
				continue
			}
			origName = filepath.Base(strings.TrimSpace(part.FileName()))
			f, err := os.CreateTemp("/tmp", "servermail-bkp-upload-*.tar.gz")
			if err != nil {
				_ = part.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "no se pudo crear archivo temporal"})
				return
			}
			tmpPath = f.Name()
			_ = os.Chmod(tmpPath, 0o640)
			_, copyErr := io.Copy(f, part)
			_ = f.Close()
			_ = part.Close()
			if copyErr != nil {
				_ = os.Remove(tmpPath)
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "error guardando archivo subido: " + copyErr.Error()})
				return
			}
			break
		}
		if tmpPath == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "falta el campo 'file' con el backup .tar.gz"})
			return
		}
		defer os.Remove(tmpPath)

		targetName := origName
		if err := backups.ValidateFilename(targetName); err != nil {
			targetName = fmt.Sprintf("servermail-backup-upload-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
		}
		cfg := a.loadBackupConfig(r.Context())
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		var upRes map[string]any
		if err := a.agentClient.Call(ctx, agentproto.ActionBackupUpload, map[string]string{
			"local_dir": cfg.LocalDir,
			"temp_path": tmpPath,
			"name":      targetName,
		}, &upRes); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "backups.upload", targetName, upRes)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": targetName, "result": upRes})

	case strings.HasPrefix(sub, "download/") && r.Method == http.MethodGet:
		name := strings.TrimPrefix(sub, "download/")
		if err := backups.ValidateFilename(name); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cfg := a.loadBackupConfig(r.Context())
		fullPath := filepath.Join(cfg.LocalDir, name)
		f, err := os.Open(fullPath)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "archivo de backup no disponible o sin permiso de lectura"})
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		http.ServeContent(w, r, name, info.ModTime(), f)

	case sub != "" && !strings.Contains(sub, "/") && r.Method == http.MethodDelete:
		if err := backups.ValidateFilename(sub); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cfg := a.loadBackupConfig(r.Context())
		if err := a.agentClient.Call(r.Context(), agentproto.ActionBackupDelete, map[string]string{
			"local_dir": cfg.LocalDir,
			"name":      sub,
		}, nil); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		a.recordAudit(r.Context(), r, claims.Sub, "backups.delete", sub, nil)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": sub})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Robert Eduardo Murillo Orellana

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"servermail.es/servermail/internal/agentproto"
	"servermail.es/servermail/internal/distro"
	"servermail.es/servermail/internal/syshealth"
)

const systemUpdateUnitName = "servermail-system-update"

var (
	systemUpdatesMu        sync.Mutex
	systemUpdateStateDir   = "/var/lib/servermail/updates"
	systemUpdateDetectPM   = distro.PackageManager
	systemUpdatePostChecks = func(ctx context.Context) ([]syshealth.ConfigCheckResult, bool, []syshealth.StackServiceVersion) {
		syshealth.InvalidateStackVersionsCache()
		checks, allOK := syshealth.RunStackConfigChecks(ctx)
		vers := syshealth.CollectStackVersionsFresh(ctx)
		return checks, allOK, vers
	}
	systemUpdateAllowSystemd = func() bool {
		if _, err := os.Stat("/run/systemd/system"); err != nil {
			return false
		}
		_, err := exec.LookPath("systemd-run")
		return err == nil
	}
)

type systemUpdateJobState struct {
	JobID          string                          `json:"job_id"`
	State          string                          `json:"state"` // running | done | error
	PackageManager string                          `json:"package_manager"`
	StartedAt      string                          `json:"started_at"`
	FinishedAt     string                          `json:"finished_at,omitempty"`
	ExitCode       int                             `json:"exit_code,omitempty"`
	Error          string                          `json:"error,omitempty"`
	Output         string                          `json:"output,omitempty"`
	ConfigChecked  bool                            `json:"config_checked,omitempty"`
	ConfigOK       bool                            `json:"config_ok,omitempty"`
	ConfigChecks   []syshealth.ConfigCheckResult   `json:"config_checks,omitempty"`
	StackVersions  []syshealth.StackServiceVersion `json:"stack_versions,omitempty"`
	PID            int                             `json:"pid,omitempty"`
	UseSystemd     bool                            `json:"use_systemd,omitempty"`
}

func (s systemUpdateJobState) toResult() agentproto.SystemUpdatesApplyResult {
	return agentproto.SystemUpdatesApplyResult{
		OK:             s.State != "error",
		Async:          true,
		JobID:          s.JobID,
		State:          s.State,
		PackageManager: s.PackageManager,
		StartedAt:      s.StartedAt,
		FinishedAt:     s.FinishedAt,
		ExitCode:       s.ExitCode,
		Error:          s.Error,
		Output:         s.Output,
		ConfigOK:       s.ConfigOK,
		ConfigChecks:   s.ConfigChecks,
		StackVersions:  s.StackVersions,
	}
}

func updateStatePaths() (stateFile, logFile, exitFile, doneFile, scriptFile string) {
	base := systemUpdateStateDir
	return filepath.Join(base, "state.json"),
		filepath.Join(base, "output.log"),
		filepath.Join(base, "exit_code"),
		filepath.Join(base, "finished_at"),
		filepath.Join(base, "run.sh")
}

func writeSystemUpdateState(path string, st systemUpdateJobState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readSystemUpdateState(path string) (systemUpdateJobState, bool, error) {
	var st systemUpdateJobState
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, false, nil
		}
		return st, false, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, false, err
	}
	return st, true, nil
}

func tailUTF8Text(raw []byte, maxBytes int) string {
	s := strings.TrimSpace(string(raw))
	if len(s) <= maxBytes {
		return s
	}
	cut := s[len(s)-maxBytes:]
	for len(cut) > 0 && !utf8.RuneStart(cut[0]) {
		cut = cut[1:]
	}
	return cut
}

func buildSystemUpdateScript(pm, stateDir string) string {
	var upgradeCmd string
	switch pm {
	case "apt-get":
		upgradeCmd = `export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
apt-get update -qq && apt-get upgrade -y -o Dpkg::Options::='--force-confold'`
	case "dnf", "yum":
		upgradeCmd = pm + ` upgrade -y`
	default:
		// Para pruebas o gestores personalizados (siempre validados en buildSystemUpdateScript)
		upgradeCmd = pm + ` upgrade -y`
	}

	return fmt.Sprintf(`#!/usr/bin/env bash
set -o pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
STATE_DIR=%q
LOG_FILE="${STATE_DIR}/output.log"
EXIT_FILE="${STATE_DIR}/exit_code"
DONE_FILE="${STATE_DIR}/finished_at"

rm -f "${EXIT_FILE}" "${DONE_FILE}"
printf '[ServerMail] Iniciando actualización del sistema (%s)...\n' > "${LOG_FILE}"
chmod 0640 "${LOG_FILE}" 2>/dev/null || true

# Breve espera para que la API devuelva la respuesta inicial al cliente antes de que
# un posible postinstall de servermail-server reinicie nginx/servermail-agent/servermail-server.
sleep 1

(
%s
) >> "${LOG_FILE}" 2>&1
RC=$?

date -u +"%%Y-%%m-%%dT%%H:%%M:%%SZ" > "${DONE_FILE}.tmp" && mv -f "${DONE_FILE}.tmp" "${DONE_FILE}"
printf '%%d\n' "${RC}" > "${EXIT_FILE}.tmp" && mv -f "${EXIT_FILE}.tmp" "${EXIT_FILE}"
exit "${RC}"
`, stateDir, pm, upgradeCmd)
}

func isSystemdUpdateUnitActive(ctx context.Context) bool {
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "systemctl", "show", "-p", "ActiveState", "--value", systemUpdateUnitName+".service").Output()
	if err != nil {
		return false
	}
	state := strings.TrimSpace(string(out))
	return state == "active" || state == "activating" || state == "reloading"
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// applySystemUpdates inicia la actualización de paquetes en una unidad systemd transitoria
// independiente (systemd-run) fuera del cgroup de servermail-agent.service.
// Así, si la actualización incluye el propio paquete servermail-server, el reinicio de
// servermail-agent/servermail-server/nginx en postinstall.sh nunca interrumpe apt/dpkg/dnf.
func applySystemUpdates(ctx context.Context) (agentproto.SystemUpdatesApplyResult, error) {
	systemUpdatesMu.Lock()
	defer systemUpdatesMu.Unlock()

	if err := os.MkdirAll(systemUpdateStateDir, 0o750); err != nil {
		return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("mkdir updates state dir: %w", err)
	}

	// Si ya hay una actualización en curso, devolver su estado en lugar de lanzar otra concurrente.
	if current, err := inspectSystemUpdatesLocked(ctx); err == nil && current.State == "running" {
		return current, nil
	}

	pm := systemUpdateDetectPM()
	if pm == "" {
		return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("no se encontró apt-get ni dnf/yum en este sistema")
	}

	stateFile, logFile, exitFile, doneFile, scriptFile := updateStatePaths()
	_ = os.Remove(exitFile)
	_ = os.Remove(doneFile)
	_ = os.Remove(logFile)

	script := buildSystemUpdateScript(pm, systemUpdateStateDir)
	if err := os.WriteFile(scriptFile, []byte(script), 0o700); err != nil {
		return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("write update script: %w", err)
	}

	now := time.Now().UTC()
	job := systemUpdateJobState{
		JobID:          fmt.Sprintf("upd-%d", now.UnixNano()),
		State:          "running",
		PackageManager: pm,
		StartedAt:      now.Format(time.RFC3339),
		Output:         fmt.Sprintf("[ServerMail] Iniciando actualización del sistema (%s)...", pm),
	}

	if systemUpdateAllowSystemd() {
		// Limpiar estado fallido previo de la unidad transitoria si existiera.
		resetCtx, resetCancel := context.WithTimeout(ctx, 5*time.Second)
		_ = exec.CommandContext(resetCtx, "systemctl", "reset-failed", systemUpdateUnitName+".service").Run()
		resetCancel()

		runCtx, runCancel := context.WithTimeout(ctx, 15*time.Second)
		cmd := exec.CommandContext(runCtx,
			"systemd-run",
			"--unit="+systemUpdateUnitName,
			"--description=ServerMail System Package Upgrade",
			"--property=Type=oneshot",
			"--property=TimeoutStartSec=900",
			"--collect",
			"--no-block",
			"/bin/bash", scriptFile,
		)
		out, err := cmd.CombinedOutput()
		runCancel()
		if err != nil {
			return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("lanzar systemd-run para actualización: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		job.UseSystemd = true
	} else {
		// Fallback desacoplado (entornos sin systemd / contenedores / tests)
		cmd := exec.Command("/bin/bash", scriptFile)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		devNull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if devNull != nil {
			cmd.Stdin = devNull
			cmd.Stdout = devNull
			cmd.Stderr = devNull
		}
		if err := cmd.Start(); err != nil {
			if devNull != nil {
				_ = devNull.Close()
			}
			return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("lanzar actualización en segundo plano: %w", err)
		}
		job.PID = cmd.Process.Pid
		go func(c *exec.Cmd, f *os.File) {
			_ = c.Wait()
			if f != nil {
				_ = f.Close()
			}
		}(cmd, devNull)
	}

	if err := writeSystemUpdateState(stateFile, job); err != nil {
		return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("guardar estado de actualización: %w", err)
	}
	return job.toResult(), nil
}

func getSystemUpdatesStatus(ctx context.Context) (agentproto.SystemUpdatesApplyResult, error) {
	systemUpdatesMu.Lock()
	defer systemUpdatesMu.Unlock()
	return inspectSystemUpdatesLocked(ctx)
}

func inspectSystemUpdatesLocked(ctx context.Context) (agentproto.SystemUpdatesApplyResult, error) {
	stateFile, logFile, exitFile, doneFile, _ := updateStatePaths()
	st, exists, err := readSystemUpdateState(stateFile)
	if err != nil {
		return agentproto.SystemUpdatesApplyResult{}, fmt.Errorf("leer estado de actualización: %w", err)
	}
	if !exists {
		return agentproto.SystemUpdatesApplyResult{
			OK:    true,
			Async: true,
			State: "idle",
		}, nil
	}

	if st.State == "done" || st.State == "error" {
		return st.toResult(), nil
	}

	// Estado "running": leer log en vivo y comprobar si ya finalizó.
	var liveText string
	if rawLog, err := os.ReadFile(logFile); err == nil {
		liveText = tailUTF8Text(rawLog, 4000)
	}

	if rawRC, err := os.ReadFile(exitFile); err == nil {
		return finalizeSystemUpdateLocked(ctx, stateFile, doneFile, st, liveText, strings.TrimSpace(string(rawRC)))
	}

	// Si no existe exit_code todavía, comprobar si la unidad/proceso sigue vivo.
	alive := false
	if st.UseSystemd {
		alive = isSystemdUpdateUnitActive(ctx)
	} else {
		alive = isPIDAlive(st.PID)
	}

	if !alive {
		// Re-comprobar exit_code por si terminó justo entre ambas lecturas.
		if rawRC, err := os.ReadFile(exitFile); err == nil {
			return finalizeSystemUpdateLocked(ctx, stateFile, doneFile, st, liveText, strings.TrimSpace(string(rawRC)))
		}
		startedAt, parseErr := time.Parse(time.RFC3339, st.StartedAt)
		if parseErr != nil || time.Since(startedAt) > 10*time.Second {
			st.State = "error"
			st.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			st.Output = liveText
			st.Error = "El proceso de actualización finalizó inesperadamente sin código de salida."
			_ = writeSystemUpdateState(stateFile, st)
			return st.toResult(), nil
		}
	}

	if liveText != "" {
		st.Output = liveText
	}
	return st.toResult(), nil
}

func finalizeSystemUpdateLocked(ctx context.Context, stateFile, doneFile string, st systemUpdateJobState, text, rcRaw string) (agentproto.SystemUpdatesApplyResult, error) {
	rc, err := strconv.Atoi(rcRaw)
	if err != nil {
		rc = 1
	}
	finishedAt := time.Now().UTC().Format(time.RFC3339)
	if rawDone, err := os.ReadFile(doneFile); err == nil {
		if s := strings.TrimSpace(string(rawDone)); s != "" {
			finishedAt = s
		}
	}

	st.ExitCode = rc
	st.FinishedAt = finishedAt
	if rc != 0 {
		st.State = "error"
		st.Output = text
		st.Error = fmt.Sprintf("%s upgrade failed (exit %d)", st.PackageManager, rc)
		_ = writeSystemUpdateState(stateFile, st)
		return st.toResult(), nil
	}

	// Validación automática post-actualización: detecta al instante si una nueva versión
	// de Postfix, Dovecot, Rspamd o Nginx rompió la sintaxis de configuración.
	checks, allOK, vers := systemUpdatePostChecks(ctx)
	if len(checks) > 0 {
		var sb strings.Builder
		sb.WriteString("\n\n--- Validación de configuración post-actualización ---\n")
		for _, c := range checks {
			status := "OK"
			if !c.OK {
				status = "ERROR"
			}
			fmt.Fprintf(&sb, "[%s] %s: %s\n", status, c.Service, c.Detail)
		}
		text += sb.String()
	}

	st.State = "done"
	st.Output = text
	st.ConfigChecked = true
	st.ConfigOK = allOK
	st.ConfigChecks = checks
	st.StackVersions = vers
	st.Error = ""
	_ = writeSystemUpdateState(stateFile, st)
	return st.toResult(), nil
}

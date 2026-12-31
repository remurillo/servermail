// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Robert Eduardo Murillo Orellana

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servermail.es/servermail/internal/syshealth"
)

func TestSystemUpdatesLifecycleSuccessAndIdempotency(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakePM := filepath.Join(binDir, "fake-pm")
	script := "#!/usr/bin/env bash\necho \"upgrading servermail-server\"\nsleep 1\necho \"done ok\"\nexit 0\n"
	if err := os.WriteFile(fakePM, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	origStateDir := systemUpdateStateDir
	origDetectPM := systemUpdateDetectPM
	origPostChecks := systemUpdatePostChecks
	origAllowSystemd := systemUpdateAllowSystemd
	t.Cleanup(func() {
		systemUpdateStateDir = origStateDir
		systemUpdateDetectPM = origDetectPM
		systemUpdatePostChecks = origPostChecks
		systemUpdateAllowSystemd = origAllowSystemd
	})

	systemUpdateStateDir = filepath.Join(tmpDir, "updates")
	systemUpdateDetectPM = func() string { return fakePM }
	systemUpdateAllowSystemd = func() bool { return false }
	systemUpdatePostChecks = func(ctx context.Context) ([]syshealth.ConfigCheckResult, bool, []syshealth.StackServiceVersion) {
		return []syshealth.ConfigCheckResult{
			{Service: "postfix", OK: true, Detail: "ok"},
			{Service: "nginx", OK: true, Detail: "ok"},
		}, true, nil
	}

	ctx := context.Background()

	// Estado inicial debe ser idle
	idle, err := getSystemUpdatesStatus(ctx)
	if err != nil {
		t.Fatalf("getSystemUpdatesStatus(idle) error: %v", err)
	}
	if idle.State != "idle" || !idle.OK {
		t.Fatalf("expected idle/ok, got %+v", idle)
	}

	// Lanzar actualización desacoplada
	startRes, err := applySystemUpdates(ctx)
	if err != nil {
		t.Fatalf("applySystemUpdates error: %v", err)
	}
	if !startRes.Async || startRes.State != "running" || startRes.JobID == "" {
		t.Fatalf("expected async running job, got %+v", startRes)
	}

	// Segunda llamada concurrente debe devolver el mismo job_id (idempotente)
	dupRes, err := applySystemUpdates(ctx)
	if err != nil {
		t.Fatalf("duplicate applySystemUpdates error: %v", err)
	}
	if dupRes.JobID != startRes.JobID || dupRes.State != "running" {
		t.Fatalf("expected same running job %s, got %+v", startRes.JobID, dupRes)
	}

	// Polling hasta completar
	deadline := time.Now().Add(15 * time.Second)
	var finalRes = startRes
	for time.Now().Before(deadline) {
		st, err := getSystemUpdatesStatus(ctx)
		if err != nil {
			t.Fatalf("getSystemUpdatesStatus error: %v", err)
		}
		if st.State == "done" || st.State == "error" {
			finalRes = st
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	if finalRes.State != "done" || !finalRes.OK || !finalRes.ConfigOK {
		t.Fatalf("expected done/ok/config_ok, got %+v", finalRes)
	}
	if !strings.Contains(finalRes.Output, "upgrading servermail-server") {
		t.Fatalf("expected command output in final output, got: %q", finalRes.Output)
	}
	if !strings.Contains(finalRes.Output, "Validación de configuración post-actualización") {
		t.Fatalf("expected post-update validation summary, got: %q", finalRes.Output)
	}
	if len(finalRes.ConfigChecks) != 2 {
		t.Fatalf("expected 2 config checks, got %d", len(finalRes.ConfigChecks))
	}
}

func TestSystemUpdatesLifecycleFailure(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakePM := filepath.Join(binDir, "fake-fail-pm")
	script := "#!/usr/bin/env bash\necho \"E: simulated package failure\" >&2\nexit 100\n"
	if err := os.WriteFile(fakePM, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	origStateDir := systemUpdateStateDir
	origDetectPM := systemUpdateDetectPM
	origAllowSystemd := systemUpdateAllowSystemd
	t.Cleanup(func() {
		systemUpdateStateDir = origStateDir
		systemUpdateDetectPM = origDetectPM
		systemUpdateAllowSystemd = origAllowSystemd
	})

	systemUpdateStateDir = filepath.Join(tmpDir, "updates")
	systemUpdateDetectPM = func() string { return fakePM }
	systemUpdateAllowSystemd = func() bool { return false }

	ctx := context.Background()
	startRes, err := applySystemUpdates(ctx)
	if err != nil {
		t.Fatalf("applySystemUpdates error: %v", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	var finalRes = startRes
	for time.Now().Before(deadline) {
		st, err := getSystemUpdatesStatus(ctx)
		if err != nil {
			t.Fatalf("getSystemUpdatesStatus error: %v", err)
		}
		if st.State == "done" || st.State == "error" {
			finalRes = st
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	if finalRes.State != "error" || finalRes.OK || finalRes.ExitCode != 100 {
		t.Fatalf("expected error with exit_code=100, got %+v", finalRes)
	}
	if !strings.Contains(finalRes.Output, "simulated package failure") {
		t.Fatalf("expected stderr captured in output, got: %q", finalRes.Output)
	}
}

func TestTailUTF8Text(t *testing.T) {
	// Asegurar que cortar en mitad de un carácter multibyte UTF-8 no deja bytes inválidos.
	s := strings.Repeat("á", 20)
	got := tailUTF8Text([]byte(s), 5)
	if got != "áá" {
		t.Fatalf("expected valid UTF-8 tail 'áá', got %q", got)
	}
}

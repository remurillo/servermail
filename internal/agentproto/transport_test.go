package agentproto

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixSocketRoundTrip(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewServer(sock, 0o600, func(_ context.Context, req Request) Response {
		if req.Action != ActionPing {
			return Response{OK: false, Error: "unsupported action"}
		}
		data, _ := json.Marshal(PingResult{Version: "0.1.0-dev", Status: "ready"})
		return Response{OK: true, Data: data}
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx)
	}()

	// Esperar brevemente a que el socket esté escuchando.
	client := NewClient(sock, 2*time.Second)
	var res PingResult
	var lastErr error
	for i := 0; i < 20; i++ {
		lastErr = client.Call(ctx, ActionPing, nil, &res)
		if lastErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("ping failed: %v", lastErr)
	}
	if res.Status != "ready" || res.Version != "0.1.0-dev" {
		t.Fatalf("unexpected ping result: %+v", res)
	}

	if err := client.Call(ctx, ActionServiceReload, ServiceReloadPayload{Services: []string{"postfix"}}, nil); err == nil {
		t.Fatalf("expected error for unhandled action")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("server exited with error: %v", err)
	}
}

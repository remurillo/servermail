package agentproto

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Handler procesa una petición tipada en servermail-agent.
type Handler func(ctx context.Context, req Request) Response

// Server escucha peticiones JSON delimitadas por salto de línea en un socket Unix.
type Server struct {
	socketPath string
	socketMode os.FileMode
	handler    Handler
	listener   net.Listener
}

// NewServer crea un servidor RPC sobre socket Unix.
func NewServer(socketPath string, mode os.FileMode, handler Handler) *Server {
	if mode == 0 {
		mode = 0o660
	}
	return &Server{
		socketPath: socketPath,
		socketMode: mode,
		handler:    handler,
	}
}

// Serve arranca la escucha en el socket Unix hasta que se cancele el contexto.
func (s *Server) Serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o755); err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}
	_ = os.Remove(s.socketPath)

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket: %w", err)
	}
	s.listener = ln

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(180 * time.Second))

	scanner := bufio.NewScanner(conn)
	// Límite generoso para importar claves o recibir listados, evitando abuso de memoria.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	if !scanner.Scan() {
		return
	}

	var req Request
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		resp := Response{OK: false, Error: "invalid json request"}
		_ = writeLine(conn, resp)
		return
	}

	resp := s.handler(ctx, req)
	resp.ID = req.ID
	_ = writeLine(conn, resp)
}

// Client envía peticiones tipadas a servermail-agent sobre un socket Unix.
type Client struct {
	socketPath string
	timeout    time.Duration
}

// NewClient crea un cliente para comunicarse con servermail-agent.
func NewClient(socketPath string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Client{
		socketPath: socketPath,
		timeout:    timeout,
	}
}

// Call invoca una acción tipada en el agente y decodifica la respuesta en out (si no es nil).
func (c *Client) Call(ctx context.Context, action Action, payload any, out any) error {
	dialer := net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return fmt.Errorf("dial agent socket: %w", err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(c.timeout))
	}

	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal payload: %w", err)
		}
		rawPayload = b
	}

	req := Request{
		ID:      fmt.Sprintf("%d", time.Now().UnixNano()),
		Action:  action,
		Payload: rawPayload,
	}
	if err := writeLine(conn, req); err != nil {
		return fmt.Errorf("send request: %w", err)
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("read response: %w", err)
		}
		return errors.New("empty response from agent")
	}

	var resp Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return fmt.Errorf("unmarshal response: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("agent error: %s", resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return fmt.Errorf("unmarshal response data: %w", err)
		}
	}
	return nil
}

func writeLine(conn net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = conn.Write(b)
	return err
}

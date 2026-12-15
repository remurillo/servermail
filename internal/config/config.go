package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Config almacena la configuración de ejecución de servermail-server.
type Config struct {
	ListenAddr     string `json:"listen_addr"`
	BasePath       string `json:"base_path"`
	AgentSocket    string `json:"agent_socket"`
	DBDSN          string `json:"db_dsn"`
	JWTSecret      string `json:"jwt_secret"`
	ServerHostname string `json:"server_hostname"`
	PublicIP       string `json:"public_ip"`
	I18nDir        string `json:"i18n_dir,omitempty"`
	DemoMode       bool   `json:"demo_mode,omitempty"`
}

// Default devuelve valores seguros por defecto.
func Default() Config {
	return Config{
		ListenAddr:  "127.0.0.1:8440",
		BasePath:    "/servermail",
		AgentSocket: "/run/servermail/agent.sock",
	}
}

// Load lee un fichero JSON de configuración si existe; si no existe devuelve Default().
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8440"
	}
	if cfg.BasePath == "" {
		cfg.BasePath = "/servermail"
	}
	if cfg.AgentSocket == "" {
		cfg.AgentSocket = "/run/servermail/agent.sock"
	}
	return cfg, nil
}

// Save persiste la configuración en JSON con permisos 0640.
func Save(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o640)
}

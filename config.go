package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"sync"
)

type Config struct {
	Port           string `json:"port"`
	Domain         string `json:"domain"`
	BrandName      string `json:"brand_name"`
	SupportURL     string `json:"support_url"`
	UpdateInterval int    `json:"update_interval"`
	GuardURL       string `json:"guard_url"`
	GuardAPIKey    string `json:"guard_api_key"`
	AdminUser      string `json:"admin_user"`
	AdminPass      string `json:"admin_pass"`
	APIKey         string `json:"api_key"`
}

type ConfigManager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}

func LoadConfig(path string) (*ConfigManager, error) {
	cm := &ConfigManager{
		path: path,
		cfg: Config{
			Port:           "8090",
			BrandName:      "Oklavpn",
			UpdateInterval: 12,
			AdminUser:      "admin",
			AdminPass:      "admin1234",
		},
	}

	data, err := os.ReadFile(path)
	if err == nil {
		if jerr := json.Unmarshal(data, &cm.cfg); jerr != nil {
			return nil, jerr
		}
	}

	needSave := os.IsNotExist(err)
	if cm.cfg.Port == "" {
		cm.cfg.Port = "8090"
	}
	if cm.cfg.BrandName == "" {
		cm.cfg.BrandName = "Oklavpn"
	}
	if cm.cfg.UpdateInterval <= 0 {
		cm.cfg.UpdateInterval = 12
	}
	if cm.cfg.AdminUser == "" {
		cm.cfg.AdminUser = "admin"
	}
	if cm.cfg.AdminPass == "" {
		cm.cfg.AdminPass = randomHex(8)
		needSave = true
	}
	if cm.cfg.APIKey == "" {
		cm.cfg.APIKey = randomHex(24)
		needSave = true
	}

	cm.cfg.Domain = strings.TrimRight(strings.TrimSpace(cm.cfg.Domain), "/")
	cm.cfg.GuardURL = strings.TrimRight(strings.TrimSpace(cm.cfg.GuardURL), "/")
	cm.cfg.GuardAPIKey = strings.TrimSpace(cm.cfg.GuardAPIKey)

	if needSave {
		_ = cm.saveLocked()
	}

	return cm, nil
}

func (cm *ConfigManager) Get() Config {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.cfg
}

func (cm *ConfigManager) Update(fn func(*Config)) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	fn(&cm.cfg)
	cm.cfg.Domain = strings.TrimRight(strings.TrimSpace(cm.cfg.Domain), "/")
	cm.cfg.GuardURL = strings.TrimRight(strings.TrimSpace(cm.cfg.GuardURL), "/")
	cm.cfg.GuardAPIKey = strings.TrimSpace(cm.cfg.GuardAPIKey)
	if cm.cfg.UpdateInterval <= 0 {
		cm.cfg.UpdateInterval = 12
	}
	return cm.saveLocked()
}

func (cm *ConfigManager) saveLocked() error {
	data, err := json.MarshalIndent(cm.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := cm.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, cm.path)
}

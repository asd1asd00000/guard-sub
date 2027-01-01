package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const guardUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

type GuardUser struct {
	GuardID      int64
	Username     string
	LimitUsage   int64
	CurrentUsage int64
	LimitExpire  int64
	CreatedAt    time.Time
	Enabled      bool
	Status       string
}

type GuardClient struct {
	cfgMgr       *ConfigManager
	httpClient   *http.Client
	mu           sync.RWMutex
	cachedUsers  []GuardUser
	cachedByUser map[string]GuardUser
	lastSync     time.Time
	lastErr      string
}

func NewGuardClient(cfgMgr *ConfigManager) *GuardClient {
	return &GuardClient{
		cfgMgr:       cfgMgr,
		cachedByUser: make(map[string]GuardUser),
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
					return d.DialContext(ctx, "tcp4", addr)
				},
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 15 * time.Second,
				DisableKeepAlives:     true,
			},
		},
	}
}

func (g *GuardClient) doGet(endpoint string) ([]byte, error) {
	cfg := g.cfgMgr.Get()
	if cfg.GuardURL == "" || cfg.GuardAPIKey == "" {
		return nil, fmt.Errorf("تنظیمات پنل گارد (URL یا API Key) وارد نشده است")
	}

	req, err := http.NewRequest("GET", cfg.GuardURL+endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", cfg.GuardAPIKey)
	req.Header.Set("User-Agent", guardUA)
	req.Header.Set("Accept", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("خطای پنل گارد (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func parseFlexTime(v interface{}) time.Time {
	switch t := v.(type) {
	case float64:
		if t <= 0 {
			return time.Time{}
		}
		if t > 1e12 {
			return time.UnixMilli(int64(t)).UTC()
		}
		return time.Unix(int64(t), 0).UTC()
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}
		}
		layouts := []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05",
			"2006-01-02",
		}
		for _, layout := range layouts {
			if parsed, err := time.Parse(layout, s); err == nil {
				return parsed.UTC()
			}
		}
	}
	return time.Time{}
}

func parseGuardSub(m map[string]interface{}) (GuardUser, bool) {
	username, _ := m["username"].(string)
	username = strings.TrimSpace(username)
	if username == "" {
		return GuardUser{}, false
	}

	var guardID, limitUsage, limitExpire int64
	if v, ok := m["id"].(float64); ok {
		guardID = int64(v)
	}
	if v, ok := m["limit_usage"].(float64); ok {
		limitUsage = int64(v)
	}
	if v, ok := m["limit_expire"].(float64); ok {
		limitExpire = int64(v)
	}

	createdAt := parseFlexTime(m["created_at"])
	if createdAt.IsZero() {
		createdAt = parseFlexTime(m["created"])
	}

	var totalU, resetU, currentU int64
	hasCurrent := false
	if v, ok := m["current_usage"].(float64); ok {
		currentU = int64(v)
		hasCurrent = true
	}
	if v, ok := m["total_usage"].(float64); ok {
		totalU = int64(v)
	}
	if v, ok := m["reset_usage"].(float64); ok {
		resetU = int64(v)
	}

	var currentUsage int64
	if hasCurrent && currentU >= 0 {
		currentUsage = currentU
	} else if resetU > 0 && totalU >= resetU {
		currentUsage = totalU - resetU
	} else {
		currentUsage = totalU
	}

	enabled := true
	if v, ok := m["enabled"].(bool); ok {
		enabled = v
	} else if v, ok := m["is_active"].(bool); ok {
		enabled = v
	}

	status, _ := m["status"].(string)
	lowStatus := strings.ToLower(strings.TrimSpace(status))
	if lowStatus == "disabled" || lowStatus == "inactive" || lowStatus == "revoked" {
		enabled = false
	}

	return GuardUser{
		GuardID:      guardID,
		Username:     username,
		LimitUsage:   limitUsage,
		CurrentUsage: currentUsage,
		LimitExpire:  limitExpire,
		CreatedAt:    createdAt,
		Enabled:      enabled,
		Status:       lowStatus,
	}, true
}

func (g *GuardClient) FetchSubscriptions(force bool) ([]GuardUser, error) {
	g.mu.RLock()
	if !force && len(g.cachedUsers) > 0 && time.Since(g.lastSync) < 30*time.Second {
		cp := make([]GuardUser, len(g.cachedUsers))
		copy(cp, g.cachedUsers)
		g.mu.RUnlock()
		return cp, nil
	}
	g.mu.RUnlock()

	body, err := g.doGet("/api/subscriptions")
	if err != nil {
		g.mu.Lock()
		g.lastErr = err.Error()
		cp := make([]GuardUser, len(g.cachedUsers))
		copy(cp, g.cachedUsers)
		g.mu.Unlock()
		return cp, err
	}

	var raw interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("خطا در خواندن JSON لیست کاربران گارد: %v", err)
	}

	var items []interface{}
	switch v := raw.(type) {
	case []interface{}:
		items = v
	case map[string]interface{}:
		if arr, ok := v["data"].([]interface{}); ok {
			items = arr
		} else if arr, ok := v["items"].([]interface{}); ok {
			items = arr
		} else if arr, ok := v["subscriptions"].([]interface{}); ok {
			items = arr
		}
	}

	users := make([]GuardUser, 0, len(items))
	byUser := make(map[string]GuardUser, len(items))
	for _, it := range items {
		if m, ok := it.(map[string]interface{}); ok {
			if u, valid := parseGuardSub(m); valid {
				users = append(users, u)
				byUser[u.Username] = u
			}
		}
	}

	g.mu.Lock()
	g.cachedUsers = users
	g.cachedByUser = byUser
	g.lastSync = time.Now().UTC()
	g.lastErr = ""
	g.mu.Unlock()

	cp := make([]GuardUser, len(users))
	copy(cp, users)
	return cp, nil
}

func (g *GuardClient) GetUser(username string) (GuardUser, bool, error) {
	_, err := g.FetchSubscriptions(false)

	g.mu.RLock()
	u, ok := g.cachedByUser[username]
	age := time.Since(g.lastSync)
	g.mu.RUnlock()

	if ok {
		return u, true, nil
	}

	if age > 5*time.Second {
		_, err = g.FetchSubscriptions(true)
		g.mu.RLock()
		u, ok = g.cachedByUser[username]
		g.mu.RUnlock()
		if ok {
			return u, true, nil
		}
	}

	return GuardUser{}, false, err
}

func (g *GuardClient) FetchUserLinks(username string) ([]string, error) {
	endpoint := "/api/subscriptions/" + url.PathEscape(username) + "/links"
	body, err := g.doGet(endpoint)
	if err != nil {
		return nil, err
	}

	extractList := func(rawItems []json.RawMessage) []string {
		var out []string
		for _, item := range rawItems {
			var obj struct {
				Link string `json:"link"`
			}
			if err := json.Unmarshal(item, &obj); err == nil && strings.TrimSpace(obj.Link) != "" {
				out = append(out, strings.TrimSpace(obj.Link))
				continue
			}
			var s string
			if err := json.Unmarshal(item, &s); err == nil && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}

	var wrapped struct {
		Links []json.RawMessage `json:"links"`
		Data  []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapped); err == nil {
		if len(wrapped.Links) > 0 {
			return extractList(wrapped.Links), nil
		}
		if len(wrapped.Data) > 0 {
			return extractList(wrapped.Data), nil
		}
	}

	var direct []json.RawMessage
	if err := json.Unmarshal(body, &direct); err == nil {
		return extractList(direct), nil
	}

	return []string{}, nil
}

func (g *GuardClient) LastSync() (time.Time, string) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.lastSync, g.lastErr
}

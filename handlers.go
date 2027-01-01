package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type App struct {
	cfg      *ConfigManager
	store    *Store
	guard    *GuardClient
	sessMu   sync.Mutex
	sessions map[string]time.Time
}

func NewApp(cfg *ConfigManager, store *Store, guard *GuardClient) *App {
	return &App{
		cfg:      cfg,
		store:    store,
		guard:    guard,
		sessions: make(map[string]time.Time),
	}
}

// ───────────── 🔐 مدیریت نشست ادمین ─────────────

func (a *App) createSession() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	a.sessMu.Lock()
	a.sessions[tok] = time.Now().Add(24 * time.Hour)
	a.sessMu.Unlock()
	return tok
}

func (a *App) isAuthed(r *http.Request) bool {
	c, err := r.Cookie("gs_session")
	if err != nil || c.Value == "" {
		return false
	}
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	exp, ok := a.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(a.sessions, c.Value)
		return false
	}
	return true
}

func (a *App) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if a.isAuthed(r) {
		return true
	}
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
	return false
}

// ───────────── 🌐 ابزارهای کمکی ─────────────

func buildSubURL(cfg Config, r *http.Request, token string) string {
	base := cfg.Domain
	if base == "" {
		scheme := "https"
		if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
			scheme = "http"
		}
		base = scheme + "://" + r.Host
	}
	return base + "/sub/" + token
}

func formatBytes(b int64) string {
	if b <= 0 {
		return "0 MB"
	}
	const gb = 1073741824.0
	const mb = 1048576.0
	if float64(b) >= gb {
		return fmt.Sprintf("%.2f GB", float64(b)/gb)
	}
	return fmt.Sprintf("%.0f MB", float64(b)/mb)
}

func isBrowserRequest(r *http.Request) bool {
	q := r.URL.Query()
	if q.Get("raw") == "1" || q.Get("format") == "base64" {
		return false
	}
	if q.Get("web") == "1" {
		return true
	}

	ua := strings.ToLower(r.Header.Get("User-Agent"))
	accept := strings.ToLower(r.Header.Get("Accept"))

	vpnClients := []string{
		"v2ray", "happ", "hiddify", "sing-box", "singbox", "clash",
		"shadowrocket", "streisand", "v2box", "neko", "flclash",
		"karing", "foxray", "loon", "quantumult", "stash", "surge",
		"fair", "wingsx", "npv", "matsuri", "exclave", "passwall",
		"mihomo", "curl", "wget", "go-http", "okhttp", "dart",
	}
	for _, kw := range vpnClients {
		if strings.Contains(ua, kw) {
			return false
		}
	}

	return strings.Contains(accept, "text/html") && strings.Contains(ua, "mozilla")
}

func computeStatus(info CachedInfo) (active bool, label string, badgeClass string) {
	now := time.Now().Unix()
	if !info.Enabled {
		return false, "غیرفعال", "bg-red-100 text-red-700"
	}
	if info.LimitExpire > 0 && now > info.LimitExpire {
		return false, "منقضی‌شده", "bg-red-100 text-red-700"
	}
	if info.LimitUsage > 0 && info.CurrentUsage >= info.LimitUsage {
		return false, "اتمام حجم", "bg-amber-100 text-amber-800"
	}
	return true, "فعال", "bg-emerald-100 text-emerald-700"
}

func formatRemainingTime(limitExpire int64) string {
	if limitExpire <= 0 {
		return "نامحدود"
	}
	diff := limitExpire - time.Now().Unix()
	if diff <= 0 {
		return "منقضی شده"
	}
	days := diff / 86400
	hours := (diff % 86400) / 3600
	if days > 0 {
		return fmt.Sprintf("%d روز و %d ساعت", days, hours)
	}
	mins := (diff % 3600) / 60
	return fmt.Sprintf("%d ساعت و %d دقیقه", hours, mins)
}

func adminRedirectURL(msg, q, sortBy string) string {
	params := url.Values{}
	if msg != "" {
		params.Set("msg", msg)
	}
	if q != "" {
		params.Set("q", q)
	}
	if sortBy != "" {
		params.Set("sort", sortBy)
	}
	if enc := params.Encode(); enc != "" {
		return "/admin?" + enc
	}
	return "/admin"
}

// ───────────── 📡 اندپوینت ساب اختصاصی (/sub/{token}) ─────────────

func (a *App) SubHandler(w http.ResponseWriter, r *http.Request) {
	token := strings.Trim(strings.TrimPrefix(r.URL.Path, "/sub/"), "/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}

	rec, ok := a.store.GetByToken(token)
	if !ok {
		http.NotFound(w, r)
		return
	}

	cfg := a.cfg.Get()

	var info CachedInfo
	var links []string
	fromCache := false

	u, found, uErr := a.guard.GetUser(rec.Username)
	if found && uErr == nil {
		info = CachedInfo{
			LimitUsage:   u.LimitUsage,
			CurrentUsage: u.CurrentUsage,
			LimitExpire:  u.LimitExpire,
			Enabled:      u.Enabled,
			Status:       u.Status,
		}
		liveLinks, lErr := a.guard.FetchUserLinks(rec.Username)
		if lErr == nil {
			links = liveLinks
			a.store.UpdateCache(rec.Username, links, info)
		} else if !rec.CachedAt.IsZero() {
			log.Printf("⚠️ [Failover] خطا در گرفتن لینک‌های %s، استفاده از کش محلی: %v", rec.Username, lErr)
			links = rec.CachedLinks
			fromCache = true
		} else {
			http.Error(w, "خطا در ارتباط با سرور اصلی", http.StatusBadGateway)
			return
		}
	} else if !found && uErr == nil {
		info = CachedInfo{Enabled: false, Status: "deleted"}
		links = nil
	} else if !rec.CachedAt.IsZero() {
		log.Printf("⚠️ [Failover] API گارد پاسخ نداد، تحویل کش برای %s: %v", rec.Username, uErr)
		info = rec.CachedInfo
		links = rec.CachedLinks
		fromCache = true
	} else {
		http.Error(w, "سرور موقتاً در دسترس نیست", http.StatusServiceUnavailable)
		return
	}

	active, statusLabel, badgeClass := computeStatus(info)

	// ۱) اگر مرورگر بود -> صفحه وضعیت فارسی + دکمه کپی همه کانفیگ‌ها
	if isBrowserRequest(r) {
		tmpl, err := template.ParseFiles("templates/sub.html")
		if err != nil {
			http.Error(w, "خطا در بارگذاری قالب", http.StatusInternalServerError)
			return
		}

		percent := 0
		var remBytes int64
		totalText := "نامحدود"
		remText := "نامحدود"
		if info.LimitUsage > 0 {
			totalText = formatBytes(info.LimitUsage)
			remBytes = info.LimitUsage - info.CurrentUsage
			if remBytes < 0 {
				remBytes = 0
			}
			remText = formatBytes(remBytes)
			percent = int(math.Round(float64(info.CurrentUsage) * 100 / float64(info.LimitUsage)))
			if percent > 100 {
				percent = 100
			}
			if percent < 0 {
				percent = 0
			}
		}

		allConfigs := ""
		if active && len(links) > 0 {
			allConfigs = strings.Join(links, "\n")
		}

		_ = tmpl.Execute(w, map[string]interface{}{
			"BrandName":     cfg.BrandName,
			"SupportURL":    cfg.SupportURL,
			"Username":      rec.Username,
			"SubURL":        buildSubURL(cfg, r, rec.Token),
			"Active":        active,
			"StatusLabel":   statusLabel,
			"BadgeClass":    badgeClass,
			"UsedText":      formatBytes(info.CurrentUsage),
			"TotalText":     totalText,
			"RemainingText": remText,
			"Percent":       percent,
			"TimeRemaining": formatRemainingTime(info.LimitExpire),
			"LinksCount":    len(links),
			"AllConfigs":    allConfigs,
			"FromCache":     fromCache,
		})
		return
	}

	// ۲) اگر اپلیکیشن فیلترشکن بود -> ساب استاندارد Base64 + هدرهای استاندارد
	a.store.RecordHit(token)

	profileTitle := fmt.Sprintf("%s (%s)", cfg.BrandName, rec.Username)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d",
		info.CurrentUsage, info.LimitUsage, info.LimitExpire))
	w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(profileTitle)))
	w.Header().Set("Profile-Update-Interval", strconv.Itoa(cfg.UpdateInterval))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.txt\"", rec.Username))
	if cfg.SupportURL != "" {
		w.Header().Set("Support-Url", cfg.SupportURL)
	}

	if !active || len(links) == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}

	raw := strings.Join(links, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(encoded))
}

// ───────────── 🔌 API آماده برای اتصال بعدی به VPNShop ─────────────

func (a *App) APISubLinkHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	cfg := a.cfg.Get()

	reqKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if reqKey == "" || reqKey != cfg.APIKey {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		username := strings.TrimSpace(r.URL.Query().Get("username"))
		if username == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "username is required"})
			return
		}
		rec, ok := a.store.GetByUser(username)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success":  true,
			"username": rec.Username,
			"token":    rec.Token,
			"sub_url":  buildSubURL(cfg, r, rec.Token),
		})

	case http.MethodPost:
		var body struct {
			Username string `json:"username"`
			Revoke   bool   `json:"revoke"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Username) == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "invalid payload"})
			return
		}
		username := strings.TrimSpace(body.Username)
		var rec SubRecord
		var err error
		if body.Revoke {
			rec, err = a.store.Revoke(username)
		} else {
			rec, err = a.store.GetOrCreate(username)
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success":  true,
			"username": rec.Username,
			"token":    rec.Token,
			"sub_url":  buildSubURL(cfg, r, rec.Token),
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "method not allowed"})
	}
}

// ───────────── 👨‍💼 پنل مدیریت (Admin) ─────────────

func (a *App) LoginHandler(w http.ResponseWriter, r *http.Request) {
	if a.isAuthed(r) {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}

	tmpl, err := template.ParseFiles("templates/login.html")
	if err != nil {
		http.Error(w, "خطا در بارگذاری صفحه ورود", http.StatusInternalServerError)
		return
	}

	if r.Method == http.MethodPost {
		cfg := a.cfg.Get()
		u := strings.TrimSpace(r.FormValue("username"))
		p := r.FormValue("password")
		if u == cfg.AdminUser && p == cfg.AdminPass {
			tok := a.createSession()
			http.SetCookie(w, &http.Cookie{
				Name:     "gs_session",
				Value:    tok,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
				MaxAge:   86400,
			})
			http.Redirect(w, r, "/admin", http.StatusSeeOther)
			return
		}
		_ = tmpl.Execute(w, map[string]interface{}{"Error": "نام کاربری یا رمز عبور اشتباه است"})
		return
	}

	_ = tmpl.Execute(w, nil)
}

func (a *App) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("gs_session"); err == nil {
		a.sessMu.Lock()
		delete(a.sessions, c.Value)
		a.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "gs_session", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

type adminRow struct {
	RowNum        int
	GuardID       int64
	Username      string
	StatusLabel   string
	BadgeClass    string
	UsageBytes    int64
	UsageText     string
	TimeRemaining string
	CreatedAt     time.Time
	CreatedAtText string
	HasLink       bool
	SubURL        string
	UpdateCount   int
	LastSeenText  string
	InGuard       bool
}

func (a *App) AdminDashboardHandler(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}

	tmpl, err := template.ParseFiles("templates/admin.html")
	if err != nil {
		http.Error(w, "خطا در بارگذاری قالب ادمین", http.StatusInternalServerError)
		return
	}

	forceSync := r.URL.Query().Get("sync") == "1"
	users, syncErr := a.guard.FetchSubscriptions(forceSync)
	records := a.store.AllRecords()
	cfg := a.cfg.Get()

	q := strings.TrimSpace(r.URL.Query().Get("q"))
	qLow := strings.ToLower(q)
	sortBy := strings.TrimSpace(r.URL.Query().Get("sort"))

	seen := make(map[string]bool)
	rows := make([]adminRow, 0, len(users))

	for _, u := range users {
		seen[u.Username] = true
		if qLow != "" && !strings.Contains(strings.ToLower(u.Username), qLow) {
			continue
		}
		info := CachedInfo{
			LimitUsage:   u.LimitUsage,
			CurrentUsage: u.CurrentUsage,
			LimitExpire:  u.LimitExpire,
			Enabled:      u.Enabled,
			Status:       u.Status,
		}
		_, sLabel, bClass := computeStatus(info)
		totalStr := "نامحدود"
		if u.LimitUsage > 0 {
			totalStr = formatBytes(u.LimitUsage)
		}

		createdAt := u.CreatedAt
		row := adminRow{
			GuardID:       u.GuardID,
			Username:      u.Username,
			StatusLabel:   sLabel,
			BadgeClass:    bClass,
			UsageBytes:    u.CurrentUsage,
			UsageText:     fmt.Sprintf("%s / %s", formatBytes(u.CurrentUsage), totalStr),
			TimeRemaining: formatRemainingTime(u.LimitExpire),
			InGuard:       true,
		}

		if rec, ok := records[u.Username]; ok {
			row.HasLink = true
			row.SubURL = buildSubURL(cfg, r, rec.Token)
			row.UpdateCount = rec.UpdateCount
			if createdAt.IsZero() && !rec.CreatedAt.IsZero() {
				createdAt = rec.CreatedAt
			}
			if !rec.LastSeen.IsZero() {
				row.LastSeenText = rec.LastSeen.Local().Format("2006-01-02 15:04")
			} else {
				row.LastSeenText = "هنوز آپدیت نشده"
			}
		}

		row.CreatedAt = createdAt
		if !createdAt.IsZero() {
			row.CreatedAtText = createdAt.Local().Format("2006-01-02 15:04")
		} else {
			row.CreatedAtText = "—"
		}
		rows = append(rows, row)
	}

	// لینک‌هایی که کاربرشان از گارد حذف شده ولی هنوز در استور محلی هستند
	for username, rec := range records {
		if seen[username] {
			continue
		}
		if qLow != "" && !strings.Contains(strings.ToLower(username), qLow) {
			continue
		}
		lastSeen := "هنوز آپدیت نشده"
		if !rec.LastSeen.IsZero() {
			lastSeen = rec.LastSeen.Local().Format("2006-01-02 15:04")
		}
		createdText := "—"
		if !rec.CreatedAt.IsZero() {
			createdText = rec.CreatedAt.Local().Format("2006-01-02 15:04")
		}
		rows = append(rows, adminRow{
			Username:      username,
			StatusLabel:   "حذف از گارد",
			BadgeClass:    "bg-gray-200 text-gray-600",
			UsageBytes:    -1,
			UsageText:     "-",
			TimeRemaining: "-",
			CreatedAt:     rec.CreatedAt,
			CreatedAtText: createdText,
			HasLink:       true,
			SubURL:        buildSubURL(cfg, r, rec.Token),
			UpdateCount:   rec.UpdateCount,
			LastSeenText:  lastSeen,
			InGuard:       false,
		})
	}

	// مرتب‌سازی بر اساس انتخاب ادمین
	sort.SliceStable(rows, func(i, j int) bool {
		switch sortBy {
		case "created_desc":
			if !rows[i].CreatedAt.Equal(rows[j].CreatedAt) {
				return rows[i].CreatedAt.After(rows[j].CreatedAt)
			}
			if rows[i].GuardID != rows[j].GuardID {
				return rows[i].GuardID > rows[j].GuardID
			}
			return rows[i].Username < rows[j].Username

		case "created_asc":
			if rows[i].CreatedAt.IsZero() != rows[j].CreatedAt.IsZero() {
				return !rows[i].CreatedAt.IsZero()
			}
			if !rows[i].CreatedAt.Equal(rows[j].CreatedAt) {
				return rows[i].CreatedAt.Before(rows[j].CreatedAt)
			}
			if rows[i].GuardID != rows[j].GuardID {
				return rows[i].GuardID < rows[j].GuardID
			}
			return rows[i].Username < rows[j].Username

		case "updates_desc":
			if rows[i].UpdateCount != rows[j].UpdateCount {
				return rows[i].UpdateCount > rows[j].UpdateCount
			}
			if rows[i].HasLink != rows[j].HasLink {
				return rows[i].HasLink
			}
			return rows[i].Username < rows[j].Username

		case "updates_asc":
			if rows[i].UpdateCount != rows[j].UpdateCount {
				return rows[i].UpdateCount < rows[j].UpdateCount
			}
			return rows[i].Username < rows[j].Username

		case "usage_desc":
			if rows[i].UsageBytes != rows[j].UsageBytes {
				return rows[i].UsageBytes > rows[j].UsageBytes
			}
			return rows[i].Username < rows[j].Username

		case "usage_asc":
			if rows[i].UsageBytes != rows[j].UsageBytes {
				return rows[i].UsageBytes < rows[j].UsageBytes
			}
			return rows[i].Username < rows[j].Username

		default:
			if rows[i].HasLink != rows[j].HasLink {
				return rows[i].HasLink
			}
			return rows[i].Username < rows[j].Username
		}
	})

	// شماره‌گذاری ردیف از ۱ تا انتها پس از مرتب‌سازی
	for i := range rows {
		rows[i].RowNum = i + 1
	}

	flash := ""
	switch r.URL.Query().Get("msg") {
	case "created":
		flash = "✅ لینک ساب اختصاصی ساخته شد"
	case "created_all":
		flash = "✅ برای تمام کاربران گارد لینک ساب اختصاصی ساخته شد"
	case "revoked":
		flash = "🔄 لینک قبلی باطل شد و لینک جدید ساخته شد"
	case "deleted":
		flash = "🗑️ لینک ساب اختصاصی حذف شد (کاربر در گارد دست‌نخورده ماند)"
	case "settings_saved":
		flash = "✅ تنظیمات ذخیره شد"
	}

	lastSync, lastErr := a.guard.LastSync()
	if syncErr != nil {
		lastErr = syncErr.Error()
	}
	lastSyncStr := "انجام نشده"
	if !lastSync.IsZero() {
		lastSyncStr = lastSync.Local().Format("15:04:05")
	}

	_ = tmpl.Execute(w, map[string]interface{}{
		"Config":       cfg,
		"Rows":         rows,
		"SearchQuery":  q,
		"SortBy":       sortBy,
		"TotalGuard":   len(users),
		"TotalLinks":   a.store.Count(),
		"LastSyncText": lastSyncStr,
		"GuardError":   lastErr,
		"Flash":        flash,
	})
}

func (a *App) CreateLinkHandler(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) || r.Method != http.MethodPost {
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	q := strings.TrimSpace(r.FormValue("q"))
	sortBy := strings.TrimSpace(r.FormValue("sort"))
	if username != "" {
		_, _ = a.store.GetOrCreate(username)
	}
	http.Redirect(w, r, adminRedirectURL("created", q, sortBy), http.StatusSeeOther)
}

func (a *App) CreateAllLinksHandler(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) || r.Method != http.MethodPost {
		return
	}
	users, err := a.guard.FetchSubscriptions(true)
	if err == nil {
		for _, u := range users {
			_, _ = a.store.GetOrCreate(u.Username)
		}
	}
	http.Redirect(w, r, "/admin?msg=created_all", http.StatusSeeOther)
}

func (a *App) RevokeLinkHandler(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) || r.Method != http.MethodPost {
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	q := strings.TrimSpace(r.FormValue("q"))
	sortBy := strings.TrimSpace(r.FormValue("sort"))
	if username != "" {
		_, _ = a.store.Revoke(username)
	}
	http.Redirect(w, r, adminRedirectURL("revoked", q, sortBy), http.StatusSeeOther)
}

func (a *App) DeleteLinkHandler(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) || r.Method != http.MethodPost {
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	q := strings.TrimSpace(r.FormValue("q"))
	sortBy := strings.TrimSpace(r.FormValue("sort"))
	if username != "" {
		_ = a.store.Delete(username)
	}
	http.Redirect(w, r, adminRedirectURL("deleted", q, sortBy), http.StatusSeeOther)
}

func (a *App) SaveSettingsHandler(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) || r.Method != http.MethodPost {
		return
	}

	interval, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("update_interval")))
	if interval <= 0 {
		interval = 12
	}

	_ = a.cfg.Update(func(c *Config) {
		c.Domain = strings.TrimSpace(r.FormValue("domain"))
		c.BrandName = strings.TrimSpace(r.FormValue("brand_name"))
		c.SupportURL = strings.TrimSpace(r.FormValue("support_url"))
		c.UpdateInterval = interval
		c.GuardURL = strings.TrimSpace(r.FormValue("guard_url"))
		if key := strings.TrimSpace(r.FormValue("guard_api_key")); key != "" {
			c.GuardAPIKey = key
		}
		if u := strings.TrimSpace(r.FormValue("admin_user")); u != "" {
			c.AdminUser = u
		}
		if p := r.FormValue("admin_pass"); p != "" {
			c.AdminPass = p
		}
	})

	http.Redirect(w, r, "/admin?sync=1&msg=settings_saved", http.StatusSeeOther)
}

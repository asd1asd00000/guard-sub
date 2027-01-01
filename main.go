package main

import (
	"log"
	"net/http"
	"os"
)

func main() {
	cfgPath := os.Getenv("CONFIG_PATH")
	if cfgPath == "" {
		cfgPath = "./config.json"
	}

	cfgMgr, err := LoadConfig(cfgPath)
	if err != nil {
		log.Fatalf("خطا در بارگذاری config.json: %v", err)
	}

	store, err := NewStore("./data/store.json")
	if err != nil {
		log.Fatalf("خطا در بارگذاری store.json: %v", err)
	}

	guard := NewGuardClient(cfgMgr)
	app := NewApp(cfgMgr, store, guard)

	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	http.HandleFunc("/sub/", app.SubHandler)
	http.HandleFunc("/api/sub-link", app.APISubLinkHandler)

	http.HandleFunc("/admin/login", app.LoginHandler)
	http.HandleFunc("/admin/logout", app.LogoutHandler)
	http.HandleFunc("/admin/action/create", app.CreateLinkHandler)
	http.HandleFunc("/admin/action/create-all", app.CreateAllLinksHandler)
	http.HandleFunc("/admin/action/revoke", app.RevokeLinkHandler)
	http.HandleFunc("/admin/action/delete", app.DeleteLinkHandler)
	http.HandleFunc("/admin/settings", app.SaveSettingsHandler)
	http.HandleFunc("/admin", app.AdminDashboardHandler)

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	port := ":" + cfgMgr.Get().Port
	log.Printf("🚀 سرویس Guard-Sub روی پورت %s اجرا شد", port)
	if err := http.ListenAndServe(port, nil); err != nil {
		log.Fatalf("خطای سرور: %v", err)
	}
}

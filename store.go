package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type CachedInfo struct {
	LimitUsage   int64  `json:"limit_usage"`
	CurrentUsage int64  `json:"current_usage"`
	LimitExpire  int64  `json:"limit_expire"`
	Enabled      bool   `json:"enabled"`
	Status       string `json:"status"`
}

type SubRecord struct {
	Username    string     `json:"username"`
	Token       string     `json:"token"`
	CreatedAt   time.Time  `json:"created_at"`
	LastSeen    time.Time  `json:"last_seen"`
	UpdateCount int        `json:"update_count"`
	CachedLinks []string   `json:"cached_links,omitempty"`
	CachedInfo  CachedInfo `json:"cached_info"`
	CachedAt    time.Time  `json:"cached_at"`
}

type Store struct {
	mu      sync.RWMutex
	path    string
	byUser  map[string]*SubRecord
	byToken map[string]*SubRecord
}

func NewStore(path string) (*Store, error) {
	s := &Store{
		path:    path,
		byUser:  make(map[string]*SubRecord),
		byToken: make(map[string]*SubRecord),
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err == nil && len(data) > 0 {
		var list []*SubRecord
		if jerr := json.Unmarshal(data, &list); jerr == nil {
			for _, rec := range list {
				if rec != nil && rec.Username != "" && rec.Token != "" {
					s.byUser[rec.Username] = rec
					s.byToken[rec.Token] = rec
				}
			}
		}
	}

	return s, nil
}

func (s *Store) newUniqueTokenLocked() string {
	for {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		tok := hex.EncodeToString(b)
		if _, exists := s.byToken[tok]; !exists {
			return tok
		}
	}
}

func (s *Store) saveLocked() error {
	list := make([]*SubRecord, 0, len(s.byUser))
	for _, rec := range s.byUser {
		list = append(list, rec)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func copyRecord(r *SubRecord) SubRecord {
	cp := *r
	if len(r.CachedLinks) > 0 {
		cp.CachedLinks = make([]string, len(r.CachedLinks))
		copy(cp.CachedLinks, r.CachedLinks)
	}
	return cp
}

func (s *Store) GetByUser(username string) (SubRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.byUser[username]
	if !ok {
		return SubRecord{}, false
	}
	return copyRecord(rec), true
}

func (s *Store) GetByToken(token string) (SubRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.byToken[token]
	if !ok {
		return SubRecord{}, false
	}
	return copyRecord(rec), true
}

func (s *Store) GetOrCreate(username string) (SubRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if rec, ok := s.byUser[username]; ok {
		return copyRecord(rec), nil
	}

	rec := &SubRecord{
		Username:  username,
		Token:     s.newUniqueTokenLocked(),
		CreatedAt: time.Now().UTC(),
	}
	s.byUser[username] = rec
	s.byToken[rec.Token] = rec

	if err := s.saveLocked(); err != nil {
		return SubRecord{}, err
	}
	return copyRecord(rec), nil
}

func (s *Store) Revoke(username string) (SubRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byUser[username]
	if !ok {
		rec = &SubRecord{
			Username:  username,
			CreatedAt: time.Now().UTC(),
		}
		s.byUser[username] = rec
	} else {
		delete(s.byToken, rec.Token)
	}

	rec.Token = s.newUniqueTokenLocked()
	rec.UpdateCount = 0
	s.byToken[rec.Token] = rec

	if err := s.saveLocked(); err != nil {
		return SubRecord{}, err
	}
	return copyRecord(rec), nil
}

func (s *Store) Delete(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byUser[username]
	if !ok {
		return nil
	}
	delete(s.byToken, rec.Token)
	delete(s.byUser, username)
	return s.saveLocked()
}

func (s *Store) UpdateCache(username string, links []string, info CachedInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byUser[username]
	if !ok {
		return
	}
	cp := make([]string, len(links))
	copy(cp, links)
	rec.CachedLinks = cp
	rec.CachedInfo = info
	rec.CachedAt = time.Now().UTC()
	_ = s.saveLocked()
}

func (s *Store) RecordHit(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byToken[token]
	if !ok {
		return
	}
	rec.UpdateCount++
	rec.LastSeen = time.Now().UTC()
	_ = s.saveLocked()
}

func (s *Store) AllRecords() map[string]SubRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[string]SubRecord, len(s.byUser))
	for k, v := range s.byUser {
		out[k] = copyRecord(v)
	}
	return out
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byUser)
}

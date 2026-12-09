// Package store indirilen JS / map iceriklerini icerik hash'iyle (md5, bash ile ayni)
// gecici bir klasorde tutar. Buyuk taramalarda bellek sismesin diye icerik diskte durur;
// analiz bitince silinir. Close klasoru tamamen kaldirir (Ctrl+C dahil).
package store

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Store icerik deposu (goroutine-safe).
type Store struct {
	dir  string
	mu   sync.Mutex
	have map[string]bool
}

// New gecici klasor olusturur.
func New() (*Store, error) {
	dir, err := os.MkdirTemp("", "gong.")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "maps"), 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, have: map[string]bool{}}, nil
}

// Hash icerigin md5 hex'i.
func Hash(b []byte) string {
	s := md5.Sum(b)
	return hex.EncodeToString(s[:])
}

// Put icerigi kaydeder; ayni icerik zaten varsa existed=true.
func (s *Store) Put(b []byte) (hash string, existed bool, err error) {
	hash = Hash(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.have[hash] {
		return hash, true, nil
	}
	if err := os.WriteFile(s.path(hash), b, 0o600); err != nil {
		return "", false, err
	}
	s.have[hash] = true
	return hash, false, nil
}

// PutMap source map dosyasini (KEEP_JS icin) saklar.
func (s *Store) PutMap(b []byte) (string, error) {
	h := Hash(b)
	return h, os.WriteFile(filepath.Join(s.dir, "maps", h+".map"), b, 0o600)
}

// Get icerigi okur.
func (s *Store) Get(hash string) ([]byte, error) { return os.ReadFile(s.path(hash)) }

// Remove icerigi siler (analiz sonrasi; KEEP_JS=0).
func (s *Store) Remove(hash string) { _ = os.Remove(s.path(hash)) }

// Hashes kayitli tum hash'ler (sirali).
func (s *Store) Hashes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.have))
	for h := range s.have {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Len kayitli icerik sayisi.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.have)
}

func (s *Store) path(h string) string { return filepath.Join(s.dir, h+".js") }

// CopyTo tum JS ve map dosyalarini hedef klasore kopyalar (KEEP_JS=1).
func (s *Store) CopyTo(dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(s.dir, p)
		out := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		return os.WriteFile(out, b, 0o644)
	})
}

// Close gecici klasoru siler.
func (s *Store) Close() error { return os.RemoveAll(s.dir) }

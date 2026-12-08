package acme

import (
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	http01TTL        = 10 * time.Minute
	maxHTTP01Entries = 256
)

type http01Entry struct {
	domain, keyAuth string
	expires         time.Time
}

// http01Store 实现 lego 的 challenge.Provider：只把 token 放进内存，
// 由代理的 80 端口监听回答验证请求，lego 自己不监听任何端口。
type http01Store struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[string]http01Entry
}

func newHTTP01Store(now func() time.Time) *http01Store {
	return &http01Store{now: now, m: make(map[string]http01Entry)}
}

func (s *http01Store) Present(domain, token, keyAuth string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.purgeLocked(now)
	if len(s.m) >= maxHTTP01Entries {
		return errors.New("待验证的 HTTP-01 挑战过多")
	}
	s.m[token] = http01Entry{domain: strings.ToLower(domain), keyAuth: keyAuth, expires: now.Add(http01TTL)}
	return nil
}

func (s *http01Store) CleanUp(domain, token, keyAuth string) error {
	s.mu.Lock()
	delete(s.m, token)
	s.mu.Unlock()
	return nil
}

func (s *http01Store) purgeLocked(now time.Time) {
	for k, e := range s.m {
		if !now.Before(e.expires) {
			delete(s.m, k)
		}
	}
}

func (s *http01Store) lookup(host, token string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[token]
	if !ok {
		return "", false
	}
	if !s.now().Before(e.expires) {
		delete(s.m, token)
		return "", false
	}
	if e.domain != strings.ToLower(strings.TrimSuffix(host, ".")) {
		return "", false
	}
	return e.keyAuth, true
}

// HTTP01Handler 供 proxy.Options.ACMEChallenge 使用。
func (m *Manager) HTTP01Handler(host, token string) (string, bool) {
	return m.http01.lookup(host, token)
}

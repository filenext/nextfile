package services

import (
	"sync"
	"time"

	"github.com/filenext/nextfile/internal/config"
)

type LoginLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	locked   map[string]time.Time
	cfg      *config.Config
}

func NewLoginLimiter(cfg *config.Config) *LoginLimiter {
	return &LoginLimiter{
		failures: make(map[string][]time.Time),
		locked:   make(map[string]time.Time),
		cfg:      cfg,
	}
}

func (l *LoginLimiter) Key(username, ip string) string {
	return username + "@" + ip
}

func (l *LoginLimiter) AssertAllowed(username, ip string) (locked bool, waitSec int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := l.Key(username, ip)
	if until, ok := l.locked[key]; ok && until.After(time.Now()) {
		return true, int(until.Sub(time.Now()).Seconds()) + 1
	}
	return false, 0
}

func (l *LoginLimiter) RecordFailure(username, ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := l.Key(username, ip)
	now := time.Now()
	window := time.Duration(max(30, l.cfg.LoginWindowSeconds)) * time.Second
	maxAttempts := max(3, l.cfg.LoginMaxAttempts)
	lockSec := time.Duration(max(60, l.cfg.LoginLockSeconds)) * time.Second

	var q []time.Time
	for _, t := range l.failures[key] {
		if now.Sub(t) <= window {
			q = append(q, t)
		}
	}
	q = append(q, now)
	l.failures[key] = q
	if len(q) >= maxAttempts {
		l.locked[key] = now.Add(lockSec)
		l.failures[key] = nil
		return true
	}
	return false
}

func (l *LoginLimiter) Clear(username, ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := l.Key(username, ip)
	delete(l.failures, key)
	delete(l.locked, key)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

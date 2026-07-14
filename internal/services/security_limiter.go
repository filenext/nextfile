package services

import (
	"sync"
	"time"

	"github.com/filenext/nextfile/internal/settings"
	"gorm.io/gorm"
)

type SecurityLoginLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	locked   map[string]time.Time
	db       *gorm.DB
}

func NewSecurityLoginLimiter(db *gorm.DB) *SecurityLoginLimiter {
	return &SecurityLoginLimiter{
		failures: make(map[string][]time.Time),
		locked:   make(map[string]time.Time),
		db:       db,
	}
}

func (l *SecurityLoginLimiter) sec() settings.Security {
	return settings.LoadSecurity(l.db)
}

func (l *SecurityLoginLimiter) AssertAllowed(ip string) (locked bool, waitSec int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.locked[ip]; ok && until.After(time.Now()) {
		return true, int(until.Sub(time.Now()).Seconds()) + 1
	}
	return false, 0
}

func (l *SecurityLoginLimiter) RecordFailure(ip string) bool {
	sec := l.sec()
	window := time.Duration(max(30, sec.LoginFailWindowSec)) * time.Second
	maxAttempts := max(1, sec.LoginFailMax)
	lockSec := time.Duration(max(60, sec.LoginBanSec)) * time.Second

	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var q []time.Time
	for _, t := range l.failures[ip] {
		if now.Sub(t) <= window {
			q = append(q, t)
		}
	}
	q = append(q, now)
	l.failures[ip] = q
	if len(q) >= maxAttempts {
		l.locked[ip] = now.Add(lockSec)
		l.failures[ip] = nil
		return true
	}
	return false
}

func (l *SecurityLoginLimiter) Clear(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
	delete(l.locked, ip)
}

// IPRateLimiter 是基于滑动窗口的按 IP 请求限流器，用于保护公开接口
// （如验证码生成）免于被脚本高频刷取。
type IPRateLimiter struct {
	mu     sync.Mutex
	hits   map[string][]time.Time
	max    int
	window time.Duration
}

func NewIPRateLimiter(max int, window time.Duration) *IPRateLimiter {
	return &IPRateLimiter{
		hits:   make(map[string][]time.Time),
		max:    max,
		window: window,
	}
}

// Allow 记录一次来自 ip 的请求，若窗口内请求数未超过上限则返回 true。
func (l *IPRateLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var q []time.Time
	for _, t := range l.hits[ip] {
		if now.Sub(t) <= l.window {
			q = append(q, t)
		}
	}
	if len(q) >= l.max {
		l.hits[ip] = q
		return false
	}
	q = append(q, now)
	l.hits[ip] = q
	return true
}

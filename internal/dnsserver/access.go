package dnsserver

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// clientMatcher matches clients by IP, CIDR or ClientID
type clientMatcher struct {
	ips      map[netip.Addr]bool
	prefixes []netip.Prefix
	ids      map[string]bool
}

func newClientMatcher(list []string) *clientMatcher {
	m := &clientMatcher{ips: map[netip.Addr]bool{}, ids: map[string]bool{}}
	for _, raw := range list {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if a, err := netip.ParseAddr(v); err == nil {
			m.ips[a.Unmap()] = true
		} else if p, err := netip.ParsePrefix(v); err == nil {
			m.prefixes = append(m.prefixes, p.Masked())
		} else {
			m.ids[strings.ToLower(v)] = true
		}
	}
	return m
}

func (m *clientMatcher) empty() bool {
	return m == nil || (len(m.ips) == 0 && len(m.prefixes) == 0 && len(m.ids) == 0)
}

func (m *clientMatcher) match(addr netip.Addr, clientID string) bool {
	if m == nil {
		return false
	}
	if clientID != "" && m.ids[clientID] {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	if m.ips[addr] {
		return true
	}
	for _, p := range m.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// hostMatcher matches query names refused outright ("blocked hosts")
type hostMatcher struct {
	exact    map[string]bool
	suffixes []string // "*.example.com" → ".example.com"
}

func newHostMatcher(list []string) *hostMatcher {
	m := &hostMatcher{exact: map[string]bool{}}
	for _, raw := range list {
		v := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		switch {
		case v == "":
		case strings.HasPrefix(v, "*."):
			m.suffixes = append(m.suffixes, v[1:])
		default:
			m.exact[v] = true
		}
	}
	return m
}

func (m *hostMatcher) match(domain string) bool {
	if m == nil {
		return false
	}
	if m.exact[domain] {
		return true
	}
	for _, s := range m.suffixes {
		if strings.HasSuffix(domain, s) {
			return true
		}
	}
	return false
}

// RateLimiter limits queries per second per client (token bucket)
type RateLimiter struct {
	limit   atomic.Int64
	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
	lastGC  time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewRateLimiter creates a limiter; rps <= 0 disables it
func NewRateLimiter(rps int) *RateLimiter {
	rl := &RateLimiter{buckets: map[netip.Addr]*bucket{}, lastGC: time.Now()}
	rl.limit.Store(int64(rps))
	return rl
}

// SetLimit changes the limit at runtime
func (rl *RateLimiter) SetLimit(rps int) { rl.limit.Store(int64(rps)) }

// Allow reports whether a query from addr is within the limit
func (rl *RateLimiter) Allow(addr netip.Addr) bool {
	limit := float64(rl.limit.Load())
	if limit <= 0 || !addr.IsValid() {
		return true
	}
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if now.Sub(rl.lastGC) > time.Minute {
		for k, b := range rl.buckets {
			if now.Sub(b.last) > time.Minute {
				delete(rl.buckets, k)
			}
		}
		rl.lastGC = now
	}
	b := rl.buckets[addr]
	if b == nil {
		b = &bucket{tokens: limit, last: now}
		rl.buckets[addr] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * limit
	if b.tokens > limit {
		b.tokens = limit
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

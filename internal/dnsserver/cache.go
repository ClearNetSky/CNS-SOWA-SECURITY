package dnsserver

import (
	"container/list"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	// staleTTL is the TTL of answers served from an expired cache entry
	staleTTL = 10
	// maxStale is how long an expired entry may still be served
	maxStale = 24 * time.Hour
	// failureTTL is how long a domain that cannot be resolved is not asked for
	// again: programs repeat such queries, and every one takes seconds (RFC 9520)
	failureTTL = 5
)

type cacheEntry struct {
	key     string
	msg     *dns.Msg // never modified after insertion
	stored  time.Time
	expires time.Time
}

// Cache is an LRU cache of upstream responses
type Cache struct {
	mu     sync.Mutex
	max    int
	ll     *list.List
	m      map[string]*list.Element
	hits   atomic.Int64
	misses atomic.Int64
}

// NewCache creates a cache holding at most max responses
func NewCache(max int) *Cache {
	if max <= 0 {
		max = 10000
	}
	return &Cache{max: max, ll: list.New(), m: make(map[string]*list.Element)}
}

// cacheKey identifies a response: name, type, class, DNSSEC bits and the
// upstream group (per-client upstreams may answer differently)
func cacheKey(req *dns.Msg, group string) string {
	q := req.Question[0]
	var b strings.Builder
	b.Grow(len(q.Name) + len(group) + 16)
	b.WriteString(strings.ToLower(q.Name))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(int(q.Qtype)))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(int(q.Qclass)))
	if opt := req.IsEdns0(); opt != nil && opt.Do() {
		b.WriteString("|do")
	}
	if req.CheckingDisabled {
		b.WriteString("|cd")
	}
	b.WriteByte('|')
	b.WriteString(group)
	return b.String()
}

// Get returns a copy of a cached response with TTLs adjusted to the time
// spent in the cache. fresh is false for expired entries (served only with
// optimistic caching or when every upstream fails).
func (c *Cache) Get(key string) (msg *dns.Msg, fresh, ok bool) {
	now := time.Now()
	c.mu.Lock()
	el, found := c.m[key]
	if !found {
		c.mu.Unlock()
		c.misses.Add(1)
		return nil, false, false
	}
	e := el.Value.(*cacheEntry)
	if age := now.Sub(e.expires); age > maxStale || age >= 0 && failed(e.msg) {
		c.ll.Remove(el)
		delete(c.m, key)
		c.mu.Unlock()
		c.misses.Add(1)
		return nil, false, false
	}
	c.ll.MoveToFront(el)
	c.mu.Unlock()

	fresh = now.Before(e.expires)
	if fresh {
		c.hits.Add(1)
	} else {
		c.misses.Add(1)
	}
	out := e.msg.Copy()
	elapsed := uint32(now.Sub(e.stored) / time.Second)
	adjust := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			switch {
			case !fresh:
				h.Ttl = staleTTL
			case h.Ttl > elapsed:
				h.Ttl -= elapsed
			default:
				h.Ttl = 1
			}
		}
	}
	adjust(out.Answer)
	adjust(out.Ns)
	adjust(out.Extra)
	return out, fresh, true
}

// Set stores a response. TTLs are clamped to [minTTL, maxTTL]; the entry
// lives as long as the shortest TTL.
func (c *Cache) Set(key string, msg *dns.Msg, minTTL, maxTTL uint32) {
	if !cacheable(msg) {
		return
	}
	m := msg.Copy()
	ttl := uint32(0)
	first := true
	clamp := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl < minTTL {
				h.Ttl = minTTL
			}
			if maxTTL > 0 && h.Ttl > maxTTL {
				h.Ttl = maxTTL
			}
			if first || h.Ttl < ttl {
				ttl, first = h.Ttl, false
			}
		}
	}
	clamp(m.Answer)
	if len(m.Answer) == 0 {
		clamp(m.Ns)
		if first {
			ttl = minTTL
		}
	}
	// A SOA record belongs to negative answers, also behind a CNAME: it says
	// how long the name or the type may be regarded as missing (RFC 2308)
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			ttl = min(ttl, max(min(soa.Hdr.Ttl, soa.Minttl), minTTL))
		}
	}
	if failed(m) {
		ttl = failureTTL
	}
	if ttl == 0 {
		return
	}
	now := time.Now()
	e := &cacheEntry{key: key, msg: m, stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.m[key]; ok {
		if failed(m) && !failed(el.Value.(*cacheEntry).msg) {
			return // the old answer is more useful
		}
		el.Value = e
		c.ll.MoveToFront(el)
		return
	}
	c.m[key] = c.ll.PushFront(e)
	for c.ll.Len() > c.max {
		last := c.ll.Back()
		c.ll.Remove(last)
		delete(c.m, last.Value.(*cacheEntry).key)
	}
}

// cacheable reports whether a response may be cached
func cacheable(m *dns.Msg) bool {
	if m == nil || m.Truncated || len(m.Question) != 1 {
		return false
	}
	switch m.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeServerFailure:
		return true
	}
	return false
}

// failed reports whether the servers could not resolve the domain
func failed(m *dns.Msg) bool { return m.Rcode == dns.RcodeServerFailure }

// Resize changes the capacity
func (c *Cache) Resize(max int) {
	if max <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.max = max
	for c.ll.Len() > c.max {
		last := c.ll.Back()
		c.ll.Remove(last)
		delete(c.m, last.Value.(*cacheEntry).key)
	}
}

// Clear removes every entry
func (c *Cache) Clear() {
	c.mu.Lock()
	c.ll.Init()
	c.m = make(map[string]*list.Element)
	c.mu.Unlock()
	c.hits.Store(0)
	c.misses.Store(0)
}

// CacheStats describes the cache
type CacheStats struct {
	Entries  int     `json:"entries"`
	Capacity int     `json:"capacity"`
	Hits     int64   `json:"hits"`
	Misses   int64   `json:"misses"`
	HitRate  float64 `json:"hit_rate"`
}

// Stats returns cache statistics
func (c *Cache) Stats() CacheStats {
	c.mu.Lock()
	s := CacheStats{Entries: c.ll.Len(), Capacity: c.max}
	c.mu.Unlock()
	s.Hits, s.Misses = c.hits.Load(), c.misses.Load()
	if total := s.Hits + s.Misses; total > 0 {
		s.HitRate = float64(s.Hits) * 100 / float64(total)
	}
	return s
}

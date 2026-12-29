// Package stats aggregates DNS query statistics into hourly and daily
// buckets and keeps the query log.
package stats

import (
	"encoding/json"
	"log"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
)

const (
	statsVersion = 2

	hourUnitTop = 200  // top entries kept per closed hourly bucket
	dayUnitTop  = 1000 // top entries kept per closed daily bucket
	liveMapMax  = 50000
	maxClients  = 2000
)

// upstreamStat counts queries answered by one upstream
type upstreamStat struct {
	Count     int64   `json:"count"`
	Errors    int64   `json:"errors"`
	TimeSumMs float64 `json:"time_sum_ms"`
}

// unit is one statistics bucket (an hour or a day)
type unit struct {
	Start        int64   `json:"start"` // unix seconds
	Total        int64   `json:"total"`
	Blocked      int64   `json:"blocked"`
	SafeBrowsing int64   `json:"safebrowsing"`
	Parental     int64   `json:"parental"`
	SafeSearch   int64   `json:"safesearch"`
	Rewritten    int64   `json:"rewritten"`
	Cached       int64   `json:"cached"`
	Errors       int64   `json:"errors"`
	Refused      int64   `json:"refused"`
	TimeSumMs    float64 `json:"time_sum_ms"`
	TimeCount    int64   `json:"time_count"`

	Domains        map[string]int64         `json:"domains,omitempty"`
	BlockedDomains map[string]int64         `json:"blocked_domains,omitempty"`
	Clients        map[string]int64         `json:"clients,omitempty"`
	Services       map[string]int64         `json:"services,omitempty"`
	Reasons        map[string]int64         `json:"reasons,omitempty"`
	QTypes         map[string]int64         `json:"qtypes,omitempty"`
	Upstreams      map[string]*upstreamStat `json:"upstreams,omitempty"`
}

func newUnit(start int64) *unit {
	return &unit{Start: start}
}

func inc(m *map[string]int64, key string) {
	if key == "" {
		return
	}
	if *m == nil {
		*m = make(map[string]int64)
	}
	(*m)[key]++
	if len(*m) > liveMapMax {
		dropRarest(*m, liveMapMax*4/5)
	}
}

// dropRarest removes rare names until size are left. The size must be clearly
// below the limit that triggers it: otherwise every further new name would
// scan the whole map again.
func dropRarest(m map[string]int64, size int) {
	for limit := int64(1); len(m) > size; limit *= 2 {
		for k, v := range m {
			if v <= limit && len(m) > size {
				delete(m, k)
			}
		}
	}
}

func (u *unit) add(e *Entry) {
	u.Total++
	switch e.Status {
	case StatusBlocked:
		u.Blocked++
		inc(&u.BlockedDomains, e.Domain)
		inc(&u.Reasons, e.Reason)
		switch e.Reason {
		case "safebrowsing":
			u.SafeBrowsing++
		case "parental", "schedule":
			u.Parental++
		}
		inc(&u.Services, e.Service)
	case StatusSafeSearch:
		u.SafeSearch++
	case StatusRewritten:
		u.Rewritten++
	case StatusError:
		u.Errors++
	case StatusRefused:
		u.Refused++
	}
	if e.Cached {
		u.Cached++
	}
	if e.Status != StatusRefused {
		u.TimeSumMs += e.ElapsedMs
		u.TimeCount++
	}
	inc(&u.Domains, e.Domain)
	inc(&u.Clients, e.device())
	inc(&u.QTypes, e.QType)
	if e.Upstream != "" && !e.Cached {
		if u.Upstreams == nil {
			u.Upstreams = make(map[string]*upstreamStat)
		}
		us := u.Upstreams[e.Upstream]
		if us == nil {
			us = &upstreamStat{}
			u.Upstreams[e.Upstream] = us
		}
		us.Count++
		us.TimeSumMs += e.ElapsedMs
		if e.Status == StatusError {
			us.Errors++
		}
	}
}

// clone returns an independent copy
func (u *unit) clone() *unit {
	c := *u
	for _, m := range []*map[string]int64{&c.Domains, &c.BlockedDomains, &c.Clients, &c.Services, &c.Reasons, &c.QTypes} {
		*m = maps.Clone(*m)
	}
	c.Upstreams = maps.Clone(u.Upstreams)
	for k, v := range c.Upstreams {
		s := *v
		c.Upstreams[k] = &s
	}
	return &c
}

// view returns buckets that can be read without holding the lock: only the
// last one still changes, so only that one is copied
func view(units []*unit) []*unit {
	out := slices.Clone(units)
	if n := len(out); n > 0 {
		out[n-1] = out[n-1].clone()
	}
	return out
}

// trim keeps only the top n entries of every map (closed buckets)
func (u *unit) trim(n int) {
	u.Domains = topMap(u.Domains, n)
	u.BlockedDomains = topMap(u.BlockedDomains, n)
	u.Clients = topMap(u.Clients, n)
}

func topMap(m map[string]int64, n int) map[string]int64 {
	if len(m) <= n {
		return m
	}
	kv := sortedKV(m)
	out := make(map[string]int64, n)
	for _, e := range kv[:n] {
		out[e.Name] = e.Count
	}
	return out
}

// KV is a name with a count
type KV struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

func sortedKV(m map[string]int64) []KV {
	kv := make([]KV, 0, len(m))
	for k, v := range m {
		kv = append(kv, KV{k, v})
	}
	sort.Slice(kv, func(i, j int) bool {
		if kv[i].Count != kv[j].Count {
			return kv[i].Count > kv[j].Count
		}
		return kv[i].Name < kv[j].Name
	})
	return kv
}

// RuntimeClient is a client seen by the DNS server
type RuntimeClient struct {
	IP       string    `json:"ip"`
	Name     string    `json:"name,omitempty"`
	ClientID string    `json:"client_id,omitempty"`
	LastSeen time.Time `json:"last_seen"`
	Queries  int64     `json:"queries"`
	Blocked  int64     `json:"blocked"`
}

// Collector aggregates statistics and stores the query log
type Collector struct {
	mu        sync.Mutex
	dir       string
	enabled   bool
	retention int // days
	anonymize bool
	hours     []*unit // oldest first; the last one is the current hour
	days      []*unit // oldest first; the last one is today
	clients   map[string]*RuntimeClient
	dirty     bool

	ql *queryLog

	sumMu    sync.Mutex
	sumCache map[string]cachedSummary

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

type cachedSummary struct {
	at time.Time
	s  *Summary
}

// NewCollector creates a collector storing its files in dir
func NewCollector(dir string, cfg *config.Config) *Collector {
	c := &Collector{
		dir:      dir,
		clients:  make(map[string]*RuntimeClient),
		sumCache: make(map[string]cachedSummary),
		stop:     make(chan struct{}),
	}
	snap := cfg.Snapshot()
	c.ql = newQueryLog(filepath.Join(dir, "querylog.jsonl"), snap.QueryLog.MaxEntries)
	c.Apply(snap)
	c.load()
	c.ql.load(filepath.Join(dir, "querylog.json"))
	return c
}

// Apply updates the collector settings from a configuration snapshot
func (c *Collector) Apply(snap *config.Config) {
	c.mu.Lock()
	c.enabled = snap.Stats.Enabled
	c.retention = snap.Stats.RetentionDays
	if c.retention <= 0 {
		c.retention = 7
	}
	if c.retention > 365 {
		c.retention = 365
	}
	c.anonymize = snap.QueryLog.AnonymizeClientIP
	c.pruneLocked(time.Now())
	c.mu.Unlock()

	c.ql.mu.Lock()
	c.ql.enabled = snap.QueryLog.Enabled
	c.ql.resizeLocked(snap.QueryLog.MaxEntries)
	c.ql.mu.Unlock()
	c.invalidate()
}

// Start launches periodic persistence. The query log only grows by the new
// entries; the statistics are written completely and therefore less often,
// which is kind to memory cards.
func (c *Collector) Start() {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for n := 1; ; n++ {
			select {
			case <-c.stop:
				return
			case <-t.C:
				c.ql.save()
				if n%3 == 0 {
					c.save()
				}
			}
		}
	}()
}

// Stop persists everything
func (c *Collector) Stop() {
	c.stopOnce.Do(func() { close(c.stop) })
	c.wg.Wait()
	c.save()
	c.ql.save()
}

// Record adds a query to the statistics and the query log
func (c *Collector) Record(e Entry) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	c.mu.Lock()
	if c.anonymize {
		if ip := net.ParseIP(e.Client); ip != nil {
			e.Client = netutil.AnonymizeIP(ip).String()
		}
	}
	key := e.device()
	stranger := e.Reason == ReasonOutside // not a device of this network
	if key != "" && !stranger {
		rc := c.clients[key]
		if rc == nil {
			if len(c.clients) >= maxClients {
				c.evictClientLocked()
			}
			rc = &RuntimeClient{IP: e.Client, ClientID: e.ClientID}
			c.clients[key] = rc
		}
		rc.IP = e.Client // devices with a ClientID move between networks
		rc.LastSeen = e.Time
		rc.Queries++
		if e.Status == StatusBlocked {
			rc.Blocked++
		}
		if e.ClientName != "" {
			rc.Name = e.ClientName
		}
	}
	if c.enabled && !stranger {
		h, d := c.currentUnitsLocked(e.Time)
		h.add(&e)
		d.add(&e)
		c.dirty = true
	}
	c.mu.Unlock()

	c.ql.mu.RLock()
	enabled := c.ql.enabled
	c.ql.mu.RUnlock()
	if enabled {
		c.ql.add(e)
	}
}

func (c *Collector) evictClientLocked() {
	var oldestKey string
	var oldest time.Time
	for k, rc := range c.clients {
		if oldestKey == "" || rc.LastSeen.Before(oldest) {
			oldestKey, oldest = k, rc.LastSeen
		}
	}
	delete(c.clients, oldestKey)
}

// hourStart returns the beginning of the local hour. It does not use
// time.Date, which cannot tell the two equal hours apart when the clock is
// set back in autumn.
func hourStart(t time.Time) int64 {
	_, offset := t.Local().Zone()
	local := t.Unix() + int64(offset)
	return local - local%3600 - int64(offset)
}

func dayStart(t time.Time) int64 {
	t = t.Local()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local).Unix()
}

// currentUnitsLocked returns the buckets for t, rolling over as needed
func (c *Collector) currentUnitsLocked(t time.Time) (*unit, *unit) {
	hs, ds := hourStart(t), dayStart(t)
	c.dropFutureLocked(t)
	if n := len(c.hours); n == 0 || c.hours[n-1].Start < hs {
		if n > 0 {
			c.hours[n-1].trim(hourUnitTop)
		}
		c.hours = append(c.hours, newUnit(hs))
		c.pruneLocked(t)
	}
	if n := len(c.days); n == 0 || c.days[n-1].Start < ds {
		if n > 0 {
			c.days[n-1].trim(dayUnitTop)
		}
		c.days = append(c.days, newUnit(ds))
		c.pruneLocked(t)
	}
	h := c.hours[len(c.hours)-1]
	d := c.days[len(c.days)-1]
	// Clock moved backwards: account to the latest bucket
	return h, d
}

// dropFutureLocked removes buckets that were created while the clock of the
// computer was wrong; they would swallow all queries until that time comes
func (c *Collector) dropFutureLocked(now time.Time) {
	limit := now.Add(2 * time.Hour).Unix() // small corrections are normal
	for _, units := range []*[]*unit{&c.hours, &c.days} {
		n := len(*units)
		for n > 0 && (*units)[n-1].Start > limit {
			n--
		}
		if n < len(*units) {
			*units = (*units)[:n]
			if n > 0 { // changes again, see view
				(*units)[n-1] = (*units)[n-1].clone()
			}
		}
	}
}

// pruneLocked drops buckets outside the retention window. Two days of hours
// are kept to compare the last 24 hours with the day before.
func (c *Collector) pruneLocked(now time.Time) {
	minHour := hourStart(now.Add(-49 * time.Hour))
	i := 0
	for i < len(c.hours) && c.hours[i].Start < minHour {
		i++
	}
	c.hours = c.hours[i:]

	minDay := dayStart(now.AddDate(0, 0, -(c.retention - 1)))
	j := 0
	for j < len(c.days) && c.days[j].Start < minDay {
		j++
	}
	c.days = c.days[j:]
}

// Reset clears all statistics (the query log is kept)
func (c *Collector) Reset() {
	c.mu.Lock()
	c.hours, c.days = nil, nil
	c.clients = make(map[string]*RuntimeClient)
	c.dirty = true
	c.mu.Unlock()
	c.invalidate()
	c.save()
}

// ClearQueryLog removes all query log entries
func (c *Collector) ClearQueryLog() {
	c.ql.clear()
	c.ql.save()
}

// QueryLog searches the query log
func (c *Collector) QueryLog(f Filter) Page { return c.ql.search(f) }

// QueryLogEntry returns one entry by ID
func (c *Collector) QueryLogEntry(id uint64) (Entry, bool) { return c.ql.get(id) }

// QueryLogAll returns all entries matching f, oldest first
func (c *Collector) QueryLogAll(f Filter) []Entry { return c.ql.all(f) }

// RuntimeClients returns the clients seen recently, most active first
func (c *Collector) RuntimeClients() []RuntimeClient {
	c.mu.Lock()
	out := make([]RuntimeClient, 0, len(c.clients))
	for _, rc := range c.clients {
		out = append(out, *rc)
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// LastSeen returns when one of the addresses (nil: anybody) last sent a query
func (c *Collector) LastSeen(ips map[string]bool) time.Time {
	var last time.Time
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, rc := range c.clients {
		if (ips == nil || ips[rc.IP]) && rc.LastSeen.After(last) {
			last = rc.LastSeen
		}
	}
	return last
}

// ---------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------

// Point is one value of a time series
type Point struct {
	Time    int64 `json:"t"`
	Total   int64 `json:"total"`
	Blocked int64 `json:"blocked"`
}

// UpstreamSummary describes the traffic of one upstream
type UpstreamSummary struct {
	Address string  `json:"address"`
	Count   int64   `json:"count"`
	Errors  int64   `json:"errors"`
	AvgMs   float64 `json:"avg_ms"`
}

// Summary is the statistics of a period
type Summary struct {
	Period         string            `json:"period"`
	Enabled        bool              `json:"enabled"`
	RetentionDays  int               `json:"retention_days"`
	Total          int64             `json:"total"`
	Blocked        int64             `json:"blocked"`
	BlockedPercent float64           `json:"blocked_percent"`
	SafeBrowsing   int64             `json:"safebrowsing"`
	Parental       int64             `json:"parental"`
	SafeSearch     int64             `json:"safesearch"`
	Rewritten      int64             `json:"rewritten"`
	Cached         int64             `json:"cached"`
	Errors         int64             `json:"errors"`
	Refused        int64             `json:"refused"`
	AvgTimeMs      float64           `json:"avg_time_ms"`
	Series         []Point           `json:"series"`
	TopDomains     []KV              `json:"top_domains"`
	TopBlocked     []KV              `json:"top_blocked"`
	TopClients     []KV              `json:"top_clients"`
	TopServices    []KV              `json:"top_services"`
	Reasons        []KV              `json:"reasons"`
	QTypes         []KV              `json:"qtypes"`
	Upstreams      []UpstreamSummary `json:"upstreams"`
	Previous       *Totals           `json:"previous,omitempty"`
}

// Totals are the key figures of the preceding period of the same length. They
// are only available when statistics were collected during all of it.
type Totals struct {
	Total     int64   `json:"total"`
	Blocked   int64   `json:"blocked"`
	AvgTimeMs float64 `json:"avg_time_ms"`
}

// previousTotals sums the buckets between from and to. The bucket that starts
// at last counts only by share, because the current period includes a bucket
// that has just begun as well.
func previousTotals(units []*unit, from, to, last int64, share float64) *Totals {
	var total, blocked, timeSum, timeCount float64
	for _, u := range units {
		if u.Start < from || u.Start >= to {
			continue
		}
		f := 1.0
		if u.Start >= last {
			f = share
		}
		total += float64(u.Total) * f
		blocked += float64(u.Blocked) * f
		timeSum += u.TimeSumMs * f
		timeCount += float64(u.TimeCount) * f
	}
	t := &Totals{Total: int64(math.Round(total)), Blocked: int64(math.Round(blocked))}
	if timeCount > 0 {
		t.AvgTimeMs = timeSum / timeCount
	}
	return t
}

// Periods supported by Summary
var Periods = map[string]int{"24h": 0, "7d": 7, "30d": 30, "90d": 90}

func (c *Collector) invalidate() {
	c.sumMu.Lock()
	c.sumCache = make(map[string]cachedSummary)
	c.sumMu.Unlock()
}

// Summary returns statistics for a period ("24h", "7d", "30d", "90d")
func (c *Collector) Summary(period string, top int) *Summary {
	if _, ok := Periods[period]; !ok {
		period = "24h"
	}
	if top <= 0 || top > 100 {
		top = 10
	}
	key := period + "/" + strconv.Itoa(top)
	c.sumMu.Lock()
	if cs, ok := c.sumCache[key]; ok && time.Since(cs.at) < 3*time.Second {
		c.sumMu.Unlock()
		return cs.s
	}
	c.sumMu.Unlock()

	s := c.computeSummary(period, top)

	c.sumMu.Lock()
	c.sumCache[key] = cachedSummary{at: time.Now(), s: s}
	c.sumMu.Unlock()
	return s
}

func (c *Collector) computeSummary(period string, top int) *Summary {
	now := time.Now()
	c.mu.Lock()
	s := &Summary{Period: period, Enabled: c.enabled, RetentionDays: c.retention}
	hours, days, since := view(c.hours), view(c.days), c.sinceLocked()
	c.mu.Unlock()

	var units []*unit
	if period == "24h" {
		first := hourStart(now) - 23*3600
		byStart := map[int64]*unit{}
		for _, u := range hours {
			if u.Start >= first {
				units = append(units, u)
				byStart[u.Start] = u
			}
		}
		for i := 0; i < 24; i++ {
			ts := first + int64(i)*3600
			p := Point{Time: ts}
			if u := byStart[ts]; u != nil {
				p.Total, p.Blocked = u.Total, u.Blocked
			}
			s.Series = append(s.Series, p)
		}
		if from := first - 24*3600; since <= from {
			share := float64(now.Unix()-hourStart(now)) / 3600
			s.Previous = previousTotals(hours, from, first, first-3600, share)
		}
	} else {
		length := min(Periods[period], s.RetentionDays)
		today := time.Unix(dayStart(now), 0)
		first := dayStart(today.AddDate(0, 0, -(length - 1)))
		byStart := map[int64]*unit{}
		for _, u := range days {
			if u.Start >= first {
				units = append(units, u)
				byStart[u.Start] = u
			}
		}
		for i := length - 1; i >= 0; i-- {
			ts := dayStart(today.AddDate(0, 0, -i))
			p := Point{Time: ts}
			if u := byStart[ts]; u != nil {
				p.Total, p.Blocked = u.Total, u.Blocked
			}
			s.Series = append(s.Series, p)
		}
		if from := dayStart(time.Unix(first, 0).AddDate(0, 0, -length)); since <= from {
			share := math.Min(1, float64(now.Unix()-today.Unix())/86400)
			s.Previous = previousTotals(days, from, first, dayStart(time.Unix(first, 0).AddDate(0, 0, -1)), share)
		}
	}

	domains, blocked, clients := map[string]int64{}, map[string]int64{}, map[string]int64{}
	services, reasons, qtypes := map[string]int64{}, map[string]int64{}, map[string]int64{}
	ups := map[string]*upstreamStat{}
	var timeSum float64
	var timeCount int64
	for _, u := range units {
		s.Total += u.Total
		s.Blocked += u.Blocked
		s.SafeBrowsing += u.SafeBrowsing
		s.Parental += u.Parental
		s.SafeSearch += u.SafeSearch
		s.Rewritten += u.Rewritten
		s.Cached += u.Cached
		s.Errors += u.Errors
		s.Refused += u.Refused
		timeSum += u.TimeSumMs
		timeCount += u.TimeCount
		merge(domains, u.Domains)
		merge(blocked, u.BlockedDomains)
		merge(clients, u.Clients)
		merge(services, u.Services)
		merge(reasons, u.Reasons)
		merge(qtypes, u.QTypes)
		for k, v := range u.Upstreams {
			a := ups[k]
			if a == nil {
				a = &upstreamStat{}
				ups[k] = a
			}
			a.Count += v.Count
			a.Errors += v.Errors
			a.TimeSumMs += v.TimeSumMs
		}
	}
	if s.Total > 0 {
		s.BlockedPercent = float64(s.Blocked) * 100 / float64(s.Total)
	}
	if timeCount > 0 {
		s.AvgTimeMs = timeSum / float64(timeCount)
	}
	s.TopDomains = topN(domains, top)
	s.TopBlocked = topN(blocked, top)
	s.TopClients = topN(clients, top)
	s.TopServices = topN(services, top)
	s.Reasons = topN(reasons, 20)
	s.QTypes = topN(qtypes, 20)
	for k, v := range ups {
		us := UpstreamSummary{Address: k, Count: v.Count, Errors: v.Errors}
		if v.Count > 0 {
			us.AvgMs = v.TimeSumMs / float64(v.Count)
		}
		s.Upstreams = append(s.Upstreams, us)
	}
	sort.Slice(s.Upstreams, func(i, j int) bool { return s.Upstreams[i].Count > s.Upstreams[j].Count })
	if s.Upstreams == nil {
		s.Upstreams = []UpstreamSummary{}
	}
	return s
}

// sinceLocked returns the start of the oldest bucket (now if there is none)
func (c *Collector) sinceLocked() int64 {
	since := time.Now().Unix()
	if len(c.hours) > 0 {
		since = min(since, c.hours[0].Start)
	}
	if len(c.days) > 0 {
		since = min(since, c.days[0].Start)
	}
	return since
}

func merge(dst, src map[string]int64) {
	for k, v := range src {
		dst[k] += v
	}
}

func topN(m map[string]int64, n int) []KV {
	kv := sortedKV(m)
	if len(kv) > n {
		kv = kv[:n]
	}
	return kv
}

// ---------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------

type persisted struct {
	Version int              `json:"version"`
	Hours   []*unit          `json:"hours"`
	Days    []*unit          `json:"days"`
	Clients []*RuntimeClient `json:"clients,omitempty"`
}

func (c *Collector) path() string { return filepath.Join(c.dir, "stats.json") }

func (c *Collector) save() {
	c.mu.Lock()
	if !c.dirty {
		c.mu.Unlock()
		return
	}
	// Queries must not wait until everything is encoded
	p := persisted{Version: statsVersion, Hours: view(c.hours), Days: view(c.days)}
	for _, rc := range c.clients {
		client := *rc
		p.Clients = append(p.Clients, &client)
	}
	c.dirty = false
	c.mu.Unlock()
	data, err := json.Marshal(p)
	if err != nil {
		return
	}
	if err := config.WriteFileAtomic(c.path(), data, 0600); err != nil {
		log.Printf("[Stats] Failed to save statistics: %v", err)
		c.mu.Lock()
		c.dirty = true
		c.mu.Unlock()
	}
}

func (c *Collector) load() {
	data, err := os.ReadFile(c.path())
	if err != nil {
		return
	}
	var p persisted
	if err := json.Unmarshal(data, &p); err != nil || p.Version != statsVersion {
		// Statistics of 1.x are not compatible: keep a copy and start fresh
		_ = os.Rename(c.path(), c.path()+".v1")
		log.Printf("[Stats] Old statistics format archived as stats.json.v1")
		return
	}
	c.mu.Lock()
	c.hours, c.days = withoutNil(p.Hours), withoutNil(p.Days)
	for _, rc := range p.Clients {
		if rc == nil {
			continue
		}
		key := rc.IP
		if rc.ClientID != "" {
			key = rc.ClientID
		}
		c.clients[key] = rc
	}
	c.pruneLocked(time.Now())
	c.mu.Unlock()
}

// withoutNil protects against damaged files
func withoutNil(units []*unit) []*unit {
	return slices.DeleteFunc(units, func(u *unit) bool { return u == nil })
}

// Export returns the raw statistics
func (c *Collector) Export() []byte {
	c.mu.Lock()
	p := persisted{Version: statsVersion, Hours: view(c.hours), Days: view(c.days)}
	c.mu.Unlock()
	data, _ := json.MarshalIndent(p, "", "  ")
	return data
}

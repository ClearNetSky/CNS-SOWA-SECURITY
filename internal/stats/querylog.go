package stats

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"golang.org/x/net/idna"
)

// Query statuses
const (
	StatusProcessed  = "processed"  // resolved normally
	StatusAllowed    = "allowed"    // explicitly allowed by a rule
	StatusBlocked    = "blocked"    // blocked by a filter
	StatusRewritten  = "rewritten"  // DNS rewrite
	StatusSafeSearch = "safesearch" // safe search enforced
	StatusError      = "error"      // no server answered or the domain is broken
	StatusRefused    = "refused"    // access denied / rate limited

	// ReasonOutside belongs to refused queries from the Internet
	ReasonOutside = "outside"
)

// Entry is one query log record
type Entry struct {
	ID         uint64    `json:"id"`
	Time       time.Time `json:"time"`
	Client     string    `json:"client"`
	ClientName string    `json:"client_name,omitempty"`
	ClientID   string    `json:"client_id,omitempty"` // DoH/DoT client identifier
	Protocol   string    `json:"protocol"`            // udp | tcp | doh | dot
	Domain     string    `json:"domain"`
	QType      string    `json:"qtype"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	Rule       string    `json:"rule,omitempty"`
	ListID     string    `json:"list_id,omitempty"`
	ListName   string    `json:"list_name,omitempty"`
	Service    string    `json:"service,omitempty"`
	Category   string    `json:"category,omitempty"`
	CNAME      string    `json:"cname,omitempty"` // blocked CNAME target / rewrite target
	Answer     []string  `json:"answer,omitempty"`
	RCode      string    `json:"rcode,omitempty"`
	Upstream   string    `json:"upstream,omitempty"`
	ElapsedMs  float64   `json:"elapsed_ms"`
	Cached     bool      `json:"cached,omitempty"`
}

// device identifies the device for the statistics. One with a ClientID keeps
// it in every network, while its address changes.
func (e *Entry) device() string {
	if e.ClientID != "" {
		return e.ClientID
	}
	return e.Client
}

// queryLog keeps the newest entries in a ring buffer. The buffer grows with
// the number of entries, so a high limit costs memory only when it is used.
type queryLog struct {
	mu      sync.RWMutex
	buf     []Entry
	start   int // index of the oldest entry
	max     int
	nextID  uint64
	enabled bool
	rewrite bool // the file does not only lack the newest entries

	// The file: new entries are appended; it is written completely when it
	// contains too many old ones
	saveMu  sync.Mutex
	path    string
	savedID uint64 // the newest entry in the file
	lines   int    // number of entries in the file
}

func newQueryLog(path string, size int) *queryLog {
	if size <= 0 {
		size = 10000
	}
	return &queryLog{max: size, path: path, nextID: 1, enabled: true}
}

// at returns the i-th oldest entry
func (q *queryLog) at(i int) *Entry { return &q.buf[(q.start+i)%len(q.buf)] }

// resizeLocked changes the capacity keeping the newest entries
func (q *queryLog) resizeLocked(size int) {
	if size <= 0 || size == q.max {
		return
	}
	entries := q.newestLocked(size)
	q.rewrite = q.rewrite || len(entries) < len(q.buf)
	q.buf, q.start, q.max = entries, 0, size
}

func (q *queryLog) add(e Entry) uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	e.ID = q.nextID
	q.nextID++
	if len(q.buf) < q.max {
		// start is 0 as long as the buffer is not full
		q.buf = append(q.buf, e)
	} else {
		q.buf[q.start] = e
		q.start = (q.start + 1) % len(q.buf)
	}
	return e.ID
}

// newestLocked returns copies of the newest n entries, oldest first
func (q *queryLog) newestLocked(n int) []Entry {
	n = min(n, len(q.buf))
	out := make([]Entry, n)
	for i := range out {
		out[i] = *q.at(len(q.buf) - n + i)
	}
	return out
}

func (q *queryLog) clear() {
	q.mu.Lock()
	q.buf, q.start, q.rewrite = nil, 0, true
	q.mu.Unlock()
}

// Filter selects query log entries
type Filter struct {
	Search    string // part of the domain, client, rule, list or answer
	Status    string // "", "blocked", "allowed", "processed", "rewritten", "safesearch", "error", "refused", "filtered"
	Client    string // exact client IP / name / ClientID
	QType     string
	OlderThan uint64 // cursor: return entries with ID < OlderThan
	Limit     int

	international bool // Search contains letters outside of ASCII
}

func (f *Filter) prepare() {
	f.Search = strings.ToLower(strings.TrimSpace(f.Search))
	f.international = strings.ContainsFunc(f.Search, func(r rune) bool { return r > 127 })
}

// Page is a page of query log entries, newest first
type Page struct {
	Entries []Entry `json:"entries"`
	// Cursor for the next (older) page; 0 when there are no more entries
	Next  uint64 `json:"next,omitempty"`
	Total int    `json:"total"` // entries stored in the log
}

func (f *Filter) match(e *Entry) bool {
	switch f.Status {
	case "":
	case "filtered":
		if e.Status != StatusBlocked && e.Status != StatusRewritten && e.Status != StatusSafeSearch {
			return false
		}
	default:
		if e.Status != f.Status {
			return false
		}
	}
	if f.QType != "" && !strings.EqualFold(e.QType, f.QType) {
		return false
	}
	if f.Client != "" && e.Client != f.Client && !strings.EqualFold(e.ClientName, f.Client) && e.ClientID != f.Client {
		return false
	}
	if f.Search == "" || e.contains(f.Search) {
		return true
	}
	if f.international && strings.Contains(e.Domain, "xn--") {
		// пример.рф is stored as xn--e1afmkfd.xn--p1ai
		if name, err := idna.ToUnicode(e.Domain); err == nil {
			return strings.Contains(name, f.Search)
		}
	}
	return false
}

// contains reports whether a (lowercase) text occurs in the entry
func (e *Entry) contains(s string) bool {
	if strings.Contains(e.Domain, s) || strings.Contains(e.Client, s) {
		return true
	}
	for _, v := range []string{e.ClientName, e.ClientID, e.Rule, e.ListName, e.CNAME} {
		if v != "" && strings.Contains(strings.ToLower(v), s) {
			return true
		}
	}
	for _, a := range e.Answer {
		if strings.Contains(strings.ToLower(a), s) {
			return true
		}
	}
	return false
}

func (q *queryLog) search(f Filter) Page {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	f.prepare()
	q.mu.RLock()
	defer q.mu.RUnlock()
	p := Page{Entries: make([]Entry, 0, f.Limit), Total: len(q.buf)}
	for i := len(q.buf) - 1; i >= 0; i-- {
		e := q.at(i)
		if f.OlderThan > 0 && e.ID >= f.OlderThan {
			continue
		}
		if !f.match(e) {
			continue
		}
		if len(p.Entries) == f.Limit {
			p.Next = p.Entries[len(p.Entries)-1].ID
			break
		}
		p.Entries = append(p.Entries, *e)
	}
	return p
}

func (q *queryLog) get(id uint64) (Entry, bool) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	for i := len(q.buf) - 1; i >= 0; i-- {
		e := q.at(i)
		if e.ID == id {
			return *e, true
		}
		if e.ID < id {
			break
		}
	}
	return Entry{}, false
}

// all returns every entry matching f, oldest first (for export)
func (q *queryLog) all(f Filter) []Entry {
	f.prepare()
	q.mu.RLock()
	defer q.mu.RUnlock()
	var out []Entry
	for i := range q.buf {
		if e := q.at(i); f.match(e) {
			out = append(out, *e)
		}
	}
	return out
}

// save brings the file up to date
func (q *queryLog) save() {
	q.saveMu.Lock()
	defer q.saveMu.Unlock()

	q.mu.Lock()
	last := q.nextID - 1
	fresh := int(min(last-q.savedID, uint64(len(q.buf))))
	// Allow as many outdated entries as current ones
	complete := q.rewrite || q.lines+fresh > 2*q.max
	var entries []Entry
	if complete {
		entries = q.newestLocked(len(q.buf))
	} else {
		entries = q.newestLocked(fresh)
	}
	q.rewrite = false
	q.mu.Unlock()
	if len(entries) == 0 && !complete {
		return
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range entries {
		_ = enc.Encode(&entries[i])
	}
	var err error
	if complete {
		err = config.WriteFileAtomic(q.path, buf.Bytes(), 0600)
		q.lines = 0
	} else {
		err = appendFile(q.path, buf.Bytes())
	}
	if err != nil {
		log.Printf("[Stats] Failed to save query log: %v", err)
		q.mu.Lock()
		q.rewrite = true // the file may end in the middle of a line
		q.mu.Unlock()
		return
	}
	q.savedID = last
	q.lines += len(entries)
}

func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// load reads the persisted log; it also imports the format of 1.x
func (q *queryLog) load(legacyPath string) {
	entries, damaged, err := readLog(q.path)
	if os.IsNotExist(err) {
		entries = readLegacyLog(legacyPath)
		damaged = len(entries) > 0 // not in the new file yet
	}

	q.saveMu.Lock()
	defer q.saveMu.Unlock()
	q.mu.Lock()
	defer q.mu.Unlock()
	q.lines, q.rewrite = len(entries), damaged
	if len(entries) > q.max {
		entries = entries[len(entries)-q.max:]
	}
	for i := range entries {
		entries[i].ID = max(entries[i].ID, q.nextID)
		q.nextID = entries[i].ID + 1
	}
	q.buf, q.start, q.savedID = slices.Clip(entries), 0, q.nextID-1
}

// readLog reads a file of JSON lines. A damaged file (power failure while
// writing) is reported, because nothing must be appended to half a line.
func readLog(path string) (entries []Entry, damaged bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			var e Entry
			if json.Unmarshal(line, &e) == nil && e.Domain != "" {
				entries = append(entries, e)
			} else {
				damaged = true
			}
		}
		if err != nil {
			return entries, damaged || len(line) > 0 || err != io.EOF, nil
		}
	}
}

func readLegacyLog(path string) (entries []Entry) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var old []struct {
		Domain    string    `json:"domain"`
		Type      string    `json:"type"`
		ClientIP  string    `json:"client_ip"`
		Blocked   bool      `json:"blocked"`
		Reason    string    `json:"reason"`
		Duration  string    `json:"duration"`
		Timestamp time.Time `json:"timestamp"`
	}
	if json.Unmarshal(data, &old) == nil {
		for _, o := range old {
			e := Entry{Time: o.Timestamp, Client: o.ClientIP, Domain: o.Domain, QType: o.Type, Protocol: "udp", Status: StatusProcessed}
			if d, err := time.ParseDuration(o.Duration); err == nil {
				e.ElapsedMs = float64(d.Microseconds()) / 1000
			}
			switch {
			case o.Blocked:
				e.Status, e.Reason = StatusBlocked, o.Reason
			case o.Reason == "safesearch":
				e.Status, e.Reason = StatusSafeSearch, o.Reason
			case o.Reason == "rewrite":
				e.Status, e.Reason = StatusRewritten, o.Reason
			case o.Reason == "cached":
				e.Cached = true
			case o.Reason == "error":
				e.Status = StatusError
			case o.Reason == "rate_limited":
				e.Status, e.Reason = StatusRefused, "rate_limit"
			}
			entries = append(entries, e)
		}
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Time.Before(entries[j].Time) })
	}
	_ = os.Rename(path, path+".v1")
	return entries
}

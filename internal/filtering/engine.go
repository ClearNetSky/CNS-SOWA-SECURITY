// Package filtering decides what happens to every DNS query: DNS rewrites,
// custom rules, allowlists, parental control, blocked services, safe search,
// safe browsing and blocklists.
//
// The hot path is lock-free: all decisions are made against immutable state
// that is rebuilt in the background and published with atomic pointers
// whenever the configuration or a filter list changes.
package filtering

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

// Action is the decision taken for a query
type Action uint8

const (
	ActionPass       Action = iota // resolve normally
	ActionAllow                    // explicitly allowed by a rule; resolve normally
	ActionBlock                    // answer with the blocking response
	ActionRewrite                  // answer with IPs / CNAME from a rewrite
	ActionSafeSearch               // answer with a CNAME to the safe-search host
)

// Reasons reported in the query log
const (
	ReasonRewrite      = "rewrite"
	ReasonCustomAllow  = "custom_allow"
	ReasonCustomBlock  = "custom_block"
	ReasonAllowlist    = "allowlist"
	ReasonListAllow    = "list_allow" // "@@" exception inside a blocklist
	ReasonBlocklist    = "blocklist"
	ReasonService      = "service"
	ReasonParental     = "parental"
	ReasonSchedule     = "schedule"
	ReasonSafeSearch   = "safesearch"
	ReasonSafeBrowsing = "safebrowsing"
	ReasonDevice       = "device" // the user turned off the internet for the device
)

// Result describes the filtering decision for a domain
type Result struct {
	Action   Action   `json:"-"`
	Reason   string   `json:"reason,omitempty"`
	Rule     string   `json:"rule,omitempty"`
	ListID   string   `json:"list_id,omitempty"`
	ListName string   `json:"list_name,omitempty"`
	Service  string   `json:"service,omitempty"`  // blocked service ID
	Category string   `json:"category,omitempty"` // parental category ID
	CNAME    string   `json:"cname,omitempty"`    // rewrite / safe-search target
	IPs      []net.IP `json:"ips,omitempty"`      // rewrite answers
}

// Blocked reports whether the query must be blocked
func (r Result) Blocked() bool { return r.Action == ActionBlock }

// Offline reports whether the device has no internet at the moment. It can
// still use the other devices in the home network.
func (r Result) Offline() bool { return r.Reason == ReasonDevice || r.Reason == ReasonSchedule }

// Filtered reports whether the answer is produced by the filter (blocked
// or rewritten) instead of coming from upstream as is
func (r Result) Filtered() bool { return r.Action >= ActionBlock }

// ClientInfo supplies runtime information about network clients (DHCP)
type ClientInfo interface {
	MACForIP(ip net.IP) string
	IPForMAC(mac string) net.IP
	HostnameForIP(ip net.IP) string
}

// Engine is the filtering engine
type Engine struct {
	cfg     *config.Config
	dataDir string
	store   *ListStore

	st  atomic.Pointer[state]   // derived from the configuration
	idx atomic.Pointer[indexes] // derived from filter lists

	clientInfo atomic.Value // ClientInfo

	applyMu sync.Mutex // serializes ApplyConfig, so the newest configuration wins

	// background list worker
	ctx       context.Context // cancelled by Stop, aborts running downloads
	cancel    context.CancelFunc
	syncCh    chan struct{}
	refreshCh chan refreshReq
	wg        sync.WaitGroup

	statusMu sync.RWMutex
	status   workerStatus

	clMu     sync.Mutex
	compiled map[string]*compiledList // parsed lists by compiledKey; guarded by clMu
	parsed   atomic.Bool              // lists were parsed since the last sync

	pubMu     sync.Mutex
	published time.Time // when idx was last rebuilt; guarded by pubMu
	pubTimer  *time.Timer
}

// New creates the engine. Call Start to load lists.
func New(cfg *config.Config, dataDir string, store *ListStore) *Engine {
	e := &Engine{
		cfg:       cfg,
		dataDir:   dataDir,
		store:     store,
		syncCh:    make(chan struct{}, 1),
		refreshCh: make(chan refreshReq, 8),
		compiled:  make(map[string]*compiledList),
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	e.st.Store(compileState(cfg.Snapshot()))
	e.idx.Store(&indexes{})
	return e
}

// SetClientInfo connects the DHCP server for MAC / host name lookups
func (e *Engine) SetClientInfo(ci ClientInfo) {
	if ci != nil {
		e.clientInfo.Store(ci)
	}
}

func (e *Engine) info() ClientInfo {
	if v, ok := e.clientInfo.Load().(ClientInfo); ok {
		return v
	}
	return nil
}

// ApplyConfig makes a configuration change effective. Everything that is
// already in memory applies when it returns; lists that must be read from
// disk or downloaded follow in the background.
func (e *Engine) ApplyConfig() {
	e.applyMu.Lock()
	e.st.Store(compileState(e.cfg.Snapshot()))
	e.applyMu.Unlock()
	e.publish()
	e.requestSync()
}

// requestSync wakes the worker up
func (e *Engine) requestSync() {
	select {
	case e.syncCh <- struct{}{}:
	default: // already pending
	}
}

// ProtectionEnabled reports whether filtering is on and not paused
func (e *Engine) ProtectionEnabled() bool {
	return e.st.Load().active(time.Now())
}

// PausedUntil returns the end of the current protection pause (zero if none)
func (e *Engine) PausedUntil() time.Time {
	st := e.st.Load()
	if st.pausedUntil.After(time.Now()) {
		return st.pausedUntil
	}
	return time.Time{}
}

// ---------------------------------------------------------------------
// Query path
// ---------------------------------------------------------------------

// Profile returns the settings that apply to a client. clientID is the
// DoH/DoT client identifier (may be empty).
func (e *Engine) Profile(addr netip.Addr, clientID string) *Profile {
	st := e.st.Load()
	return st.clients.lookup(addr.Unmap(), clientID, e.info(), st.global)
}

// Check filters a query for domain (lowercase, without the trailing dot)
func (e *Engine) Check(domain string, qtype uint16, p *Profile) Result {
	st := e.st.Load()
	if p == nil {
		p = st.global
	}

	// DNS rewrites and custom "IP domain" rules work even when protection is
	// paused: they often provide local names (nas.home → 192.168.1.10).
	if r, ok := st.rewrites.lookup(domain); ok {
		return r
	}
	if ips, ok := st.custom.HostsIPs(domain); ok {
		return Result{Action: ActionRewrite, Reason: ReasonRewrite, Rule: "custom rule", IPs: ips}
	}

	now := time.Now()
	if p.offline(now) {
		return Result{Action: ActionBlock, Reason: ReasonDevice}
	}
	if !st.active(now) {
		return Result{}
	}
	var buf [8]level
	q := nameQuery(domain, buf[:])
	return e.check(st, e.idx.Load(), &q, p, false)
}

// CheckCNAME filters a CNAME target found in an upstream answer, so that
// trackers hidden behind first-party CNAMEs are blocked too.
func (e *Engine) CheckCNAME(target string, p *Profile) Result {
	st := e.st.Load()
	if p == nil {
		p = st.global
	}
	if !st.active(time.Now()) {
		return Result{}
	}
	var buf [8]level
	q := nameQuery(target, buf[:])
	r := e.check(st, e.idx.Load(), &q, p, true)
	if r.Blocked() {
		r.CNAME = target
		return r
	}
	return Result{}
}

// CheckIP filters an address found in an upstream answer: some lists know the
// addresses of servers whose names change every day. The result can also be
// that an exception allows the address.
func (e *Engine) CheckIP(ip netip.Addr, p *Profile) Result {
	st := e.st.Load()
	if p == nil {
		p = st.global
	}
	if !st.active(time.Now()) {
		return Result{}
	}
	q := ipQuery(ip)
	r := e.check(st, e.idx.Load(), &q, p, true)
	if r.Blocked() {
		r.CNAME = q.name
	}
	return r
}

// check applies everything except rewrites. answer means that q was found in
// the answer, some checks look only at the question.
func (e *Engine) check(st *state, ix *indexes, q *query, p *Profile, answer bool) Result {
	// 1. Custom rules: user exceptions and blocks
	if m, blocked, allowed := st.custom.check(q); allowed {
		return Result{Action: ActionAllow, Reason: ReasonCustomAllow, Rule: m.Rule}
	} else if blocked && p.filtering {
		return Result{Action: ActionBlock, Reason: ReasonCustomBlock, Rule: m.Rule}
	}

	// 2. Allowlists
	if m, l, _, allowed := ix.allow.check(q); allowed {
		return Result{Action: ActionAllow, Reason: ReasonAllowlist, Rule: m.Rule, ListID: l.src.ID, ListName: l.src.Name}
	}

	// 3. Parental control schedule: no internet outside the allowed hours
	if p.parental && p.schedule != nil && !answer && p.schedule.blockedAt(time.Now()) {
		return Result{Action: ActionBlock, Reason: ReasonSchedule, Rule: "outside allowed hours"}
	}

	// 4. Blocked services
	if p.services != nil {
		if m, blocked, _ := p.services.rs.check(q); blocked {
			svc := p.services.ids[m.Src]
			return Result{Action: ActionBlock, Reason: ReasonService, Rule: m.Rule, Service: svc, ListName: serviceName(svc)}
		}
	}

	// 5. Parental control categories
	if p.parental {
		for i := range ix.parental {
			c := &ix.parental[i]
			if m, blocked, _ := c.builtin.check(q); blocked {
				r := Result{Action: ActionBlock, Reason: ReasonParental, Rule: m.Rule, Category: c.id, ListName: c.name}
				if m.Src >= 0 && int(m.Src) < len(c.services) {
					r.Service = c.services[m.Src]
				}
				return r
			}
			if m, l, blocked, _ := c.group.check(q); blocked {
				return Result{Action: ActionBlock, Reason: ReasonParental, Rule: m.Rule, Category: c.id, ListID: l.src.ID, ListName: l.src.Name}
			}
		}
	}

	// 6. Safe search
	if !answer && p.safeSearch != nil {
		if target, ok := p.safeSearch.Lookup(q.name); ok {
			return Result{Action: ActionSafeSearch, Reason: ReasonSafeSearch, Rule: q.name + " → " + target, CNAME: target}
		}
	}

	// 7. Safe browsing (malware, phishing, scam)
	if p.safeBrowsing {
		if m, l, blocked, _ := ix.sb.check(q); blocked {
			return Result{Action: ActionBlock, Reason: ReasonSafeBrowsing, Rule: m.Rule, ListID: l.src.ID, ListName: l.src.Name}
		}
	}

	// 8. Blocklists
	if p.filtering {
		m, l, blocked, allowed := ix.block.check(q)
		switch {
		case allowed:
			return Result{Action: ActionAllow, Reason: ReasonListAllow, Rule: m.Rule, ListID: l.src.ID, ListName: l.src.Name}
		case blocked:
			return Result{Action: ActionBlock, Reason: ReasonBlocklist, Rule: m.Rule, ListID: l.src.ID, ListName: l.src.Name}
		}
	}
	return Result{}
}

// BlocksAds reports whether the lists and rules for all devices stop most of the
// big ad servers. The number of lists says nothing about that.
func (e *Engine) BlocksAds() bool {
	st, ix := e.st.Load(), e.idx.Load()
	blocked := 0
	for _, name := range AdServers {
		var buf [8]level
		q := nameQuery(name, buf[:])
		if e.check(st, ix, &q, st.global, true).Blocked() { // "answer": the schedule does not count
			blocked++
		}
	}
	return 2*blocked >= len(AdServers)
}

// ClientName returns the display name of a client: its configured name,
// else its DHCP host name.
func (e *Engine) ClientName(addr netip.Addr, clientID string) string {
	addr = addr.Unmap()
	st := e.st.Load()
	if p := st.clients.lookup(addr, clientID, e.info(), nil); p != nil && p.ClientName != "" {
		return p.ClientName
	}
	if ci := e.info(); ci != nil && addr.IsValid() {
		return ci.HostnameForIP(net.IP(addr.AsSlice()))
	}
	return ""
}

// ClientIPs returns the addresses of the configured client whose name makes
// this host name (see HostLabel)
func (e *Engine) ClientIPs(host string) []net.IP {
	c := e.st.Load().clients.byHost[strings.ToLower(host)]
	ips := slices.Clip(c.ips)
	if info := e.info(); info != nil {
		for _, mac := range c.macs {
			if ip := info.IPForMAC(mac); ip != nil {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

func serviceName(id string) string {
	if s, ok := ServiceByID(id); ok {
		return s.Name
	}
	return id
}

// ---------------------------------------------------------------------
// List groups
// ---------------------------------------------------------------------

// compiledList is a parsed filter list
type compiledList struct {
	src     ListSource
	rs      *RuleSet
	rules   int
	skipped int
	hash    string
	loaded  time.Time
}

// listGroup is an ordered set of lists checked together: "@@" rules in any
// list of the group override blocking rules of the others.
type listGroup struct {
	lists    []*compiledList
	hasAllow bool
}

func newListGroup(lists []*compiledList) listGroup {
	g := listGroup{lists: lists}
	for _, l := range lists {
		if l.rs.hasAllow() {
			g.hasAllow = true
		}
	}
	return g
}

// check returns the deciding rule within the group.
// Precedence: @@…$important > …$important > @@… > block.
func (g *listGroup) check(q *query) (m Match, l *compiledList, blocked, allowed bool) {
	var bm, am Match
	var bl, al *compiledList
	for _, cl := range g.lists {
		if g.hasAllow && (al == nil || !am.Important) {
			if a, ok := cl.rs.allow.find(q); ok && (al == nil || (a.Important && !am.Important)) {
				am, al = a, cl
			}
		}
		if bl == nil || !bm.Important {
			if b, ok := cl.rs.block.find(q); ok && (bl == nil || (b.Important && !bm.Important)) {
				bm, bl = b, cl
				if !g.hasAllow {
					break // nothing in this group can override the block
				}
			}
		}
	}
	switch {
	case al != nil && am.Important:
		am.Allow = true
		return am, al, false, true
	case bl != nil && bm.Important:
		return bm, bl, true, false
	case al != nil:
		am.Allow = true
		return am, al, false, true
	case bl != nil:
		return bm, bl, true, false
	}
	return Match{}, nil, false, false
}

// categoryIndex is an enabled parental-control category
type categoryIndex struct {
	id       string
	name     string
	builtin  *RuleSet // built-in domains and services (Src = service index or -1)
	services []string
	group    listGroup
}

// indexes holds everything derived from filter lists
type indexes struct {
	block    listGroup
	allow    listGroup
	sb       listGroup
	parental []categoryIndex
}

// ---------------------------------------------------------------------
// Trace (Tools → "Check a domain")
// ---------------------------------------------------------------------

// Trace explains how a domain would be handled for a client
type Trace struct {
	Domain     string `json:"domain"`
	Client     string `json:"client,omitempty"`
	ClientName string `json:"client_name,omitempty"`
	Protection bool   `json:"protection"`
	Result
	Action string `json:"action"` // pass | allow | block | rewrite | safesearch
}

// ActionName returns a stable name for an action
func ActionName(a Action) string {
	switch a {
	case ActionAllow:
		return "allow"
	case ActionBlock:
		return "block"
	case ActionRewrite:
		return "rewrite"
	case ActionSafeSearch:
		return "safesearch"
	}
	return "pass"
}

// CheckTrace runs a domain through the filter as if it came from client
// (an IP address or ClientID; empty = global settings)
func (e *Engine) CheckTrace(domain, client string, qtype uint16) Trace {
	domain = NormalizeQueryDomain(domain)
	t := Trace{Domain: domain, Client: client, Protection: e.ProtectionEnabled()}
	var p *Profile
	if addr, err := netip.ParseAddr(client); err == nil {
		p = e.Profile(addr, "")
	} else if client != "" {
		p = e.Profile(netip.Addr{}, strings.ToLower(client))
	} else {
		p = e.st.Load().global
	}
	t.ClientName = p.ClientName
	if ip, err := netip.ParseAddr(domain); err == nil {
		t.Result = e.CheckIP(ip, p)
	} else {
		t.Result = e.Check(domain, qtype, p)
	}
	t.Action = ActionName(t.Result.Action)
	return t
}

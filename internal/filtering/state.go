package filtering

import (
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

// state is everything the query path needs from the configuration,
// compiled into lookup-friendly immutable structures.
type state struct {
	enabled     bool
	pausedUntil time.Time

	custom   *RuleSet
	rewrites *rewriteTable

	global  *Profile
	clients *clientIndex

	// list needs (used by the worker)
	blockLists       []ListSource // enabled lists in configuration order
	allowLists       []ListSource
	needSafeBrowsing bool
	parentalCats     []string        // enabled categories, when any profile uses parental control
	configured       map[string]bool // IDs of all user lists, including disabled ones
	updateInterval   time.Duration
}

func (s *state) active(now time.Time) bool {
	return s.enabled && !now.Before(s.pausedUntil)
}

// Profile is the effective filtering configuration of a client
type Profile struct {
	ClientID   string   // configured client ID; empty for the global profile
	ClientName string   // configured client name
	Upstreams  []string // per-client upstream servers (nil = global)

	filtering    bool
	safeSearch   *SafeSearchTable
	safeBrowsing bool
	parental     bool
	schedule     *weekSchedule
	services     *serviceSet
	blockedUntil int64 // see config.ClientConfig
}

// UsesCustomUpstreams reports whether the client has its own upstreams
func (p *Profile) UsesCustomUpstreams() bool { return p != nil && len(p.Upstreams) > 0 }

// offline reports whether the user turned off the internet for the device
func (p *Profile) offline(now time.Time) bool {
	return p.blockedUntil < 0 || now.Unix() < p.blockedUntil
}

// compileState builds the query-path state from a configuration snapshot
func compileState(c *config.Config) *state {
	f := &c.Filtering
	st := &state{
		enabled:        f.Enabled,
		updateInterval: time.Duration(f.AutoUpdateInterval) * time.Hour,
	}
	if f.PausedUntil > 0 {
		st.pausedUntil = time.Unix(f.PausedUntil, 0)
	}

	st.configured = make(map[string]bool, len(f.BlockLists)+len(f.WhiteLists))
	for _, l := range f.BlockLists {
		st.configured[l.ID] = true
		if l.Enabled && l.URL != "" {
			st.blockLists = append(st.blockLists, ListSource{ID: l.ID, Name: l.Name, URL: l.URL, File: l.Type == "file"})
		}
	}
	for _, l := range f.WhiteLists {
		st.configured[l.ID] = true
		if l.Enabled && l.URL != "" {
			st.allowLists = append(st.allowLists, ListSource{ID: l.ID, Name: l.Name, URL: l.URL, File: l.Type == "file"})
		}
	}

	// Custom rules (Src = rule index)
	b := NewBuilder(ParseOptions{Custom: true})
	for i, line := range f.CustomRules {
		b.AddLine(line, int32(i))
	}
	st.custom = b.RuleSet()

	st.rewrites = compileRewrites(f.DNSRewrites)

	// Shared pieces
	sched := compileSchedule(f.Parental)
	cache := newServiceCache()
	globalSS := (*SafeSearchTable)(nil)
	if f.SafeSearch.Enabled {
		globalSS = safeSearchTable(enginesFromConfig(f.SafeSearch), false)
	}
	parentalSS := safeSearchTable(allEngines(), true)

	parentalOn := func(on bool) (bool, *weekSchedule) {
		if !on {
			return false, nil
		}
		return true, sched
	}

	g := &Profile{
		filtering:    true,
		safeSearch:   globalSS,
		safeBrowsing: f.SafeBrowsing,
		services:     cache.get(f.BlockedServices),
	}
	g.parental, g.schedule = parentalOn(f.Parental.Enabled)
	if g.parental && f.Parental.ForceSafeSearch {
		g.safeSearch = parentalSS
	}
	st.global = g

	anyParental := g.parental
	needSB := g.safeBrowsing
	idx := newClientIndex()
	for _, cl := range c.Clients {
		p := &Profile{
			ClientID:     cl.ID,
			ClientName:   cl.Name,
			blockedUntil: cl.BlockedUntil,
		}
		if len(cl.Upstreams) > 0 {
			p.Upstreams = append([]string(nil), cl.Upstreams...)
		}
		if cl.UseGlobalConfig {
			p.filtering, p.safeSearch, p.safeBrowsing = g.filtering, g.safeSearch, g.safeBrowsing
			p.parental, p.schedule = g.parental, g.schedule
		} else {
			p.filtering = cl.FilteringEnabled
			if cl.SafeSearch {
				engines := enginesFromConfig(f.SafeSearch)
				if !anyTrue(engines) {
					engines = allEngines()
				}
				p.safeSearch = safeSearchTable(engines, false)
			}
			p.safeBrowsing = cl.SafeBrowsing
			p.parental, p.schedule = parentalOn(cl.ParentalControl)
			if p.parental && f.Parental.ForceSafeSearch {
				p.safeSearch = parentalSS
			}
		}
		if cl.UseGlobalBlockedServices {
			p.services = g.services
		} else {
			p.services = cache.get(cl.BlockedServices)
		}
		anyParental = anyParental || p.parental
		needSB = needSB || p.safeBrowsing
		idx.add(p, cl.IDs)
	}
	idx.finish()
	st.clients = idx
	st.needSafeBrowsing = needSB

	if anyParental {
		pc := f.Parental
		for _, cat := range []struct {
			id string
			on bool
		}{
			{"adult", pc.BlockAdult}, {"gambling", pc.BlockGambling}, {"dating", pc.BlockDating},
			{"drugs", pc.BlockDrugs}, {"violence", pc.BlockViolence}, {"social", pc.BlockSocialMedia},
			{"gaming", pc.BlockGaming}, {"video", pc.BlockVideo}, {"bypass", pc.BlockBypass},
		} {
			if cat.on {
				st.parentalCats = append(st.parentalCats, cat.id)
			}
		}
	}
	return st
}

func anyTrue(m map[string]bool) bool {
	for _, v := range m {
		if v {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------
// Blocked services
// ---------------------------------------------------------------------

// serviceSet is a compiled set of blocked services (Src = index into ids)
type serviceSet struct {
	ids []string
	rs  *RuleSet
}

type serviceCache struct{ m map[string]*serviceSet }

func newServiceCache() *serviceCache { return &serviceCache{m: map[string]*serviceSet{}} }

func (c *serviceCache) get(ids []string) *serviceSet {
	var valid []string
	seen := map[string]bool{}
	for _, id := range ids {
		if _, ok := ServiceByID(id); ok && !seen[id] {
			seen[id] = true
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	sort.Strings(valid)
	key := strings.Join(valid, ",")
	if s, ok := c.m[key]; ok {
		return s
	}
	b := NewBuilder(ParseOptions{})
	for i, id := range valid {
		svc, _ := ServiceByID(id)
		for _, r := range svc.Rules {
			b.AddLine(r, int32(i))
		}
	}
	s := &serviceSet{ids: valid, rs: b.RuleSet()}
	c.m[key] = s
	return s
}

// ---------------------------------------------------------------------
// Parental schedule
// ---------------------------------------------------------------------

type dayWindow struct {
	enabled  bool
	from, to int // minutes since midnight; internet is allowed in [from, to)
}

// weekSchedule is indexed by time.Weekday (Sunday = 0)
type weekSchedule struct {
	days [7]dayWindow
}

func compileSchedule(p config.ParentalConfig) *weekSchedule {
	if !p.ScheduleEnabled || len(p.Schedule) != 7 {
		return nil
	}
	ws := &weekSchedule{}
	any := false
	for i, d := range p.Schedule { // config: Monday … Sunday
		wd := (i + 1) % 7
		from, to := config.ParseHHMM(d.From), config.ParseHHMM(d.To)
		if !d.Enabled || from < 0 || to < 0 {
			continue
		}
		ws.days[wd] = dayWindow{enabled: true, from: from, to: to}
		any = true
	}
	if !any {
		return nil
	}
	return ws
}

// blockedAt reports whether internet access is restricted at t. A window that
// ends after midnight belongs to the day on which it starts: "Saturday 08:00 –
// 01:00" includes the first hour of Sunday.
func (w *weekSchedule) blockedAt(t time.Time) bool {
	today, m := w.days[t.Weekday()], t.Hour()*60+t.Minute()
	if !today.enabled || today.from == today.to {
		return false // the whole day is allowed
	}
	if m >= today.from && (m < today.to || today.to < today.from) {
		return false
	}
	before := w.days[(t.Weekday()+6)%7]
	return !(before.enabled && before.to < before.from && m < before.to)
}

// ---------------------------------------------------------------------
// DNS rewrites
// ---------------------------------------------------------------------

type rewriteEntry struct {
	ips   []net.IP
	cname string
	rule  string
}

type rewriteTable struct {
	exact    map[string]*rewriteEntry
	wildcard map[string]*rewriteEntry // "*.example.com" stored as "example.com"
}

func compileRewrites(list []config.DNSRewrite) *rewriteTable {
	t := &rewriteTable{}
	for _, rw := range list {
		if rw.Disabled {
			continue
		}
		domain := config.CleanDomain(rw.Domain)
		answer := strings.TrimSpace(rw.Answer)
		if domain == "" || answer == "" {
			continue
		}
		m := &t.exact
		if strings.HasPrefix(domain, "*.") {
			domain = domain[2:]
			m = &t.wildcard
		}
		if *m == nil {
			*m = make(map[string]*rewriteEntry)
		}
		e := (*m)[domain]
		if e == nil {
			e = &rewriteEntry{rule: rw.Domain + " → " + answer}
			(*m)[domain] = e
		} else {
			e.rule += ", " + answer
		}
		if ip := net.ParseIP(answer); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			e.ips = append(e.ips, ip)
		} else if e.cname == "" {
			e.cname = config.CleanDomain(answer)
		}
	}
	return t
}

// lookup finds the most specific rewrite for domain
func (t *rewriteTable) lookup(domain string) (Result, bool) {
	if t == nil {
		return Result{}, false
	}
	if e, ok := t.exact[domain]; ok {
		return e.result(), true
	}
	if len(t.wildcard) == 0 {
		return Result{}, false
	}
	d := domain
	for {
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return Result{}, false
		}
		d = d[i+1:]
		if e, ok := t.wildcard[d]; ok {
			return e.result(), true
		}
	}
}

func (e *rewriteEntry) result() Result {
	return Result{Action: ActionRewrite, Reason: ReasonRewrite, Rule: e.rule, IPs: e.ips, CNAME: e.cname}
}

// ---------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------

type prefixProfile struct {
	prefix  netip.Prefix
	profile *Profile
}

type clientIndex struct {
	byIP   map[netip.Addr]*Profile
	byMAC  map[string]*Profile
	byCID  map[string]*Profile
	byHost map[string]hostAddrs // by the host name made from the client name
	cidrs  []prefixProfile
}

func newClientIndex() *clientIndex {
	return &clientIndex{
		byIP:   map[netip.Addr]*Profile{},
		byMAC:  map[string]*Profile{},
		byCID:  map[string]*Profile{},
		byHost: map[string]hostAddrs{},
	}
}

// hostAddrs tells how to find a device by its name
type hostAddrs struct {
	ips  []net.IP
	macs []string
}

func (ci *clientIndex) add(p *Profile, ids []string) {
	host := HostLabel(p.ClientName)
	addrs := ci.byHost[host]
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if addr, err := netip.ParseAddr(id); err == nil {
			addr = addr.Unmap()
			ci.byIP[addr] = p
			addrs.ips = append(addrs.ips, addr.AsSlice())
			continue
		}
		if pfx, err := netip.ParsePrefix(id); err == nil {
			ci.cidrs = append(ci.cidrs, prefixProfile{prefix: pfx.Masked(), profile: p})
			continue
		}
		if mac, err := net.ParseMAC(id); err == nil {
			ci.byMAC[mac.String()] = p
			addrs.macs = append(addrs.macs, mac.String())
			continue
		}
		if config.IsValidClientID(strings.ToLower(id)) {
			ci.byCID[strings.ToLower(id)] = p
			continue
		}
		log.Printf("[Filter] Ignoring invalid client identifier %q", id)
	}
	if host != "" {
		ci.byHost[host] = addrs
	}
}

func (ci *clientIndex) finish() {
	// Most specific prefix first
	sort.SliceStable(ci.cidrs, func(i, j int) bool { return ci.cidrs[i].prefix.Bits() > ci.cidrs[j].prefix.Bits() })
}

// lookup returns the profile of a client; def is returned when no
// configured client matches.
func (ci *clientIndex) lookup(addr netip.Addr, clientID string, info ClientInfo, def *Profile) *Profile {
	if ci == nil {
		return def
	}
	if clientID != "" {
		if p, ok := ci.byCID[clientID]; ok {
			return p
		}
	}
	if !addr.IsValid() {
		return def
	}
	if p, ok := ci.byIP[addr]; ok {
		return p
	}
	if len(ci.byMAC) > 0 && info != nil {
		if p, ok := ci.byMAC[info.MACForIP(net.IP(addr.AsSlice()))]; ok {
			return p
		}
	}
	for _, c := range ci.cidrs {
		if c.prefix.Contains(addr) {
			return c.profile
		}
	}
	return def
}

// HostLabel makes a host name out of the name of a device, for example
// "Anna's PC" → "annas-pc" and "Планшет" → "xn--80akqjhw4b", which is how
// browsers ask for "планшет". It returns "" when nothing useful is left or
// when the name is just an address.
func HostLabel(name string) string {
	if net.ParseIP(strings.TrimSpace(name)) != nil {
		return ""
	}
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r >= 0x80 && unicode.IsLetter(r):
			b.WriteRune(r)
		case r == ' ', r == '_', r == '-', r == '.':
			if s := b.String(); s != "" && !strings.HasSuffix(s, "-") {
				b.WriteByte('-')
			}
		}
	}
	label, ok := config.ASCIIDomain(strings.Trim(b.String(), "-"))
	if len(label) > 63 && !strings.HasPrefix(label, "xn--") {
		label = strings.TrimRight(label[:63], "-")
	}
	if !ok || len(label) > 63 {
		return ""
	}
	return label
}

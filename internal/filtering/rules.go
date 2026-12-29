package filtering

import (
	"hash/maphash"
	"math/bits"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// RuleSet is a compiled, immutable set of DNS filtering rules. It answers
// "is this name blocked or explicitly allowed, and by which rule?". The
// syntax is described at parseLine.
type RuleSet struct {
	block side
	allow side
	// hosts-style rules with a real IP (custom rules only): domain → IPs
	hosts map[string][]net.IP
	count int
}

// side holds the rules of one polarity (block or allow)
type side struct {
	important rules // with $important, they win over the others
	normal    rules
}

// rules are the rules of one priority
type rules struct {
	domains  nameTable // a name and everything below it
	exact    nameTable // only this name
	patterns []pattern // sorted by the first byte
	first    []int32   // patterns[first[b]:first[b+1]] start with the byte b
	anywhere []pattern // start with '*'
	regexes  []regexRule

	// Rules for the addresses in answers
	nets       netTable
	ipPatterns []pattern
	ipRegexes  []regexRule

	before, after string // around a rule when it is shown to people
	count         int
}

// pattern is a name with '*', which stands for any text
type pattern struct {
	glob       string
	head, tail string // of glob, before the first and after the last '*'
	except     []string
	raw        string
	src        int32
	exact      bool
}

type regexRule struct {
	re      *regexp.Regexp
	literal string // text that is part of every match, "" if unknown
	raw     string
	src     int32
}

// Match describes the rule that matched
type Match struct {
	Src       int32  // source index (list index or custom rule line)
	Rule      string // human readable rule
	Allow     bool
	Important bool
}

// query is what rules are compared with: a domain name or an address that
// was found in an answer
type query struct {
	name   string     // the domain, or the text of ip
	ip     netip.Addr // valid for an address
	levels []level    // the domain itself, then its parent domains
}

type level struct {
	hash uint64
	at   int // where this domain starts in name
}

// nameQuery prepares a domain (lowercase, without the trailing dot). It is
// taken apart and hashed only once, no matter how many lists there are. The
// buffer avoids an allocation.
func nameQuery(domain string, buf []level) query {
	q := query{name: domain, levels: buf[:0]}
	for at := 0; ; {
		q.levels = append(q.levels, level{hashName(domain[at:]), at})
		i := strings.IndexByte(domain[at:], '.')
		if i < 0 {
			return q
		}
		at += i + 1
	}
}

// ipQuery prepares an address
func ipQuery(ip netip.Addr) query {
	ip = ip.Unmap().WithZone("")
	return query{name: ip.String(), ip: ip}
}

// Count returns the number of unique rules in the set
func (rs *RuleSet) Count() int {
	if rs == nil {
		return 0
	}
	return rs.count
}

// Check returns the deciding rule for domain. allowed/blocked are mutually
// exclusive; when neither is set, the set has no opinion.
//
// Precedence: @@…$important > …$important > @@… > block.
func (rs *RuleSet) Check(domain string) (m Match, blocked, allowed bool) {
	var buf [8]level
	q := nameQuery(domain, buf[:])
	return rs.check(&q)
}

func (rs *RuleSet) check(q *query) (m Match, blocked, allowed bool) {
	if rs == nil {
		return Match{}, false, false
	}
	a, aok := rs.allow.find(q)
	b, bok := rs.block.find(q)
	switch {
	case bok && (!aok || b.Important && !a.Important):
		return b, true, false
	case aok:
		a.Allow = true
		return a, false, true
	}
	return Match{}, false, false
}

// hasAllow reports whether the set contains exception rules
func (rs *RuleSet) hasAllow() bool {
	return rs != nil && rs.allow.important.count+rs.allow.normal.count > 0
}

// HostsIPs returns IPs mapped to domain by hosts-style rules
func (rs *RuleSet) HostsIPs(domain string) ([]net.IP, bool) {
	if rs == nil || rs.hosts == nil {
		return nil, false
	}
	ips, ok := rs.hosts[domain]
	return ips, ok
}

// find returns the best rule of this side
func (s *side) find(q *query) (Match, bool) {
	if m, ok := s.important.find(q); ok {
		m.Important = true
		return m, true
	}
	return s.normal.find(q)
}

func (r *rules) find(q *query) (Match, bool) {
	if r.count == 0 {
		return Match{}, false
	}
	if q.ip.IsValid() {
		return r.findIP(q)
	}
	if src, ok := r.exact.get(q.levels[0].hash); ok {
		return Match{Src: src, Rule: r.before + "|" + q.name + "^" + r.after}, true
	}
	for _, l := range q.levels {
		if src, ok := r.domains.get(l.hash); ok {
			return Match{Src: src, Rule: r.before + "||" + q.name[l.at:] + "^" + r.after}, true
		}
	}
	for i := range r.anywhere {
		if p := &r.anywhere[i]; p.match(q.name, q) {
			return Match{Src: p.src, Rule: p.raw}, true
		}
	}
	if len(r.patterns) > 0 {
		for i, l := range q.levels {
			name := q.name[l.at:]
			if name == "" {
				continue
			}
			for j := r.first[name[0]]; j < r.first[int(name[0])+1]; j++ {
				if p := &r.patterns[j]; (i == 0 || !p.exact) && p.match(name, q) {
					return Match{Src: p.src, Rule: p.raw}, true
				}
			}
		}
	}
	return matchRegex(r.regexes, q.name)
}

func (r *rules) findIP(q *query) (Match, bool) {
	if n, src, ok := r.nets.find(q.ip); ok {
		rule := n.String()
		if n.IsSingleIP() {
			rule = n.Addr().String()
		}
		return Match{Src: src, Rule: r.before + "||" + rule + "^" + r.after}, true
	}
	for i := range r.ipPatterns {
		if p := &r.ipPatterns[i]; p.match(q.name, q) {
			return Match{Src: p.src, Rule: p.raw}, true
		}
	}
	return matchRegex(r.ipRegexes, q.name)
}

// match compares the pattern with a name, which is q or one of its parents.
// Nearly always the ends are enough to see that they are different.
func (p *pattern) match(name string, q *query) bool {
	return strings.HasSuffix(name, p.tail) && strings.HasPrefix(name, p.head) &&
		wildcardMatch(p.glob, name) && !q.within(p.except)
}

// within reports whether the queried name is one of the names or below them
func (q *query) within(names []string) bool {
	for _, n := range names {
		for _, l := range q.levels {
			if wildcardMatch(n, q.name[l.at:]) {
				return true
			}
		}
	}
	return false
}

// matchRegex tries regular expressions. They are slow, but nearly all of them
// contain a piece of text without which they cannot match.
func matchRegex(regexes []regexRule, name string) (Match, bool) {
	for i := range regexes {
		if r := &regexes[i]; strings.Contains(name, r.literal) && r.re.MatchString(name) {
			return Match{Src: r.src, Rule: r.raw}, true
		}
	}
	return Match{}, false
}

// wildcardMatch matches s against a glob where '*' matches any sequence
func wildcardMatch(p, s string) bool {
	px, sx := 0, 0
	starPx, starSx := -1, 0
	for sx < len(s) {
		switch {
		case px < len(p) && p[px] == '*':
			starPx, starSx = px, sx
			px++
		case px < len(p) && p[px] == s[sx]:
			px++
			sx++
		case starPx >= 0:
			px = starPx + 1
			starSx++
			sx = starSx
		default:
			return false
		}
	}
	for px < len(p) && p[px] == '*' {
		px++
	}
	return px == len(p)
}

// ---------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------

// nameTable is a set of domain names with the sources of their rules. It
// keeps only a 64-bit hash of every name: a million names take 12 MB instead
// of 70, and two names with the same hash are practically impossible. (The
// seed is random, so nobody can look for such names either.)
type nameTable struct {
	slots []uint64 // 0 = free
	srcs  []int32  // parallel to slots, nil when src is the source of all
	src   int32
	count int
}

var hashSeed = maphash.MakeSeed()

func hashName(s string) uint64 {
	return max(maphash.String(hashSeed, s), 1)
}

func (t *nameTable) get(hash uint64) (src int32, ok bool) {
	if t.count == 0 {
		return 0, false
	}
	i := t.place(hash)
	if t.slots[i] == 0 {
		return 0, false
	}
	if t.srcs != nil {
		return t.srcs[i], true
	}
	return t.src, true
}

// place returns the slot of a hash: the one with it, or the free one where it
// belongs. There are always free slots.
func (t *nameTable) place(hash uint64) uint64 {
	n := uint64(len(t.slots))
	i, _ := bits.Mul64(hash, n)
	for t.slots[i] != hash && t.slots[i] != 0 {
		if i++; i == n {
			i = 0
		}
	}
	return i
}

// nameList collects the names for a nameTable
type nameList struct {
	hashes []uint64
	srcs   []int32 // parallel to hashes, nil while all are equal to src
	src    int32
}

func (l *nameList) add(name string, src int32) {
	if len(l.hashes) == 0 {
		l.src = src
	}
	if src != l.src && l.srcs == nil {
		l.srcs = make([]int32, len(l.hashes))
		for i := range l.srcs {
			l.srcs[i] = l.src
		}
	}
	l.hashes = append(l.hashes, hashName(name))
	if l.srcs != nil {
		l.srcs = append(l.srcs, src)
	}
}

// table builds the table. The first rule for a name wins.
func (l *nameList) table() nameTable {
	if len(l.hashes) == 0 {
		return nameTable{}
	}
	size := len(l.hashes)*3/2 + 1
	t := nameTable{slots: make([]uint64, size), src: l.src}
	if l.srcs != nil {
		t.srcs = make([]int32, size)
	}
	for i, h := range l.hashes {
		at := t.place(h)
		if t.slots[at] != 0 {
			continue
		}
		t.slots[at] = h
		t.count++
		if l.srcs != nil {
			t.srcs[at] = l.srcs[i]
		}
	}
	return t
}

// netTable is a set of addresses and networks with the sources of their rules
type netTable struct {
	nets map[netip.Prefix]int32
	bits []int // lengths of the networks, single addresses first
}

func (t *netTable) add(n netip.Prefix, src int32) {
	if _, exists := t.nets[n]; exists {
		return
	}
	if t.nets == nil {
		t.nets = make(map[netip.Prefix]int32)
	}
	t.nets[n] = src
	if i, exists := slices.BinarySearchFunc(t.bits, n.Bits(), func(a, b int) int { return b - a }); !exists {
		t.bits = slices.Insert(t.bits, i, n.Bits())
	}
}

func (t *netTable) find(ip netip.Addr) (n netip.Prefix, src int32, ok bool) {
	for _, b := range t.bits {
		if n, err := ip.Prefix(b); err == nil { // an IPv4 address has no /64
			if src, ok := t.nets[n]; ok {
				return n, src, true
			}
		}
	}
	return netip.Prefix{}, 0, false
}

// ---------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------

// Builder accumulates rules into a RuleSet
type Builder struct {
	opts      ParseOptions
	parts     [4]part // block, block $important, allow, allow $important
	hosts     map[string][]net.IP
	badfilter map[string]bool
	parsed    []parsedRule // reused for every line
}

type part struct {
	rules
	domainNames nameList
	exactNames  nameList
}

// NewBuilder creates a Builder
func NewBuilder(opts ParseOptions) *Builder {
	return &Builder{opts: opts}
}

// AddText parses a whole list. It returns the number of rules added and
// the number of lines that were skipped as unsupported.
func (b *Builder) AddText(data []byte, src int32) (added, skipped int) {
	text := strings.TrimPrefix(string(data), "\ufeff") // written by some editors
	// Rules can be switched off by others anywhere in the list
	b.badfilter = nil
	if strings.Contains(text, "badfilter") {
		for line := range strings.Lines(text) {
			if key := badfilterKey(line); key != "" {
				if b.badfilter == nil {
					b.badfilter = make(map[string]bool)
				}
				b.badfilter[key] = true
			}
		}
	}
	for line := range strings.Lines(text) {
		if n, ok := b.AddLine(line, src); ok {
			added += n
		} else {
			skipped++
		}
	}
	return added, skipped
}

// AddLine parses one line. ok=false means the line looked like a rule but
// is unsupported or invalid; comments and blank lines return (0, true).
func (b *Builder) AddLine(line string, src int32) (n int, ok bool) {
	b.parsed, ok = parseLine(b.parsed[:0], line, b.opts)
	if !ok {
		return 0, false
	}
	for i := range b.parsed {
		if r := &b.parsed[i]; b.badfilter == nil || !b.badfilter[strings.ToLower(r.raw)] {
			b.add(r, src)
			n++
		}
	}
	return n, true
}

// add stores a rule. Texts are copied, so that they do not keep the whole
// list in memory.
func (b *Builder) add(r *parsedRule, src int32) {
	if r.kind == kindHosts {
		if b.hosts == nil {
			b.hosts = make(map[string][]net.IP)
		}
		b.hosts[r.value] = append(b.hosts[r.value], r.ip)
		return
	}
	i := 0
	if r.important {
		i++
	}
	if r.allow || b.opts.AllowAll {
		i += 2
	}
	p := &b.parts[i]
	switch r.kind {
	case kindDomain:
		if r.exact {
			p.exactNames.add(r.value, src)
		} else {
			p.domainNames.add(r.value, src)
		}
	case kindNet:
		p.nets.add(r.net, src)
	case kindPattern:
		x := pattern{glob: strings.Clone(r.value), except: r.except, raw: strings.Clone(r.raw), src: src, exact: r.exact}
		x.head, x.tail = x.glob, x.glob
		if i := strings.IndexByte(x.glob, '*'); i >= 0 {
			x.head, x.tail = x.glob[:i], x.glob[strings.LastIndexByte(x.glob, '*')+1:]
		}
		if x.glob[0] == '*' {
			p.anywhere = append(p.anywhere, x)
		} else {
			p.patterns = append(p.patterns, x)
		}
		if forIP(x.glob) {
			p.ipPatterns = append(p.ipPatterns, x)
		}
	case kindRegex:
		x := regexRule{re: r.re, literal: r.value, raw: strings.Clone(r.raw), src: src}
		p.regexes = append(p.regexes, x)
		if forIP(x.literal) {
			p.ipRegexes = append(p.ipRegexes, x)
		}
	}
}

// forIP reports whether a rule can be about addresses: it contains two numbers
// with a dot between them. Others are not compared with addresses, or a rule
// for names with many digits would block half of the internet.
func forIP(s string) bool {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '.' && digit(s[i-1]) && digit(s[i+1]) {
			return true
		}
	}
	return false
}

// RuleSet returns the set with all rules that were added
func (b *Builder) RuleSet() *RuleSet {
	rs := &RuleSet{hosts: b.hosts, count: len(b.hosts)}
	for i, to := range []*rules{&rs.block.normal, &rs.block.important, &rs.allow.normal, &rs.allow.important} {
		*to = b.parts[i].finish()
		if i%2 == 1 {
			to.after = "$important"
		}
		if i >= 2 && !b.opts.AllowAll {
			to.before = "@@"
		}
		rs.count += to.count
	}
	return rs
}

func (p *part) finish() rules {
	r := p.rules
	r.domains, r.exact = p.domainNames.table(), p.exactNames.table()
	if len(r.patterns) > 0 {
		slices.SortStableFunc(r.patterns, func(a, b pattern) int { return int(a.glob[0]) - int(b.glob[0]) })
		r.first = make([]int32, 257)
		for _, x := range r.patterns {
			r.first[int(x.glob[0])+1]++
		}
		for i := 1; i < len(r.first); i++ {
			r.first[i] += r.first[i-1]
		}
	}
	r.count = r.domains.count + r.exact.count + len(r.nets.nets) + len(r.patterns) + len(r.anywhere) + len(r.regexes)
	return r
}

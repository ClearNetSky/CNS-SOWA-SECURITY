package dnsserver

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
	"github.com/miekg/dns"
)

func TestSplitLocal(t *testing.T) {
	for in, want := range map[string][3]string{
		"nas.lan":         {"nas", "lan", "yes"},
		"a.b.home.arpa":   {"a.b", "home.arpa", "yes"},
		"nas":             {"nas", "", "yes"},
		"lan":             {"", "lan", "yes"},
		"x.localhost":     {"x", "localhost", "yes"},
		"example.org":     {"", "", ""},
		"lan.example.org": {"", "", ""},
		"arpa.example":    {"", "", ""},
		"":                {"", "", ""},
	} {
		host, zone, ok := splitLocal(in)
		if host != want[0] || zone != want[1] || ok != (want[2] == "yes") {
			t.Errorf("%q: %q %q %v", in, host, zone, ok)
		}
	}
	if !IsLocalName("SOWA.lan.") || !IsLocalName("my-pc") || IsLocalName("evil.example.com") {
		t.Error("IsLocalName")
	}
}

type fakeNames struct {
	hosts  map[string]string
	router atomic.Pointer[netip.Addr]
}

func (f *fakeNames) IPsForHostname(host string) []net.IP {
	if host == "bug" {
		panic("a test of the safety net")
	}
	if ip := net.ParseIP(f.hosts[host]); ip != nil {
		return []net.IP{ip}
	}
	return nil
}

func (f *fakeNames) Router(netip.Addr) netip.Addr {
	if r := f.router.Load(); r != nil {
		return *r
	}
	return netip.Addr{}
}

func TestLocalNames(t *testing.T) {
	names := &fakeNames{hosts: map[string]string{"printer": "192.168.1.30"}}
	e := setup(t, func(c *config.Config) {
		c.Clients = []config.ClientConfig{{ID: "c", Name: "Anna's PC", IDs: []string{"192.168.1.44"}, UseGlobalConfig: true}}
	})
	e.srv.SetLocalNames(names)
	before := e.ups.Load()
	for _, q := range []struct {
		name  string
		qtype uint16
		want  string // address, "" = none
		rcode int
	}{
		{"printer.lan", dns.TypeA, "192.168.1.30", dns.RcodeSuccess},
		{"PRINTER", dns.TypeA, "192.168.1.30", dns.RcodeSuccess},
		{"printer.lan", dns.TypeAAAA, "", dns.RcodeSuccess},
		{"annas-pc.lan", dns.TypeA, "192.168.1.44", dns.RcodeSuccess},
		{"localhost", dns.TypeA, "127.0.0.1", dns.RcodeSuccess},
		{"unknown.lan", dns.TypeA, "", dns.RcodeNameError},
		{"wpad", dns.TypeA, "", dns.RcodeNameError},
		{"secret.onion", dns.TypeA, "", dns.RcodeNameError},
		{"_dns.resolver.arpa", dns.TypeSVCB, "", dns.RcodeSuccess},
		{"mask.icloud.com", dns.TypeA, "", dns.RcodeNameError},
		{"nas.home", dns.TypeA, "192.168.1.10", dns.RcodeSuccess}, // the rewrite wins
	} {
		if r := e.query(t, q.name, q.qtype, false); firstA(r) != q.want || r.Rcode != q.rcode {
			t.Errorf("%s: %v", q.name, r)
		}
	}
	r := e.query(t, "44.1.168.192.in-addr.arpa", dns.TypePTR, false)
	if len(r.Answer) != 1 || r.Answer[0].(*dns.PTR).Ptr != "annas-pc.lan." {
		t.Errorf("PTR: %v", r)
	}
	if r, err := e.srv.Lookup(context.Background(), "192.168.1.44", dns.TypeA, ""); err != nil || r.Domain != "192.168.1.44" || r.Type != "PTR" || len(r.Answer) != 1 || !strings.Contains(r.Answer[0], "annas-pc.lan") {
		t.Errorf("lookup of an address: %+v, %v", r, err)
	}
	if e.ups.Load() != before {
		t.Errorf("%d local names were sent to a public server", e.ups.Load()-before)
	}
	if e.query(t, "com", dns.TypeDS, true); e.ups.Load() != before+1 {
		t.Error("queries for top-level domains are needed for DNSSEC")
	}

	// A name that only the router knows; the test server has it on another
	// port, so the group is put in place by hand
	router := netip.MustParseAddr("192.0.2.1")
	known := &server{name: "router"}
	key := groupKey([]string{router.String()}, nil, config.UpstreamLoadBalance, routerTimeout)
	e.srv.upMu.Lock()
	e.srv.special[key] = group(config.UpstreamLoadBalance, routerTimeout, []*server{known})
	e.srv.upMu.Unlock()
	names.router.Store(&router)
	if r := e.query(t, "tv.lan", dns.TypeA, false); r.Rcode != dns.RcodeSuccess || known.calls.Load() != 1 {
		t.Errorf("router: %v, asked %d times", r, known.calls.Load())
	}
	// The question of the router itself must not go back to it
	self := netip.MustParseAddr("127.0.0.1")
	names.router.Store(&self)
	if r := e.query(t, "radio.lan", dns.TypeA, false); r.Rcode != dns.RcodeNameError {
		t.Errorf("loop: %v", r)
	}
	if e.ups.Load() != before+1 {
		t.Error("a local name was sent to a public server")
	}
}

// A device without internet can still use the printer
func TestOfflineDevice(t *testing.T) {
	e := setup(t, func(c *config.Config) {
		c.Clients = []config.ClientConfig{{ID: "c", Name: "Phone", IDs: []string{"127.0.0.1"}, UseGlobalConfig: true, BlockedUntil: -1}}
	})
	e.srv.SetLocalNames(&fakeNames{hosts: map[string]string{"printer": "192.168.1.30"}})
	if r := e.query(t, "example.org", dns.TypeA, false); firstA(r) != "0.0.0.0" {
		t.Errorf("the device has internet: %v", r)
	}
	if r := e.query(t, "printer.lan", dns.TypeA, false); firstA(r) != "192.168.1.30" {
		t.Errorf("the device cannot find the printer: %v", r)
	}
	if e.ups.Load() != 0 {
		t.Error("a query was sent to the internet")
	}
}

func TestDomainServers(t *testing.T) {
	var other atomic.Int32
	special := fakeUpstream(t, &other)
	e := setup(t, func(c *config.Config) {
		c.DNS.DomainServers = []config.DomainServer{{Domains: []string{"example.org", "lan"}, Upstreams: []string{special}}}
		c.DNS.RebindingProtection = true
	})
	if r := e.query(t, "example.org", dns.TypeA, false); firstA(r) == "" || other.Load() != 1 || e.ups.Load() != 0 {
		t.Errorf("%v: %d and %d queries", r, other.Load(), e.ups.Load())
	}
	if e.query(t, "nas.lan", dns.TypeA, false); other.Load() != 2 {
		t.Error("the server for .lan was not asked")
	}
	if e.query(t, "notexample.org", dns.TypeA, false); e.ups.Load() != 1 {
		t.Error("only complete labels may match")
	}
	// Private addresses are normal for a server chosen by the user …
	if r := e.query(t, "rebind.example.org", dns.TypeA, false); firstA(r) != "192.168.1.1" {
		t.Errorf("own server: %v", r)
	}
	// … and suspicious in public answers
	e.cfg.Update(func(c *config.Config) { c.DNS.DomainServers = nil })
	if err := e.srv.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	if r := e.query(t, "rebind.example.org", dns.TypeA, false); firstA(r) != "0.0.0.0" {
		t.Errorf("rebinding: %v", r)
	}
}

func TestSameQuestionsShareOneQuery(t *testing.T) {
	e := setup(t, nil)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := e.query(t, "slow.example.org", dns.TypeA, true); firstA(r) != "5.6.7.8" {
				t.Errorf("%v", r)
			}
		}()
	}
	wg.Wait()
	if n := e.ups.Load(); n != 1 {
		t.Errorf("%d queries to the upstream server", n)
	}
}

func TestSettingsWithoutRestart(t *testing.T) {
	e := setup(t, nil)
	e.query(t, "example.org", dns.TypeA, false)
	old := e.srv.global
	e.cfg.Update(func(c *config.Config) { c.DNS.UpstreamTimeout = 2 })
	e.srv.ApplyConfig()
	if e.srv.global == old || e.srv.global.timeout != 2*time.Second {
		t.Error("the new timeout is not used")
	}
	if e.query(t, "example.org", dns.TypeA, false); e.ups.Load() != 1 {
		t.Error("the cache was lost although the servers are the same")
	}
	same := e.srv.global
	e.cfg.Update(func(c *config.Config) { c.DNS.RateLimit = 100 })
	e.srv.ApplyConfig()
	if e.srv.global != same {
		t.Error("connections are dropped without a reason")
	}
}

// A domain that cannot be resolved: programs ask again and again, and an old
// answer is better than none
func TestBrokenDomain(t *testing.T) {
	e := setup(t, nil)
	broken := &server{name: "broken", rcode: dns.RcodeServerFailure}
	e.srv.upMu.Lock()
	e.srv.global = group(config.UpstreamLoadBalance, time.Second, []*server{broken})
	e.srv.upMu.Unlock()
	for range 3 {
		if r := e.query(t, "broken.example", dns.TypeA, false); r.Rcode != dns.RcodeServerFailure {
			t.Errorf("got %v", r)
		}
	}
	if n := broken.calls.Load(); n != 1 {
		t.Errorf("the server was asked %d times", n)
	}
	list := e.stats.QueryLog(stats.Filter{Limit: 1}).Entries
	if len(list) != 1 || list[0].Status != stats.StatusError || list[0].Reason != "domain" || list[0].RCode != "SERVFAIL" {
		t.Errorf("query log: %+v", list)
	}

	// The failure is forgotten after a moment, an old answer is not replaced
	c := NewCache(10)
	m := new(dns.Msg)
	m.SetQuestion("broken.example.", dns.TypeA)
	failure := new(dns.Msg)
	failure.SetRcode(m, dns.RcodeServerFailure)
	c.Set("a", failure, 0, 0)
	if _, fresh, ok := c.Get("a"); !fresh || !ok {
		t.Error("the failure is not remembered")
	}
	c.m["a"].Value.(*cacheEntry).expires = time.Now().Add(-time.Second)
	if _, _, ok := c.Get("a"); ok {
		t.Error("an expired failure is still used")
	}
	good := new(dns.Msg)
	good.SetReply(m)
	good.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "broken.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 7)}}
	c.Set("a", good, 0, 0)
	c.m["a"].Value.(*cacheEntry).expires = time.Now().Add(-time.Second)
	c.Set("a", failure, 0, 0)
	if msg, fresh, ok := c.Get("a"); !ok || fresh || len(msg.Answer) != 1 {
		t.Errorf("the old answer is lost: %v", msg)
	}
	c.Set("a", good, 0, 0)
	if _, fresh, _ := c.Get("a"); !fresh {
		t.Error("the domain works again")
	}
}

func TestNegativeAnswerBehindAlias(t *testing.T) {
	c := NewCache(10)
	m := new(dns.Msg)
	m.SetQuestion("www.example.org.", dns.TypeA)
	m.Response, m.Rcode = true, dns.RcodeNameError
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "www.example.org.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 86400}, Target: "gone.example.org."}}
	m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 900}, Ns: "ns.", Mbox: "h.", Minttl: 60}}
	c.Set("k", m, 0, 0)
	c.mu.Lock()
	e := c.m["k"].Value.(*cacheEntry)
	c.mu.Unlock()
	if ttl := e.expires.Sub(e.stored); ttl != time.Minute {
		t.Errorf("a missing name is remembered for %v", ttl)
	}
}

// A bug in the handling of one query must not take the whole network offline
func TestBugDoesNotStopTheServer(t *testing.T) {
	e := setup(t, nil)
	e.srv.SetLocalNames(&fakeNames{})
	if r := e.query(t, "bug.lan", dns.TypeA, false); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("answer: %v", r)
	}
	if r := e.query(t, "example.org", dns.TypeA, false); firstA(r) == "" {
		t.Errorf("the next query: %v", r)
	}
	// The same for the answer of a server
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	g := group(config.UpstreamLoadBalance, time.Second, []*server{{name: "broken", bug: true}, {name: "good"}})
	if _, up, err := g.exchange(context.Background(), m); err != nil || up.Address() != "good" {
		t.Errorf("%v, %v", up, err)
	}
}

func TestCheckAnswer(t *testing.T) {
	e := setup(t, func(c *config.Config) {
		c.DNS.RebindingProtection = true
		c.Filtering.CustomRules = []string{"203.0.113.7", "@@10.0.0.0/8"}
	})
	hdr := dns.RR_Header{Name: "a.example.", Class: dns.ClassINET}
	https := func(ip string) dns.RR {
		return &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr, Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{
			&dns.SVCBAlpn{Alpn: []string{"h2"}}, &dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP(ip)}},
		}}}
	}
	a := func(ip string) dns.RR { return &dns.A{Hdr: hdr, A: net.ParseIP(ip)} }
	check := func(rr dns.RR) stats.Entry {
		var en stats.Entry
		if e.srv.checkAnswer(e.srv.rc.Load(), "a.example", &dns.Msg{Answer: []dns.RR{https("9.9.9.9"), rr}}, nil, &en) != (en.Reason == "") {
			t.Errorf("%v: no reason or a wrong one: %+v", rr, en)
		}
		return en
	}
	for _, c := range []struct {
		rr           dns.RR
		reason, rule string
	}{
		{a("8.8.8.8"), "", ""},
		{a("192.168.1.1"), "rebinding", "192.168.1.1"},
		{https("127.0.0.1"), "rebinding", "127.0.0.1"},
		{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("fe80::1")}, "rebinding", "fe80::1"},
		{a("10.1.2.3"), "", ""}, // an exception of the user
		{a("203.0.113.7"), filtering.ReasonCustomBlock, "||203.0.113.7^"},
		{https("203.0.113.7"), filtering.ReasonCustomBlock, "||203.0.113.7^"},
	} {
		if en := check(c.rr); en.Reason != c.reason || en.Rule != c.rule {
			t.Errorf("%v: %q %q, want %q %q", c.rr, en.Reason, en.Rule, c.reason, c.rule)
		}
	}
	// A pause turns off everything that can get in the way
	e.cfg.Update(func(c *config.Config) { c.Filtering.PausedUntil = time.Now().Add(time.Hour).Unix() })
	e.srv.filter.ApplyConfig()
	for _, ip := range []string{"192.168.1.1", "203.0.113.7"} {
		if en := check(a(ip)); en.Reason != "" {
			t.Errorf("paused, %s: %+v", ip, en)
		}
	}
}

// The interface explains why a site does not open, even if nothing is wrong
// with its name
func TestExplain(t *testing.T) {
	e := setup(t, func(c *config.Config) { c.DNS.RebindingProtection = true })
	if r := e.query(t, "fastflux.example.org", dns.TypeA, false); firstA(r) != "0.0.0.0" {
		t.Errorf("an address from a list: %v", r)
	}
	for _, c := range []struct{ domain, action, reason, cname string }{
		{"example.org", "pass", "", ""},
		{"ads.example.org", "block", "blocklist", ""},
		{"cloaked.example.org", "block", "blocklist", "edge.tracker.net"},
		{"fastflux.example.org", "block", "blocklist", "203.0.113.7"},
		{"rebind.example.org", "block", "rebinding", ""},
		{"nas.home", "rewrite", "rewrite", ""},
		{"203.0.113.7", "block", "blocklist", "203.0.113.7"},
	} {
		r := e.srv.Explain(context.Background(), c.domain, "", dns.TypeA)
		if r.Domain != c.domain || r.Action != c.action || r.Reason != c.reason || r.CNAME != c.cname {
			t.Errorf("%+v, want %+v", r, c)
		}
	}
	r, err := e.srv.Lookup(context.Background(), "cloaked.example.org", dns.TypeA, "")
	if err != nil || r.Status != stats.StatusBlocked || r.Filter.ListName != "Test" || r.Filter.CNAME != "edge.tracker.net" {
		t.Errorf("%+v %v", r, err)
	}
}

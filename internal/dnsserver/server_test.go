package dnsserver

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
	"github.com/miekg/dns"
)

// fakeUpstream is a tiny authoritative server for tests
func fakeUpstream(t *testing.T, queries *atomic.Int32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		queries.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		name := strings.ToLower(q.Name)
		hdr := func(t uint16) dns.RR_Header {
			return dns.RR_Header{Name: q.Name, Rrtype: t, Class: dns.ClassINET, Ttl: 300}
		}
		switch {
		case name == "example.org." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.ParseIP("93.184.215.14")})
		case name == "cloaked.example.org." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer,
				&dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: "edge.tracker.net."},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.tracker.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("1.2.3.4")})
		case name == "forcesafesearch.google.com." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.ParseIP("216.239.38.120")})
		case name == "big.example.org." && q.Qtype == dns.TypeTXT:
			for i := 0; i < 40; i++ {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: []string{strings.Repeat("x", 100)}})
			}
		case name == "rebind.example.org." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.ParseIP("192.168.1.1")})
		case name == "slow.example.org." && q.Qtype == dns.TypeA:
			time.Sleep(150 * time.Millisecond)
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.ParseIP("5.6.7.8")})
		case name == "site.example.org." && q.Qtype == dns.TypeHTTPS:
			m.Answer = append(m.Answer, &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(dns.TypeHTTPS), Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{
				&dns.SVCBIPv4Hint{Hint: []net.IP{net.IPv4(5, 6, 7, 8).To4()}}, &dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::8")}}}}})
		case name == "alias.example.org." && q.Qtype == dns.TypeHTTPS:
			m.Answer = append(m.Answer, &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(dns.TypeHTTPS), Priority: 0, Target: "edge.tracker.net."}})
		case name == "fastflux.example.org." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4(203, 0, 113, 7)})
		case name == "broken.example.org.":
			m.Rcode = dns.RcodeServerFailure
		case name == "nx.example.org.":
			m.Rcode = dns.RcodeNameError
			m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
				Ns: "ns.example.org.", Mbox: "h.example.org.", Minttl: 120}}
		}
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			m.Truncate(udpSize(r)) // like real servers
		}
		w.WriteMsg(m)
	})
	udp := &dns.Server{PacketConn: pc, Handler: h}
	tcp := &dns.Server{Listener: ln, Handler: h}
	go udp.ActivateAndServe()
	go tcp.ActivateAndServe()
	t.Cleanup(func() { udp.Shutdown(); tcp.Shutdown() })
	return pc.LocalAddr().String()
}

func freePort(t *testing.T) int {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.LocalAddr().(*net.UDPAddr).Port
}

type env struct {
	srv   *Server
	cfg   *config.Config
	addr  string
	stats *stats.Collector
	ups   *atomic.Int32
}

func setup(t *testing.T, mutate func(c *config.Config)) *env {
	t.Helper()
	dir := t.TempDir()
	config.SetConfigDir(dir)
	var ups atomic.Int32
	upstream := fakeUpstream(t, &ups)

	listPath := filepath.Join(dir, "block.txt")
	os.WriteFile(listPath, []byte("||ads.example.org^\n||tracker.net^\n||203.0.113.7^\n"), 0644)

	cfg := config.DefaultConfig()
	cfg.DNS.BindHost = "127.0.0.1"
	cfg.DNS.Port = freePort(t)
	cfg.DNS.Upstreams = []string{upstream}
	cfg.DNS.FallbackServers = nil
	cfg.DNS.CacheTTLMin = 0
	cfg.Filtering.SafeBrowsing = false
	cfg.Filtering.BlockLists = []config.BlockListConfig{{ID: "b", Name: "Test", Type: "file", URL: listPath, Enabled: true}}
	cfg.Filtering.DNSRewrites = []config.DNSRewrite{{ID: "r", Domain: "nas.home", Answer: "192.168.1.10"}}
	if mutate != nil {
		mutate(cfg)
	}
	eng := filtering.New(cfg, dir, filtering.NewListStore(dir, http.DefaultClient))
	eng.Start()
	t.Cleanup(eng.Stop)
	st := stats.NewCollector(dir, cfg)
	srv := New(cfg, eng, st)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return &env{srv: srv, cfg: cfg, addr: fmt.Sprintf("127.0.0.1:%d", cfg.DNS.Port), stats: st, ups: &ups}
}

func (e *env) query(t *testing.T, name string, qtype uint16, edns bool) *dns.Msg {
	t.Helper()
	c := &dns.Client{Timeout: 3 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	if edns {
		m.SetEdns0(1232, false)
	}
	resp, _, err := c.Exchange(m, e.addr)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	return resp
}

func firstA(m *dns.Msg) string {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func TestPipeline(t *testing.T) {
	e := setup(t, nil)

	if r := e.query(t, "example.org", dns.TypeA, true); firstA(r) != "93.184.215.14" || r.IsEdns0() == nil {
		t.Fatalf("resolve: %v", r)
	}
	// Second query is served from the cache
	before := e.ups.Load()
	if r := e.query(t, "EXAMPLE.org", dns.TypeA, false); firstA(r) != "93.184.215.14" || r.IsEdns0() != nil {
		t.Fatalf("cached resolve: %v", r)
	}
	if e.ups.Load() != before {
		t.Errorf("expected a cache hit")
	}

	if r := e.query(t, "x.ads.example.org", dns.TypeA, false); firstA(r) != "0.0.0.0" {
		t.Errorf("blocked A: %v", r)
	}
	if r := e.query(t, "ads.example.org", dns.TypeHTTPS, false); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Errorf("blocked HTTPS should be NODATA with SOA: %v", r)
	}
	if r := e.query(t, "cloaked.example.org", dns.TypeA, false); firstA(r) != "0.0.0.0" {
		t.Errorf("CNAME cloaking not blocked: %v", r)
	}
	if r := e.query(t, "nas.home", dns.TypeA, false); firstA(r) != "192.168.1.10" {
		t.Errorf("rewrite: %v", r)
	}
	if r := e.query(t, "nas.home", dns.TypeAAAA, false); len(r.Answer) != 0 || r.Rcode != dns.RcodeSuccess {
		t.Errorf("rewrite AAAA should be NODATA: %v", r)
	}
	r := e.query(t, "www.google.com", dns.TypeA, false)
	if len(r.Answer) < 2 || r.Answer[0].Header().Rrtype != dns.TypeCNAME || firstA(r) != "216.239.38.120" {
		t.Errorf("safe search: %v", r)
	}
	if r := e.query(t, "nx.example.org", dns.TypeA, false); r.Rcode != dns.RcodeNameError {
		t.Errorf("NXDOMAIN passthrough: %v", r)
	}
	if r := e.query(t, "use-application-dns.net", dns.TypeA, false); r.Rcode != dns.RcodeNameError {
		t.Errorf("Firefox canary must be NXDOMAIN: %v", r)
	}
	if r := e.query(t, "10.1.168.192.in-addr.arpa", dns.TypePTR, false); r.Rcode != dns.RcodeNameError {
		t.Errorf("private PTR must not be forwarded: %v", r)
	}

	// UDP truncation: client without EDNS gets TC and retries over TCP
	c := &dns.Client{Timeout: 3 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion("big.example.org.", dns.TypeTXT)
	resp, _, err := c.Exchange(m, e.addr)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Truncated {
		t.Errorf("large UDP answer must be truncated")
	}
	c.Net = "tcp"
	resp, _, err = c.Exchange(m, e.addr)
	if err != nil || len(resp.Answer) != 40 {
		t.Errorf("TCP must return the full answer: %v %v", err, len(resp.Answer))
	}

	// Statistics and query log were recorded
	sum := e.stats.Summary("24h", 10)
	if sum.Total < 10 || sum.Blocked < 3 {
		t.Errorf("stats: total=%d blocked=%d", sum.Total, sum.Blocked)
	}
	page := e.stats.QueryLog(stats.Filter{Status: "blocked"})
	if len(page.Entries) < 3 {
		t.Errorf("query log blocked entries: %d", len(page.Entries))
	}
	found := false
	for _, en := range page.Entries {
		if en.Domain == "cloaked.example.org" && en.CNAME == "edge.tracker.net" && en.ListName == "Test" {
			found = true
		}
	}
	if !found {
		t.Errorf("CNAME block not attributed in the log: %+v", page.Entries)
	}
}

func TestBlockingModesAndAccess(t *testing.T) {
	e := setup(t, func(c *config.Config) {
		c.DNS.BlockingMode = config.BlockingNXDomain
		c.Access.BlockedHosts = []string{"version.bind", "*.blocked-host.org"}
	})
	if r := e.query(t, "ads.example.org", dns.TypeA, false); r.Rcode != dns.RcodeNameError {
		t.Errorf("nxdomain mode: %v", r)
	}
	if r := e.query(t, "a.blocked-host.org", dns.TypeA, false); r.Rcode != dns.RcodeRefused {
		t.Errorf("blocked host: %v", r)
	}

	// Switch to custom IP and deny the loopback client, without restart
	if err := e.cfg.Update(func(c *config.Config) {
		c.DNS.BlockingMode = config.BlockingCustomIP
		c.DNS.BlockingIPv4 = "10.10.10.10"
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	if r := e.query(t, "ads.example.org", dns.TypeA, false); firstA(r) != "10.10.10.10" {
		t.Errorf("custom IP mode: %v", r)
	}
	e.cfg.Update(func(c *config.Config) { c.Access.DisallowedClients = []string{"127.0.0.0/8"} })
	e.srv.ApplyConfig()
	if r := e.query(t, "example.org", dns.TypeA, false); r.Rcode != dns.RcodeRefused {
		t.Errorf("disallowed client: %v", r)
	}
}

// An open port must not turn the server into a tool for attacks on others
func TestQueriesFromTheInternet(t *testing.T) {
	e := setup(t, nil)
	check := func(proto, from string, want int) {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion("example.org.", dns.TypeA)
		if r := e.srv.handle(context.Background(), m, proto, netip.MustParseAddr(from), ""); r.Rcode != want {
			t.Errorf("%s from %s: %s", proto, from, dns.RcodeToString[r.Rcode])
		}
	}
	apply := func(change func(a *config.AccessConfig)) {
		t.Helper()
		if err := e.cfg.Update(func(c *config.Config) { change(&c.Access) }); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.ApplyConfig(); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		check("udp", "203.0.113.7", dns.RcodeRefused)
		check("tcp", "2001:db8::7", dns.RcodeRefused)
	}
	for _, home := range []string{"127.0.0.1", "192.168.7.7", "10.1.2.3", "100.100.1.1", "169.254.3.3", "fd00::7", "fe80::7"} {
		check("udp", home, dns.RcodeSuccess)
	}
	// Encrypted DNS is for devices that are not at home
	check("dot", "203.0.113.8", dns.RcodeSuccess)
	check("doh", "2001:db8::8", dns.RcodeSuccess)

	// They fill neither the log nor the list of devices
	if page := e.stats.QueryLog(stats.Filter{Status: stats.StatusRefused}); len(page.Entries) != 1 || page.Entries[0].Reason != stats.ReasonOutside {
		t.Errorf("log: %+v", page.Entries)
	}
	for _, c := range e.stats.RuntimeClients() {
		if c.IP == "203.0.113.7" || c.IP == "2001:db8::7" {
			t.Errorf("%s is listed as a device", c.IP)
		}
	}
	if sum := e.stats.Summary("24h", 10); sum.Total != 9 {
		t.Errorf("%d queries counted", sum.Total)
	}

	apply(func(a *config.AccessConfig) { a.LocalOnly = false })
	check("udp", "203.0.113.7", dns.RcodeSuccess)
	// A list of devices decides alone
	apply(func(a *config.AccessConfig) { a.LocalOnly, a.AllowedClients = true, []string{"203.0.113.0/24"} })
	check("udp", "203.0.113.7", dns.RcodeSuccess)
	check("udp", "192.168.7.7", dns.RcodeRefused)
}

// Browsers learn addresses and aliases of a site from HTTPS records
func TestHTTPSRecords(t *testing.T) {
	e := setup(t, nil)
	hints := func() (v4, v6 bool) {
		t.Helper()
		r := e.query(t, "site.example.org", dns.TypeHTTPS, true)
		if len(r.Answer) != 1 {
			t.Fatalf("answer: %v", r)
		}
		for _, kv := range r.Answer[0].(*dns.HTTPS).Value {
			v4 = v4 || kv.Key() == dns.SVCB_IPV4HINT
			v6 = v6 || kv.Key() == dns.SVCB_IPV6HINT
		}
		return v4, v6
	}
	if v4, v6 := hints(); !v4 || !v6 {
		t.Errorf("addresses are missing: IPv4 %v, IPv6 %v", v4, v6)
	}
	if err := e.cfg.Update(func(c *config.Config) { c.DNS.EnableIPv6 = false }); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	if v4, v6 := hints(); !v4 || v6 {
		t.Errorf("without IPv6: IPv4 %v, IPv6 %v", v4, v6)
	}
	if r := e.query(t, "alias.example.org", dns.TypeHTTPS, false); len(r.Answer) != 0 {
		t.Errorf("the alias of a tracker is not blocked: %v", r)
	}
}

// The log must not call it a success when the address behind a rewrite or a
// safe search cannot be found
func TestBrokenTarget(t *testing.T) {
	e := setup(t, func(c *config.Config) {
		c.Filtering.DNSRewrites = []config.DNSRewrite{{ID: "r", Domain: "shop.home", Answer: "broken.example.org"}}
	})
	if r := e.query(t, "shop.home", dns.TypeA, false); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("answer: %v", r)
	}
	if en := e.stats.QueryLog(stats.Filter{}).Entries[0]; en.Status != stats.StatusError || en.Reason != "domain" {
		t.Errorf("log: %+v", en)
	}
}

func TestPortChangeRestartsListeners(t *testing.T) {
	e := setup(t, nil)
	newPort := freePort(t)
	e.cfg.Update(func(c *config.Config) { c.DNS.Port = newPort })
	if err := e.srv.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	e.addr = fmt.Sprintf("127.0.0.1:%d", newPort)
	if r := e.query(t, "example.org", dns.TypeA, false); firstA(r) == "" {
		t.Errorf("no answer on the new port: %v", r)
	}
}

func TestPTRParsing(t *testing.T) {
	if a := ptrIP("10.1.168.192.in-addr.arpa"); a.String() != "192.168.1.10" {
		t.Errorf("v4 PTR: %v", a)
	}
	name, _ := dns.ReverseAddr("fd00::1")
	if a := ptrIP(strings.TrimSuffix(name, ".")); a.String() != "fd00::1" {
		t.Errorf("v6 PTR: %v", a)
	}
}

// The self-test must neither look like a device that uses the server nor
// fail because of the access list
func TestAdsGetThrough(t *testing.T) {
	var answer atomic.Value // an address, "NXDOMAIN", "SERVFAIL" or "" (no data)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		switch a := answer.Load().(string); a {
		case "":
		case "NXDOMAIN", "SERVFAIL":
			m.Rcode = dns.StringToRcode[a]
		default:
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(a)}}
		}
		w.WriteMsg(m)
	})}
	go upstream.ActivateAndServe()
	t.Cleanup(func() { upstream.Shutdown() })
	e := setup(t, func(c *config.Config) {
		c.DNS.Upstreams, c.DNS.CacheEnabled = []string{pc.LocalAddr().String()}, false
	})
	for a, want := range map[string]struct{ through, fails bool }{
		"198.51.100.7": {through: true}, "0.0.0.0": {}, "NXDOMAIN": {}, "": {}, "SERVFAIL": {fails: true},
	} {
		answer.Store(a)
		if got, err := e.srv.AdsGetThrough(context.Background()); got != want.through || (err != nil) != want.fails {
			t.Errorf("servers answer %q: %v %v, want %+v", a, got, err, want)
		}
	}
	if n := e.stats.Summary("24h", 10).Total; n != 0 {
		t.Errorf("%d queries were counted", n)
	}

	// The lists of this program count as well
	answer.Store("198.51.100.7")
	if err := e.cfg.Update(func(c *config.Config) { c.Filtering.CustomRules = filtering.AdServers }); err != nil {
		t.Fatal(err)
	}
	e.srv.filter.ApplyConfig()
	if got, err := e.srv.AdsGetThrough(context.Background()); got || err != nil {
		t.Errorf("blocked by rules: %v %v", got, err)
	}
}

func TestSelfTestLeavesNoTrace(t *testing.T) {
	e := setup(t, func(c *config.Config) { c.Access.AllowedClients = []string{"192.168.1.0/24"} })
	me := map[string]bool{"127.0.0.1": true}
	if err := e.srv.SelfTest(e.cfg.DNS.BindHost, e.cfg.DNS.Port); err != nil {
		t.Fatal(err)
	}
	if seen := e.stats.LastSeen(me); !seen.IsZero() {
		t.Errorf("the self-test was recorded at %v", seen)
	}
	// The mark of somebody else is worth nothing
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	m.SetEdns0(1232, false)
	m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: probeOption, Data: make([]byte, 16)}}
	resp, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(m, e.addr)
	if err != nil || resp.Rcode != dns.RcodeRefused {
		t.Errorf("forged mark: %v %v", resp, err)
	}
	if e.stats.LastSeen(me).IsZero() {
		t.Error("a refused query was not recorded")
	}
}

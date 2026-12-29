// Package dnsserver implements the DNS server: plain DNS (UDP/TCP),
// DNS-over-HTTPS and DNS-over-TLS, the filtering pipeline, the response
// cache and upstream forwarding.
package dnsserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/crash"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/devices"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
	"github.com/miekg/dns"
)

// forwardUDPSize is the EDNS buffer size used towards upstreams and
// advertised to clients (DNS flag day 2020 recommendation)
const forwardUDPSize = 1232

// probeOption marks the query of SelfTest. The value is random, so nobody
// else can hide queries from the log or get around the access lists.
const probeOption = dns.EDNS0LOCALSTART + 53

// listenRetry is how often opening the listeners is tried again
const listenRetry = 15 * time.Second

// Server is the DNS server
type Server struct {
	cfg    *config.Config
	filter *filtering.Engine
	stats  *stats.Collector

	rc      atomic.Pointer[runtimeConf]
	cache   *Cache
	limiter *RateLimiter
	probe   []byte     // value of probeOption
	names   LocalNames // may be nil
	ownHost string     // host name of this computer

	strangers atomic.Int64 // when a query from the Internet was logged (unix)

	upMu            sync.Mutex
	resolver        *net.Resolver
	bootKey         string
	global          *upstreamGroup
	special         map[string]*upstreamGroup // servers for certain domains and devices
	routes          map[string][]string       // domain → servers
	privateUpstream bool                      // the global servers are inside the network

	flightMu sync.Mutex
	flights  map[string]*flight // queries waiting for an upstream, by cache key

	lmu       sync.Mutex
	started   bool // Start was called and Stop was not
	running   bool // the listeners are up
	listenKey string
	active    *config.Config // settings the running listeners were started with
	lastErr   string         // why the listeners are not up
	stop      chan struct{}  // closed by Stop
	udp, tcp  *dns.Server
	doh       *http.Server
	dot       *dotServer
	warnings  []string
}

// runtimeConf is the DNS configuration compiled for the query path
type runtimeConf struct {
	allowed      *clientMatcher
	disallowed   *clientMatcher
	blockedHosts *hostMatcher
	homeOnly     bool // refuse plain DNS from the Internet

	blockingMode string
	blockIPv4    net.IP
	blockIPv6    net.IP
	blockedTTL   uint32

	cacheEnabled bool
	ttlMin       uint32
	ttlMax       uint32
	optimistic   bool

	ipv6      bool
	rebinding bool // refuse private addresses in answers for public names
	verbose   bool
	timeout   time.Duration
}

// New creates the DNS server
func New(cfg *config.Config, filter *filtering.Engine, st *stats.Collector) *Server {
	snap := cfg.Snapshot()
	s := &Server{
		cfg:     cfg,
		filter:  filter,
		stats:   st,
		cache:   NewCache(snap.DNS.CacheSize),
		limiter: NewRateLimiter(snap.DNS.RateLimit),
		special: make(map[string]*upstreamGroup),
		flights: make(map[string]*flight),
		probe:   make([]byte, 16),
		ownHost: devices.OwnName(),
	}
	rand.Read(s.probe)
	s.applyRuntime(snap)
	return s
}

func compileRuntime(c *config.Config) *runtimeConf {
	d := &c.DNS
	rc := &runtimeConf{
		allowed:      newClientMatcher(c.Access.AllowedClients),
		disallowed:   newClientMatcher(c.Access.DisallowedClients),
		blockedHosts: newHostMatcher(c.Access.BlockedHosts),
		blockingMode: d.BlockingMode,
		blockedTTL:   uint32(max(d.BlockedResponseTTL, 0)),
		cacheEnabled: d.CacheEnabled,
		ttlMin:       uint32(max(d.CacheTTLMin, 0)),
		ttlMax:       uint32(max(d.CacheTTLMax, 0)),
		optimistic:   d.CacheOptimistic,
		ipv6:         d.EnableIPv6,
		rebinding:    d.RebindingProtection,
		verbose:      c.System.VerboseLog,
		timeout:      time.Duration(max(d.UpstreamTimeout, 1)) * time.Second,
	}
	rc.homeOnly = c.Access.LocalOnly && rc.allowed.empty()
	rc.blockIPv4 = net.IPv4zero.To4()
	rc.blockIPv6 = net.IPv6unspecified
	if d.BlockingMode == config.BlockingCustomIP {
		if ip := net.ParseIP(d.BlockingIPv4); ip != nil && ip.To4() != nil {
			rc.blockIPv4 = ip.To4()
		}
		if ip := net.ParseIP(d.BlockingIPv6); ip != nil {
			rc.blockIPv6 = ip
		}
	}
	return rc
}

// applyRuntime compiles the configuration and rebuilds upstreams if needed
func (s *Server) applyRuntime(snap *config.Config) {
	rc := compileRuntime(snap)
	s.rc.Store(rc)
	s.limiter.SetLimit(snap.DNS.RateLimit)
	s.cache.Resize(snap.DNS.CacheSize)
	if !rc.cacheEnabled {
		s.cache.Clear()
	}

	d := &snap.DNS
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if key := strings.Join(d.BootstrapDNS, ","); s.resolver == nil || key != s.bootKey {
		// Everything must be rebuilt with the new resolver
		s.resolver, s.bootKey = netutil.BootstrapResolver(d.BootstrapDNS), key
		retire(s.global)
		s.global = nil
		for k, g := range s.special {
			retire(g)
			delete(s.special, k)
		}
	}
	if key := groupKey(d.Upstreams, d.FallbackServers, d.UpstreamMode, rc.timeout); s.global == nil || s.global.key != key {
		g, errs := newUpstreamGroup(d.Upstreams, d.FallbackServers, d.UpstreamMode, rc.timeout, s.resolver)
		for _, err := range errs {
			log.Printf("[DNS] Ignoring upstream: %v", err)
		}
		if s.global != nil && s.global.id != g.id {
			s.cache.Clear() // answers of other servers
		}
		retire(s.global)
		s.global = g
	}
	s.privateUpstream = allPrivate(d.Upstreams)
	s.routes = compileRoutes(d.DomainServers)

	// Keep the connections of the groups that are still in use
	used := map[string]bool{}
	use := func(servers []string) {
		if len(servers) > 0 {
			used[groupKey(servers, nil, config.UpstreamLoadBalance, rc.timeout)] = true
		}
	}
	for _, servers := range s.routes {
		use(servers)
	}
	for _, c := range snap.Clients {
		use(c.Upstreams)
	}
	for k, g := range s.special {
		if !used[k] {
			retire(g)
			delete(s.special, k)
		}
	}
}

// retire closes a group after the queries in progress have finished
func retire(g *upstreamGroup) {
	if g != nil {
		time.AfterFunc(30*time.Second, g.close)
	}
}

// groupFor returns the servers for a query: those chosen for the domain, for
// the device, or the global ones
func (s *Server) groupFor(p *filtering.Profile, domain string) *upstreamGroup {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if g := s.routeLocked(domain); g != nil {
		return g
	}
	if p.UsesCustomUpstreams() {
		if g := s.specialLocked(p.Upstreams, s.rc.Load().timeout); g != nil {
			return g
		}
	}
	return s.global
}

// ---------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------

func listenKey(c *config.Config) string {
	d := c.DNS
	return fmt.Sprintf("%s|%d|%v|%d|%s|%s|%v|%d|%s|%s", d.BindHost, d.Port,
		d.DOHEnabled, d.DOHPort, d.DOHCert, d.DOHKey, d.DOTEnabled, d.DOTPort, d.DOTCert, d.DOTKey)
}

// Start binds the listeners. Plain DNS bind errors are returned; DoH/DoT
// errors are reported as warnings (see Warnings).
func (s *Server) Start() error {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	if s.running {
		return nil
	}
	s.started = true
	s.stop = make(chan struct{})
	go s.keepListening(s.stop)
	return s.startLocked(s.cfg.Snapshot())
}

// keepListening tries again while the listeners cannot be opened: after a
// reboot the network address may appear, or another program may release the
// port, later than this program starts.
func (s *Server) keepListening(stop chan struct{}) {
	ticker := time.NewTicker(listenRetry)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.lmu.Lock()
			if s.started && !s.running {
				if s.startLocked(s.cfg.Snapshot()) == nil {
					log.Println("[DNS] The DNS server is available now")
				}
			}
			s.lmu.Unlock()
		}
	}
}

func (s *Server) startLocked(snap *config.Config) error {
	err := s.listenLocked(snap)
	s.lastErr = ""
	if err != nil {
		s.lastErr = err.Error()
	}
	return err
}

func (s *Server) listenLocked(snap *config.Config) error {
	addr := net.JoinHostPort(snap.DNS.BindHost, fmt.Sprint(snap.DNS.Port))
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("cannot listen on UDP %s: %w", addr, netutil.ExplainBindError(err))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return fmt.Errorf("cannot listen on TCP %s: %w", addr, netutil.ExplainBindError(err))
	}

	handler := dns.HandlerFunc(s.serveDNS)
	s.udp = &dns.Server{PacketConn: pc, Handler: handler, UDPSize: 65535}
	s.tcp = &dns.Server{Listener: ln, Handler: handler, ReadTimeout: 10 * time.Second,
		IdleTimeout: func() time.Duration { return 30 * time.Second }}
	go func(srv *dns.Server) {
		if err := srv.ActivateAndServe(); err != nil {
			log.Printf("[DNS] UDP server stopped: %v", err)
		}
	}(s.udp)
	go func(srv *dns.Server) {
		if err := srv.ActivateAndServe(); err != nil {
			log.Printf("[DNS] TCP server stopped: %v", err)
		}
	}(s.tcp)
	log.Printf("[DNS] Listening on %s (UDP/TCP)", addr)

	s.warnings = nil
	if snap.DNS.DOHEnabled {
		if err := s.startDoH(snap); err != nil {
			s.warnings = append(s.warnings, "DNS-over-HTTPS: "+err.Error())
			log.Printf("[DNS] DNS-over-HTTPS not started: %v", err)
		}
	}
	if snap.DNS.DOTEnabled {
		if err := s.startDoT(snap); err != nil {
			s.warnings = append(s.warnings, "DNS-over-TLS: "+err.Error())
			log.Printf("[DNS] DNS-over-TLS not started: %v", err)
		}
	}
	s.listenKey = listenKey(snap)
	s.active = snap
	s.running = true
	return nil
}

func (s *Server) stopLocked() {
	if !s.running {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.udp != nil {
		_ = s.udp.ShutdownContext(ctx)
	}
	if s.tcp != nil {
		_ = s.tcp.ShutdownContext(ctx)
	}
	if s.doh != nil {
		_ = s.doh.Shutdown(ctx)
		s.doh = nil
	}
	if s.dot != nil {
		s.dot.close()
		s.dot = nil
	}
	s.running = false
}

// Stop shuts the server down
func (s *Server) Stop() {
	s.lmu.Lock()
	if s.started {
		s.started = false
		close(s.stop)
	}
	s.stopLocked()
	s.lmu.Unlock()
	s.upMu.Lock()
	if s.global != nil {
		s.global.close()
	}
	for _, g := range s.special {
		g.close()
	}
	s.upMu.Unlock()
	log.Println("[DNS] Server stopped")
}

// ApplyConfig applies a configuration change without restarting the
// process. Listeners are restarted only when their settings changed. When
// the new settings cannot be used (port taken, …) the previous listeners are
// brought back, so a typo never leaves the network without DNS.
func (s *Server) ApplyConfig() error {
	snap := s.cfg.Snapshot()
	s.applyRuntime(snap)

	s.lmu.Lock()
	defer s.lmu.Unlock()
	if !s.started || (s.running && listenKey(snap) == s.listenKey) {
		return nil
	}
	prev := s.active
	if s.running {
		log.Println("[DNS] Listener settings changed, restarting listeners")
		s.stopLocked()
	}
	err := s.startLocked(snap)
	if err == nil {
		return nil
	}
	if prev != nil && listenKey(prev) != listenKey(snap) {
		if rerr := s.startLocked(prev); rerr != nil {
			log.Printf("[DNS] The previous listener settings do not work either: %v", rerr)
		} else {
			log.Printf("[DNS] %v; still listening with the previous settings", err)
		}
	}
	return err
}

// IsRunning reports whether the listeners are up
func (s *Server) IsRunning() bool {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	return s.running
}

// LastError explains why the server is not running ("" when it is)
func (s *Server) LastError() string {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	return s.lastErr
}

// Warnings returns problems of the encrypted DNS listeners
func (s *Server) Warnings() []string {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	return append([]string(nil), s.warnings...)
}

// ClearCache empties the response cache
func (s *Server) ClearCache() { s.cache.Clear() }

// CacheStats returns cache statistics
func (s *Server) CacheStats() CacheStats { return s.cache.Stats() }

// UpstreamStatus returns the health of the global upstreams
func (s *Server) UpstreamStatus() []UpstreamStatus {
	s.upMu.Lock()
	g := s.global
	s.upMu.Unlock()
	if g == nil {
		return []UpstreamStatus{}
	}
	return g.statuses()
}

// ---------------------------------------------------------------------
// Query handling
// ---------------------------------------------------------------------

// serveDNS handles plain DNS (UDP and TCP)
func (s *Server) serveDNS(w dns.ResponseWriter, req *dns.Msg) {
	proto := "udp"
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		proto = "tcp"
	}
	addr := addrOf(w.RemoteAddr())
	resp := s.handle(context.Background(), req, proto, addr, "")
	if resp == nil {
		return
	}
	if proto == "udp" {
		resp.Truncate(udpSize(req))
	}
	if err := w.WriteMsg(resp); err != nil && s.rc.Load().verbose {
		log.Printf("[DNS] Write to %s failed: %v", w.RemoteAddr(), err)
	}
}

func addrOf(a net.Addr) netip.Addr {
	ip := netutil.ClientIP(a)
	if ip == nil {
		return netip.Addr{}
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}

// udpSize returns the maximum response size the client accepts over UDP
func udpSize(req *dns.Msg) int {
	size := dns.MinMsgSize
	if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
		size = int(opt.UDPSize())
	}
	if size > 4096 {
		size = 4096
	}
	return size
}

// handle runs the full pipeline and returns the response to send (nil to
// drop the query). Statistics are recorded here.
func (s *Server) handle(ctx context.Context, req *dns.Msg, proto string, addr netip.Addr, clientID string) (resp *dns.Msg) {
	start := time.Now()
	rc := s.rc.Load()

	defer func() {
		if rec := recover(); rec != nil {
			crash.Report("DNS query", rec)
			resp = new(dns.Msg)
			resp.SetRcode(req, dns.RcodeServerFailure)
		}
	}()
	if req.Response || len(req.Question) != 1 {
		resp = new(dns.Msg)
		resp.SetRcodeFormatError(req)
		return resp
	}
	q := req.Question[0]
	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	entry := stats.Entry{
		Time:     start,
		Client:   addr.String(),
		ClientID: clientID,
		Protocol: proto,
		Domain:   domain,
		QType:    qtypeString(q.Qtype),
	}
	if domain == "" {
		entry.Domain = "."
	}
	if !addr.IsValid() {
		entry.Client = ""
	}

	probe := s.isProbe(req)
	resp = s.process(ctx, req, rc, addr, clientID, probe, &entry)
	if resp != nil {
		finishResponse(req, resp)
		entry.RCode = dns.RcodeToString[resp.Rcode]
		entry.Answer = summarizeAnswer(resp)
	}
	if probe || entry.Reason == stats.ReasonOutside && !s.logStranger(start) {
		return resp
	}
	entry.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000
	if s.stats != nil {
		s.stats.Record(entry)
	}
	if rc.verbose {
		log.Printf("[DNS] %s %s %s %s → %s %s %s (%.1f ms)", entry.Protocol, entry.Client, entry.QType,
			entry.Domain, entry.Status, entry.Reason, entry.Rule, entry.ElapsedMs)
	}
	return resp
}

// logStranger limits the log entries about queries from the Internet: once a
// port is found to be open, they come in masses
func (s *Server) logStranger(now time.Time) bool {
	last := s.strangers.Load()
	return now.Unix()-last >= 10 && s.strangers.CompareAndSwap(last, now.Unix())
}

func qtypeString(t uint16) string {
	if s, ok := dns.TypeToString[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", t)
}

// isProbe reports whether a query comes from SelfTest
func (s *Server) isProbe(req *dns.Msg) bool {
	opt := req.IsEdns0()
	if opt == nil {
		return false
	}
	for _, o := range opt.Option {
		if l, ok := o.(*dns.EDNS0_LOCAL); ok && l.Code == probeOption {
			return bytes.Equal(l.Data, s.probe)
		}
	}
	return false
}

func (s *Server) process(ctx context.Context, req *dns.Msg, rc *runtimeConf, addr netip.Addr, clientID string, probe bool, entry *stats.Entry) *dns.Msg {
	q := req.Question[0]
	domain := strings.TrimPrefix(entry.Domain, ".")
	entry.Status = stats.StatusProcessed

	refuse := func(reason string) *dns.Msg {
		entry.Status, entry.Reason = stats.StatusRefused, reason
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeRefused)
		return resp
	}

	// Access control
	if !probe {
		if !rc.allowed.empty() && !rc.allowed.match(addr, clientID) {
			return refuse("access")
		}
		if rc.disallowed.match(addr, clientID) {
			return refuse("access")
		}
		// Open DNS servers are abused for attacks with forged sender addresses.
		// That is not possible with encrypted queries, and those are meant for
		// devices that are not at home.
		if rc.homeOnly && (entry.Protocol == "udp" || entry.Protocol == "tcp") && !netutil.InHomeNetwork(addr) {
			return refuse(stats.ReasonOutside)
		}
	}
	if !addr.IsLoopback() && !s.limiter.Allow(addr) {
		return refuse("rate_limit")
	}
	if q.Qclass != dns.ClassINET {
		return refuse("class")
	}
	if rc.blockedHosts.match(domain) {
		return refuse("blocked_host")
	}
	if req.Opcode != dns.OpcodeQuery {
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeNotImplemented)
		return resp
	}
	if q.Qtype == dns.TypeANY {
		// RFC 8482: ANY queries are mostly abuse
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeNotImplemented)
		entry.Reason = "any"
		return resp
	}

	profile := s.filter.Profile(addr, clientID)
	entry.ClientName = s.filter.ClientName(addr, clientID)

	if q.Qtype == dns.TypePTR {
		if ip := ptrIP(domain); ip.IsValid() && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			if resp := s.localPTR(ctx, req, rc, addr, ip, domain, entry); resp != nil {
				return resp
			}
		}
	}
	if domain == "resolver.arpa" || strings.HasSuffix(domain, ".resolver.arpa") {
		// Devices look for an encrypted way to this server here (RFC 9462).
		// The answer of an upstream would lead them away from it.
		entry.Reason = "local"
		return s.negative(req, rc, dns.RcodeSuccess)
	}

	if q.Qtype == dns.TypeAAAA && !rc.ipv6 {
		entry.Reason = "ipv6_disabled"
		return s.negative(req, rc, dns.RcodeSuccess)
	}

	res := s.filter.Check(domain, q.Qtype, profile)
	if res.Offline() {
		if resp := s.localName(ctx, req, rc, addr, domain, entry); resp != nil {
			return resp
		}
	}
	fillEntry(entry, res)
	switch res.Action {
	case filtering.ActionBlock:
		entry.Status = stats.StatusBlocked
		return s.blocked(req, rc)
	case filtering.ActionRewrite:
		entry.Status = stats.StatusRewritten
		return s.rewrite(ctx, req, rc, res, profile, entry, 0)
	case filtering.ActionSafeSearch:
		entry.Status = stats.StatusSafeSearch
		return s.cnameAnswer(ctx, req, rc, res.CNAME, profile, entry, 0)
	case filtering.ActionAllow:
		entry.Status = stats.StatusAllowed
	default:
		if canaries[domain] && s.filter.ProtectionEnabled() {
			entry.Reason = "canary"
			return s.negative(req, rc, dns.RcodeNameError)
		}
	}
	if resp := s.localName(ctx, req, rc, addr, domain, entry); resp != nil {
		return resp
	}

	resp, err := s.resolve(ctx, req, profile, entry)
	if err != nil {
		entry.Status = stats.StatusError
		entry.Reason = "upstream"
		entry.Rule = err.Error()
		out := new(dns.Msg)
		out.SetRcode(req, dns.RcodeServerFailure)
		return out
	}
	if failed(resp) {
		// The servers work, but not those of the domain
		entry.Status, entry.Reason = stats.StatusError, "domain"
		return resp
	}

	if res.Action != filtering.ActionAllow && !s.checkAnswer(rc, domain, resp, profile, entry) {
		entry.Status = stats.StatusBlocked
		return s.blocked(req, rc)
	}
	if !rc.ipv6 {
		dropIPv6Hints(resp)
	}
	return resp
}

// checkAnswer looks for what the question does not show: trackers hide behind
// a name of the site itself, bad servers are known by their address, and
// attackers let their domain point to a device at home, to reach it through
// the browser (DNS rebinding). It returns false if the answer must be blocked.
func (s *Server) checkAnswer(rc *runtimeConf, domain string, resp *dns.Msg, profile *filtering.Profile, entry *stats.Entry) bool {
	name := func(target string) bool {
		target = strings.ToLower(strings.TrimSuffix(target, "."))
		if target == "" {
			return true
		}
		r := s.filter.CheckCNAME(target, profile)
		if r.Blocked() {
			fillEntry(entry, r)
			return false
		}
		return true
	}
	address := func(ip net.IP) bool {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return true
		}
		switch r := s.filter.CheckIP(addr, profile); {
		case r.Blocked():
			fillEntry(entry, r)
			return false
		case r.Action == filtering.ActionAllow:
			return true
		}
		if rc.rebinding && atHome(ip) && !s.isRouted(domain) && s.filter.ProtectionEnabled() {
			entry.Reason, entry.Rule = "rebinding", ip.String()
			return false
		}
		return true
	}
	for _, rr := range resp.Answer {
		ok := true
		switch v := rr.(type) {
		case *dns.CNAME:
			ok = name(v.Target)
		case *dns.A:
			ok = address(v.A)
		case *dns.AAAA:
			ok = address(v.AAAA)
		case *dns.HTTPS:
			if v.Priority == 0 {
				ok = name(v.Target) // the site is an alias of this name
			}
			for _, kv := range v.Value {
				var hints []net.IP
				switch h := kv.(type) {
				case *dns.SVCBIPv4Hint:
					hints = h.Hint
				case *dns.SVCBIPv6Hint:
					hints = h.Hint
				}
				for _, ip := range hints {
					ok = ok && address(ip)
				}
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// dropIPv6Hints removes the IPv6 addresses that browsers find in the
// description of a site. The answer must not be shared.
func dropIPv6Hints(resp *dns.Msg) {
	for _, rr := range resp.Answer {
		if v, ok := rr.(*dns.HTTPS); ok {
			v.Value = slices.DeleteFunc(v.Value, func(kv dns.SVCBKeyValue) bool { return kv.Key() == dns.SVCB_IPV6HINT })
		}
	}
}

// canaries are asked by programs that would otherwise go around the filter:
// Firefox (built-in encrypted DNS) and Apple devices (iCloud Private Relay).
// They respect the wish of the network when these names do not exist. A rule
// of the user can allow them.
var canaries = map[string]bool{
	"use-application-dns.net": true,
	"mask.icloud.com":         true,
	"mask-h2.icloud.com":      true,
}

// isRouted reports whether the user chose servers for the domain
func (s *Server) isRouted(domain string) bool {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	return s.routeLocked(domain) != nil
}

func atHome(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func fillEntry(e *stats.Entry, r filtering.Result) {
	if r.Reason == "" {
		return
	}
	e.Reason, e.Rule, e.ListID, e.ListName = r.Reason, r.Rule, r.ListID, r.ListName
	e.Service, e.Category = r.Service, r.Category
	if r.CNAME != "" {
		e.CNAME = r.CNAME
	}
}

// resolve answers from the cache or the upstreams
func (s *Server) resolve(ctx context.Context, req *dns.Msg, p *filtering.Profile, entry *stats.Entry) (*dns.Msg, error) {
	name := strings.ToLower(strings.TrimSuffix(req.Question[0].Name, "."))
	g := s.groupFor(p, name)
	if g == nil {
		return nil, errNoUpstreams
	}
	return s.ask(ctx, req, g, entry)
}

// ask answers from the cache or the servers of a group
func (s *Server) ask(ctx context.Context, req *dns.Msg, g *upstreamGroup, entry *stats.Entry) (*dns.Msg, error) {
	rc := s.rc.Load()
	key := cacheKey(req, g.id)
	var stale *dns.Msg
	if rc.cacheEnabled {
		if msg, fresh, ok := s.cache.Get(key); ok {
			if fresh {
				entry.Cached = true
				return msg, nil
			}
			if rc.optimistic {
				// Serve the expired answer now, refresh it in the background
				entry.Cached = true
				s.launch(key, req, g)
				return msg, nil
			}
			stale = msg
		}
	}

	f := s.launch(key, req, g)
	select {
	case <-f.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if f.up != nil {
		entry.Upstream = f.up.Address()
	}
	switch {
	case stale != nil && (f.err != nil || failed(f.resp)):
		entry.Cached = true
		return stale, nil // better than nothing (RFC 8767)
	case f.err != nil:
		return nil, f.err
	}
	return f.resp.Copy(), nil
}

// flight is a query on its way to the upstream servers
type flight struct {
	done chan struct{} // closed when the fields below are set
	resp *dns.Msg      // shared: must be copied before use
	up   Upstream
	err  error
}

// launch sends a query to the servers of a group and stores the answer in
// the cache. Several devices often ask the same at the same time, and repeat
// the question when the answer takes long: they share one query.
func (s *Server) launch(key string, req *dns.Msg, g *upstreamGroup) *flight {
	s.flightMu.Lock()
	defer s.flightMu.Unlock()
	if f := s.flights[key]; f != nil {
		return f
	}
	f := &flight{done: make(chan struct{})}
	s.flights[key] = f
	r := req.Copy()
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				crash.Report("DNS answer", rec)
				f.resp, f.err = nil, errInternal
			}
			s.flightMu.Lock()
			delete(s.flights, key)
			s.flightMu.Unlock()
			close(f.done)
		}()
		f.resp, f.up, f.err = forward(r, g)
		if rc := s.rc.Load(); f.err == nil && rc.cacheEnabled {
			s.cache.Set(key, f.resp, rc.ttlMin, rc.ttlMax)
		}
	}()
	return f
}

// forward sends the query to the upstream group
func forward(m *dns.Msg, g *upstreamGroup) (*dns.Msg, Upstream, error) {
	m.Id = dns.Id()
	m.RecursionDesired = true
	if opt := m.IsEdns0(); opt != nil {
		opt.SetUDPSize(forwardUDPSize)
		// Do not leak client options (ECS, cookies) upstream
		opt.Option = nil
	} else {
		m.SetEdns0(forwardUDPSize, false)
	}
	// Enough for two servers that do not answer, or for the reserve
	ctx, cancel := context.WithTimeout(context.Background(), max(2*g.timeout, 5*time.Second)+time.Second)
	defer cancel()
	return g.exchange(ctx, m)
}

// finishResponse makes a response match the request (ID, question case,
// EDNS) before it is sent
func finishResponse(req, resp *dns.Msg) {
	resp.Id = req.Id
	resp.Response = true
	resp.Opcode = req.Opcode
	resp.RecursionDesired = req.RecursionDesired
	resp.RecursionAvailable = true
	resp.CheckingDisabled = req.CheckingDisabled
	if len(req.Question) > 0 {
		resp.Question = []dns.Question{req.Question[0]}
	}
	resp.Compress = true

	// EDNS: answer with OPT only if the client sent one
	var extra []dns.RR
	for _, rr := range resp.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	resp.Extra = extra
	if opt := req.IsEdns0(); opt != nil {
		o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		o.SetUDPSize(forwardUDPSize)
		if opt.Do() {
			o.SetDo()
		}
		resp.Extra = append(resp.Extra, o)
	} else {
		// Clients without EDNS do not understand DNSSEC records
		resp.Answer = stripDNSSEC(resp.Answer, req.Question[0].Qtype)
		resp.Ns = stripDNSSEC(resp.Ns, req.Question[0].Qtype)
	}
}

func stripDNSSEC(rrs []dns.RR, qtype uint16) []dns.RR {
	out := rrs[:0]
	for _, rr := range rrs {
		t := rr.Header().Rrtype
		if (t == dns.TypeRRSIG || t == dns.TypeNSEC || t == dns.TypeNSEC3) && t != qtype {
			continue
		}
		out = append(out, rr)
	}
	return out
}

// summarizeAnswer turns the answer section into short strings for the log
func summarizeAnswer(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Answer {
		if len(out) == 12 {
			out = append(out, "…")
			break
		}
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, "A "+v.A.String())
		case *dns.AAAA:
			out = append(out, "AAAA "+v.AAAA.String())
		case *dns.CNAME:
			out = append(out, "CNAME "+strings.TrimSuffix(v.Target, "."))
		case *dns.MX:
			out = append(out, fmt.Sprintf("MX %d %s", v.Preference, strings.TrimSuffix(v.Mx, ".")))
		case *dns.TXT:
			txt := strings.Join(v.Txt, "")
			if len(txt) > 80 {
				txt = txt[:80] + "…"
			}
			out = append(out, "TXT "+txt)
		case *dns.PTR:
			out = append(out, "PTR "+strings.TrimSuffix(v.Ptr, "."))
		case *dns.HTTPS:
			out = append(out, "HTTPS "+strings.TrimPrefix(v.String(), v.Hdr.String()))
		case *dns.RRSIG:
			continue
		default:
			out = append(out, strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String())))
		}
	}
	return out
}

// ---------------------------------------------------------------------
// Synthesized answers
// ---------------------------------------------------------------------

func (s *Server) soa(name string, ttl uint32) dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      "fake-for-negative-caching.sowa.security.",
		Mbox:    "hostmaster.sowa.security.",
		Serial:  100500,
		Refresh: 1800,
		Retry:   900,
		Expire:  604800,
		Minttl:  ttl,
	}
}

// negative returns NXDOMAIN or NODATA (rcode NOERROR) with a SOA record
func (s *Server) negative(req *dns.Msg, rc *runtimeConf, rcode int) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetRcode(req, rcode)
	resp.Ns = []dns.RR{s.soa(req.Question[0].Name, rc.blockedTTL)}
	return resp
}

// blocked builds the response for a blocked query per the blocking mode
func (s *Server) blocked(req *dns.Msg, rc *runtimeConf) *dns.Msg {
	q := req.Question[0]
	switch rc.blockingMode {
	case config.BlockingNXDomain:
		return s.negative(req, rc, dns.RcodeNameError)
	case config.BlockingRefused:
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeRefused)
		return resp
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: rc.blockedTTL}
	switch q.Qtype {
	case dns.TypeA:
		hdr.Rrtype = dns.TypeA
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: rc.blockIPv4}}
	case dns.TypeAAAA:
		hdr.Rrtype = dns.TypeAAAA
		resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: rc.blockIPv6}}
	default:
		resp.Ns = []dns.RR{s.soa(q.Name, rc.blockedTTL)}
	}
	return resp
}

// rewrite answers from a DNS rewrite (IPs and/or a CNAME)
func (s *Server) rewrite(ctx context.Context, req *dns.Msg, rc *runtimeConf, res filtering.Result, p *filtering.Profile, entry *stats.Entry, depth int) *dns.Msg {
	q := req.Question[0]
	resp := new(dns.Msg)
	resp.SetReply(req)
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: max(rc.blockedTTL, 10)}
	for _, ip := range res.IPs {
		switch {
		case q.Qtype == dns.TypeA && ip.To4() != nil:
			h := hdr
			h.Rrtype = dns.TypeA
			resp.Answer = append(resp.Answer, &dns.A{Hdr: h, A: ip.To4()})
		case q.Qtype == dns.TypeAAAA && ip.To4() == nil:
			h := hdr
			h.Rrtype = dns.TypeAAAA
			resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: h, AAAA: ip})
		}
	}
	if len(resp.Answer) > 0 || res.CNAME == "" {
		if len(resp.Answer) == 0 {
			resp.Ns = []dns.RR{s.soa(q.Name, rc.blockedTTL)}
		}
		return resp
	}
	return s.cnameAnswer(ctx, req, rc, res.CNAME, p, entry, depth)
}

// cnameAnswer answers with "name CNAME target" followed by the target's
// records (used by rewrites and safe search)
func (s *Server) cnameAnswer(ctx context.Context, req *dns.Msg, rc *runtimeConf, target string, p *filtering.Profile, entry *stats.Entry, depth int) *dns.Msg {
	q := req.Question[0]
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Answer = []dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: max(rc.blockedTTL, 10)},
		Target: dns.Fqdn(target),
	}}

	sub := new(dns.Msg)
	sub.SetQuestion(dns.Fqdn(target), q.Qtype)
	sub.RecursionDesired = true
	if opt := req.IsEdns0(); opt != nil {
		sub.SetEdns0(forwardUDPSize, opt.Do())
	}

	// The target may itself be rewritten (alias.home → nas.home → IP)
	targetRes := s.filter.Check(target, q.Qtype, p)
	if targetRes.Action == filtering.ActionRewrite {
		if depth < 5 {
			inner := s.rewrite(ctx, sub, rc, targetRes, p, entry, depth+1)
			resp.Answer = append(resp.Answer, inner.Answer...)
		}
		return resp
	}

	r, err := s.resolve(ctx, sub, p, entry)
	if err != nil {
		entry.Status, entry.Reason, entry.Rule = stats.StatusError, "upstream", err.Error()
		resp.Rcode = dns.RcodeServerFailure
		return resp
	}
	if failed(r) {
		entry.Status, entry.Reason = stats.StatusError, "domain"
	}
	resp.Rcode = r.Rcode // the target may not exist
	resp.Answer = append(resp.Answer, r.Answer...)
	if len(r.Answer) == 0 {
		resp.Ns = r.Ns
	}
	return resp
}

// ---------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------

// LookupResult is the outcome of a lookup made from the web interface
type LookupResult struct {
	Domain    string          `json:"domain"`
	Type      string          `json:"type"`
	RCode     string          `json:"rcode"`
	Answer    []string        `json:"answer"`
	Filter    filtering.Trace `json:"filter"`
	Upstream  string          `json:"upstream,omitempty"`
	Cached    bool            `json:"cached"`
	ElapsedMs float64         `json:"elapsed_ms"`
	Status    string          `json:"status"`
	Error     string          `json:"error,omitempty"` // why no server answered
	Raw       string          `json:"raw,omitempty"`
}

// Explain tells what the filter does with a domain. When no rule is about the
// name itself, it depends on the answer, which can lead to a tracker.
func (s *Server) Explain(ctx context.Context, domain, client string, qtype uint16) filtering.Trace {
	trace := s.filter.CheckTrace(domain, client, qtype)
	if _, err := netip.ParseAddr(trace.Domain); err == nil || !trace.Protection || trace.Result.Action != filtering.ActionPass {
		return trace
	}
	if r, err := s.Lookup(ctx, domain, qtype, client); err == nil {
		return r.Filter
	}
	return trace
}

// Lookup resolves a name through the full pipeline as if it was asked by
// client (IP or ClientID, may be empty). Nothing is recorded in the
// statistics.
func (s *Server) Lookup(ctx context.Context, name string, qtype uint16, client string) (*LookupResult, error) {
	domain := filtering.NormalizeQueryDomain(name)
	if domain == "" {
		return nil, errors.New("empty domain")
	}
	question := domain
	if reverse, err := dns.ReverseAddr(domain); err == nil { // an address: ask for its name
		question, qtype = strings.TrimSuffix(reverse, "."), dns.TypePTR
	}
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(question), qtype)
	req.RecursionDesired = true

	var addr netip.Addr
	clientID := ""
	if a, err := netip.ParseAddr(client); err == nil {
		addr = a.Unmap()
	} else if client != "" {
		clientID = strings.ToLower(client)
	} else {
		addr = netip.MustParseAddr("127.0.0.1")
	}

	start := time.Now()
	rc := s.rc.Load()
	entry := stats.Entry{Domain: question, QType: qtypeString(qtype), Client: addr.String(), ClientID: clientID}
	resp := s.process(ctx, req, rc, addr, clientID, false, &entry)
	if resp == nil {
		return nil, errors.New("no response")
	}
	finishResponse(req, resp)
	trace := s.filter.CheckTrace(question, client, qtype)
	if entry.Status == stats.StatusBlocked && trace.Result.Action != filtering.ActionBlock {
		// Nothing is wrong with the name, but with what the answer contains
		trace.Result = filtering.Result{
			Action: filtering.ActionBlock, Reason: entry.Reason, Rule: entry.Rule, ListID: entry.ListID, ListName: entry.ListName,
			Service: entry.Service, Category: entry.Category, CNAME: entry.CNAME,
		}
		trace.Action = filtering.ActionName(filtering.ActionBlock)
	}
	out := &LookupResult{
		Domain:    domain,
		Type:      qtypeString(qtype),
		RCode:     dns.RcodeToString[resp.Rcode],
		Answer:    summarizeAnswer(resp),
		Filter:    trace,
		Upstream:  entry.Upstream,
		Cached:    entry.Cached,
		ElapsedMs: float64(time.Since(start).Microseconds()) / 1000,
		Status:    entry.Status,
		Raw:       resp.String(),
	}
	if out.Answer == nil {
		out.Answer = []string{}
	}
	if entry.Reason == "upstream" {
		out.Error = entry.Rule
	}
	return out, nil
}

// UpstreamTest is the result of testing one upstream
type UpstreamTest struct {
	Upstream  string  `json:"upstream"`
	OK        bool    `json:"ok"`
	ElapsedMs float64 `json:"elapsed_ms"`
	Answer    string  `json:"answer,omitempty"`
	Error     string  `json:"error,omitempty"`
}

// TestUpstreams checks each upstream (configured or not) concurrently
func (s *Server) TestUpstreams(ctx context.Context, list []string, bootstrap []string) []UpstreamTest {
	resolver := netutil.BootstrapResolver(bootstrap)
	out := make([]UpstreamTest, len(list))
	var wg sync.WaitGroup
	for i, raw := range list {
		out[i].Upstream = raw
		wg.Add(1)
		go func(i int, raw string) {
			defer wg.Done()
			up, err := newUpstream(raw, resolver, 5*time.Second)
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			defer up.Close()
			m := new(dns.Msg)
			m.SetQuestion("example.org.", dns.TypeA)
			m.RecursionDesired = true
			m.SetEdns0(forwardUDPSize, false)
			tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			start := time.Now()
			resp, err := up.Exchange(tctx, m)
			out[i].ElapsedMs = float64(time.Since(start).Microseconds()) / 1000
			switch {
			case err != nil:
				out[i].Error = netutil.ExplainNetError(err).Error()
			case resp.Rcode != dns.RcodeSuccess:
				out[i].Error = "server answered " + dns.RcodeToString[resp.Rcode]
			default:
				out[i].OK = true
				if a := summarizeAnswer(resp); len(a) > 0 {
					out[i].Answer = a[0]
				}
			}
		}(i, raw)
	}
	wg.Wait()
	return out
}

// AdsGetThrough asks for some big ad servers like a device without settings of
// its own. No answer, or one that leads nowhere, means that a list or an
// upstream server blocks them. The statistics do not contain these queries.
func (s *Server) AdsGetThrough(ctx context.Context) (bool, error) {
	names := filtering.AdServers[:3]
	through := 0
	for _, name := range names {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), dns.TypeA)
		req.RecursionDesired = true
		resp := s.process(ctx, req, s.rc.Load(), netip.Addr{}, "", false, &stats.Entry{Domain: name, QType: "A"})
		if resp == nil || resp.Rcode == dns.RcodeServerFailure {
			return false, errors.New("the upstream servers do not answer")
		}
		if slices.ContainsFunc(resp.Answer, func(rr dns.RR) bool {
			a, ok := rr.(*dns.A)
			return ok && !a.A.IsUnspecified() && !a.A.IsLoopback()
		}) {
			through++
		}
	}
	return 2*through > len(names), nil
}

// SelfTest resolves a well-known name through the running server. The query
// does not appear in the statistics: it would look as if this computer used
// the server.
func (s *Server) SelfTest(bindHost string, port int) error {
	if ip := net.ParseIP(bindHost); ip == nil || ip.IsUnspecified() {
		bindHost = "127.0.0.1"
	}
	c := &dns.Client{Timeout: 5 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	m.RecursionDesired = true
	m.SetEdns0(forwardUDPSize, false)
	opt := m.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: probeOption, Data: s.probe})
	resp, _, err := c.Exchange(m, net.JoinHostPort(bindHost, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("answer: %s", dns.RcodeToString[resp.Rcode])
	}
	return nil
}

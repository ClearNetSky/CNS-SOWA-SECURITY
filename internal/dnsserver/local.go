package dnsserver

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
	"github.com/miekg/dns"
)

// LocalNames knows the devices of the home network
type LocalNames interface {
	// IPsForHostname returns the addresses of a device by its name
	IPsForHostname(host string) []net.IP
	// Router returns the server that knows the names in the network of a
	// client; invalid when nobody should be asked
	Router(client netip.Addr) netip.Addr
}

const (
	localDomain = "lan"  // what the DHCP server of this program tells the devices
	ownName     = "sowa" // this computer, whatever its host name is
)

// localZones are domains without a meaning outside of a home or company
// network (RFC 6762 appendix G, RFC 8375, .internal). Public servers do not
// know these names, and asking would tell strangers what is in the network.
var localZones = map[string]bool{
	localDomain: true, "local": true, "home": true, "home.arpa": true, "internal": true, "intranet": true,
	"private": true, "corp": true, "localdomain": true, "localhost": true,
	"onion": true, "invalid": true, // must never be resolved (RFC 7686, RFC 6761)
}

// routerTimeout is short: the router is in the same network
const routerTimeout = 2 * time.Second

// SetLocalNames connects the directory of devices. Call it before Start.
func (s *Server) SetLocalNames(n LocalNames) { s.names = n }

// splitLocal splits a name of the home network into host and zone:
// "nas.lan" → "nas", "lan". The zone of a name without dots is empty.
func splitLocal(domain string) (host, zone string, ok bool) {
	if domain == "" {
		return "", "", false
	}
	if !strings.Contains(domain, ".") {
		if localZones[domain] {
			return "", domain, true
		}
		return domain, "", true
	}
	for i := strings.IndexByte(domain, '.'); i >= 0; {
		if localZones[domain[i+1:]] {
			return domain[:i], domain[i+1:], true
		}
		next := strings.IndexByte(domain[i+1:], '.')
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return "", "", localZones[domain]
}

// IsLocalName reports whether a name belongs to the home network
func IsLocalName(name string) bool {
	_, _, ok := splitLocal(strings.ToLower(strings.TrimSuffix(name, ".")))
	return ok
}

// localName answers for the devices of the home network. It returns nil when
// the name is not a local one or belongs to a server chosen by the user.
func (s *Server) localName(ctx context.Context, req *dns.Msg, rc *runtimeConf, addr netip.Addr, domain string, entry *stats.Entry) *dns.Msg {
	host, zone, ok := splitLocal(domain)
	if !ok {
		return nil
	}
	qtype := req.Question[0].Qtype
	address := qtype == dns.TypeA || qtype == dns.TypeAAAA || qtype == dns.TypeHTTPS
	if zone == "" && !address {
		return nil // a query for a top-level domain, needed for DNSSEC
	}
	var ips []net.IP
	switch zone {
	case "localhost":
		ips = []net.IP{net.IPv4(127, 0, 0, 1).To4(), net.IPv6loopback}
	case "onion", "invalid":
	default:
		ips = s.deviceIPs(host, addr)
		if len(ips) == 0 && s.hasLocalServer(domain) {
			return nil
		}
	}
	entry.Reason = "local"
	if len(ips) > 0 {
		return s.addresses(req, rc, ips)
	}
	if zone != "localhost" && zone != "onion" && zone != "invalid" {
		if resp := s.askRouter(ctx, req, addr, entry); resp != nil {
			return resp
		}
	}
	return s.negative(req, rc, dns.RcodeNameError)
}

// deviceIPs finds a device by its host name. This computer is "sowa", so the
// web interface can be opened as http://sowa.lan:8080.
func (s *Server) deviceIPs(host string, client netip.Addr) []net.IP {
	if host == "" {
		return nil
	}
	ips := s.filter.ClientIPs(host)
	if len(ips) == 0 && s.names != nil {
		ips = s.names.IPsForHostname(host)
	}
	if len(ips) == 0 && (host == ownName || strings.EqualFold(host, s.ownHost)) {
		ips = netutil.LocalIPsFor(client.AsSlice())
	}
	return ips
}

// KnowsHost reports whether the name of a device leads to an address
func (s *Server) KnowsHost(host string) bool {
	return len(s.deviceIPs(host, netip.IPv4Unspecified())) > 0
}

// addresses answers with the addresses that fit the type of the query
func (s *Server) addresses(req *dns.Msg, rc *runtimeConf, ips []net.IP) *dns.Msg {
	return s.rewrite(context.Background(), req, rc, filtering.Result{IPs: ips}, nil, nil, 0)
}

// localPTR answers reverse lookups of private addresses, which never leave
// the network
func (s *Server) localPTR(ctx context.Context, req *dns.Msg, rc *runtimeConf, addr, ip netip.Addr, domain string, entry *stats.Entry) *dns.Msg {
	host := filtering.HostLabel(s.filter.ClientName(ip, ""))
	switch {
	case ip.IsLoopback():
		host = "localhost"
	case host == "" && netutil.IsOwn(ip.AsSlice()):
		host = ownName
	case host == "" && s.hasLocalServer(domain):
		return nil
	}
	entry.Reason = "local"
	if host != "" {
		if host != "localhost" {
			host += "." + localDomain
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.PTR{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
			Ptr: dns.Fqdn(host),
		}}
		return resp
	}
	if resp := s.askRouter(ctx, req, addr, entry); resp != nil {
		return resp
	}
	return s.negative(req, rc, dns.RcodeNameError)
}

// hasLocalServer reports whether the normal way leads to a server that may
// know the names of the network: one that the user chose for the domain, or a
// server inside the network
func (s *Server) hasLocalServer(domain string) bool {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	return s.routeLocked(domain) != nil || s.privateUpstream
}

// askRouter passes a query on to the router. It returns nil without an answer.
func (s *Server) askRouter(ctx context.Context, req *dns.Msg, client netip.Addr, entry *stats.Entry) *dns.Msg {
	if s.names == nil {
		return nil
	}
	router := s.names.Router(client)
	if !router.IsValid() || router == client {
		return nil // the router itself wants to know
	}
	s.upMu.Lock()
	g := s.specialLocked([]string{router.String()}, routerTimeout)
	s.upMu.Unlock()
	if g == nil {
		return nil
	}
	if t := g.main[0]; !t.healthy() {
		// No DNS server there: do not wait for it, just look now and then
		if t.due(time.Now()) {
			go g.try(context.Background(), t, req.Copy())
		}
		return nil
	}
	resp, err := s.ask(ctx, req, g, entry)
	if err != nil || resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
		return nil
	}
	return resp
}

// ptrIP parses "4.3.2.1.in-addr.arpa" / nibble ip6.arpa names
func ptrIP(name string) netip.Addr {
	switch {
	case strings.HasSuffix(name, ".in-addr.arpa"):
		labels := strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
		if len(labels) != 4 {
			return netip.Addr{}
		}
		for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
			labels[i], labels[j] = labels[j], labels[i]
		}
		a, err := netip.ParseAddr(strings.Join(labels, "."))
		if err != nil {
			return netip.Addr{}
		}
		return a
	case strings.HasSuffix(name, ".ip6.arpa"):
		nibbles := strings.Split(strings.TrimSuffix(name, ".ip6.arpa"), ".")
		if len(nibbles) != 32 {
			return netip.Addr{}
		}
		var b strings.Builder
		for i := 31; i >= 0; i-- {
			if len(nibbles[i]) != 1 {
				return netip.Addr{}
			}
			b.WriteString(nibbles[i])
			if i%4 == 0 && i > 0 {
				b.WriteByte(':')
			}
		}
		a, err := netip.ParseAddr(b.String())
		if err != nil {
			return netip.Addr{}
		}
		return a
	}
	return netip.Addr{}
}

// ---------------------------------------------------------------------
// Servers for certain domains, devices and the router
// ---------------------------------------------------------------------

// routeLocked returns the servers the user chose for a domain (the most
// specific entry wins), nil if there are none
func (s *Server) routeLocked(domain string) *upstreamGroup {
	if len(s.routes) == 0 {
		return nil
	}
	for d := domain; d != ""; {
		if servers, ok := s.routes[d]; ok {
			return s.specialLocked(servers, s.rc.Load().timeout)
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return nil
}

// specialLocked returns the group for servers that get only some queries; nil
// when none of the addresses is valid
func (s *Server) specialLocked(servers []string, timeout time.Duration) *upstreamGroup {
	key := groupKey(servers, nil, config.UpstreamLoadBalance, timeout)
	if g, ok := s.special[key]; ok {
		return g
	}
	g, _ := newUpstreamGroup(servers, nil, config.UpstreamLoadBalance, timeout, s.resolver)
	if len(g.main) == 0 {
		return nil
	}
	s.special[key] = g
	return g
}

// compileRoutes prepares the lookup by domain
func compileRoutes(list []config.DomainServer) map[string][]string {
	out := map[string][]string{}
	for _, d := range list {
		for _, name := range d.Domains {
			out[name] = append(out[name], d.Upstreams...)
		}
	}
	return out
}

// allPrivate reports whether all servers are inside the network
func allPrivate(servers []string) bool {
	for _, raw := range servers {
		p, err := config.ParseUpstream(raw)
		if err != nil {
			continue
		}
		if ip, err := netip.ParseAddr(p.Host); err != nil || !ip.Unmap().IsPrivate() {
			return false
		}
	}
	return len(servers) > 0
}

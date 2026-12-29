// Package devices finds out which device is behind an address: names come
// from the DHCP server of this program or from the router, hardware addresses
// from the neighbour table of the operating system.
package devices

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/miekg/dns"
)

const (
	knownFor   = time.Hour        // names rarely change
	unknownFor = 15 * time.Minute // the router does not know the device
	retryAfter = 2 * time.Minute  // the router did not answer
	askTimeout = 2 * time.Second
	maxNames   = 4096
	maxAsking  = 4 // questions sent at the same time
)

// DHCP is the part of the DHCP server used here
type DHCP interface {
	MACForIP(ip net.IP) string
	IPForMAC(mac string) net.IP
	HostnameForIP(ip net.IP) string
	IPsForHostname(host string) []net.IP
}

type entry struct {
	name  string
	until time.Time // ask again after this time
	busy  bool
}

// Names knows the names of the devices in the home network
type Names struct {
	dhcp DHCP
	own  string // name of this computer

	mu      sync.Mutex
	enabled bool
	server  netip.Addr // configured router, invalid = found automatically
	names   map[netip.Addr]*entry
	asking  chan struct{}

	routerFor func(net.IP) net.IP // replaced in tests
	ipv4For   func(mac string) net.IP
	isOwn     func(net.IP) bool
	port      string
}

// New creates the directory of devices
func New(d DHCP) *Names {
	return &Names{
		dhcp:      d,
		own:       OwnName(),
		names:     map[netip.Addr]*entry{},
		asking:    make(chan struct{}, maxAsking),
		routerFor: netutil.RouterFor,
		ipv4For:   netutil.IPv4ForMAC,
		isOwn:     netutil.IsOwn,
		port:      "53",
	}
}

// Apply takes over the settings
func (n *Names) Apply(c *config.DNSConfig) {
	server, _ := netip.ParseAddr(c.LocalRouter)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.enabled != c.LocalNames || n.server != server.Unmap() {
		n.names = map[netip.Addr]*entry{}
	}
	n.enabled, n.server = c.LocalNames, server.Unmap()
}

// MACForIP returns the hardware address of a device ("" if unknown)
func (n *Names) MACForIP(ip net.IP) string { return n.dhcp.MACForIP(ip) }

// IPForMAC returns the IPv4 address of a device (nil if unknown)
func (n *Names) IPForMAC(mac string) net.IP {
	if ip := n.dhcp.IPForMAC(mac); ip != nil {
		return ip
	}
	return n.ipv4For(mac)
}

// OwnName returns the host name of this computer ("" if it has none)
func OwnName() string {
	name, _ := os.Hostname()
	return hostLabel(name)
}

// HostnameForIP returns the name of a device ("" if unknown). It never
// waits: the router is asked in the background, so a new device gets its name
// a moment later.
func (n *Names) HostnameForIP(ip net.IP) string {
	if name := n.dhcp.HostnameForIP(ip); name != "" {
		return name
	}
	if ip.IsLoopback() {
		return n.own
	}
	addr, ok := netip.AddrFromSlice(ip)
	addr = addr.Unmap()
	if addr.Is6() {
		// Names usually belong to the IPv4 address of the same device
		if ip4 := n.ipv4For(n.dhcp.MACForIP(ip)); ip4 != nil {
			return n.HostnameForIP(ip4)
		}
	}
	if !ok || !addr.IsPrivate() {
		return "" // strangers are nobody's business
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.enabled {
		return ""
	}
	e := n.names[addr]
	if e == nil {
		if len(n.names) >= maxNames {
			n.names = map[netip.Addr]*entry{}
		}
		e = &entry{}
		n.names[addr] = e
	}
	if !e.busy && time.Now().After(e.until) {
		e.busy = true
		go n.ask(addr, e)
	}
	return e.name
}

// Router returns the server that knows the names in the network of client.
// It is invalid when there is none or when the user does not want it.
func (n *Names) Router(client netip.Addr) netip.Addr {
	n.mu.Lock()
	enabled, server := n.enabled, n.server
	n.mu.Unlock()
	switch {
	case !enabled:
		return netip.Addr{}
	case server.IsValid():
		return server
	case !client.IsValid():
		return netip.Addr{}
	}
	var gw net.IP
	if client.IsLoopback() {
		gw = netutil.Router()
	} else {
		gw = n.routerFor(client.AsSlice())
	}
	addr, _ := netip.AddrFromSlice(gw)
	return addr.Unmap()
}

// IPsForHostname returns the addresses of a device by its name
func (n *Names) IPsForHostname(host string) []net.IP {
	host = strings.ToLower(host)
	if ips := n.dhcp.IPsForHostname(host); len(ips) > 0 {
		return ips
	}
	var out []net.IP
	n.mu.Lock()
	defer n.mu.Unlock()
	for addr, e := range n.names {
		if e.name != "" && strings.EqualFold(e.name, host) {
			out = append(out, addr.AsSlice())
		}
	}
	return out
}

// ask gets the name of a device from the router
func (n *Names) ask(addr netip.Addr, e *entry) {
	n.asking <- struct{}{}
	defer func() { <-n.asking }()

	name, wait := "", unknownFor
	if n.isOwn(addr.AsSlice()) {
		name, wait = n.own, knownFor
	} else if router := n.Router(addr); router.IsValid() && router != addr {
		var err error
		if name, err = n.reverse(addr, router); err != nil {
			wait = retryAfter
		} else if name != "" {
			wait = knownFor
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if name != "" || wait != retryAfter {
		e.name = name // an old name is better than none while the router is away
	}
	e.busy, e.until = false, time.Now().Add(wait)
}

func (n *Names) reverse(addr, router netip.Addr) (string, error) {
	question, err := dns.ReverseAddr(addr.String())
	if err != nil {
		return "", err
	}
	m := new(dns.Msg)
	m.SetQuestion(question, dns.TypePTR)
	c := &dns.Client{Timeout: askTimeout}
	resp, _, err := c.Exchange(m, net.JoinHostPort(router.String(), n.port))
	if err != nil {
		return "", err
	}
	for _, rr := range resp.Answer {
		if ptr, ok := rr.(*dns.PTR); ok {
			return hostLabel(ptr.Ptr), nil
		}
	}
	return "", nil
}

// hostLabel takes the device name out of "Galaxy-S21.fritz.box."
func hostLabel(name string) string {
	name, _, _ = strings.Cut(strings.TrimSuffix(name, "."), ".")
	if !config.IsValidHostname(name) || strings.Trim(name, "0123456789") == "" {
		return ""
	}
	return name
}

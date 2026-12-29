package netutil

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// Interface is a network card with its addresses
type Interface struct {
	Name     string
	MAC      string
	Up       bool
	Loopback bool
	Addrs    []*net.IPNet
	Gateway  net.IP // IPv4 address of the router, nil if unknown
	Dynamic  bool   // the IPv4 address is assigned by a DHCP server
}

// Asking the operating system takes up to a tenth of a second on Windows, and
// the web interface needs the addresses every few seconds. The list is
// therefore kept for a moment and refreshed in the background.
const (
	interfacesFresh = 10 * time.Second // younger lists are used as they are
	interfacesStale = time.Minute      // older lists are read again before use
)

var interfaces struct {
	mu   sync.Mutex
	list []Interface
	read time.Time
	busy bool
}

// Interfaces lists the network cards. The result is shared: callers must not
// change it.
func Interfaces() []Interface {
	c := &interfaces
	c.mu.Lock()
	defer c.mu.Unlock()
	switch age := time.Since(c.read); {
	case age > interfacesStale:
		if list, err := readInterfaces(); err == nil {
			c.list, c.read = list, time.Now()
		}
	case age > interfacesFresh && !c.busy:
		c.busy = true
		go func() {
			list, err := readInterfaces()
			c.mu.Lock()
			defer c.mu.Unlock()
			c.busy = false
			if err == nil {
				c.list, c.read = list, time.Now()
			}
		}()
	}
	return c.list
}

// ReadInterfaces is Interfaces without the delay after a change
func ReadInterfaces() []Interface {
	list, err := readInterfaces()
	if err != nil {
		return Interfaces()
	}
	c := &interfaces
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list, c.read = list, time.Now()
	return list
}

// LocalIPs returns the non-loopback unicast addresses of this machine
func LocalIPs() []net.IP {
	var out []net.IP
	for _, iface := range Interfaces() {
		if !iface.Up || iface.Loopback {
			continue
		}
		for _, a := range iface.Addrs {
			if !a.IP.IsLinkLocalUnicast() && !a.IP.IsLoopback() {
				out = append(out, a.IP)
			}
		}
	}
	return out
}

// IsOwn reports whether ip is an address of this machine
func IsOwn(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	for _, own := range LocalIPs() {
		if own.Equal(ip) {
			return true
		}
	}
	return false
}

// sharedNet is used between providers and their customers, and by private
// networks such as Tailscale (RFC 6598)
var sharedNet = netip.MustParsePrefix("100.64.0.0/10")

// homePrefix is the size of the IPv6 network that providers give to a home.
// The devices may be in another part of it than this machine.
const homePrefix = 56

// InHomeNetwork reports whether an address belongs to a network of this
// machine and not to somebody on the Internet
func InHomeNetwork(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || sharedNet.Contains(ip) {
		return true
	}
	for _, iface := range Interfaces() {
		if !iface.Up {
			continue
		}
		for _, a := range iface.Addrs {
			if a.Contains(ip.AsSlice()) {
				return true
			}
			if own, ok := netip.AddrFromSlice(a.IP); ok && ip.Is6() && !own.Is4() && !own.Is4In6() {
				if home, err := own.Prefix(homePrefix); err == nil && home.Contains(ip) {
					return true
				}
			}
		}
	}
	return false
}

// LocalIPsFor returns the addresses of this machine that a client can reach:
// those in its own network, else the primary one
func LocalIPsFor(client net.IP) []net.IP {
	for _, iface := range Interfaces() {
		if !iface.Up || iface.Loopback {
			continue
		}
		var out []net.IP
		found := false
		for _, a := range iface.Addrs {
			if a.IP.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, a.IP)
			found = found || a.Contains(client)
		}
		if found {
			return out
		}
	}
	if ip := PrimaryIPv4(); ip != nil {
		return []net.IP{ip}
	}
	return nil
}

// IsDynamic reports whether an address of this machine is only assigned for a
// limited time, so that it can change
func IsDynamic(ip net.IP) bool {
	for _, iface := range Interfaces() {
		for _, a := range iface.Addrs {
			if a.IP.Equal(ip) {
				return iface.Dynamic
			}
		}
	}
	return false
}

// PrimaryIPv4 returns the preferred outbound IPv4 address of this machine
func PrimaryIPv4() net.IP {
	conn, err := net.Dial("udp4", "1.1.1.1:80") // no packets are sent
	if err == nil {
		defer conn.Close()
		if a, ok := conn.LocalAddr().(*net.UDPAddr); ok && a.IP.To4() != nil && !a.IP.IsLoopback() {
			return a.IP.To4()
		}
	}
	for _, ip := range LocalIPs() {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return nil
}

// RouterFor returns the router of the network that ip belongs to, nil when
// this machine is not part of that network
func RouterFor(ip net.IP) net.IP {
	for _, iface := range Interfaces() {
		if !iface.Up || iface.Loopback || iface.Gateway == nil {
			continue
		}
		for _, a := range iface.Addrs {
			if a.Contains(ip) {
				return iface.Gateway
			}
		}
	}
	return nil
}

// Router returns the address of the router this machine reaches the Internet
// through, nil if unknown
func Router() net.IP {
	if ip := PrimaryIPv4(); ip != nil {
		if gw := RouterFor(ip); gw != nil {
			return gw
		}
	}
	for _, iface := range Interfaces() {
		if iface.Up && iface.Gateway != nil {
			return iface.Gateway
		}
	}
	return nil
}

package netutil

import (
	"net"
	"net/netip"
	"testing"
)

func TestInHomeNetwork(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.1", "172.20.1.1", "192.168.0.7", "::ffff:192.168.0.7", "169.254.1.1", "100.64.0.1", "fd12::1", "fe80::1", "fe80::1%eth0"} {
		if !InHomeNetwork(netip.MustParseAddr(ip)) {
			t.Errorf("%s belongs to a home network", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "203.0.113.7", "100.128.0.1", "172.32.0.1", "2001:db8::1", "::ffff:8.8.8.8"} {
		if InHomeNetwork(netip.MustParseAddr(ip)) {
			t.Errorf("%s is somewhere on the Internet", ip)
		}
	}
	if InHomeNetwork(netip.Addr{}) {
		t.Error("an unknown address is accepted")
	}
	// Neighbours of the public addresses of this machine, as IPv6 devices are
	for _, own := range LocalIPs() {
		a, _ := netip.AddrFromSlice(own)
		if a = a.Unmap(); !InHomeNetwork(a) {
			t.Errorf("own address %s", a)
		}
		if a.Is6() && !a.IsPrivate() {
			b := a.As16()
			b[7] ^= 1 // another of the 256 networks
			if n := netip.AddrFrom16(b); !InHomeNetwork(n) {
				t.Errorf("%s has the same connection as %s", n, a)
			}
			b[5] ^= 1
			if n := netip.AddrFrom16(b); InHomeNetwork(n) {
				t.Errorf("%s has another connection than %s", n, a)
			}
		}
	}
}

func TestInterfaces(t *testing.T) {
	list := Interfaces()
	if len(list) == 0 {
		t.Skip("no network cards")
	}
	loopback := false
	for _, i := range list {
		t.Logf("%+v", i)
		loopback = loopback || i.Loopback
	}
	if !loopback {
		t.Error("the loopback interface is missing")
	}
	// The same names and addresses as in the standard library
	std, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Interface{}
	for _, i := range list {
		byName[i.Name] = i
	}
	for _, s := range std {
		i, ok := byName[s.Name]
		if !ok {
			t.Errorf("%s is missing", s.Name)
			continue
		}
		if up := s.Flags&net.FlagUp != 0; up != i.Up || s.HardwareAddr.String() != i.MAC {
			t.Errorf("%s: up=%v mac=%s, want %v %s", s.Name, i.Up, i.MAC, up, s.HardwareAddr)
		}
		addrs, _ := s.Addrs()
		if len(addrs) != len(i.Addrs) {
			t.Errorf("%s: %v, want %v", s.Name, i.Addrs, addrs)
		}
	}
	if gw := Router(); gw != nil && RouterFor(gw) == nil {
		t.Errorf("the router %s is in no known network", gw)
	}
}

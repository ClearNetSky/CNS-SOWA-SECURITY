package devices

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/miekg/dns"
)

type fakeDHCP map[string]string // IP → name

func (d fakeDHCP) MACForIP(net.IP) string         { return "" }
func (d fakeDHCP) IPForMAC(string) net.IP         { return nil }
func (d fakeDHCP) HostnameForIP(ip net.IP) string { return d[ip.String()] }
func (d fakeDHCP) IPsForHostname(host string) (out []net.IP) {
	for ip, name := range d {
		if name == host {
			out = append(out, net.ParseIP(ip))
		}
	}
	return out
}

type withMAC struct{ DHCP }

func (withMAC) MACForIP(ip net.IP) string {
	if ip.Equal(net.ParseIP("2001:db8::20")) {
		return "02:00:00:00:00:20"
	}
	return ""
}

func TestNames(t *testing.T) {
	var asked atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	router := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		if q := r.Question[0]; q.Name == "20.1.168.192.in-addr.arpa." && q.Qtype == dns.TypePTR {
			m.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: "Galaxy-S21.fritz.box."}}
		} else {
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	})}
	go router.ActivateAndServe()
	defer router.Shutdown()

	n := New(fakeDHCP{"192.168.1.30": "printer"})
	n.routerFor = func(net.IP) net.IP { return net.IPv4(127, 0, 0, 1) }
	_, n.port, _ = net.SplitHostPort(pc.LocalAddr().String())

	phone, unknown := net.ParseIP("192.168.1.20"), net.ParseIP("192.168.1.21")
	if n.HostnameForIP(phone); asked.Load() != 0 {
		t.Error("the router was asked although it is switched off")
	}
	n.Apply(&config.DNSConfig{LocalNames: true})
	if got := n.HostnameForIP(net.ParseIP("192.168.1.30")); got != "printer" {
		t.Errorf("DHCP name: %q", got)
	}
	if n.HostnameForIP(net.ParseIP("8.8.8.8")) != "" {
		t.Error("public address")
	}
	wait := func(ok func() bool) bool {
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if ok() {
				return true
			}
		}
		return false
	}
	if !wait(func() bool { return n.HostnameForIP(phone) == "Galaxy-S21" }) {
		t.Fatal("no name from the router")
	}
	n.HostnameForIP(unknown)
	if !wait(func() bool { return asked.Load() == 2 }) {
		t.Fatalf("asked %d times", asked.Load())
	}
	for range 20 {
		n.HostnameForIP(phone)
		n.HostnameForIP(unknown)
	}
	time.Sleep(50 * time.Millisecond)
	if asked.Load() != 2 {
		t.Errorf("answers are not remembered: asked %d times", asked.Load())
	}
	if ips := n.IPsForHostname("galaxy-s21"); len(ips) != 1 || !ips[0].Equal(phone) {
		t.Errorf("address by name: %v", ips)
	}
	if ips := n.IPsForHostname("Printer"); len(ips) != 1 {
		t.Errorf("address by DHCP name: %v", ips)
	}

	// IPv6 addresses change all the time: the IPv4 address has the name
	n.dhcp = withMAC{n.dhcp}
	n.ipv4For = func(mac string) net.IP {
		if mac == "02:00:00:00:00:20" {
			return phone
		}
		return nil
	}
	if got := n.HostnameForIP(net.ParseIP("2001:db8::20")); got != "Galaxy-S21" {
		t.Errorf("name of an IPv6 address: %q", got)
	}
	if got := n.HostnameForIP(net.ParseIP("2001:db8::21")); got != "" {
		t.Errorf("name of an unknown IPv6 address: %q", got)
	}

	// The configured router wins
	n.Apply(&config.DNSConfig{LocalNames: true, LocalRouter: "192.168.1.1"})
	if r := n.Router(netip.MustParseAddr("10.0.0.5")); r.String() != "192.168.1.1" {
		t.Errorf("router: %v", r)
	}
	n.Apply(&config.DNSConfig{})
	if r := n.Router(netip.MustParseAddr("10.0.0.5")); r.IsValid() {
		t.Errorf("router although switched off: %v", r)
	}
}

// This computer is known by its own name, not as 127.0.0.1
func TestOwnComputer(t *testing.T) {
	n := New(fakeDHCP{})
	n.own = "my-pc"
	n.isOwn = func(ip net.IP) bool { return ip.Equal(net.ParseIP("192.168.1.2")) }
	n.routerFor = func(net.IP) net.IP { t.Error("the router was asked"); return nil }
	for _, ip := range []string{"127.0.0.1", "::1"} {
		if got := n.HostnameForIP(net.ParseIP(ip)); got != "my-pc" {
			t.Errorf("%s: %q", ip, got)
		}
	}
	n.Apply(&config.DNSConfig{LocalNames: true})
	n.HostnameForIP(net.ParseIP("192.168.1.2"))
	for end := time.Now().Add(3 * time.Second); n.HostnameForIP(net.ParseIP("192.168.1.2")) != "my-pc"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the address in the network has no name")
		}
	}
}

func TestIPForMAC(t *testing.T) {
	const mac = "02:00:00:00:00:20"
	n := New(fakeDHCP{})
	n.ipv4For = func(m string) net.IP {
		if m == mac {
			return net.ParseIP("192.168.1.20")
		}
		return nil
	}
	if got := n.IPForMAC(mac); !got.Equal(net.ParseIP("192.168.1.20")) {
		t.Errorf("got %v", got)
	}
	n.dhcp = withLease{n.dhcp}
	if got := n.IPForMAC(mac); !got.Equal(net.ParseIP("192.168.1.77")) {
		t.Errorf("our own DHCP server knows better: %v", got)
	}
}

type withLease struct{ DHCP }

func (withLease) IPForMAC(string) net.IP { return net.ParseIP("192.168.1.77") }

func TestHostLabel(t *testing.T) {
	for in, want := range map[string]string{
		"Galaxy-S21.fritz.box.": "Galaxy-S21", "nas.lan.": "nas", "nas": "nas", "": "",
		"192.168.1.5.": "", "bad name.lan.": "",
	} {
		if got := hostLabel(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

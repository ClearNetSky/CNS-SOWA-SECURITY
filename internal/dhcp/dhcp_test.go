package dhcp

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
)

const (
	printer = "aa:bb:cc:dd:ee:01" // has a reservation
	phone   = "aa:bb:cc:dd:ee:02"
	tablet  = "aa:bb:cc:dd:ee:03"
	laptop  = "aa:bb:cc:dd:ee:04"
	ownMAC  = "aa:bb:cc:dd:ee:ff"
)

// testServer has the pool .100 to .103 with the router .1 and itself .2. The
// printer owns .100.
func testServer(t *testing.T) *Server {
	t.Helper()
	cfg, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = cfg.UpdateE(func(c *config.Config) error {
		c.DHCP = config.DHCPConfig{GatewayIP: "192.168.1.1", SubnetMask: "255.255.255.0",
			RangeStart: "192.168.1.100", RangeEnd: "192.168.1.103", LeaseDuration: 3600,
			StaticLeases: []config.StaticLease{{MAC: "AA-BB-CC-DD-EE-01", IP: "192.168.1.100", Hostname: "printer"}}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, t.TempDir())
	s.macOf = func(net.IP) string { return "" }
	s.own = card{name: "eth0", mac: ownMAC, ip: "192.168.1.2"}
	s.ownIP = net.IPv4(192, 168, 1, 2).To4()
	s.subnet = &net.IPNet{IP: net.IPv4(192, 168, 1, 0).To4(), Mask: net.CIDRMask(24, 32)}
	s.start = ipToU32(net.ParseIP("192.168.1.100"))
	s.end = ipToU32(net.ParseIP("192.168.1.103"))
	s.conn = &net.UDPConn{} // counts as running
	return s
}

func option(ip string) []byte { return net.ParseIP(ip).To4() }

// request builds a message of a device. options are pairs of code and value.
func request(mac string, t byte, options ...interface{}) *packet {
	hw, _ := net.ParseMAC(mac)
	p := &packet{op: 1, htype: 1, hlen: 6, xid: 0x1234, ciaddr: net.IPv4zero.To4(), giaddr: net.IPv4zero.To4(),
		chaddr: hw, options: map[byte][]byte{optMessageType: {t}}}
	for i := 0; i < len(options); i += 2 {
		p.options[byte(options[i].(int))] = options[i+1].([]byte)
	}
	return p
}

// say sends a message and returns the kind of the answer and the address in it
func say(t *testing.T, s *Server, p *packet) (kind byte, ip string, to *net.UDPAddr) {
	t.Helper()
	data, to, _ := s.handle(p)
	if data == nil {
		return 0, "", nil
	}
	if len(data) < 300 {
		t.Errorf("the answer is shorter than the BOOTP minimum")
	}
	r, err := parsePacket(data)
	if err != nil {
		t.Fatal(err)
	}
	if r.op != 2 || r.xid != p.xid || r.chaddr.String() != p.chaddr.String() || !r.ipOption(optServerID).Equal(s.ownIP) {
		t.Errorf("wrong answer: %+v", r)
	}
	return r.msgType(), net.IP(data[16:20]).String(), to
}

// join lets a device get an address in the usual way
func join(t *testing.T, s *Server, mac, name string) string {
	t.Helper()
	kind, ip, _ := say(t, s, request(mac, msgDiscover))
	if kind == 0 {
		return ""
	}
	if kind != msgOffer {
		t.Fatalf("%s: got message %d instead of an offer", mac, kind)
	}
	kind, got, _ := say(t, s, request(mac, msgRequest, optServerID, option("192.168.1.2"), optRequestedIP, option(ip), optHostname, []byte(name)))
	if kind != msgAck || got != ip {
		t.Fatalf("%s: offered %s, then message %d for %s", mac, ip, kind, got)
	}
	return ip
}

func expect(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

func TestDevicesJoin(t *testing.T) {
	s := testServer(t)
	expect(t, "reservation", join(t, s, printer, "HP"), "192.168.1.100")
	expect(t, "first free address", join(t, s, phone, "Galaxy-S21"), "192.168.1.101")
	expect(t, "same address again", join(t, s, phone, ""), "192.168.1.101")
	expect(t, "wish", func() string {
		_, ip, _ := say(t, s, request(tablet, msgDiscover, optRequestedIP, option("192.168.1.103")))
		return ip
	}(), "192.168.1.103")
	expect(t, "offered to somebody else", join(t, s, laptop, "laptop"), "192.168.1.102")
	expect(t, "offer is still valid", join(t, s, tablet, "tablet"), "192.168.1.103")
	expect(t, "no address left", join(t, s, "aa:bb:cc:dd:ee:05", ""), "")
	expect(t, "this computer keeps its own", join(t, s, ownMAC, ""), "192.168.1.2")

	st := s.Status()
	if !st.Running || st.Leases != 4 || st.PoolSize != 4 {
		t.Errorf("status: %+v", st)
	}
	if l := s.Leases(); len(l) != 4 || !l[0].Static || l[1].Hostname != "Galaxy-S21" || l[1].MAC != phone {
		t.Errorf("leases: %+v", l)
	}
	expect(t, "name of the reservation", s.HostnameForIP(net.ParseIP("192.168.1.100")), "printer")
	expect(t, "name that was kept", s.HostnameForIP(net.ParseIP("192.168.1.101")), "Galaxy-S21")
	expect(t, "MAC", s.MACForIP(net.ParseIP("192.168.1.103")), tablet)
	expect(t, "address of a device", fmt.Sprint(s.IPForMAC(phone)), "192.168.1.101")
	expect(t, "reserved address", fmt.Sprint(s.IPForMAC(printer)), "192.168.1.100")
	expect(t, "address of a stranger", fmt.Sprint(s.IPForMAC("aa:bb:cc:dd:ee:99")), "<nil>")
	if ips := s.IPsForHostname("galaxy-s21"); len(ips) != 1 || ips[0].String() != "192.168.1.101" {
		t.Errorf("addresses by name: %v", ips)
	}

	// The device leaves, its address is the first to be used again
	bye := request(laptop, msgRelease)
	bye.ciaddr = net.ParseIP("192.168.1.102").To4()
	say(t, s, bye)
	s.leases[laptop].Expires -= 10
	expect(t, "expired address", join(t, s, "aa:bb:cc:dd:ee:05", ""), "192.168.1.102")
	if s.leases[laptop] != nil || s.byIP[s.start+2] != "aa:bb:cc:dd:ee:05" {
		t.Error("the previous owner was not forgotten")
	}
	s.tidy(time.Now())
	expect(t, "MAC of the new owner", s.MACForIP(net.ParseIP("192.168.1.102")), "aa:bb:cc:dd:ee:05")
	expect(t, "no address for the previous owner", join(t, s, laptop, ""), "")

	// Without the server the leases say nothing about the network
	s.conn = nil
	if s.HostnameForIP(net.ParseIP("192.168.1.100")) != "" || s.MACForIP(net.ParseIP("192.168.1.103")) != "" || s.IPsForHostname("printer") != nil || s.IPForMAC(phone) != nil {
		t.Error("leases are used although the server is off")
	}
}

func TestRequests(t *testing.T) {
	s := testServer(t)

	// A device that knows its address from the router keeps it if possible
	if kind, ip, _ := say(t, s, request(phone, msgRequest, optRequestedIP, option("192.168.1.103"))); kind != msgAck || ip != "192.168.1.103" {
		t.Errorf("known address: message %d for %s", kind, ip)
	}
	for _, ip := range []string{"192.168.1.50", "192.168.1.100", "192.168.1.103", "192.168.1.1", "192.168.1.2", "10.0.0.5"} {
		kind, _, to := say(t, s, request(tablet, msgRequest, optRequestedIP, option(ip)))
		if kind != msgNak || !to.IP.Equal(net.IPv4bcast) || to.Port != clientPort {
			t.Errorf("%s must be refused with a broadcast: message %d to %v", ip, kind, to)
		}
	}
	// Renewing goes directly to the device, refusing never does: the device
	// may have an address that does not work here
	renew := request(phone, msgRequest)
	renew.ciaddr = net.ParseIP("192.168.1.103").To4()
	if kind, _, to := say(t, s, renew); kind != msgAck || to.IP.String() != "192.168.1.103" {
		t.Errorf("renewing: message %d to %v", kind, to)
	}
	renew.ciaddr = net.ParseIP("192.168.7.7").To4()
	if kind, _, to := say(t, s, renew); kind != msgNak || !to.IP.Equal(net.IPv4bcast) {
		t.Errorf("wrong address: message %d to %v", kind, to)
	}
	info := request(laptop, msgInform)
	info.ciaddr = net.ParseIP("192.168.1.30").To4()
	if kind, ip, to := say(t, s, info); kind != msgAck || ip != "0.0.0.0" || to.IP.String() != "192.168.1.30" {
		t.Errorf("information: message %d for %s to %v", kind, ip, to)
	}

	// Relays: only for the own network
	far := request(laptop, msgDiscover)
	far.giaddr = net.ParseIP("10.9.0.1").To4()
	if kind, _, _ := say(t, s, far); kind != 0 {
		t.Errorf("answered a relay in another network with message %d", kind)
	}
	far.giaddr = net.ParseIP("192.168.1.9").To4()
	if kind, _, to := say(t, s, far); kind != msgOffer || to.IP.String() != "192.168.1.9" || to.Port != serverPort {
		t.Errorf("relay: message %d to %v", kind, to)
	}

	// The device decides for the router: a second server is active
	if kind, _, _ := say(t, s, request(laptop, msgRequest, optServerID, option("192.168.1.1"), optRequestedIP, option("192.168.1.77"))); kind != 0 {
		t.Errorf("answered a request to another server with message %d", kind)
	}
	expect(t, "other server", s.Status().OtherServer, "192.168.1.1")
}

func TestUsedAddresses(t *testing.T) {
	s := testServer(t)
	s.macOf = func(ip net.IP) string {
		if ip.String() == "192.168.1.101" {
			return "00:11:22:33:44:55" // a device with a fixed address
		}
		return ""
	}
	expect(t, "used address is avoided", join(t, s, phone, ""), "192.168.1.102")

	// The device finds out that somebody else has the address
	say(t, s, request(phone, msgDecline, optRequestedIP, option("192.168.1.102")))
	if s.leases[phone] != nil {
		t.Error("the refused lease is still there")
	}
	expect(t, "after the refusal", join(t, s, phone, ""), "192.168.1.103")
	expect(t, "last resort", join(t, s, tablet, ""), "192.168.1.101")
	expect(t, "refused address is not given out", join(t, s, laptop, ""), "")
	s.tidy(time.Now().Add(declineTime + time.Second))
	expect(t, "tried again later", join(t, s, laptop, ""), "192.168.1.102")
}

// Many devices that only ask must not block the addresses for ever
func TestOffersExpire(t *testing.T) {
	s := testServer(t)
	for i := byte(0); i < 200; i++ {
		say(t, s, request(net.HardwareAddr{2, 0, 0, 0, 0, i}.String(), msgDiscover))
	}
	if len(s.offers) != 3 || len(s.offered) != 3 {
		t.Errorf("%d offers for %d devices", len(s.offers), len(s.offered))
	}
	expect(t, "all addresses are offered", join(t, s, phone, ""), "")
	for u, o := range s.offers {
		o.expires = time.Now().Add(-time.Second)
		s.offers[u] = o
	}
	expect(t, "expired offer", join(t, s, phone, ""), "192.168.1.101")
	s.tidy(time.Now())
	if len(s.offers) != 0 || len(s.offered) != 0 {
		t.Errorf("%d offers for %d devices are left", len(s.offers), len(s.offered))
	}
}

func TestNewReservation(t *testing.T) {
	s := testServer(t)
	join(t, s, phone, "phone")
	_ = s.cfg.UpdateE(func(c *config.Config) error {
		c.DHCP.StaticLeases = append(c.DHCP.StaticLeases,
			config.StaticLease{MAC: phone, IP: "192.168.1.20", Hostname: "phone"},
			config.StaticLease{MAC: tablet, IP: "10.0.0.7"}) // from an earlier network
		return nil
	})
	s.setConf(s.cfg.Snapshot().DHCP)
	if l := s.Leases(); len(l) != 3 {
		t.Errorf("the device is listed twice: %+v", l)
	}
	renew := request(phone, msgRequest)
	renew.ciaddr = net.ParseIP("192.168.1.101").To4()
	if kind, _, _ := say(t, s, renew); kind != msgNak {
		t.Errorf("the device keeps the old address: message %d", kind)
	}
	expect(t, "reservation outside of the pool", join(t, s, phone, ""), "192.168.1.20")
	if s.leases[phone] != nil || s.byIP[s.start+1] != "" {
		t.Error("the dynamic lease is still there")
	}
	expect(t, "reservation of another network", join(t, s, tablet, ""), "192.168.1.101")
}

func TestLeaseFile(t *testing.T) {
	s := testServer(t)
	join(t, s, phone, "phone")
	s.saveLeases()
	first, err := os.Stat(s.leaseFile)
	if err != nil {
		t.Fatal(err)
	}
	s.saveLeases()
	if second, _ := os.Stat(s.leaseFile); !os.SameFile(first, second) || !second.ModTime().Equal(first.ModTime()) {
		t.Error("written again without a change")
	}
	again := New(s.cfg, filepath.Dir(s.leaseFile))
	if l := again.leases[phone]; l == nil || l.IP != "192.168.1.101" || l.Hostname != "phone" || again.byIP[ipToU32(net.ParseIP(l.IP))] != phone {
		t.Errorf("read: %+v", l)
	}

	// Leases of older versions can contradict each other
	data := `[{"mac":"AA:BB:CC:DD:EE:02","ip":"192.168.1.101","expires":100}, null, {"mac":"","ip":"192.168.1.1"}, {"mac":"x","ip":"::1"},
		{"mac":"aa:bb:cc:dd:ee:03","ip":"192.168.1.101","expires":300}, {"mac":"aa:bb:cc:dd:ee:04","ip":"192.168.1.101","expires":200}]`
	if err := os.WriteFile(s.leaseFile, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	again = New(s.cfg, filepath.Dir(s.leaseFile))
	if len(again.leases) != 1 || again.leases[tablet] == nil || again.byIP[ipToU32(net.ParseIP("192.168.1.101"))] != tablet {
		t.Errorf("contradicting leases: %+v", again.leases)
	}
}

func TestFindCard(t *testing.T) {
	addr := func(s string) *net.IPNet {
		ip, n, _ := net.ParseCIDR(s)
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	list := []netutil.Interface{
		{Name: "lo", Up: true, Loopback: true, Addrs: []*net.IPNet{addr("192.168.1.9/24")}},
		{Name: "off", Addrs: []*net.IPNet{addr("192.168.1.8/24")}},
		{Name: "vpn", Up: true, Addrs: []*net.IPNet{addr("10.8.0.2/24"), addr("fe80::1/64")}},
		{Name: "lan", MAC: ownMAC, Up: true, Addrs: []*net.IPNet{addr("192.168.1.2/24")}},
	}
	home, vpn := addr("192.168.1.0/24"), addr("10.8.0.0/24")
	if c, err := findCard(list, home, ""); err != nil || c != (card{"lan", ownMAC, "192.168.1.2"}) {
		t.Errorf("found %+v, %v", c, err)
	}
	if c, err := findCard(list, vpn, "vpn"); err != nil || c.ip != "10.8.0.2" {
		t.Errorf("found %+v, %v", c, err)
	}
	for _, name := range []string{"off", "vpn", "gone"} {
		if c, err := findCard(list, home, name); err == nil {
			t.Errorf("%s: found %+v", name, c)
		}
	}
}

func TestDiscover(t *testing.T) {
	p, err := parsePacket(newDiscover(7, net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.IPv4(192, 168, 1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if p.op != 1 || p.xid != 7 || p.flags != 0x8000 || p.msgType() != msgDiscover || p.chaddr.String() != "02:00:00:00:00:01" || p.giaddr.String() != "192.168.1.2" {
		t.Errorf("%+v", p)
	}
}

func FuzzPacket(f *testing.F) {
	f.Add(newDiscover(7, net.HardwareAddr{2, 0, 0, 0, 0, 1}, nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		if p, err := parsePacket(data); err == nil {
			testServerFuzz.handle(p)
		}
	})
}

var testServerFuzz = &Server{
	leases: map[string]*Lease{}, byIP: map[uint32]string{}, offers: map[uint32]offer{}, offered: map[string]uint32{},
	declined: map[uint32]time.Time{}, macOf: func(net.IP) string { return "" },
	ownIP: net.IPv4(192, 168, 1, 2).To4(), subnet: &net.IPNet{IP: net.IPv4(192, 168, 1, 0).To4(), Mask: net.CIDRMask(24, 32)},
	start: 0xC0A80164, end: 0xC0A801C8,
}

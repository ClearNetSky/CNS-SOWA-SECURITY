package netutil

import (
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestParseProcRoute(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the sample comes from a little-endian computer")
	}
	got := parseProcRoute(`Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
eth0	00000000	FE01A8C0	0003	0	0	600	00000000	0	0	0
eth0	0001A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
tun0	00000000	00000000	0001	0	0	50	00000080	0	0	0
wlan0	00000000	0102000A	0003	0	0	600	00000000	0	0	0
`)
	want := map[string]net.IP{"eth0": net.IPv4(192, 168, 1, 1).To4(), "wlan0": net.IPv4(10, 0, 2, 1).To4()}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseRouteGet(t *testing.T) {
	got := parseRouteGet(`   route to: default
destination: default
       mask: default
    gateway: 192.168.178.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`)
	if len(got) != 1 || !got["en0"].Equal(net.IPv4(192, 168, 178, 1)) {
		t.Errorf("got %v", got)
	}
	if got := parseRouteGet("route: writing to routing socket: not in table\n"); got != nil {
		t.Errorf("no route: got %v", got)
	}
}

func TestParseNeighbors(t *testing.T) {
	got := parseNeighbors(`? (192.168.1.1) at a4:2b:b0:11:22:33 on en0 ifscope [ethernet]
? (192.168.1.20) at 0:1b:63:84:45:e6 on en0 ifscope [ethernet]
? (192.168.1.21) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
2001:db8::20                            0:1b:63:84:45:e6     en0 23h59m58s S  R
fe80::1%lo0                             (incomplete)         lo0 permanent R
fe80::1c2d:3e4f%en0                     a4:2b:b0:11:22:33    en0 10s       R  R
`)
	want := map[netip.Addr]string{
		netip.MustParseAddr("192.168.1.1"):     "a4:2b:b0:11:22:33",
		netip.MustParseAddr("192.168.1.20"):    "00:1b:63:84:45:e6",
		netip.MustParseAddr("2001:db8::20"):    "00:1b:63:84:45:e6",
		netip.MustParseAddr("fe80::1c2d:3e4f"): "a4:2b:b0:11:22:33",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The router is a neighbour of every computer with a network connection
func TestNeighbors(t *testing.T) {
	start := time.Now()
	macs, err := readNeighbors()
	if err != nil {
		t.Skip(err)
	}
	t.Logf("%d devices in %v", len(macs), time.Since(start))
	for addr, mac := range macs {
		if hw, err := net.ParseMAC(mac); err != nil || hw.String() != mac || !addr.IsValid() {
			t.Errorf("%v %q", addr, mac)
		}
	}
	router := Router()
	addr, ok := netip.AddrFromSlice(router)
	if !ok || macs[addr.Unmap()] == "" {
		t.Skip("the router is not in the table")
	}
	for i := 0; i < 50 && MACForIP(router) == ""; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if mac := MACForIP(router); mac != macs[addr.Unmap()] {
		t.Errorf("MACForIP: got %q, want %q", mac, macs[addr.Unmap()])
	} else if ip := IPv4ForMAC(mac); ip == nil {
		t.Error("IPv4ForMAC knows nothing")
	}
}

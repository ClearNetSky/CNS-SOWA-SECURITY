package dhcp

import (
	"encoding/binary"
	"math/rand/v2"
	"net"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
)

const answerTime = 2 * time.Second // for other servers

// Survey is what has to be known before the server is turned on
type Survey struct {
	ServerIP string `json:"server_ip"`              // address of this computer
	Dynamic  bool   `json:"dynamic"`                // which can change, because it is assigned
	Other    string `json:"other_server,omitempty"` // another DHCP server that is active
}

// Explore examines the network described by c. This server must be turned off
// because the same port is needed. An error means that it could not start.
func Explore(c config.DHCPConfig) (*Survey, error) {
	c.Enabled = true // check everything
	conn, own, _, err := openCard(c)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ip := net.ParseIP(own.ip).To4()
	out := &Survey{ServerIP: own.ip, Dynamic: netutil.IsDynamic(ip)}
	if other := findServer(conn, own, ip); other != nil {
		out.Other = other.String()
	}
	return out, nil
}

// findServer returns the address of another DHCP server, nil if none answers
func findServer(conn *net.UDPConn, own card, ip net.IP) net.IP {
	mac, err := net.ParseMAC(own.mac)
	if err != nil || len(mac) > 16 {
		mac = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	}
	xid := rand.Uint32()
	found := make(chan net.IP, 2)

	// Servers answer a relay directly, no matter whether this computer is a
	// DHCP client itself. Some routers do not talk to relays: these are asked
	// like a device does, as far as the port for that is free.
	ask := func(conn *net.UDPConn, relay net.IP) {
		_ = conn.SetReadDeadline(time.Now().Add(answerTime))
		_, _ = conn.WriteToUDP(newDiscover(xid, mac, relay), &net.UDPAddr{IP: net.IPv4bcast, Port: serverPort})
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				found <- nil
				return
			}
			p, err := parsePacket(buf[:n])
			if err != nil || p.op != 2 || p.xid != xid || p.msgType() != msgOffer {
				continue
			}
			id := p.ipOption(optServerID)
			if id == nil {
				id = from.IP
			}
			if !id.Equal(ip) {
				found <- id
				return
			}
		}
	}
	waiting := 1
	go ask(conn, ip)
	if direct, err := listen(ip, own.name, clientPort); err == nil {
		defer direct.Close()
		waiting++
		go ask(direct, nil)
	}
	for ; waiting > 0; waiting-- {
		if id := <-found; id != nil {
			return id
		}
	}
	return nil
}

// newDiscover builds the question of a device that needs an address
func newDiscover(xid uint32, mac net.HardwareAddr, relay net.IP) []byte {
	b := make([]byte, 240, 300)
	b[0], b[1], b[2] = 1, 1, byte(len(mac)) // BOOTREQUEST, Ethernet
	binary.BigEndian.PutUint32(b[4:8], xid)
	b[10] = 0x80 // answer with a broadcast
	copy(b[24:28], relay.To4())
	copy(b[28:44], mac)
	copy(b[236:240], magicCookie)
	r := &reply{buf: b}
	r.add(optMessageType, []byte{msgDiscover})
	r.add(optParamList, []byte{optSubnetMask, optRouter, optDNS})
	return r.bytes()
}

package dhcp

import (
	"encoding/binary"
	"errors"
	"net"
)

// DHCP message types
const (
	msgDiscover = 1
	msgOffer    = 2
	msgRequest  = 3
	msgDecline  = 4
	msgAck      = 5
	msgNak      = 6
	msgRelease  = 7
	msgInform   = 8
)

// DHCP options
const (
	optPad           = 0
	optSubnetMask    = 1
	optRouter        = 3
	optDNS           = 6
	optHostname      = 12
	optDomainName    = 15
	optBroadcast     = 28
	optRequestedIP   = 50
	optLeaseTime     = 51
	optMessageType   = 53
	optServerID      = 54
	optParamList     = 55
	optRenewalTime   = 58
	optRebindingTime = 59
	optClientID      = 61
	optEnd           = 255
)

var magicCookie = []byte{99, 130, 83, 99}

// packet is a parsed DHCP message
type packet struct {
	op      byte
	htype   byte
	hlen    byte
	xid     uint32
	flags   uint16
	ciaddr  net.IP
	giaddr  net.IP
	chaddr  net.HardwareAddr
	options map[byte][]byte
}

func parsePacket(data []byte) (*packet, error) {
	if len(data) < 240 {
		return nil, errors.New("packet too short")
	}
	if data[236] != 99 || data[237] != 130 || data[238] != 83 || data[239] != 99 {
		return nil, errors.New("bad magic cookie")
	}
	hlen := int(data[2])
	if hlen == 0 || hlen > 16 {
		return nil, errors.New("bad hardware address length")
	}
	p := &packet{
		op:      data[0],
		htype:   data[1],
		hlen:    data[2],
		xid:     binary.BigEndian.Uint32(data[4:8]),
		flags:   binary.BigEndian.Uint16(data[10:12]),
		ciaddr:  append(net.IP(nil), data[12:16]...),
		giaddr:  append(net.IP(nil), data[24:28]...),
		chaddr:  append(net.HardwareAddr(nil), data[28:28+hlen]...),
		options: make(map[byte][]byte),
	}
	for i := 240; i < len(data); {
		code := data[i]
		if code == optEnd {
			break
		}
		if code == optPad {
			i++
			continue
		}
		if i+1 >= len(data) {
			break
		}
		l := int(data[i+1])
		if i+2+l > len(data) {
			break
		}
		// Options may be split (RFC 3396): concatenate
		p.options[code] = append(p.options[code], data[i+2:i+2+l]...)
		i += 2 + l
	}
	return p, nil
}

func (p *packet) msgType() byte {
	if v := p.options[optMessageType]; len(v) == 1 {
		return v[0]
	}
	return 0
}

func (p *packet) ipOption(code byte) net.IP {
	if v := p.options[code]; len(v) == 4 {
		return net.IP(v).To4()
	}
	return nil
}

// reply builds a BOOTREPLY
type reply struct {
	buf []byte
}

func newReply(req *packet, msgType byte, yiaddr, serverIP net.IP) *reply {
	b := make([]byte, 240, 576)
	b[0] = 2 // BOOTREPLY
	b[1] = req.htype
	b[2] = req.hlen
	binary.BigEndian.PutUint32(b[4:8], req.xid)
	binary.BigEndian.PutUint16(b[10:12], req.flags)
	if msgType == msgAck && req.msgType() == msgInform {
		copy(b[12:16], req.ciaddr.To4())
	}
	if yiaddr != nil {
		copy(b[16:20], yiaddr.To4())
	}
	copy(b[20:24], serverIP.To4())
	copy(b[24:28], req.giaddr.To4())
	copy(b[28:44], req.chaddr)
	copy(b[236:240], magicCookie)
	r := &reply{buf: b}
	r.add(optMessageType, []byte{msgType})
	r.add(optServerID, serverIP.To4())
	return r
}

func (r *reply) add(code byte, value []byte) {
	for len(value) > 255 {
		r.buf = append(r.buf, code, 255)
		r.buf = append(r.buf, value[:255]...)
		value = value[255:]
	}
	r.buf = append(r.buf, code, byte(len(value)))
	r.buf = append(r.buf, value...)
}

func (r *reply) addU32(code byte, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	r.add(code, b[:])
}

func (r *reply) bytes() []byte {
	out := append(r.buf, optEnd)
	for len(out) < 300 { // BOOTP minimum size
		out = append(out, optPad)
	}
	return out
}

func ipToU32(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}

func u32ToIP(n uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, n)
	return ip
}

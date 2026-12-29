package netutil

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"time"
)

const neighborsRetry = 3 * time.Second

func readNeighbors() (map[netip.Addr]string, error) {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil, err
	}
	macs := map[netip.Addr]string{}
	for _, m := range messages {
		const header = 12 // struct ndmsg
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < header {
			continue
		}
		var addr netip.Addr
		var mac net.HardwareAddr
		for rest := m.Data[header:]; len(rest) >= 4; {
			size := int(binary.NativeEndian.Uint16(rest))
			if size < 4 || size > len(rest) {
				break
			}
			switch value := rest[4:size]; binary.NativeEndian.Uint16(rest[2:]) {
			case 1: // NDA_DST
				addr, _ = netip.AddrFromSlice(value)
			case 2: // NDA_LLADDR
				mac = value
			}
			rest = rest[min((size+3)&^3, len(rest)):]
		}
		addNeighbor(macs, addr, mac)
	}
	return macs, nil
}

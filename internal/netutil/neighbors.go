package netutil

import (
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// The operating system keeps a table with the hardware addresses of the
// devices it talks to (ARP for IPv4, NDP for IPv6). It tells which device is
// behind an address, no matter who assigned it.
const neighborsFresh = 30 * time.Second // younger tables are used as they are

type neighborTable struct {
	macs map[netip.Addr]string
	read time.Time
}

var neighbors struct {
	table atomic.Pointer[neighborTable]
	busy  atomic.Bool
}

// MACForIP returns the hardware address of a device in the home network, ""
// if unknown. It never waits: the table is read again in the background, so
// a new device is known a moment later.
func MACForIP(ip net.IP) string {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ""
	}
	t := neighborsNow(false)
	mac := t.macs[addr.Unmap()]
	if mac == "" {
		neighborsNow(true)
	}
	return mac
}

// IPv4ForMAC returns the IPv4 address of a device, nil if unknown
func IPv4ForMAC(mac string) net.IP {
	if mac == "" {
		return nil
	}
	for addr, m := range neighborsNow(false).macs {
		if m == mac && addr.Is4() {
			return addr.AsSlice()
		}
	}
	return nil
}

// neighborsNow returns the table and starts to read it again when it is old.
// A table that lacks an address is outdated much earlier.
func neighborsNow(missing bool) *neighborTable {
	t := neighbors.table.Load()
	if t == nil {
		t = &neighborTable{}
	}
	limit := neighborsFresh
	if missing {
		limit = neighborsRetry
	}
	if time.Since(t.read) > limit && neighbors.busy.CompareAndSwap(false, true) {
		go func() {
			defer neighbors.busy.Store(false)
			macs, err := readNeighbors()
			if err != nil {
				macs = t.macs
			}
			neighbors.table.Store(&neighborTable{macs: macs, read: time.Now()})
		}()
	}
	return t
}

// addNeighbor adds an entry unless it is incomplete or not a single device
func addNeighbor(macs map[netip.Addr]string, addr netip.Addr, mac net.HardwareAddr) {
	if !addr.IsValid() || len(mac) != 6 || mac[0]&1 != 0 {
		return // the lowest bit marks multicast and broadcast addresses
	}
	if text := mac.String(); text != "00:00:00:00:00:00" {
		macs[addr.Unmap().WithZone("")] = text
	}
}

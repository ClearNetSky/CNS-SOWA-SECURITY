package netutil

import (
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const neighborsRetry = 3 * time.Second

var getIPNetTable2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpNetTable2")

// ipNetRow is MIB_IPNET_ROW2
type ipNetRow struct {
	Family     uint16
	_          [2]byte  // port
	Address    [24]byte // IPv4: 4 bytes; IPv6: flow information (4), address (16), zone (4)
	Index      uint32
	Luid       uint64
	MAC        [32]byte
	MACLength  uint32
	State      uint32
	Flags      uint32
	Reachables uint32
}

func readNeighbors() (map[netip.Addr]string, error) {
	var table unsafe.Pointer // MIB_IPNET_TABLE2: number of rows, then the rows
	if code, _, _ := getIPNetTable2.Call(windows.AF_UNSPEC, uintptr(unsafe.Pointer(&table))); code != 0 {
		return nil, windows.Errno(code)
	}
	defer windows.FreeMibTable(table)

	macs := map[netip.Addr]string{}
	const header = 8 // the rows contain 64-bit numbers
	rows := unsafe.Slice((*ipNetRow)(unsafe.Add(table, header)), int(*(*uint32)(table)))
	for i := range rows {
		r := &rows[i]
		var addr netip.Addr
		switch r.Family {
		case windows.AF_INET:
			addr = netip.AddrFrom4([4]byte(r.Address[:4]))
		case windows.AF_INET6:
			addr = netip.AddrFrom16([16]byte(r.Address[4:20]))
		}
		if n := r.MACLength; n <= uint32(len(r.MAC)) {
			addNeighbor(macs, addr, net.HardwareAddr(r.MAC[:n]))
		}
	}
	return macs, nil
}

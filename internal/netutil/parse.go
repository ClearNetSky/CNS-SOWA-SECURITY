package netutil

import (
	"bufio"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Readers for the output of system programs and files. They are compiled on
// every system so that they can be tested everywhere.

// parseProcRoute reads the default routes of /proc/net/route
func parseProcRoute(text string) map[string]net.IP {
	out := map[string]net.IP{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask …
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || out[f[0]] != nil {
			continue
		}
		v, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		ip := make(net.IP, 4)
		binary.NativeEndian.PutUint32(ip, uint32(v))
		out[f[0]] = ip
	}
	return out
}

// parseRouteGet reads the output of "route -n get default" (macOS, BSD)
func parseRouteGet(text string) map[string]net.IP {
	var gw net.IP
	name := ""
	for _, line := range strings.Split(text, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		switch key {
		case "gateway":
			gw = net.ParseIP(strings.TrimSpace(value)).To4()
		case "interface":
			name = strings.TrimSpace(value)
		}
	}
	if gw == nil || name == "" {
		return nil
	}
	return map[string]net.IP{name: gw}
}

// parseNeighbors reads the output of "arp -an" and "ndp -an" (macOS, BSD)
func parseNeighbors(text string) map[netip.Addr]string {
	macs := map[netip.Addr]string{}
	for _, line := range strings.Split(text, "\n") {
		var addr netip.Addr
		var mac net.HardwareAddr
		for _, field := range strings.Fields(line) {
			if !addr.IsValid() {
				addr, _ = netip.ParseAddr(strings.Trim(field, "()"))
			} else if mac == nil {
				mac, _ = net.ParseMAC(padMAC(field))
			}
		}
		addNeighbor(macs, addr, mac)
	}
	return macs
}

// padMAC adds the zeros that these programs leave out ("0:1b:63:84:45:e6")
func padMAC(s string) string {
	parts := strings.Split(s, ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

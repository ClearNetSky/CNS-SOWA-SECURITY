package netutil

import (
	"net"
	"syscall"
	"unsafe"
)

// dynamicAddrs returns the IPv4 addresses with a limited life time. That is
// what DHCP clients assign.
func dynamicAddrs() map[string]bool {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET)
	if err != nil {
		return nil
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for i := range messages {
		m := &messages[i]
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		if (*syscall.IfAddrmsg)(unsafe.Pointer(&m.Data[0])).Flags&syscall.IFA_F_PERMANENT != 0 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		for _, a := range attrs {
			if a.Attr.Type == syscall.IFA_LOCAL && len(a.Value) == net.IPv4len {
				out[net.IP(a.Value).String()] = true
			}
		}
	}
	return out
}

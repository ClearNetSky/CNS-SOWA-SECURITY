package netutil

import (
	"errors"
	"net"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// readInterfaces gets everything with one system call. The functions of the
// net package need one call per network card and do not tell the router.
func readInterfaces() ([]Interface, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST |
		windows.GAA_FLAG_SKIP_DNS_SERVER | windows.GAA_FLAG_INCLUDE_GATEWAYS
	size := uint32(15000) // recommended by Microsoft
	for {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		switch {
		case errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && int(size) > len(buf):
			continue
		case errors.Is(err, windows.ERROR_NO_DATA):
			return nil, nil
		case err != nil:
			return nil, os.NewSyscallError("GetAdaptersAddresses", err)
		}
		var out []Interface
		for a := first; a != nil; a = a.Next {
			out = append(out, convertAdapter(a))
		}
		runtime.KeepAlive(buf) // everything above points into it
		return out, nil
	}
}

func convertAdapter(a *windows.IpAdapterAddresses) Interface {
	iface := Interface{
		Name:     windows.UTF16PtrToString(a.FriendlyName),
		MAC:      net.HardwareAddr(a.PhysicalAddress[:a.PhysicalAddressLength]).String(),
		Up:       a.OperStatus == windows.IfOperStatusUp,
		Loopback: a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
	}
	for u := a.FirstUnicastAddress; u != nil; u = u.Next {
		ip := NormalizeIP(append(net.IP(nil), u.Address.IP()...))
		if len(ip) == 0 {
			continue
		}
		iface.Addrs = append(iface.Addrs, &net.IPNet{IP: ip, Mask: net.CIDRMask(int(u.OnLinkPrefixLength), 8*len(ip))})
		if len(ip) == net.IPv4len && u.PrefixOrigin == windows.IpPrefixOriginDhcp {
			iface.Dynamic = true
		}
	}
	for g := a.FirstGatewayAddress; g != nil && iface.Gateway == nil; g = g.Next {
		iface.Gateway = ipv4Of(&g.Address)
	}
	return iface
}

// ipv4Of copies an IPv4 address, nil if it is something else or not set
func ipv4Of(addr *windows.SocketAddress) net.IP {
	ip := addr.IP().To4()
	if ip == nil || ip.IsUnspecified() || ip.Equal(net.IPv4bcast) {
		return nil
	}
	return append(net.IP(nil), ip...)
}

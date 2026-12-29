//go:build !windows

package netutil

import (
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"time"
)

func readInterfaces() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	gateways, dynamic := readGateways(), dynamicAddrs()
	out := make([]Interface, 0, len(ifaces))
	for _, i := range ifaces {
		iface := Interface{
			Name:     i.Name,
			MAC:      i.HardwareAddr.String(),
			Up:       i.Flags&net.FlagUp != 0,
			Loopback: i.Flags&net.FlagLoopback != 0,
			Gateway:  gateways[i.Name],
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				iface.Addrs = append(iface.Addrs, &net.IPNet{IP: NormalizeIP(ipn.IP), Mask: ipn.Mask})
				iface.Dynamic = iface.Dynamic || dynamic[ipn.IP.String()]
			}
		}
		out = append(out, iface)
	}
	return out, nil
}

// readGateways returns the IPv4 routers by interface name
func readGateways() map[string]net.IP {
	if runtime.GOOS == "linux" {
		data, _ := os.ReadFile("/proc/net/route")
		return parseProcRoute(string(data))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "route", "-n", "get", "default").Output()
	return parseRouteGet(string(out))
}

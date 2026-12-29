package dhcp

import (
	"net"

	"golang.org/x/sys/unix"
)

func bindToCard(fd int, card string) error {
	iface, err := net.InterfaceByName(card)
	if err != nil {
		return err
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
}

//go:build !windows

package dhcp

import (
	"context"
	"log"
	"net"
	"strconv"
	"syscall"
)

// listen opens a DHCP port on one network card. The socket must accept
// broadcasts, so it cannot use the address of the card; it is tied to the
// card itself instead. Otherwise answers would leave through the default
// route on computers with several cards.
func listen(_ net.IP, card string, port int) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		err := c.Control(func(fd uintptr) { bindErr = bindToCard(int(fd), card) })
		if err == nil && bindErr != nil {
			log.Printf("[DHCP] Cannot limit the server to %s: %v", card, bindErr)
		}
		return err
	}}
	conn, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

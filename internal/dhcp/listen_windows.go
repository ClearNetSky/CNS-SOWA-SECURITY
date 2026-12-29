package dhcp

import "net"

// listen opens a DHCP port on one network card. Windows delivers
// broadcasts of that network to a socket with the address of the card, and
// sends broadcasts of the socket there. A socket for all cards would answer
// through the one with the best metric, for example a VPN.
func listen(ip net.IP, _ string, port int) (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
}

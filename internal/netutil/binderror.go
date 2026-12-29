package netutil

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
)

// Windows socket error codes. They are compared by number because the text of
// system errors is translated on localized Windows editions.
const (
	wsaEACCES     = syscall.Errno(10013)
	wsaEADDRINUSE = syscall.Errno(10048)
	wsaENOTAVAIL  = syscall.Errno(10049)
)

// ExplainBindError adds a hint to the errors returned when a port cannot be
// opened
func ExplainBindError(err error) error {
	var code syscall.Errno
	if err == nil || !errors.As(err, &code) {
		return err
	}
	hint := ""
	if runtime.GOOS == "windows" {
		switch code {
		case wsaEADDRINUSE:
			hint = "the port is used by another program"
		case wsaEACCES:
			// Unlike on Unix, low ports need no special rights on Windows:
			// this means that somebody holds the port exclusively
			hint = "the port is reserved by Windows or another program, e.g. Internet Connection Sharing, Hyper-V, WSL or Docker"
		case wsaENOTAVAIL:
			hint = "this computer does not have that address"
		}
	} else {
		switch code {
		case syscall.EADDRINUSE:
			hint = "the port is used by another program, e.g. systemd-resolved or dnsmasq"
		case syscall.EACCES, syscall.EPERM:
			hint = "ports below 1024 need administrator rights: run with sudo or grant the CAP_NET_BIND_SERVICE capability"
		case syscall.EADDRNOTAVAIL:
			hint = "this computer does not have that address"
		}
	}
	if hint == "" {
		return err
	}
	return fmt.Errorf("%w (%s)", err, hint)
}

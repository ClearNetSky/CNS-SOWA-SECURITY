package netutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
)

// More Windows socket error codes, see binderror.go
const (
	wsaENETDOWN     = syscall.Errno(10050)
	wsaENETUNREACH  = syscall.Errno(10051)
	wsaECONNABORTED = syscall.Errno(10053)
	wsaECONNRESET   = syscall.Errno(10054)
	wsaETIMEDOUT    = syscall.Errno(10060)
	wsaECONNREFUSED = syscall.Errno(10061)
	wsaEHOSTDOWN    = syscall.Errno(10064)
	wsaEHOSTUNREACH = syscall.Errno(10065)
)

// plainError says in plain words what went wrong. The original error stays
// available for errors.Is, errors.As and the log.
type plainError struct {
	text string
	err  error
}

func (e *plainError) Error() string { return e.text }
func (e *plainError) Unwrap() error { return e.err }

// ExplainNetError puts the usual errors of a connection in words that help
// without knowing how sockets work. Other errors only lose the addresses and
// function names in front of them.
func ExplainNetError(err error) error {
	var known *plainError
	if err == nil || errors.As(err, &known) {
		return err
	}
	if text := netErrorText(err); text != "" {
		return &plainError{text, err}
	}
	inner := err
	if ue, ok := inner.(*url.Error); ok {
		inner = ue.Err
	}
	if oe, ok := inner.(*net.OpError); ok {
		inner = oe.Err
	}
	if inner == err {
		return err
	}
	return &plainError{inner.Error(), err}
}

// NetErrorDetail returns the original text of an explained error in brackets,
// for the log
func NetErrorDetail(err error) string {
	var e *plainError
	if !errors.As(err, &e) || e.err.Error() == e.text {
		return ""
	}
	return " (" + e.err.Error() + ")"
}

func netErrorText(err error) string {
	const (
		closed      = "the server closed the connection"
		late        = "the server did not answer in time"
		unreachable = "the server cannot be reached from this network"
	)
	var (
		name      *net.DNSError
		op        *net.OpError
		timeout   net.Error
		code      syscall.Errno
		plain     tls.RecordHeaderError
		cert      *tls.CertificateVerificationError
		otherHost x509.HostnameError
		unknown   x509.UnknownAuthorityError
		invalid   x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &name):
		if name.IsNotFound {
			return "the server " + name.Name + " was not found"
		}
		return "cannot look up the address of " + name.Name

	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "the certificate of the server has expired, or the clock of this computer is wrong"
	case errors.As(err, &otherHost):
		return "the certificate belongs to another server"
	case errors.As(err, &unknown):
		return "the certificate of the server is not trusted"
	case errors.As(err, &invalid), errors.As(err, &cert):
		return "the certificate of the server is not valid"
	case errors.As(err, &plain), errors.Is(err, http.ErrSchemeMismatch):
		return "the server does not use encryption on this port"
	case errors.As(err, &op) && op.Op == "remote error":
		return "the server refuses the encrypted connection"

	case errors.As(err, &code):
		switch code {
		case syscall.ECONNREFUSED, wsaECONNREFUSED:
			return "the server refuses the connection"
		case syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE, wsaECONNRESET, wsaECONNABORTED:
			return closed
		case syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EHOSTDOWN,
			wsaENETUNREACH, wsaEHOSTUNREACH, wsaENETDOWN, wsaEHOSTDOWN:
			return unreachable
		case syscall.EACCES, syscall.EPERM, wsaEACCES:
			return "a firewall on this computer blocks the connection"
		case syscall.ETIMEDOUT, wsaETIMEDOUT:
			return late
		}
	case errors.As(err, &timeout) && timeout.Timeout():
		return late
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		return closed
	}
	// net/http has no variables for these
	for _, s := range []string{"client connection lost", "server closed idle connection", "server sent GOAWAY"} {
		if strings.Contains(err.Error(), s) {
			return closed
		}
	}
	return ""
}

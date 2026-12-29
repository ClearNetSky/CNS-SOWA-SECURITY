package netutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// certificate creates a certificate for a name that is its own authority
func certificate(t *testing.T, name string, from, to time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: from, NotAfter: to, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// listen runs a server that treats every connection the same way
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return l.Addr().String()
}

// Every error comes from a real connection
func TestExplainNetError(t *testing.T) {
	now := time.Now()
	secure := func(cert tls.Certificate) string {
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	get := func(url string, roots *x509.CertPool, limit time.Duration) error {
		client := &http.Client{Timeout: limit, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "dns.example"}, DisableKeepAlives: true,
		}}
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}

	good, trusted := certificate(t, "dns.example", now.Add(-time.Hour), now.Add(time.Hour))
	old, oldTrusted := certificate(t, "dns.example", now.Add(-2*time.Hour), now.Add(-time.Hour))
	other, otherTrusted := certificate(t, "other.example", now.Add(-time.Hour), now.Add(time.Hour))
	if err := get(secure(good), trusted, 5*time.Second); err != nil {
		t.Fatalf("the test itself does not work: %v", err)
	}

	unencrypted := httptest.NewServer(http.NotFoundHandler())
	defer unencrypted.Close()
	silent := listen(t, func(c net.Conn) { time.Sleep(3 * time.Second); c.Close() })
	hasty := listen(t, func(c net.Conn) { c.Close() })
	garbage := listen(t, func(c net.Conn) {
		io.WriteString(c, "220 mail.example ESMTP ready\r\n")
		time.Sleep(time.Second)
		c.Close()
	})
	picky := httptest.NewUnstartedServer(http.NotFoundHandler())
	picky.Config.ErrorLog = log.New(io.Discard, "", 0)
	picky.TLS = &tls.Config{Certificates: []tls.Certificate{good}, ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12}
	picky.StartTLS()
	defer picky.Close()

	// A port that was free a moment ago
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	free := l.Addr().String()
	l.Close()

	// The name server knows nothing
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return nil, errors.New("no name server")
	}}
	_, lookup := resolver.LookupHost(context.Background(), "dns.example")

	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"expired", get(secure(old), oldTrusted, 5*time.Second), "the certificate of the server has expired, or the clock of this computer is wrong"},
		{"other name", get(secure(other), otherTrusted, 5*time.Second), "the certificate belongs to another server"},
		{"unknown authority", get(secure(good), otherTrusted, 5*time.Second), "the certificate of the server is not trusted"},
		{"no encryption", get(strings.Replace(unencrypted.URL, "http:", "https:", 1), nil, 5*time.Second), "the server does not use encryption on this port"},
		{"other protocol", get("https://"+garbage, nil, 5*time.Second), "the server does not use encryption on this port"},
		{"refused handshake", get(picky.URL, trusted, 5*time.Second), "the server refuses the encrypted connection"},
		{"silent", get("http://"+silent, nil, 200*time.Millisecond), "the server did not answer in time"},
		{"silent handshake", get("https://"+silent, nil, 200*time.Millisecond), "the server did not answer in time"},
		{"closed", get("http://"+hasty, nil, 5*time.Second), "the server closed the connection"},
		{"refused", get("http://"+free, nil, 5*time.Second), "the server refuses the connection"},
		{"lookup", lookup, "cannot look up the address of dns.example"},
		{"unknown name", &net.DNSError{Err: "no such host", Name: "dns.example", IsNotFound: true}, "the server dns.example was not found"},
		{"no route", &net.OpError{Op: "dial", Net: "tcp", Err: wsaENETUNREACH}, "the server cannot be reached from this network"},
		{"deadline", context.DeadlineExceeded, "the server did not answer in time"},
		{"own text", errors.New("server returned 404 Not Found"), "server returned 404 Not Found"},
	} {
		if c.err == nil {
			t.Errorf("%s: the connection works", c.name)
			continue
		}
		got := ExplainNetError(c.err)
		if got.Error() != c.want {
			t.Errorf("%s: got %q, want %q (from %q)", c.name, got, c.want, c.err)
		}
		if !errors.Is(got, c.err) {
			t.Errorf("%s: the original error is lost", c.name)
		}
	}

	if ExplainNetError(nil) != nil {
		t.Error("no error must stay no error")
	}
}

func TestNetErrorDetail(t *testing.T) {
	raw := &net.OpError{Op: "dial", Net: "tcp", Err: wsaECONNREFUSED}
	err := fmt.Errorf("list: %w", ExplainNetError(raw))
	if err.Error() != "list: the server refuses the connection" {
		t.Errorf("got %q", err)
	}
	if d := NetErrorDetail(err); d != " ("+raw.Error()+")" {
		t.Errorf("the log misses the original text: %q", d)
	}
	if again := ExplainNetError(err); again != err {
		t.Errorf("explained twice: %q", again)
	}
	if d := NetErrorDetail(errors.New("other")); d != "" {
		t.Errorf("unexpected detail %q", d)
	}

	// Errors without an explanation lose only what stands in front
	odd := ExplainNetError(&net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, Err: errors.New("strange problem")})
	if odd.Error() != "strange problem" {
		t.Errorf("got %q", odd)
	}
}

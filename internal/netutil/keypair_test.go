package netutil

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestKeyPair(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, err := GenerateSelfSigned(dir, []string{"sowa.lan"}, []net.IP{net.IPv4(192, 168, 1, 5)})
	if err != nil {
		t.Fatal(err)
	}
	info, err := InspectKeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if !info.SelfSigned || info.Expired || info.DaysLeft < 700 || info.DaysLeft > 825 || !slices.Equal(info.Names, []string{"sowa.lan", "192.168.1.5"}) {
		t.Errorf("got %+v", *info)
	}

	k, err := LoadKeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	first := k.current()

	// The files are renewed, one after the other
	other, otherKey, err := GenerateSelfSigned(filepath.Join(dir, "new"), []string{"new.lan"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	replace := func(from, to string) {
		t.Helper()
		data, err := os.ReadFile(from)
		if err == nil {
			err = os.WriteFile(to, data, 0600)
		}
		if err == nil {
			err = os.Chtimes(to, time.Now(), time.Now().Add(time.Minute))
		}
		if err != nil {
			t.Fatal(err)
		}
		k.checked = time.Time{} // do not wait for the next check
	}
	replace(other, certFile)
	if k.current() != first {
		t.Error("a certificate without its key was used")
	}
	replace(otherKey, keyFile)
	if names := k.Names(); !slices.Equal(names, []string{"new.lan"}) {
		t.Errorf("the renewed certificate is not used: %q", names)
	}

	// Deleted files must not end the encryption
	renewed := k.current()
	os.Remove(certFile)
	k.checked = time.Time{}
	if k.current() != renewed {
		t.Error("the certificate is gone together with its file")
	}
}

func TestKeyPairErrors(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, err := GenerateSelfSigned(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := GenerateSelfSigned(filepath.Join(dir, "other"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"", keyFile, "a TLS certificate and a private key are required"},
		{certFile, otherKey, "private key does not match"},
		{certFile, filepath.Join(dir, "missing.key"), "missing.key"},
		{keyFile, certFile, "cannot load the certificate"},
	} {
		if _, err := LoadKeyPair(c[0], c[1]); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%s, %s: got %v, want %q", c[0], c[1], err, c[2])
		}
	}
}

func TestExplainBindError(t *testing.T) {
	first, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_, err = net.ListenPacket("udp", first.LocalAddr().String())
	if err == nil {
		t.Fatal("the port could be opened twice")
	}
	if got := ExplainBindError(err).Error(); !strings.Contains(got, "(the port is used by another program") {
		t.Errorf("got %q", got)
	}
	_, err = net.ListenPacket("udp", "192.0.2.1:0") // an address for examples
	if err == nil {
		t.Skip("this computer has the address 192.0.2.1")
	}
	if got := ExplainBindError(err).Error(); !strings.Contains(got, "(this computer does not have that address)") {
		t.Errorf("got %q", got)
	}
}

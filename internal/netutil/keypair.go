package netutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// certCheckInterval limits how often the files of a KeyPair are examined
const certCheckInterval = time.Minute

// KeyPair serves a TLS certificate from disk and picks up renewed files
// (Let's Encrypt replaces them every few weeks) without a restart.
type KeyPair struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	stamp   string
	checked time.Time
}

// LoadKeyPair loads a PEM certificate chain and its private key
func LoadKeyPair(certFile, keyFile string) (*KeyPair, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("a TLS certificate and a private key are required")
	}
	k := &KeyPair{certFile: certFile, keyFile: keyFile, checked: time.Now()}
	k.stamp = k.fileStamp() // before reading: a change in between is noticed later
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("cannot load the certificate: %w", err)
	}
	k.cert = &cert
	return k, nil
}

func (k *KeyPair) fileStamp() string {
	s := ""
	for _, f := range []string{k.certFile, k.keyFile} {
		if st, err := os.Stat(f); err == nil {
			s += fmt.Sprintf("%d/%d;", st.Size(), st.ModTime().UnixNano())
		}
	}
	return s
}

func (k *KeyPair) current() *tls.Certificate {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := time.Now(); now.Sub(k.checked) >= certCheckInterval {
		k.checked = now
		if stamp := k.fileStamp(); stamp != k.stamp {
			// Errors are expected while the files are being replaced; the
			// old certificate stays in use until the new pair is complete
			if cert, err := tls.LoadX509KeyPair(k.certFile, k.keyFile); err == nil {
				k.cert, k.stamp = &cert, stamp
				log.Printf("[TLS] Reloaded the certificate %s", k.certFile)
			}
		}
	}
	return k.cert
}

// GetCertificate implements tls.Config.GetCertificate
func (k *KeyPair) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return k.current(), nil
}

// Names returns the DNS names covered by the certificate
func (k *KeyPair) Names() []string {
	if c := k.current(); c.Leaf != nil {
		return c.Leaf.DNSNames
	}
	return nil
}

// CertInfo describes a certificate for the user interface
type CertInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	Names      []string  `json:"names"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	DaysLeft   int       `json:"days_left"`
	Expired    bool      `json:"expired"`
	SelfSigned bool      `json:"self_signed"`
}

// InspectKeyPair loads a key pair and describes its certificate
func InspectKeyPair(certFile, keyFile string) (*CertInfo, error) {
	k, err := LoadKeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	leaf := k.cert.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(k.cert.Certificate[0]); err != nil {
			return nil, err
		}
	}
	info := &CertInfo{
		Subject:    leaf.Subject.CommonName,
		Issuer:     leaf.Issuer.CommonName,
		Names:      append([]string{}, leaf.DNSNames...),
		NotBefore:  leaf.NotBefore,
		NotAfter:   leaf.NotAfter,
		DaysLeft:   int(time.Until(leaf.NotAfter).Hours() / 24),
		Expired:    time.Now().After(leaf.NotAfter),
		SelfSigned: leaf.CheckSignatureFrom(leaf) == nil,
	}
	if info.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		info.Issuer = leaf.Issuer.Organization[0]
	}
	for _, ip := range leaf.IPAddresses {
		info.Names = append(info.Names, ip.String())
	}
	return info, nil
}

// selfSignedValidity stays below the 825 days accepted by Apple devices
const selfSignedValidity = 800 * 24 * time.Hour

// GenerateSelfSigned creates a self-signed certificate for the given names
// and addresses and stores it in dir.
func GenerateSelfSigned(dir string, names []string, ips []net.IP) (certFile, keyFile string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "S.O.W.A Security", Organization: []string{"S.O.W.A Security (self-signed)"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(selfSignedValidity),
		DNSNames:     names,
		IPAddresses:  ips,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Phones only let users trust certificates marked as authorities
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	certFile = filepath.Join(dir, "selfsigned.crt")
	keyFile = filepath.Join(dir, "selfsigned.key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

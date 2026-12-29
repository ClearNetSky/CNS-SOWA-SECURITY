package dnsserver

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/miekg/dns"
)

// clientIDFromSNI extracts "kid" from "kid.dns.example.com" when the
// certificate covers "*.dns.example.com"
func clientIDFromSNI(sni string, certNames []string) string {
	sni = strings.ToLower(strings.TrimSuffix(sni, "."))
	for _, n := range certNames {
		if !strings.HasPrefix(n, "*.") {
			continue
		}
		if id, ok := strings.CutSuffix(sni, strings.ToLower(n[1:])); ok && config.IsValidClientID(id) {
			return id
		}
	}
	return ""
}

// ---------------------------------------------------------------------
// DNS-over-HTTPS
// ---------------------------------------------------------------------

func (s *Server) startDoH(snap *config.Config) error {
	keys, err := netutil.LoadKeyPair(snap.DNS.DOHCert, snap.DNS.DOHKey)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(snap.DNS.BindHost, fmt.Sprint(snap.DNS.DOHPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return netutil.ExplainBindError(err)
	}
	mux := http.NewServeMux()
	h := func(w http.ResponseWriter, r *http.Request) { s.serveDoH(w, r, keys.Names()) }
	mux.HandleFunc("/dns-query", h)
	mux.HandleFunc("/dns-query/", h)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "S.O.W.A Security DNS-over-HTTPS endpoint: /dns-query", http.StatusNotFound)
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		TLSConfig:         &tls.Config{GetCertificate: keys.GetCertificate, MinVersion: tls.VersionTLS12},
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[DNS] DNS-over-HTTPS server stopped: %v", err)
		}
	}()
	s.doh = srv
	log.Printf("[DNS] DNS-over-HTTPS on https://%s/dns-query", addr)
	return nil
}

func (s *Server) serveDoH(w http.ResponseWriter, r *http.Request, certNames []string) {
	clientID := ""
	if rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/dns-query"), "/"); rest != "" {
		clientID = strings.ToLower(rest)
		if !config.IsValidClientID(clientID) {
			http.Error(w, "invalid ClientID", http.StatusBadRequest)
			return
		}
	}
	if clientID == "" && r.TLS != nil {
		clientID = clientIDFromSNI(r.TLS.ServerName, certNames)
	}

	var raw []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		param := r.URL.Query().Get("dns")
		if param == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		raw, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(param, "="))
		if err != nil {
			http.Error(w, "invalid dns parameter", http.StatusBadRequest)
			return
		}
	case http.MethodPost:
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
			http.Error(w, "Content-Type must be application/dns-message", http.StatusUnsupportedMediaType)
			return
		}
		raw, err = io.ReadAll(io.LimitReader(r.Body, dns.MaxMsgSize+1))
		if err != nil || len(raw) > dns.MaxMsgSize {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	req := new(dns.Msg)
	if err := req.Unpack(raw); err != nil {
		http.Error(w, "malformed DNS message", http.StatusBadRequest)
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	addr := addrOf(&net.TCPAddr{IP: net.ParseIP(host)})
	resp := s.handle(r.Context(), req, "doh", addr, clientID)
	if resp == nil {
		http.Error(w, "no response", http.StatusInternalServerError)
		return
	}
	packed, err := resp.Pack()
	if err != nil {
		http.Error(w, "cannot encode response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", minTTL(resp)))
	w.Write(packed)
}

func minTTL(m *dns.Msg) uint32 {
	var ttl uint32
	first := true
	for _, rr := range m.Answer {
		if first || rr.Header().Ttl < ttl {
			ttl, first = rr.Header().Ttl, false
		}
	}
	if first {
		return 0
	}
	return ttl
}

// ---------------------------------------------------------------------
// DNS-over-TLS
// ---------------------------------------------------------------------

// dotPipeline is how many queries of one connection are answered at the same
// time. Phones send everything through a single connection.
const dotPipeline = 32

type dotServer struct {
	ln     net.Listener
	keys   *netutil.KeyPair
	srv    *Server
	ctx    context.Context // cancelled by close
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

func (s *Server) startDoT(snap *config.Config) error {
	keys, err := netutil.LoadKeyPair(snap.DNS.DOTCert, snap.DNS.DOTKey)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(snap.DNS.BindHost, fmt.Sprint(snap.DNS.DOTPort))
	tlsConf := &tls.Config{GetCertificate: keys.GetCertificate, MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}}
	ln, err := tls.Listen("tcp", addr, tlsConf)
	if err != nil {
		return netutil.ExplainBindError(err)
	}
	d := &dotServer{ln: ln, keys: keys, srv: s, conns: map[net.Conn]struct{}{}}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.wg.Add(1)
	go d.serve()
	s.dot = d
	log.Printf("[DNS] DNS-over-TLS on %s", addr)
	return nil
}

func (d *dotServer) serve() {
	defer d.wg.Done()
	for {
		conn, err := d.ln.Accept()
		if err != nil {
			d.mu.Lock()
			closed := d.closed
			d.mu.Unlock()
			if closed {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			log.Printf("[DNS] DoT accept error: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			conn.Close()
			return
		}
		d.conns[conn] = struct{}{}
		d.mu.Unlock()
		d.wg.Add(1)
		go d.handle(conn)
	}
}

func (d *dotServer) handle(conn net.Conn) {
	defer d.wg.Done()
	var working sync.WaitGroup // queries in progress
	defer func() {
		working.Wait()
		conn.Close()
		d.mu.Lock()
		delete(d.conns, conn)
		d.mu.Unlock()
	}()

	tc, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.HandshakeContext(d.ctx); err != nil {
		return
	}
	clientID := clientIDFromSNI(tc.ConnectionState().ServerName, d.keys.Names())
	addr := addrOf(conn.RemoteAddr())

	slots := make(chan struct{}, dotPipeline)
	var writing sync.Mutex
	answer := func(req *dns.Msg) {
		resp := d.srv.handle(d.ctx, req, "dot", addr, clientID)
		if resp == nil {
			return
		}
		packed, err := resp.Pack()
		if err != nil {
			return
		}
		out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(packed)), uint16(len(packed)))
		out = append(out, packed...)
		writing.Lock()
		defer writing.Unlock()
		_ = tc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := tc.Write(out); err != nil {
			conn.Close() // ends the loop below as well
		}
	}

	var lenBuf [2]byte
	for {
		// Idle connections are closed after two minutes
		_ = tc.SetReadDeadline(time.Now().Add(2 * time.Minute))
		if _, err := io.ReadFull(tc, lenBuf[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint16(lenBuf[:])
		if n < 12 {
			return
		}
		buf := make([]byte, n)
		_ = tc.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(tc, buf); err != nil {
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(buf); err != nil {
			return
		}
		slots <- struct{}{}
		working.Add(1)
		go func() {
			defer func() { <-slots; working.Done() }()
			answer(req)
		}()
	}
}

func (d *dotServer) close() {
	d.cancel()
	d.mu.Lock()
	d.closed = true
	for c := range d.conns {
		c.Close()
	}
	d.mu.Unlock()
	d.ln.Close()
	d.wg.Wait()
}

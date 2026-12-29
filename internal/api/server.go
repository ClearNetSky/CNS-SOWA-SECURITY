// Package api serves the web interface and its JSON API.
package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	cnssowa "github.com/ClearNetSky/CNS-SOWA-SECURITY"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/auth"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/crash"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/devices"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/dhcp"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/dnsserver"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/logbuf"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
)

const (
	sessionCookie = "sowa_session"
	csrfHeader    = "X-SOWA-Request"

	// Request size limits: signed-in administrators may upload backups and
	// long rule lists, everybody else only sends login forms
	maxBodySize       = 32 << 20
	maxPublicBodySize = 64 << 10
)

// Server is the web/API server
type Server struct {
	cfg     *config.Config
	dns     *dnsserver.Server
	filter  *filtering.Engine
	dhcp    *dhcp.Server
	names   *devices.Names
	stats   *stats.Collector
	auth    *auth.Manager
	logs    *logbuf.Log
	install string
	start   time.Time

	handover func() error
	handing  sync.Mutex

	mux *http.ServeMux

	srvMu   sync.Mutex
	stop    chan struct{} // ends keepTrying
	httpSrv *http.Server
	active  config.WebConfig // settings httpSrv was started with

	turn    sync.Mutex // see inTurn
	updates updateChecker
	ads     adCheck
	static  *staticFiles
}

// Deps are the components controlled by the web interface
type Deps struct {
	Config *config.Config
	DNS    *dnsserver.Server
	Filter *filtering.Engine
	DHCP   *dhcp.Server   // optional
	Names  *devices.Names // optional
	Stats  *stats.Collector
	Auth   *auth.Manager
	Log    *logbuf.Log // optional
	WebDir string      // optional: serve the interface from disk
	// Install is the command that installs the service. It is empty unless the
	// program ends together with its window. Handover lets the service go on
	// instead of this program (nil: not possible).
	Install  string
	Handover func() error
}

// New creates the API server
func New(d Deps) *Server {
	s := &Server{
		cfg: d.Config, dns: d.DNS, filter: d.Filter, dhcp: d.DHCP, names: d.Names, stats: d.Stats, auth: d.Auth, logs: d.Log, install: d.Install, handover: d.Handover,
		start: time.Now(), mux: http.NewServeMux(), static: newStaticFiles(d.WebDir),
		updates: updateChecker{url: releasesURL},
	}
	s.routes()
	return s
}

// Handler returns the complete HTTP handler (used by tests)
func (s *Server) Handler() http.Handler {
	return s.recoverer(s.securityHeaders(s.authenticate(s.mux)))
}

// Start opens the web interface. When the port is not available the error is
// returned and opening it is tried again in the background.
func (s *Server) Start() error {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	err := s.startLocked(s.cfg.Snapshot().Web)
	if err != nil {
		s.stop = make(chan struct{})
		go s.keepTrying(s.stop)
	}
	return err
}

// keepTrying opens the web interface as soon as that is possible
func (s *Server) keepTrying(stop chan struct{}) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.srvMu.Lock()
			done := s.stop != stop || s.httpSrv != nil || s.startLocked(s.cfg.Snapshot().Web) == nil
			s.srvMu.Unlock()
			if done {
				return
			}
		}
	}
}

func (s *Server) startLocked(w config.WebConfig) error {
	addr := net.JoinHostPort(w.BindHost, fmt.Sprint(w.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", addr, netutil.ExplainBindError(err))
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	scheme := "http"
	if w.TLS {
		keys, err := netutil.LoadKeyPair(w.CertFile, w.KeyFile)
		if err != nil {
			ln.Close()
			return fmt.Errorf("web interface: %w", err)
		}
		srv.TLSConfig = &tls.Config{GetCertificate: keys.GetCertificate, MinVersion: tls.VersionTLS12}
		scheme = "https"
		go func() {
			if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[Web] Server stopped: %v", err)
			}
		}()
	} else {
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[Web] Server stopped: %v", err)
			}
		}()
	}
	s.httpSrv = srv
	s.active = w
	log.Printf("[Web] Web interface: %s://%s", scheme, displayAddr(w.BindHost, w.Port))
	return nil
}

func displayAddr(host string, port int) string {
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return net.JoinHostPort(host, fmt.Sprint(port))
}

// Stop shuts the server down gracefully
func (s *Server) Stop() {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	if s.stop != nil {
		close(s.stop)
		s.stop = nil
	}
	if s.httpSrv != nil {
		s.shutdownLocked()
		s.httpSrv = nil
	}
}

func (s *Server) shutdownLocked() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.httpSrv.Shutdown(ctx) != nil {
		s.httpSrv.Close() // long-running requests must not block the port
	}
}

// restartWeb moves the web server to its new settings shortly after the
// current response has been delivered. If they do not work the previous
// settings come back, so the administrator is never locked out.
func (s *Server) restartWeb() {
	go func() {
		time.Sleep(500 * time.Millisecond)
		s.srvMu.Lock()
		defer s.srvMu.Unlock()
		if s.httpSrv == nil {
			return // the application is shutting down
		}
		prev, next := s.active, s.cfg.Snapshot().Web
		s.shutdownLocked()
		err := s.startLocked(next)
		if err == nil {
			return
		}
		log.Printf("[Web] %v; returning to the previous address", err)
		if err := s.cfg.UpdateE(func(c *config.Config) error { c.Web = prev; return nil }); err != nil {
			log.Printf("[Web] Cannot save the configuration: %v", err)
		}
		if err := s.startLocked(prev); err != nil {
			log.Printf("[Web] The web interface is not available: %v", err)
			s.httpSrv = nil
			if s.stop == nil {
				s.stop = make(chan struct{})
			}
			go s.keepTrying(s.stop)
		}
	}()
}

// ---------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				crash.Report("web interface, "+r.URL.Path, rec)
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// No Strict-Transport-Security on purpose: it applies to the whole host
		// name, so it would break other plain HTTP services of the same computer
		// and lock the user out when HTTPS is switched off again.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey int

const tokenKey ctxKey = 1

// public API endpoints (no session required)
var publicAPI = map[string]bool{
	"/api/auth/status": true,
	"/api/auth/login":  true,
	"/api/auth/setup":  true,
	"/api/health":      true,
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if publicAPI[r.URL.Path] {
			// Another web site must not be able to create the administrator
			// account of a fresh installation through the user's browser
			if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
				writeErrorCode(w, http.StatusForbidden, "csrf", "request rejected (cross-site request)")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxPublicBodySize)
			next.ServeHTTP(w, r)
			return
		}
		if !s.auth.IsConfigured() {
			writeErrorCode(w, http.StatusForbidden, "setup_required", "complete the setup first")
			return
		}
		token, viaCookie := tokenFromRequest(r)
		if _, ok := s.auth.Validate(token, clientIP(r)); !ok {
			writeErrorCode(w, http.StatusUnauthorized, "unauthorized", "please sign in")
			return
		}
		if viaCookie && r.Method != http.MethodGet && r.Method != http.MethodHead {
			// CSRF protection: browsers never send custom headers cross-site
			// without a CORS preflight, which this server never allows
			if r.Header.Get(csrfHeader) != "1" || !sameOrigin(r) {
				writeErrorCode(w, http.StatusForbidden, "csrf", "request rejected (cross-site request)")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenKey, token)))
	})
}

// cookieName returns the session cookie for the scheme of a request. Browsers
// refuse to replace a Secure cookie over plain HTTP, so sharing one name would
// make signing in impossible after HTTPS was switched off.
func cookieName(r *http.Request) string {
	if r.TLS != nil {
		return sessionCookie + "_tls"
	}
	return sessionCookie
}

func tokenFromRequest(r *http.Request) (token string, viaCookie bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[7:]), false
	}
	if c, err := r.Cookie(cookieName(r)); err == nil {
		return c.Value, true
	}
	return "", false
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	o := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	return strings.EqualFold(o, r.Host)
}

// byLocalName reports whether a request was made with an address or a name
// that exists only in the own network. Any web site can let its domain point
// to this server and would then count as the same origin (DNS rebinding).
func byLocalName(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return net.ParseIP(strings.Trim(host, "[]")) != nil || dnsserver.IsLocalName(host)
}

func requestToken(r *http.Request) string {
	if v, ok := r.Context().Value(tokenKey).(string); ok {
		return v
	}
	return ""
}

// clientIP returns the remote address of a request
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
	Field string `json:"field,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func ok(w http.ResponseWriter, v interface{}) { writeJSON(w, http.StatusOK, v) }

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiError{Error: msg})
}

func writeErrorCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Error: msg, Code: code})
}

// fail maps an error to a response (validation errors become 400)
func fail(w http.ResponseWriter, err error) {
	var ve *config.ValidationError
	if errors.As(err, &ve) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: ve.Message, Code: "invalid", Field: ve.Field})
		return
	}
	var le *auth.LockedError
	if errors.As(err, &le) {
		writeErrorCode(w, http.StatusTooManyRequests, "locked", err.Error())
		return
	}
	var he *httpError
	if errors.As(err, &he) {
		writeErrorCode(w, he.status, he.code, he.msg)
		return
	}
	writeError(w, http.StatusInternalServerError, err.Error())
}

// httpError is an error with an HTTP status
type httpError struct {
	status int
	code   string
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func badRequest(msg string) error { return &httpError{http.StatusBadRequest, "invalid", msg} }
func notFound(msg string) error   { return &httpError{http.StatusNotFound, "not_found", msg} }
func conflict(msg string) error   { return &httpError{http.StatusConflict, "conflict", msg} }

func decode(r *http.Request, v interface{}) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return badBody(err)
	}
	return nil
}

func badBody(err error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return badRequest("request is too large")
	}
	return badRequest("invalid JSON: " + err.Error())
}

// inTurn is for requests that read a section of the settings, change a part of
// it and store the whole: two at the same time would undo each other
func (s *Server) inTurn(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Nobody has to wait for the slow connection of somebody else
		body, err := io.ReadAll(r.Body)
		if err != nil {
			fail(w, badBody(err))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.turn.Lock()
		defer s.turn.Unlock()
		next(w, r)
	}
}

// method dispatches by HTTP method
type methods map[string]func(http.ResponseWriter, *http.Request)

func (m methods) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h, found := m[r.Method]; found {
		h(w, r)
		return
	}
	if r.Method == http.MethodHead {
		if h, found := m[http.MethodGet]; found {
			h(w, r)
			return
		}
	}
	allow := make([]string, 0, len(m))
	for k := range m {
		allow = append(allow, k)
	}
	w.Header().Set("Allow", strings.Join(allow, ", "))
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

// update changes the configuration and applies it to every component
func (s *Server) update(fn func(c *config.Config) error) error {
	if err := s.cfg.UpdateE(fn); err != nil {
		return err
	}
	s.applyAll()
	return nil
}

// applyAll pushes the current configuration to all components and returns
// the problems that occurred
func (s *Server) applyAll() []string {
	warnings := []string{}
	s.filter.ApplyConfig()
	if err := s.applyDNS(); err != nil {
		log.Printf("[Web] DNS: %v", err)
		warnings = append(warnings, "DNS: "+err.Error())
	}
	if s.dhcp != nil {
		if err := s.dhcp.ApplyConfig(); err != nil {
			log.Printf("[Web] DHCP: %v", err)
			warnings = append(warnings, "DHCP: "+err.Error())
		}
	}
	s.stats.Apply(s.cfg.Snapshot())
	return warnings
}

// applyDNS makes the DNS settings effective
func (s *Server) applyDNS() error {
	if s.names != nil {
		s.names.Apply(&s.cfg.Snapshot().DNS)
	}
	return s.dns.ApplyConfig()
}

// ---------------------------------------------------------------------
// Static files
// ---------------------------------------------------------------------

type staticFile struct {
	data    []byte
	gz      []byte
	etag    string
	ctype   string
	modTime time.Time
}

type staticFiles struct {
	fsys  fs.FS
	disk  bool
	mu    sync.Mutex
	cache map[string]*staticFile
}

func newStaticFiles(webDir string) *staticFiles {
	sf := &staticFiles{cache: map[string]*staticFile{}}
	if webDir != "" {
		if st, err := os.Stat(filepath.Join(webDir, "index.html")); err == nil && !st.IsDir() {
			sf.fsys, sf.disk = os.DirFS(webDir), true
			log.Printf("[Web] Serving the UI from %s", webDir)
		}
	}
	if sf.fsys == nil {
		sub, err := fs.Sub(cnssowa.WebFS, "web")
		if err != nil {
			log.Printf("[Web] Embedded UI unavailable: %v", err)
			return sf
		}
		sf.fsys = sub
	}
	return sf
}

func (sf *staticFiles) get(name string) (*staticFile, error) {
	if !sf.disk {
		sf.mu.Lock()
		if f, ok := sf.cache[name]; ok {
			sf.mu.Unlock()
			return f, nil
		}
		sf.mu.Unlock()
	}
	data, err := fs.ReadFile(sf.fsys, name)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	f := &staticFile{data: data, etag: `"` + hex.EncodeToString(sum[:8]) + `"`}
	f.ctype = mime.TypeByExtension(path.Ext(name))
	switch path.Ext(name) {
	case ".js":
		f.ctype = "text/javascript; charset=utf-8"
	case ".css":
		f.ctype = "text/css; charset=utf-8"
	case ".html":
		f.ctype = "text/html; charset=utf-8"
	case ".svg":
		f.ctype = "image/svg+xml"
	case ".json", ".webmanifest":
		f.ctype = "application/json"
	}
	if f.ctype == "" {
		f.ctype = "application/octet-stream"
	}
	if strings.HasPrefix(f.ctype, "text/") || strings.Contains(f.ctype, "json") || strings.Contains(f.ctype, "svg") {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.Write(data)
		zw.Close()
		if buf.Len() < len(data) {
			f.gz = buf.Bytes()
		}
	}
	if !sf.disk {
		sf.mu.Lock()
		sf.cache[name] = f
		sf.mu.Unlock()
	}
	return f, nil
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.static.fsys == nil {
		http.Error(w, "web interface not available", http.StatusNotFound)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	f, err := s.static.get(name)
	if err != nil {
		if path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
		// Client-side routes load the app shell
		name = "index.html"
		if f, err = s.static.get(name); err != nil {
			http.NotFound(w, r)
			return
		}
	}
	h := w.Header()
	h.Set("Content-Type", f.ctype)
	h.Set("ETag", f.etag)
	h.Set("Vary", "Accept-Encoding")
	if name == "index.html" {
		h.Set("Cache-Control", "no-cache")
	} else {
		h.Set("Cache-Control", "public, max-age=0, must-revalidate")
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, f.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body := f.data
	if f.gz != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		body = f.gz
	}
	h.Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	w.Write(body)
}

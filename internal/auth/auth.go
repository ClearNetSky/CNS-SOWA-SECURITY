// Package auth manages the administrator account and login sessions.
//
// Session tokens are random 256-bit values. Only their SHA-256 hashes are
// kept in memory and on disk, so a leaked sessions.json cannot be used to
// log in, and the UI can list and revoke sessions without ever seeing a
// token.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

const (
	maxLoginFailures  = 5
	loginLockDuration = 15 * time.Minute
	// MinPasswordLength is the minimum accepted password length
	MinPasswordLength = 8
	maxPasswordBytes  = 1024
	pbkdf2KeyLen      = 32
	// Checking a password is expensive on purpose. More logins than this at the
	// same time are not an administrator.
	maxWaitingLogins = 8
	legacySalt       = "sowa_security_salt_2024" // pre-1.5 unsalted SHA-256 scheme
	touchInterval    = 5 * time.Minute
)

// pbkdf2Iterations is the OWASP recommendation for PBKDF2-SHA512. It is as
// strong as SHA-256 with 600,000 rounds, but signing in takes a third of the
// time, which matters on a Raspberry Pi. (A variable for quick tests.)
var pbkdf2Iterations = 210_000

// Errors returned to the API
var (
	ErrNotConfigured   = errors.New("the administrator account is not set up yet")
	ErrAlreadySetUp    = errors.New("the administrator account already exists")
	ErrInvalidLogin    = errors.New("wrong username or password")
	ErrWrongPassword   = errors.New("the current password is incorrect")
	ErrWeakPassword    = fmt.Errorf("the password must be at least %d characters long", MinPasswordLength)
	ErrLongPassword    = fmt.Errorf("the password must not be longer than %d bytes", maxPasswordBytes)
	ErrBusy            = errors.New("too many sign-ins at the same time, try again in a moment")
	ErrInvalidUsername = errors.New("the username may contain letters, digits, '.', '-' and '_' (1–32 characters)")
)

// LockedError means too many failed logins from an address
type LockedError struct{ Remaining time.Duration }

func (e *LockedError) Error() string {
	return fmt.Sprintf("too many failed attempts, try again in %s", e.Remaining.Round(time.Second))
}

// session is stored by token hash
type session struct {
	ID        string    `json:"id"`
	TokenHash string    `json:"token_hash"`
	Username  string    `json:"username"`
	Created   time.Time `json:"created"`
	LastSeen  time.Time `json:"last_seen"`
	Expires   time.Time `json:"expires"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
}

// SessionInfo describes a session for the UI (never contains the token)
type SessionInfo struct {
	ID        string    `json:"id"`
	Created   time.Time `json:"created"`
	LastSeen  time.Time `json:"last_seen"`
	Expires   time.Time `json:"expires"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
	Current   bool      `json:"current"`
}

type attempts struct {
	failures    int
	lockedUntil time.Time
	last        time.Time
}

// Manager handles the admin account and sessions
type Manager struct {
	cfg  *config.Config
	path string

	mu       sync.Mutex
	sessions map[string]*session // by token hash
	failed   map[string]*attempts
	dirty    bool
	saving   sync.Mutex // one after the other, so that the newest state stays

	waiting  chan struct{} // logins in progress, including those that wait
	checking sync.Mutex    // held while a password is checked

	stop chan struct{}
	once sync.Once
}

// New creates the manager and restores persisted sessions
func New(cfg *config.Config) *Manager {
	m := &Manager{
		cfg:      cfg,
		path:     filepath.Join(config.GetConfigDir(), "sessions.json"),
		sessions: map[string]*session{},
		failed:   map[string]*attempts{},
		waiting:  make(chan struct{}, maxWaitingLogins),
		stop:     make(chan struct{}),
	}
	m.load()
	go m.loop()
	return m
}

// Stop persists sessions and stops background work
func (m *Manager) Stop() {
	m.once.Do(func() { close(m.stop) })
	m.save(true)
}

func (m *Manager) creds() (user, hash string) {
	m.cfg.Read(func(c *config.Config) { user, hash = c.Auth.Username, c.Auth.PasswordHash })
	return
}

// IsConfigured reports whether an admin password has been set
func (m *Manager) IsConfigured() bool {
	_, h := m.creds()
	return h != ""
}

// Username returns the admin user name
func (m *Manager) Username() string {
	u, _ := m.creds()
	return u
}

// ValidUsername checks a user name
func ValidUsername(u string) bool {
	if len(u) == 0 || len(u) > 32 {
		return false
	}
	for _, r := range u {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// Setup creates the admin account (first run only)
func (m *Manager) Setup(username, password string) error {
	if m.IsConfigured() {
		return ErrAlreadySetUp
	}
	username = strings.TrimSpace(username)
	if !ValidUsername(username) {
		return ErrInvalidUsername
	}
	if err := checkNewPassword(password); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	taken := false
	err = m.cfg.Update(func(c *config.Config) {
		if taken = c.Auth.PasswordHash != ""; !taken {
			c.Auth.Username, c.Auth.PasswordHash = username, hash
		}
	})
	if taken {
		return ErrAlreadySetUp // somebody else was faster
	}
	if err == nil {
		m.RevokeOthers("") // those of an account that was reset
	}
	return err
}

func checkNewPassword(password string) error {
	switch {
	case len([]rune(password)) < MinPasswordLength:
		return ErrWeakPassword
	case len(password) > maxPasswordBytes:
		return ErrLongPassword
	}
	return nil
}

// Login checks credentials and creates a session; it returns the token
func (m *Manager) Login(username, password, ip, userAgent string) (string, error) {
	user, hash := m.creds()
	if hash == "" {
		return "", ErrNotConfigured
	}
	if rem := m.lockedFor(ip); rem > 0 {
		return "", &LockedError{Remaining: rem}
	}
	// One after the other: otherwise a burst of parallel attempts gets around
	// the lock and keeps the processor busy
	select {
	case m.waiting <- struct{}{}:
		defer func() { <-m.waiting }()
	default:
		return "", ErrBusy
	}
	m.checking.Lock()
	defer m.checking.Unlock()
	if rem := m.lockedFor(ip); rem > 0 {
		return "", &LockedError{Remaining: rem}
	}
	userOK := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(username)), []byte(user)) == 1
	passOK := VerifyPassword(password, hash)
	if !userOK || !passOK {
		m.recordFailure(ip)
		log.Printf("[Auth] Failed login for %q from %s", username, ip)
		return "", ErrInvalidLogin
	}
	m.mu.Lock()
	delete(m.failed, ip)
	m.mu.Unlock()

	if needsRehash(hash) {
		if nh, err := HashPassword(password); err == nil {
			_ = m.cfg.Update(func(c *config.Config) { c.Auth.PasswordHash = nh })
			log.Printf("[Auth] Password hash upgraded")
		}
	}
	token := m.newSession(user, ip, userAgent)
	log.Printf("[Auth] %s logged in from %s", user, ip)
	return token, nil
}

func (m *Manager) ttl() time.Duration {
	var h int
	m.cfg.Read(func(c *config.Config) { h = c.Auth.SessionTTL })
	if h <= 0 {
		h = 720
	}
	return time.Duration(h) * time.Hour
}

func (m *Manager) newSession(user, ip, ua string) string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token := hex.EncodeToString(raw)
	id := make([]byte, 6)
	_, _ = rand.Read(id)
	if len(ua) > 200 {
		ua = ua[:200]
	}
	now := time.Now()
	s := &session{
		ID: hex.EncodeToString(id), TokenHash: hashToken(token), Username: user,
		Created: now, LastSeen: now, Expires: now.Add(m.ttl()), IP: ip, UserAgent: ua,
	}
	m.mu.Lock()
	m.sessions[s.TokenHash] = s
	m.dirty = true
	m.mu.Unlock()
	m.save(false)
	return token
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Validate checks a token and extends the session (sliding expiry)
func (m *Manager) Validate(token, ip string) (SessionInfo, bool) {
	if token == "" || len(token) > 128 {
		return SessionInfo{}, false
	}
	h := hashToken(token)
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[h]
	if !ok {
		return SessionInfo{}, false
	}
	if now.After(s.Expires) {
		delete(m.sessions, h)
		m.dirty = true
		return SessionInfo{}, false
	}
	if now.Sub(s.LastSeen) > touchInterval {
		s.LastSeen = now
		s.Expires = now.Add(m.ttl())
		if ip != "" {
			s.IP = ip
		}
		m.dirty = true
	}
	return info(s, true), true
}

func info(s *session, current bool) SessionInfo {
	return SessionInfo{ID: s.ID, Created: s.Created, LastSeen: s.LastSeen, Expires: s.Expires,
		IP: s.IP, UserAgent: s.UserAgent, Current: current}
}

// Logout ends the session of a token
func (m *Manager) Logout(token string) {
	m.mu.Lock()
	delete(m.sessions, hashToken(token))
	m.dirty = true
	m.mu.Unlock()
	m.save(false)
}

// Sessions lists active sessions; currentToken marks the caller's one
func (m *Manager) Sessions(currentToken string) []SessionInfo {
	cur := hashToken(currentToken)
	now := time.Now()
	m.mu.Lock()
	out := make([]SessionInfo, 0, len(m.sessions))
	for h, s := range m.sessions {
		if now.Before(s.Expires) {
			out = append(out, info(s, h == cur))
		}
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// Revoke ends a session by ID
func (m *Manager) Revoke(id string) bool {
	m.mu.Lock()
	found := false
	for h, s := range m.sessions {
		if s.ID == id {
			delete(m.sessions, h)
			found = true
		}
	}
	if found {
		m.dirty = true
	}
	m.mu.Unlock()
	m.save(false)
	return found
}

// RevokeOthers ends every session except the caller's
func (m *Manager) RevokeOthers(currentToken string) int {
	cur := hashToken(currentToken)
	m.mu.Lock()
	n := 0
	for h := range m.sessions {
		if h != cur {
			delete(m.sessions, h)
			n++
		}
	}
	m.dirty = n > 0 || m.dirty
	m.mu.Unlock()
	m.save(false)
	return n
}

// confirm checks the password of the signed-in administrator
func (m *Manager) confirm(password string) bool {
	m.checking.Lock()
	defer m.checking.Unlock()
	_, hash := m.creds()
	return VerifyPassword(password, hash)
}

// ChangePassword sets a new password and signs out all other sessions
func (m *Manager) ChangePassword(currentToken, oldPassword, newPassword string) error {
	if !m.confirm(oldPassword) {
		return ErrWrongPassword
	}
	if err := checkNewPassword(newPassword); err != nil {
		return err
	}
	nh, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := m.cfg.Update(func(c *config.Config) { c.Auth.PasswordHash = nh }); err != nil {
		return err
	}
	m.RevokeOthers(currentToken)
	log.Printf("[Auth] Password changed")
	return nil
}

// ChangeUsername renames the admin account (password confirmation needed)
func (m *Manager) ChangeUsername(password, newName string) error {
	if !m.confirm(password) {
		return ErrWrongPassword
	}
	newName = strings.TrimSpace(newName)
	if !ValidUsername(newName) {
		return ErrInvalidUsername
	}
	return m.cfg.Update(func(c *config.Config) { c.Auth.Username = newName })
}

// ---------------------------------------------------------------------
// Brute-force protection
// ---------------------------------------------------------------------

func (m *Manager) lockedFor(ip string) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.failed[ip]; ok && time.Now().Before(a.lockedUntil) {
		return time.Until(a.lockedUntil)
	}
	return 0
}

func (m *Manager) recordFailure(ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.failed[ip]
	if a == nil {
		a = &attempts{}
		m.failed[ip] = a
	}
	a.failures++
	a.last = time.Now()
	if a.failures >= maxLoginFailures {
		a.lockedUntil = time.Now().Add(loginLockDuration)
		a.failures = 0
		log.Printf("[Auth] %s locked out for %s after repeated failed logins", ip, loginLockDuration)
	}
}

// ---------------------------------------------------------------------
// Persistence and housekeeping
// ---------------------------------------------------------------------

func (m *Manager) loop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			now := time.Now()
			m.mu.Lock()
			for h, s := range m.sessions {
				if now.After(s.Expires) {
					delete(m.sessions, h)
					m.dirty = true
				}
			}
			for ip, a := range m.failed {
				if now.After(a.lockedUntil) && now.Sub(a.last) > time.Hour {
					delete(m.failed, ip)
				}
			}
			m.mu.Unlock()
			m.save(false)
		}
	}
}

func (m *Manager) save(force bool) {
	m.saving.Lock()
	defer m.saving.Unlock()
	m.mu.Lock()
	if !m.dirty && !force {
		m.mu.Unlock()
		return
	}
	list := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	m.dirty = false
	m.mu.Unlock()
	if err != nil {
		return
	}
	if err := config.WriteFileAtomic(m.path, data, 0600); err != nil {
		log.Printf("[Auth] Failed to save sessions: %v", err)
		m.mu.Lock()
		m.dirty = true // try again in a minute
		m.mu.Unlock()
	}
}

func (m *Manager) load() {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var list []*session
	if err := json.Unmarshal(data, &list); err != nil {
		return
	}
	now := time.Now()
	for _, s := range list {
		// Sessions of 1.x stored raw tokens: they are dropped (users log in again)
		if s == nil || s.TokenHash == "" || s.ID == "" || now.After(s.Expires) {
			continue
		}
		m.sessions[s.TokenHash] = s
	}
}

// ---------------------------------------------------------------------
// Password hashing: pbkdf2:<hash>:<iterations>:<salt-hex>:<key-hex>
// ---------------------------------------------------------------------

// HashPassword hashes a password with a random salt
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha512.New, password, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2:sha512:%d:%s:%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(key)), nil
}

// VerifyPassword checks a password against a stored hash: the current format,
// PBKDF2-SHA256 (1.5) and the unsalted format of older versions
func VerifyPassword(password, stored string) bool {
	if stored == "" || len(password) > maxPasswordBytes {
		return false
	}
	if !strings.HasPrefix(stored, "pbkdf2:") {
		legacy := sha256.Sum256([]byte(password + legacySalt))
		return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(legacy[:])), []byte(stored)) == 1
	}
	parts := strings.Split(stored, ":")
	if len(parts) != 5 {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter <= 0 || iter > 10_000_000 {
		return false
	}
	salt, err1 := hex.DecodeString(parts[3])
	want, err2 := hex.DecodeString(parts[4])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	var got []byte
	switch parts[1] {
	case "sha512":
		got, err = pbkdf2.Key(sha512.New, password, salt, iter, len(want))
	case "sha256":
		got, err = pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	default:
		return false
	}
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// needsRehash reports whether a stored hash should be upgraded
func needsRehash(stored string) bool {
	return !strings.HasPrefix(stored, fmt.Sprintf("pbkdf2:sha512:%d:", pbkdf2Iterations))
}

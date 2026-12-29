package auth

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

func TestMain(m *testing.M) {
	pbkdf2Iterations = 2000
	os.Exit(m.Run())
}

func newManager(t *testing.T) (*Manager, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(dir + "/config.json")
	if err != nil {
		t.Fatal(err)
	}
	m := New(cfg)
	t.Cleanup(m.Stop)
	return m, cfg
}

func TestSetupLoginSessions(t *testing.T) {
	m, cfg := newManager(t)
	if m.IsConfigured() {
		t.Fatal("fresh config must not be configured")
	}
	if err := m.Setup("admin", "short"); err != ErrWeakPassword {
		t.Errorf("weak password accepted: %v", err)
	}
	if err := m.Setup("admin", strings.Repeat("x", maxPasswordBytes+1)); err != ErrLongPassword {
		t.Errorf("endless password accepted: %v", err)
	}
	if err := m.Setup("bad name!", "longenough"); err != ErrInvalidUsername {
		t.Errorf("bad username accepted: %v", err)
	}
	if err := m.Setup("admin", "correct horse"); err != nil {
		t.Fatal(err)
	}
	if err := m.Setup("admin", "another pass"); err != ErrAlreadySetUp {
		t.Errorf("second setup must fail: %v", err)
	}
	if _, err := m.Login("admin", "wrong password", "1.2.3.4", "test"); err != ErrInvalidLogin {
		t.Errorf("wrong password: %v", err)
	}
	tok, err := m.Login("admin", "correct horse", "1.2.3.4", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Validate(tok, ""); !ok {
		t.Fatal("token not valid")
	}
	tok2, _ := m.Login("admin", "correct horse", "5.6.7.8", "other")
	list := m.Sessions(tok)
	if len(list) != 2 {
		t.Fatalf("sessions: %d", len(list))
	}
	// The persisted file never contains raw tokens
	m.save(true)
	if data, _ := os.ReadFile(m.path); strings.Contains(string(data), tok) {
		t.Errorf("sessions.json contains a raw token")
	}
	// Password change keeps the current session only
	if err := m.ChangePassword(tok, "correct horse", "battery staple"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Validate(tok2, ""); ok {
		t.Errorf("other session must be revoked")
	}
	if _, ok := m.Validate(tok, ""); !ok {
		t.Errorf("current session must survive")
	}
	if !VerifyPassword("battery staple", cfg.Snapshot().Auth.PasswordHash) {
		t.Errorf("new password not stored")
	}
	// Restart: sessions are restored from disk
	m.Stop()
	m2 := New(cfg)
	defer m2.Stop()
	if _, ok := m2.Validate(tok, ""); !ok {
		t.Errorf("session lost after restart")
	}
}

// Whoever was signed in before the account was reset (--reset-password)
// must not get into the new one
func TestResetEndsSessions(t *testing.T) {
	m, cfg := newManager(t)
	m.Setup("admin", "correct horse")
	old, err := m.Login("admin", "correct horse", "1.2.3.4", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Update(func(c *config.Config) { c.Auth.Username, c.Auth.PasswordHash = "", "" })
	if err := m.Setup("admin", "battery staple"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Validate(old, "1.2.3.4"); ok {
		t.Error("an old session is valid for the new account")
	}
}

func TestLockout(t *testing.T) {
	m, _ := newManager(t)
	m.Setup("admin", "correct horse")
	for i := 0; i < maxLoginFailures; i++ {
		m.Login("admin", "nope", "9.9.9.9", "")
	}
	if _, err := m.Login("admin", "correct horse", "9.9.9.9", ""); err == nil {
		t.Errorf("locked out address could log in")
	} else if _, ok := err.(*LockedError); !ok {
		t.Errorf("expected LockedError, got %v", err)
	}
	if _, err := m.Login("admin", "correct horse", "8.8.8.8", ""); err != nil {
		t.Errorf("other address must not be locked: %v", err)
	}
}

// A burst of parallel attempts must not get more guesses than allowed
func TestParallelGuesses(t *testing.T) {
	m, _ := newManager(t)
	m.Setup("admin", "correct horse")
	var guesses, refused atomic.Int32
	var wg sync.WaitGroup
	for range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch _, err := m.Login("admin", "nope", "9.9.9.9", ""); {
			case errors.Is(err, ErrInvalidLogin):
				guesses.Add(1)
			case errors.Is(err, ErrBusy), errors.As(err, new(*LockedError)):
				refused.Add(1)
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if guesses.Load() > maxLoginFailures || guesses.Load()+refused.Load() != 60 {
		t.Errorf("%d passwords were checked, %d refused", guesses.Load(), refused.Load())
	}
}

func TestHashUpgrade(t *testing.T) {
	m, cfg := newManager(t)
	// A 1.5-era hash with fewer iterations is accepted and upgraded
	salt := "00112233445566778899aabbccddeeff"
	saltBytes, _ := hex.DecodeString(salt)
	key, _ := pbkdf2.Key(sha256.New, "secret123", saltBytes, 1000, 32)
	cfg.Update(func(c *config.Config) {
		c.Auth.PasswordHash = "pbkdf2:sha256:1000:" + salt + ":" + hex.EncodeToString(key)
	})
	if _, err := m.Login("admin", "secret123", "1.1.1.1", ""); err != nil {
		t.Fatalf("old-iteration hash must verify: %v", err)
	}
	if needsRehash(cfg.Snapshot().Auth.PasswordHash) {
		t.Errorf("hash should have been upgraded on login")
	}

	// Pre-1.5 unsalted SHA-256 hashes still verify
	sum := sha256.Sum256([]byte("oldpass99" + legacySalt))
	if !VerifyPassword("oldpass99", hex.EncodeToString(sum[:])) {
		t.Errorf("legacy hash must verify")
	}
	if VerifyPassword("wrong", hex.EncodeToString(sum[:])) {
		t.Errorf("legacy hash accepted a wrong password")
	}
}

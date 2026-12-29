package app

import (
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

// ErrRunning means that another copy of the program uses the same settings
var ErrRunning = errors.New("S.O.W.A Security is already running")

var errLocked = errors.New("locked by another process")

// Claim reserves the settings until release is called or the process ends, even
// if it crashes. Two copies of the program would overwrite each other's
// statistics, sessions and changes.
func Claim(o *Options) (release func(), err error) {
	if err := o.prepare(); err != nil {
		return nil, err
	}
	path := filepath.Join(filepath.Dir(o.ConfigFile), "sowa.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		f, err = os.Open(path) // it may belong to the service, which has more rights
	}
	if err != nil {
		return func() {}, nil // what is wrong with the directory turns out soon enough
	}
	if errors.Is(lock(f), errLocked) {
		f.Close()
		return nil, ErrRunning
	}
	// Some file systems cannot lock files. That is no reason not to start.
	return func() { f.Close() }, nil
}

// RunningURL returns the address of the web interface of the copy that is
// already running. That one may have been started a moment ago, so this waits
// until the interface can be opened, but not for long.
func RunningURL(o Options) string {
	web := config.DefaultConfig().Web
	if o.prepare() == nil {
		if data, err := os.ReadFile(o.ConfigFile); err == nil {
			if c, err := config.Parse(data); err == nil {
				web = c.Web
			}
		}
	}
	address := webURL(web)
	u, err := url.Parse(address)
	if err != nil {
		return address
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", u.Host, time.Second); err == nil {
			conn.Close()
			break
		}
	}
	return address
}

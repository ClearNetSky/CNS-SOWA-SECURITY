package app

import (
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

func freePort(t *testing.T) int {
	t.Helper()
	for range 20 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", ln.Addr().String())
		ln.Close()
		if err == nil {
			pc.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// quiet returns the options of a program that never leaves this computer
func quiet(t *testing.T) Options {
	t.Helper()
	o := Options{DataDir: t.TempDir()}
	cfg, err := LoadConfig(&o)
	if err != nil {
		t.Fatal(err)
	}
	err = cfg.Update(func(c *config.Config) {
		c.DNS.BindHost, c.DNS.Port = "127.0.0.1", freePort(t)
		c.DNS.Upstreams, c.DNS.FallbackServers, c.DNS.LocalNames = []string{"127.0.0.1:1"}, nil, false
		c.Web.BindHost, c.Web.Port = "127.0.0.1", freePort(t)
		c.Filtering.SafeBrowsing, c.Filtering.AutoUpdateInterval = false, 0
		for i := range c.Filtering.BlockLists {
			c.Filtering.BlockLists[i].Enabled = false
		}
		c.System.CheckUpdates = false
	})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestClaim(t *testing.T) {
	o := Options{DataDir: t.TempDir()}
	release, err := Claim(&o)
	if err != nil {
		t.Fatal(err)
	}
	same, other := Options{DataDir: o.DataDir}, Options{DataDir: t.TempDir()}
	if _, err := Claim(&same); !errors.Is(err, ErrRunning) {
		t.Errorf("a second copy: %v", err)
	}
	if free, err := Claim(&other); err != nil {
		t.Errorf("a copy with other settings: %v", err)
	} else {
		free()
	}
	release()
	if release, err = Claim(&same); err != nil {
		t.Fatalf("after the end of the first copy: %v", err)
	}
	release()
}

func answers(url string) bool {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := client.Get(url + "/api/health")
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == http.StatusOK
}

func TestServiceWaitsForTheWindow(t *testing.T) {
	o := quiet(t)
	window, err := Start(o)
	if err != nil {
		t.Fatal(err)
	}
	if !window.WebOpen() || !window.NeedsSetup() {
		t.Errorf("web interface open %v, needs setup %v", window.WebOpen(), window.NeedsSetup())
	}
	if _, err := Start(o); !errors.Is(err, ErrRunning) {
		t.Errorf("a second copy: %v", err)
	}
	url := RunningURL(o)
	if url != window.URL() || !answers(url) {
		t.Errorf("the running copy is at %s, not at %s", window.URL(), url)
	}

	gone := &Keeper{Options: o} // stopped before it had a chance
	service := &Keeper{Options: o}
	for _, k := range []*Keeper{gone, service} {
		if err := k.Start(); err != nil {
			t.Fatalf("the service does not wait: %v", err)
		}
	}
	gone.Stop()
	window.Stop()
	for end := time.Now().Add(20 * time.Second); !answers(url); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the service did not take over")
		}
	}
	service.Stop()
	if answers(url) {
		t.Error("the service did not stop")
	}
	time.Sleep(1500 * time.Millisecond) // nobody starts once more
	release, err := Claim(&o)
	if err != nil {
		t.Fatalf("after the end of the service: %v", err)
	}
	release()
	if gone.app != nil {
		t.Error("a stopped service took over")
	}
}

// When the port is taken, the browser would show another program
func TestWebInterfaceOfAnotherProgram(t *testing.T) {
	o := quiet(t)
	cfg, err := LoadConfig(&o)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", webURL(cfg.Web)[len("http://"):])
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := Start(o)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Stop()
	if a.WebOpen() {
		t.Error("the web interface cannot be open")
	}
}

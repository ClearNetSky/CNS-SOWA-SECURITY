// Package app assembles the components of S.O.W.A Security and controls
// their life cycle. It is used by the console program and by the service.
package app

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/api"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/auth"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/devices"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/dhcp"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/dnsserver"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/logbuf"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
)

// Options are the command line settings
type Options struct {
	DataDir    string
	WebDir     string // serve the web interface from here instead of the built-in one
	ConfigFile string // default: <DataDir>/config/config.json

	// Overrides, saved to the configuration when set
	DNSPort  int
	WebPort  int
	BindHost string
	Verbose  bool

	// Install is the command that installs the service, if the program runs in
	// a window and ends together with it
	Install string
	// Handover lets the service go on instead (nil: not possible)
	Handover func() error

	Log *logbuf.Log
}

// App is the running application
type App struct {
	cfg    *config.Config
	stats  *stats.Collector
	filter *filtering.Engine
	dhcp   *dhcp.Server
	dns    *dnsserver.Server
	auth   *auth.Manager
	api    *api.Server

	webOpen bool   // the web interface could be opened at the start
	release func() // lets another copy of the program use the settings
}

// prepare completes the options and creates the directories
func (o *Options) prepare() error {
	if o.ConfigFile == "" {
		o.ConfigFile = filepath.Join(o.DataDir, "config", "config.json")
	}
	for _, dir := range []string{o.DataDir, filepath.Dir(o.ConfigFile)} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("cannot create the data directory: %w", err)
		}
	}
	return nil
}

// LoadConfig prepares the data directory and loads the configuration
func LoadConfig(o *Options) (*config.Config, error) {
	if err := o.prepare(); err != nil {
		return nil, err
	}
	cfg, err := config.Load(o.ConfigFile)
	if err != nil {
		return nil, err
	}
	if o.DNSPort == 0 && o.WebPort == 0 && o.BindHost == "" && !o.Verbose {
		return cfg, nil
	}
	err = cfg.UpdateE(func(c *config.Config) error {
		for _, p := range []int{o.DNSPort, o.WebPort} {
			if p < 0 || p > 65535 {
				return fmt.Errorf("invalid port %d", p)
			}
		}
		if o.BindHost != "" {
			if net.ParseIP(o.BindHost) == nil {
				return fmt.Errorf("invalid listen address %q (an IP address is required)", o.BindHost)
			}
			c.DNS.BindHost, c.Web.BindHost = o.BindHost, o.BindHost
		}
		if o.DNSPort > 0 {
			c.DNS.Port = o.DNSPort
		}
		if o.WebPort > 0 {
			c.Web.Port = o.WebPort
		}
		if o.Verbose {
			c.System.VerboseLog = true
		}
		return nil
	})
	return cfg, err
}

// Start starts all components. Problems with the network (occupied ports,
// missing Internet access) do not prevent the start: they are logged, shown in
// the web interface and retried in the background. The error is ErrRunning when
// another copy of the program uses the same settings.
func Start(o Options) (*App, error) {
	release, err := Claim(&o)
	if err != nil {
		return nil, err
	}
	cfg, err := LoadConfig(&o)
	if err != nil {
		release()
		return nil, err
	}
	log.Printf("[Main] Configuration: %s", o.ConfigFile)
	configDir := filepath.Dir(o.ConfigFile)

	a := &App{cfg: cfg, release: release}
	a.stats = stats.NewCollector(configDir, cfg)
	a.stats.Start()

	bootstrap := netutil.DynamicResolver(func() (servers []string) {
		cfg.Read(func(c *config.Config) { servers = append(servers, c.DNS.BootstrapDNS...) })
		return servers
	})
	client := netutil.NewHTTPClient(bootstrap, 0) // the list store has its own limits
	a.filter = filtering.New(cfg, o.DataDir, filtering.NewListStore(o.DataDir, client))
	a.filter.Start()

	a.dhcp = dhcp.New(cfg, o.DataDir)
	if err := a.dhcp.Start(); err != nil {
		log.Printf("[Main] DHCP server not started: %v", err)
	}
	names := devices.New(a.dhcp)
	names.Apply(&cfg.Snapshot().DNS)
	a.filter.SetClientInfo(names)

	a.dns = dnsserver.New(cfg, a.filter, a.stats)
	a.dns.SetLocalNames(names)
	if err := a.dns.Start(); err != nil {
		log.Printf("[Main] DNS server not started: %v", err)
	}

	a.auth = auth.New(cfg)
	a.api = api.New(api.Deps{
		Config: cfg, DNS: a.dns, Filter: a.filter, DHCP: a.dhcp, Names: names, Stats: a.stats, Auth: a.auth,
		Log: o.Log, WebDir: o.WebDir, Install: o.Install, Handover: o.Handover,
	})
	if err := a.api.Start(); err != nil {
		log.Printf("[Main] Web interface not started: %v", err)
	} else {
		a.webOpen = true
	}
	a.printHints()
	go a.selfTest()
	return a, nil
}

// NeedsSetup reports whether the administrator account is still missing
func (a *App) NeedsSetup() bool { return !a.auth.IsConfigured() }

// WebOpen reports whether the web interface could be opened at the start. If
// not, another program may answer at its address.
func (a *App) WebOpen() bool { return a.webOpen }

// URL returns the address of the web interface on this computer
func (a *App) URL() string { return webURL(a.cfg.Snapshot().Web) }

func webURL(web config.WebConfig) string {
	scheme, host := "http", web.BindHost
	if web.TLS {
		scheme = "https"
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = "localhost"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(web.Port))
}

// printHints logs what the administrator has to do next. The address of the web
// interface is logged by its server.
func (a *App) printHints() {
	snap := a.cfg.Snapshot()
	if a.NeedsSetup() {
		log.Printf("[Main] First start: open the web interface to create the administrator account")
	}
	if !a.dns.IsRunning() || snap.DNS.Port != 53 {
		return
	}
	ip := net.ParseIP(snap.DNS.BindHost)
	if ip == nil || ip.IsUnspecified() {
		ip = netutil.PrimaryIPv4()
	}
	switch {
	case ip == nil: // no network
	case ip.IsLoopback():
		log.Printf("[Main] The DNS server only answers this computer. You can change that on the page \"Connect devices\"")
	default:
		log.Printf("[Main] To protect the whole network, enter %s as DNS server in your router", ip)
	}
}

func (a *App) selfTest() {
	time.Sleep(2 * time.Second)
	if !a.dns.IsRunning() {
		return
	}
	snap := a.cfg.Snapshot()
	if err := a.dns.SelfTest(snap.DNS.BindHost, snap.DNS.Port); err != nil {
		log.Printf("[Main] DNS self-test failed: %v. Check the Internet connection, the upstream servers and the firewall.", err)
		return
	}
	log.Printf("[Main] DNS self-test passed")
}

// Stop stops everything and saves the state
func (a *App) Stop() {
	log.Println("[Main] Shutting down…")
	a.api.Stop()
	a.dns.Stop()
	a.dhcp.Stop()
	a.filter.Stop()
	a.auth.Stop()
	a.stats.Stop()
	a.release()
	log.Println("[Main] Stopped. Stay safe!")
}

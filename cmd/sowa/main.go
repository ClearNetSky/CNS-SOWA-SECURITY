// Command sowa-security is a DNS server that protects a whole network from
// advertising, tracking, malware and unwanted content.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/app"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/logbuf"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/service"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/version"
)

const banner = `
   ███████╗ ██████╗ ██╗    ██╗ █████╗
   ██╔════╝██╔═══██╗██║    ██║██╔══██╗
   ███████╗██║   ██║██║ █╗ ██║███████║
   ╚════██║██║   ██║██║███╗██║██╔══██║
   ███████║╚██████╔╝╚███╔███╔╝██║  ██║
   ╚══════╝ ╚═════╝  ╚══╝╚══╝ ╚═╝  ╚═╝

   S.O.W.A Security v%s — DNS protection & filtering
   by C.N.S (Clear Net Sky) · https://github.com/ClearNetSky/CNS-SOWA-SECURITY

`

const usage = `Usage:
  %[1]s [options]              run the server
  %[1]s [options] service ...  install, uninstall, start, stop, restart or status
                               (keeps the server running after a reboot)

Options:
`

const noLog = "none" // value of --log

func main() {
	if err := run(os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	initConsole()
	var (
		o             app.Options
		logFile       string
		noBrowser     bool
		showVersion   bool
		resetPassword bool
	)
	name := filepath.Base(os.Args[0])
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&o.DataDir, "data", "data", "data `directory`; all relative paths start at the program's own directory")
	fs.StringVar(&o.ConfigFile, "config", "", "configuration `file` (default <data>/config/config.json)")
	fs.IntVar(&o.DNSPort, "dns-port", 0, "change the DNS `port` (saved to the configuration)")
	fs.IntVar(&o.WebPort, "web-port", 0, "change the web interface `port` (saved to the configuration)")
	fs.StringVar(&o.BindHost, "host", "", "change the listen `address` of DNS and web interface (saved to the configuration)")
	fs.BoolVar(&o.Verbose, "verbose", false, "log every DNS query (saved to the configuration)")
	fs.StringVar(&logFile, "log", "", "log `file` (default <data>/logs/sowa.log, \""+noLog+"\" disables it)")
	fs.BoolVar(&noBrowser, "no-browser", false, "do not open the web interface on the first start")
	fs.BoolVar(&resetPassword, "reset-password", false, "forget the administrator account; the web interface asks for a new one")
	fs.StringVar(&o.WebDir, "web", "", "serve the web interface from this `directory` instead of the built-in one (development)")
	fs.BoolVar(&showVersion, "version", false, "show the version")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), usage, name)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return flag.ErrHelp // already reported together with the usage
	}
	if showVersion {
		fmt.Printf("S.O.W.A Security v%s (%s, %s/%s)\n", version.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	for _, p := range []*string{&o.DataDir, &o.ConfigFile, &o.WebDir, &logFile} {
		if *p == "" || *p == noLog {
			continue
		}
		if !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(exe), *p)
		}
		*p = filepath.Clean(*p) // the same spelling for the service and for a program in a window
	}

	switch rest := fs.Args(); {
	case len(rest) == 2 && rest[0] == "service":
		return controlService(rest[1], exe, logFile, &o)
	case len(rest) > 0:
		fs.Usage()
		return fmt.Errorf("unknown command: %s", strings.Join(rest, " "))
	}
	if resetPassword {
		return resetAccount(&o)
	}

	background := serviceArgs(&o, logFile)
	managed := service.Managed()
	var console io.Writer = os.Stderr
	if managed {
		console = nil // services have no console
	}
	switch logFile {
	case "":
		logFile = filepath.Join(o.DataDir, "logs", "sowa.log")
	case noLog:
		logFile = ""
	}
	logs, err := logbuf.New(console, logFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: cannot write the log file: %v\n", err)
	}
	defer logs.Close()
	log.SetOutput(logs)
	o.Log = logs

	if managed {
		log.Printf("[Main] S.O.W.A Security v%s (service)", version.Version)
		k := &app.Keeper{Options: o}
		return service.Run(service.Runner{Start: k.Start, Stop: k.Stop})
	}

	fmt.Printf(banner, version.Version)
	signals := make(chan os.Signal, 2)
	if !service.Background() {
		o.Install = service.InstallCommand(exe, args)
		if runtime.GOOS == "windows" {
			o.Handover = func() error {
				if err := service.Handover(exe, background); err != nil {
					return err
				}
				log.Printf("[Main] The service takes over, this window is not needed any more")
				time.AfterFunc(time.Second, func() { signals <- os.Interrupt }) // the browser gets its answer first
				return nil
			}
		}
	}
	a, err := app.Start(o)
	if errors.Is(err, app.ErrRunning) {
		// Somebody who starts the program once more wants to see it
		url := app.RunningURL(o)
		if !noBrowser && openBrowser(url) {
			fmt.Printf("%v. Its web interface opens in the browser: %s\n", err, url)
			return nil
		}
		return fmt.Errorf("%w. Its web interface: %s", err, url)
	}
	if err != nil {
		return err
	}
	if a.NeedsSetup() && a.WebOpen() && !noBrowser {
		openBrowser(a.URL())
	}
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	<-signals
	go func() {
		<-signals // pressed twice: do not wait any longer
		os.Exit(1)
	}()
	a.Stop()
	return nil
}

// serviceArgs returns the options the service is started with
func serviceArgs(o *app.Options, logFile string) []string {
	args := []string{"--data", o.DataDir, "--no-browser"}
	if o.ConfigFile != "" {
		args = append(args, "--config", o.ConfigFile)
	}
	if logFile != "" {
		args = append(args, "--log", logFile)
	}
	return args
}

func controlService(command, exe, logFile string, o *app.Options) error {
	args := serviceArgs(o, logFile) // before LoadConfig completes the options
	inWindow := false
	if command == "install" {
		if err := service.Permitted(); err != nil {
			return err // before the data directory is created with the wrong owner
		}
		// Report mistakes in the options now, a service cannot show them
		if _, err := app.LoadConfig(o); err != nil {
			return err
		}
		release, err := app.Claim(o)
		if inWindow = errors.Is(err, app.ErrRunning); err == nil {
			release()
		}
	}
	msg, err := service.Control(command, exe, args)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	if inWindow {
		fmt.Println("The program is still running in another window. Close that window, then the service takes over.")
	}
	return nil
}

func resetAccount(o *app.Options) error {
	release, err := app.Claim(o)
	if errors.Is(err, app.ErrRunning) {
		// It would write the old account back with the next change
		return fmt.Errorf("%w. Stop it first (a service with \"service stop\"), then use this command again", err)
	}
	if err != nil {
		return err
	}
	defer release()
	cfg, err := app.LoadConfig(o)
	if err != nil {
		return err
	}
	if err := cfg.Update(func(c *config.Config) { c.Auth.Username, c.Auth.PasswordHash = "", "" }); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(filepath.Dir(o.ConfigFile), "sessions.json"))
	fmt.Println("The administrator account was removed. Start S.O.W.A Security and open the web interface to create a new one.")
	return nil
}

// openBrowser shows the web interface on desktop systems
func openBrowser(url string) bool {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		return false // usually a server without a desktop
	}
	if err := cmd.Start(); err != nil {
		return false
	}
	go func() { _ = cmd.Wait() }()
	return true
}

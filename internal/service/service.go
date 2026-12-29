// Package service installs S.O.W.A Security as a system service, so that the
// network keeps its DNS server after a reboot: a Windows service, a systemd
// unit on Linux or a launchd daemon on macOS.
package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

// Identification of the service
const (
	Name        = "sowa-security"
	DisplayName = "S.O.W.A Security"
	Description = "DNS protection and filtering for the whole network (C.N.S, Clear Net Sky)"
)

var (
	errUnsupported  = errors.New("services are not supported on this system")
	errNotInstalled = errors.New("the service is not installed")
	errNeedAdmin    = errors.New("administrator rights are required")
	errInstalled    = errors.New("the service is already installed; \"service start\" starts it")
	errRefused      = errors.New("the permission was not given")
)

// Runner is the application as seen by the service manager
type Runner struct {
	Start func() error
	Stop  func()
}

// errOther means that the service of a copy in another folder is in the way
func errOther(command string) error {
	return fmt.Errorf("there is already a service with other settings: %s. Remove it first with \"service uninstall\"", command)
}

// InstallCommand is what somebody enters in the folder of the program to
// install it as a service with the same options
func InstallCommand(exe string, args []string) string {
	words := []string{quoted("./" + filepath.Base(exe))}
	switch {
	case runtime.GOOS == "windows":
		words[0] = quoted(`.\` + filepath.Base(exe))
	case os.Geteuid() != 0, os.Getenv("SUDO_USER") != "": // the terminal itself has no rights
		words = append([]string{"sudo"}, words...)
	}
	for _, a := range args {
		words = append(words, quoted(a))
	}
	return strings.Join(append(words, "service install"), " ")
}

// quoted puts the end of a word into quotation marks, starting with the first
// character that has a meaning for the shell: .\sowa" (1).exe" starts the
// program in cmd and PowerShell, which would only print ".\sowa (1).exe".
func quoted(word string) string {
	i := strings.IndexFunc(word, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(`-_=.:/\`, r)
	})
	switch {
	case word == "":
		return `""`
	case i < 0:
		return word
	}
	return word[:i] + `"` + word[i:] + `"`
}

// Control executes a command of the "service" sub-command. exe is the
// absolute path of the program and args are the arguments it is started with.
func Control(command, exe string, args []string) (string, error) {
	switch command {
	case "install":
		if err := install(exe, args); err != nil {
			return "", err
		}
		return DisplayName + " is installed and starts together with the computer.", nil
	case "uninstall", "remove":
		if err := uninstall(); err != nil {
			return "", err
		}
		return "The service was removed. Your settings and data are kept.", nil
	case "start":
		return "Started.", start()
	case "stop":
		return "Stopped.", stop()
	case "restart":
		if err := stop(); err != nil {
			return "", err
		}
		return "Restarted.", start()
	case "status":
		return status()
	}
	return "", fmt.Errorf("unknown command %q (use install, uninstall, start, stop, restart or status)", command)
}

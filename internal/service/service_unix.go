//go:build linux || darwin

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Permitted reports whether this process may install the service
func Permitted() error { return needRoot() }

func needRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("%w: run the command with sudo", errNeedAdmin)
	}
	return nil
}

func installed() bool {
	_, err := os.Stat(unitPath)
	return err == nil
}

func command(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return nil
}

func install(exe string, args []string) error {
	if err := needRoot(); err != nil {
		return err
	}
	if unit, err := os.ReadFile(unitPath); err == nil {
		if string(unit) != unitFile(exe, args) {
			return errOther(unitPath)
		}
		return errInstalled
	}
	if err := os.WriteFile(unitPath, []byte(unitFile(exe, args)), 0644); err != nil {
		return err
	}
	return activate()
}

func uninstall() error {
	if err := needRoot(); err != nil {
		return err
	}
	if !installed() {
		return errNotInstalled
	}
	deactivate()
	return os.Remove(unitPath)
}

// Managed is false: on Unix the service manager starts an ordinary program
// and stops it with a signal
func Managed() bool { return false }

// Background reports whether the program goes on without a terminal: the start
// process of the system or of a container is its parent (or it is that process
// itself), or it was started without one, for example by another supervisor
func Background() bool {
	if os.Getppid() <= 1 {
		return true
	}
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return true
	}
	tty.Close()
	return false
}

// Handover is only used on Windows: elsewhere nobody can be asked for the
// permission
func Handover(string, []string) error { return errUnsupported }

// Run is only used on Windows
func Run(Runner) error { return errUnsupported }

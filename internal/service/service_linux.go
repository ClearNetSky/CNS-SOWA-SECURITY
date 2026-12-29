package service

import (
	"os/exec"
	"strings"
)

const unitPath = "/etc/systemd/system/" + Name + ".service"

func unitFile(exe string, args []string) string { return systemdUnit(exe, args) }

func activate() error {
	if err := command("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return command("systemctl", "enable", "--now", Name)
}

func deactivate() { _ = command("systemctl", "disable", "--now", Name) }

func start() error {
	if !installed() {
		return errNotInstalled
	}
	return command("systemctl", "start", Name)
}

func stop() error {
	if !installed() {
		return errNotInstalled
	}
	return command("systemctl", "stop", Name)
}

func status() (string, error) {
	if !installed() {
		return "Not installed.", nil
	}
	// is-active exits with an error code when the service is stopped
	out, _ := exec.Command("systemctl", "is-active", Name).Output()
	if state := strings.TrimSpace(string(out)); state != "active" {
		return "Installed, but not running (" + state + ").", nil
	}
	return "Running.", nil
}

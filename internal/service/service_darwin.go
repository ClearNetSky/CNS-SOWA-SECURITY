package service

import "os/exec"

const unitPath = "/Library/LaunchDaemons/" + launchdLabel + ".plist"

func unitFile(exe string, args []string) string { return launchdPlist(exe, args) }

func activate() error { return command("launchctl", "load", "-w", unitPath) }
func deactivate()     { _ = command("launchctl", "unload", "-w", unitPath) }

func start() error {
	if !installed() {
		return errNotInstalled
	}
	return command("launchctl", "load", unitPath)
}

func stop() error {
	if !installed() {
		return errNotInstalled
	}
	return command("launchctl", "unload", unitPath)
}

func status() (string, error) {
	if !installed() {
		return "Not installed.", nil
	}
	if exec.Command("launchctl", "list", launchdLabel).Run() != nil {
		return "Installed, but not running.", nil
	}
	return "Running.", nil
}

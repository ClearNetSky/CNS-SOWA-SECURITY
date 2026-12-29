//go:build !windows && !linux && !darwin

package service

// Permitted reports whether this process may install the service
func Permitted() error { return errUnsupported }

func install(string, []string) error { return errUnsupported }
func uninstall() error               { return errUnsupported }
func start() error                   { return errUnsupported }
func stop() error                    { return errUnsupported }
func status() (string, error)        { return "", errUnsupported }

// Managed reports whether the process was started by the service manager
func Managed() bool { return false }

// Background reports whether the program goes on without a terminal
func Background() bool { return true } // unknown

// Handover is only used on Windows
func Handover(string, []string) error { return errUnsupported }

// Run is only used on Windows
func Run(Runner) error { return errUnsupported }

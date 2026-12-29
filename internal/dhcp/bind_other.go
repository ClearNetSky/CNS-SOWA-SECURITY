//go:build !windows && !linux && !darwin

package dhcp

func bindToCard(int, string) error { return nil } // not supported by the system

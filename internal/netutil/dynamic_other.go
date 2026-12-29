//go:build !windows && !linux

package netutil

func dynamicAddrs() map[string]bool { return nil } // unknown

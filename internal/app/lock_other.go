//go:build !windows && !linux && !darwin && !freebsd

package app

import "os"

func lock(*os.File) error { return nil } // not supported

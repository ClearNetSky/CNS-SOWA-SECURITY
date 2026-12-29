// Package crash reports bugs that were caught while the program goes on. A
// single strange query, packet or filter list must not end the program:
// without DNS the whole network would be offline.
package crash

import (
	"log"
	"runtime/debug"
)

// Report writes a recovered panic and the place where it happened to the log
func Report(what string, recovered any) {
	log.Printf("[Main] Internal error (%s): %v\n%s", what, recovered, debug.Stack())
}

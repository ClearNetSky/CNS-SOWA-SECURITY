//go:build !windows && !linux

package netutil

import (
	"context"
	"net/netip"
	"os/exec"
	"time"
)

const neighborsRetry = neighborsFresh // programs have to be started for it

func readNeighbors() (map[netip.Addr]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	arp, err := exec.CommandContext(ctx, "arp", "-an").Output()
	if err != nil {
		return nil, err
	}
	ndp, _ := exec.CommandContext(ctx, "ndp", "-an").Output()
	return parseNeighbors(string(arp) + "\n" + string(ndp)), nil
}

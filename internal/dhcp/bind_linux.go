package dhcp

import "golang.org/x/sys/unix"

func bindToCard(fd int, card string) error { return unix.BindToDevice(fd, card) }

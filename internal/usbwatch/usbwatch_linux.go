// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//go:build linux && !android

package usbwatch

import (
	"context"
	"syscall"
)

// netlinkKobjectUevent is the netlink protocol of kernel uevents.
const netlinkKobjectUevent = 15

// Watch listens to the kernel's uevents and returns a channel that
// receives one value each time a USB data interface is added. Returns
// nil if the netlink socket cannot be opened. The socket closes when
// ctx is done.
func Watch(ctx context.Context) <-chan struct{} {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkKobjectUevent)
	if err != nil {
		return nil
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1}); err != nil {
		syscall.Close(fd)
		return nil
	}
	out := make(chan struct{}, 1)
	go func() {
		<-ctx.Done()
		syscall.Close(fd)
	}()
	go func() {
		buf := make([]byte, 16384)
		for {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if err == syscall.EINTR {
					continue
				}
				return
			}
			if isDataInterfaceAdd(buf[:n], "/sys") {
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out
}

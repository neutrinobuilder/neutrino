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

// Package usbwatch reports the connection of a USB data device: an
// interface of a class that can carry data out of or into the machine
// (mass storage, still image/MTP, CDC data, vendor-specific). Human
// interface devices are never reported.
package usbwatch

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// dataClasses are the USB interface classes reported: mass storage,
// still image (PTP/MTP), CDC data, vendor-specific.
var dataClasses = map[uint64]bool{0x08: true, 0x06: true, 0x0a: true, 0xff: true}

// ueventFields splits a kernel uevent message (header, then NUL-separated
// KEY=value pairs) into its fields.
func ueventFields(msg []byte) map[string]string {
	out := map[string]string{}
	for _, part := range bytes.Split(msg, []byte{0}) {
		if k, v, ok := strings.Cut(string(part), "="); ok {
			out[k] = v
		}
	}
	return out
}

// interfaceClass returns the class of the USB interface described by f:
// the first number of INTERFACE (class/subclass/protocol, decimal), or
// else bInterfaceClass (hex) read from sysfsRoot plus DEVPATH.
func interfaceClass(f map[string]string, sysfsRoot string) (uint64, bool) {
	if iface := f["INTERFACE"]; iface != "" {
		class, _, _ := strings.Cut(iface, "/")
		n, err := strconv.ParseUint(class, 10, 8)
		return n, err == nil
	}
	if f["DEVPATH"] == "" {
		return 0, false
	}
	raw, err := os.ReadFile(filepath.Join(sysfsRoot, f["DEVPATH"], "bInterfaceClass"))
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 16, 8)
	return n, err == nil
}

// isDataInterfaceAdd reports whether msg announces a USB interface of a
// data class being added.
func isDataInterfaceAdd(msg []byte, sysfsRoot string) bool {
	f := ueventFields(msg)
	if f["ACTION"] != "add" || f["SUBSYSTEM"] != "usb" || f["DEVTYPE"] != "usb_interface" {
		return false
	}
	class, ok := interfaceClass(f, sysfsRoot)
	return ok && dataClasses[class]
}

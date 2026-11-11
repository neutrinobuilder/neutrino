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

package usbwatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func uevent(header string, fields ...string) []byte {
	return []byte(header + "\x00" + strings.Join(fields, "\x00") + "\x00")
}

// TestDataInterfaceAdd: a mass-storage, MTP, CDC-data or vendor
// interface being added is reported, from INTERFACE or from sysfs; a
// keyboard, a removal and a whole-device event are not.
func TestDataInterfaceAdd(t *testing.T) {
	sysfs := t.TempDir()
	dev := "/devices/pci0000:00/usb1/1-1/1-1:1.0"
	if err := os.MkdirAll(filepath.Join(sysfs, dev), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysfs, dev, "bInterfaceClass"), []byte("08\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		msg  []byte
		want bool
	}{
		{"mass storage", uevent("add@"+dev, "ACTION=add", "DEVPATH="+dev, "SUBSYSTEM=usb", "DEVTYPE=usb_interface", "INTERFACE=8/6/80"), true},
		{"mtp", uevent("add@"+dev, "ACTION=add", "SUBSYSTEM=usb", "DEVTYPE=usb_interface", "INTERFACE=6/1/1"), true},
		{"cdc data", uevent("add@"+dev, "ACTION=add", "SUBSYSTEM=usb", "DEVTYPE=usb_interface", "INTERFACE=10/0/0"), true},
		{"vendor", uevent("add@"+dev, "ACTION=add", "SUBSYSTEM=usb", "DEVTYPE=usb_interface", "INTERFACE=255/255/255"), true},
		{"sysfs class", uevent("add@"+dev, "ACTION=add", "DEVPATH="+dev, "SUBSYSTEM=usb", "DEVTYPE=usb_interface"), true},
		{"keyboard", uevent("add@"+dev, "ACTION=add", "SUBSYSTEM=usb", "DEVTYPE=usb_interface", "INTERFACE=3/1/1"), false},
		{"removal", uevent("remove@"+dev, "ACTION=remove", "SUBSYSTEM=usb", "DEVTYPE=usb_interface", "INTERFACE=8/6/80"), false},
		{"whole device", uevent("add@/devices/pci0000:00/usb1/1-1", "ACTION=add", "SUBSYSTEM=usb", "DEVTYPE=usb_device"), false},
		{"other subsystem", uevent("add@/devices/virtual/block/loop0", "ACTION=add", "SUBSYSTEM=block", "DEVTYPE=disk"), false},
	}
	for _, c := range cases {
		if got := isDataInterfaceAdd(c.msg, sysfs); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

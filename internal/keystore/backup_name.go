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

package keystore

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

// BackupFileName is the name of a backup file made on date for the
// identity named name: neutrino-backup-YYYYMMDD-<name>.bin.
func BackupFileName(date time.Time, name string) string {
	return fmt.Sprintf("neutrino-backup-%s-%s.bin", date.Format("20060102"), SanitizeBackupName(name))
}

// SanitizeBackupName keeps letters, digits, '-' and '_' of name, turns
// every other character into '_', and never returns an empty name.
func SanitizeBackupName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

// BackupNameDefault is the name proposed for the open identity's next
// backup: the last one used, or the identity's username.
func (u *UnlockedSlot) BackupNameDefault() string {
	u.Identity.mu.Lock()
	defer u.Identity.mu.Unlock()
	if u.Identity.BackupName != "" {
		return u.Identity.BackupName
	}
	return SanitizeBackupName(u.Identity.Username)
}

// SaveBackupName records name as the open identity's last backup name
// and saves its slot.
func (u *UnlockedSlot) SaveBackupName(path, name string) error {
	name = SanitizeBackupName(name)
	u.Identity.mu.Lock()
	same := u.Identity.BackupName == name
	u.Identity.BackupName = name
	u.Identity.mu.Unlock()
	if same {
		return nil
	}
	return u.SaveSlot(path)
}

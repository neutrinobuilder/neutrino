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

// ExportBackupFileForTest returns ks's NTRINO01 backup file without
// sibling entries nor invite.
func ExportBackupFileForTest(ks *Keystore) ([]byte, error) {
	return ks.exportBackupFile(nil, nil)
}

// ExportQRPayloadForTest returns ks's NTRINO02 payload without sibling
// entries nor invite.
func ExportQRPayloadForTest(ks *Keystore) ([]byte, error) {
	return ks.encryptCompressedWith(nil, nil)
}

// ExportQRMultiForTest splits ks's NTRINO02 payload into NTR3 chunks.
func ExportQRMultiForTest(ks *Keystore) ([][]byte, error) {
	data, err := ExportQRPayloadForTest(ks)
	if err != nil {
		return nil, err
	}
	return ChunkBlob(data)
}

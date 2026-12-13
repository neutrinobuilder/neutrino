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
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	bip39 "github.com/tyler-smith/go-bip39"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
)

const (
	backupMagic   = "NTRINO01" // uncompressed backup file
	exportQRMagic = "NTRINO02" // single QR export (gzip)
	exportQRMulti = "NTR3"     // multi-QR export chunk: 4B magic + 1B part + 1B total + 4B session_id + data
	// qrChunkSize stays well below the 2331-byte maximum at level M: near
	// the maximum QR version gozxing's detector fails on ~5-10% of valid
	// renders (mask-dependent), and qrscan.EncodeVerified's
	// self-verify-and-retry needs higher versions left to try. At 1500 a
	// full identity splits into 3 chunks around version 31, leaving ~9
	// versions of retry headroom.
	qrChunkSize = 1500
)

// Mnemonic returns the 24 BIP-39 words that encode the identity key.
// The seed (first 32 bytes of the Ed25519 key) → 24 BIP-39 words.
// The words never change as long as the key doesn't rotate.
func (ks *Keystore) Mnemonic() ([]string, error) {
	seed := ks.identitySeed("backup words")
	if seed == nil {
		return nil, errors.New(i18n.T("keystore.err_invalid_identity_key"))
	}
	defer clear(seed)
	m, err := bip39.NewMnemonic(seed)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_bip39_encode", err))
	}
	return strings.Fields(m), nil
}

// identitySeed returns a copy of the identity key's seed, opened for
// op; nil without an identity key. The caller clears it.
func (ks *Keystore) identitySeed(op string) []byte {
	var out []byte
	ks.IdentityKey.open(func(priv []byte) {
		if len(priv) < 32 {
			return
		}
		noteSecret("root private key", op)
		out = append([]byte(nil), priv[:32]...)
	})
	return out
}

// SeedFromMnemonic decodes 24 BIP-39 words → a 32-byte seed.
func SeedFromMnemonic(words []string) ([]byte, error) {
	seed, err := bip39.EntropyFromMnemonic(strings.Join(words, " "))
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_invalid_words", err))
	}
	if len(seed) != 32 {
		return nil, errors.New(i18n.T("keystore.err_seed_length", len(seed)))
	}
	return seed, nil
}

// backupSiblingsKey and backupInviteKey are the top-level JSON keys,
// next to the keystore's own fields, holding the sibling entries of the
// device that made the backup and the invitation it carries.
const (
	backupSiblingsKey = "backup_siblings"
	backupInviteKey   = "backup_invite"
	// backupModelOriginKey holds the key-model device key of the device
	// the backup was made on, so the restored device knows its address.
	backupModelOriginKey = "backup_model_origin"
)

// backupPlain returns the keystore's JSON, with siblings, if any, under
// backupSiblingsKey and invite, if any, under backupInviteKey.
func (ks *Keystore) backupPlain(siblings []SiblingEntry, invite *Invite) ([]byte, error) {
	plain, err := json.Marshal(ks)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_marshal", err))
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(plain, &fields); err != nil {
		return nil, errors.New(i18n.T("keystore.err_marshal", err))
	}
	delete(fields, "model_device_key")
	delete(fields, "model_renewal")
	delete(fields, "model_known_by")
	delete(fields, "model_restore_ask")
	delete(fields, "restore_origin")
	if dev := ks.modelDevicePubLocked(); dev != nil {
		raw, err := json.Marshal(dev)
		if err != nil {
			return nil, errors.New(i18n.T("keystore.err_marshal", err))
		}
		fields[backupModelOriginKey] = raw
	}
	delete(fields, "root_rotation_sent_devices")
	if len(siblings) > 0 {
		raw, err := json.Marshal(siblings)
		if err != nil {
			return nil, errors.New(i18n.T("keystore.err_marshal", err))
		}
		fields[backupSiblingsKey] = raw
	}
	if invite != nil {
		raw, err := json.Marshal(invite)
		if err != nil {
			return nil, errors.New(i18n.T("keystore.err_marshal", err))
		}
		fields[backupInviteKey] = raw
	}
	return json.Marshal(fields)
}

func (ks *Keystore) exportBackupFile(siblings []SiblingEntry, invite *Invite) ([]byte, error) {
	seed := ks.identitySeed("backup file key")
	if seed == nil {
		return nil, errors.New(i18n.T("keystore.err_invalid_identity_key"))
	}
	defer clear(seed)

	plain, err := ks.backupPlain(siblings, invite)
	if err != nil {
		return nil, err
	}

	key, err := backupKey(seed)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.New(i18n.T("keystore.err_nonce", err))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, len(backupMagic)+12+len(plain)+gcm.Overhead())
	out = append(out, backupMagic...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plain, nil)
	return out, nil
}

// ImportFromMnemonic creates a minimal keystore (identity only) from
// the 24 BIP-39 words. Restores the .onion address but not the
// contacts, use ImportFromBackupFile for a full restore.
//
// Only the Ed25519 identity key comes from the BIP-39 seed: the durable
// ML-KEM-768 and ML-DSA-65 keys and the device (DeviceID, device key)
// CANNOT be reconstructed from it and are generated fresh, exactly as
// New does for a new identity. A "bare" restore from just the 24 words
// starts over from scratch anyway, with no existing contacts it could
// fall out of sync with.
func ImportFromMnemonic(words []string, username string) (*Keystore, error) {
	seed, err := SeedFromMnemonic(words)
	if err != nil {
		return nil, err
	}
	ks, err := New(username)
	if err != nil {
		return nil, err
	}
	ks.IdentityKey = newVaultBytes([]byte(ed25519.NewKeyFromSeed(seed)))
	// The root and the own graph New built belong to the random key it
	// started from: they are rebuilt from the words.
	ks.setRootSeedsLocked(nil, nil)
	ks.ModelGraph = nil
	if _, err := ks.EnsureModel(time.Now()); err != nil {
		return nil, err
	}
	return ks, nil
}

// encryptCompressedWith encrypts the keystore's JSON with
// gzip+AES-256-GCM, carrying siblings and invite. Returns bytes in the
// NTRINO02 format.
func (ks *Keystore) encryptCompressedWith(siblings []SiblingEntry, invite *Invite) ([]byte, error) {
	seed := ks.identitySeed("backup file key")
	if seed == nil {
		return nil, errors.New(i18n.T("keystore.err_invalid_identity_key"))
	}
	defer clear(seed)

	plain, err := ks.backupPlain(siblings, invite)
	if err != nil {
		return nil, err
	}

	// gzip compression
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(plain); err != nil {
		return nil, errors.New(i18n.T("keystore.err_gzip", err))
	}
	gz.Close()
	compressed := buf.Bytes()

	key, err := backupKey(seed)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.New(i18n.T("keystore.err_nonce", err))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, len(exportQRMagic)+12+len(compressed)+gcm.Overhead())
	out = append(out, exportQRMagic...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, compressed, nil)
	return out, nil
}

// backupSiblings returns the sibling entries a backup made through u
// carries: this device's own entry first, then its sibling list. None
// for a duress session.
func (u *UnlockedSlot) backupSiblings() ([]SiblingEntry, error) {
	entries, ok, err := u.SiblingSyncEntries()
	if err != nil || !ok {
		return nil, err
	}
	return entries, nil
}

// ExportBackupFile returns the NTRINO01 backup file of u's identity,
// carrying this device's sibling entries and invite, so a device
// restored from it enters the sibling network (invite nil: none).
func (u *UnlockedSlot) ExportBackupFile(invite *Invite) ([]byte, error) {
	siblings, err := u.backupSiblings()
	if err != nil {
		return nil, err
	}
	return u.Identity.exportBackupFile(siblings, invite)
}

// ExportQRAnimated returns the NTRINO02 payload of u's identity for an
// animated QR (fountain code, internal/qroptical), carrying this
// device's sibling entries and invite.
func (u *UnlockedSlot) ExportQRAnimated(invite *Invite) ([]byte, error) {
	siblings, err := u.backupSiblings()
	if err != nil {
		return nil, err
	}
	return u.Identity.encryptCompressedWith(siblings, invite)
}

// ChunkBlob splits data into NTR3 chunks for multiple QR codes,
// format-agnostic, doesn't require data to be an encrypted
// keystore/contact list: also reused for the identity URI when it
// exceeds a single QR's capacity, exactly as it already does for
// backup/sync above.
//
// Bytes are spread EVENLY across the chunks, not greedily filled
// chunk-by-chunk: with an uneven split, the leading chunks sit pinned at
// qrChunkSize, the exact ceiling of level M's per-frame capacity, every
// time, landing on the highest QR version that capacity allows. Measured
// directly (encode a chunk at that size, decode it back immediately, no
// corruption/recompression involved): roughly 1 in 10 otherwise-valid
// renders at that version fails to decode at all, a gozxing detection
// limitation at near-maximum versions, not a rendering or error-
// correction margin problem (Medium's own ~15% redundancy is unused
// here, there's no damage to recover from). An even split keeps `total`
// identical to a greedy split (it never raises or lowers how many QR
// images data needs) while keeping every chunk
// comfortably under that ceiling, moving every one of them off the
// highest-risk version band.
func ChunkBlob(data []byte) ([][]byte, error) {
	sessionID := make([]byte, 4)
	if _, err := rand.Read(sessionID); err != nil {
		return nil, errors.New(i18n.T("keystore.err_session_id", err))
	}

	total := (len(data) + qrChunkSize - 1) / qrChunkSize
	if total > 255 {
		return nil, errors.New(i18n.T("keystore.err_data_too_large"))
	}
	// Ceiling of an even split, never exceeds qrChunkSize, since total
	// was already computed as the ceiling of len(data)/qrChunkSize.
	chunkSize := qrChunkSize
	if total > 0 {
		chunkSize = (len(data) + total - 1) / total
	}

	chunks := make([][]byte, total)
	for i := range total {
		start := i * chunkSize
		end := min(start+chunkSize, len(data))
		payload := data[start:end]
		chunk := make([]byte, 0, 10+len(payload))
		chunk = append(chunk, exportQRMulti...)
		chunk = append(chunk, byte(i), byte(total))
		chunk = append(chunk, sessionID...)
		chunk = append(chunk, payload...)
		chunks[i] = chunk
	}
	return chunks, nil
}

// IsMultiQRChunk reports whether data is a single chunk of the NTR3
// format (ChunkBlob/AssembleQRMulti) instead of a complete single-frame
// QR content, used by the caller to decide whether to accumulate more
// scans before proceeding (e.g. reading an identity URI) instead of
// treating the content as already complete.
func IsMultiQRChunk(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == exportQRMulti
}

// QRMultiPartTotal reads part/total from an NTR3 chunk's header (already
// verified with IsMultiQRChunk), (0, 0, false) if the chunk is malformed.
func QRMultiPartTotal(data []byte) (part, total int, ok bool) {
	if len(data) < 10 || string(data[:4]) != exportQRMulti {
		return 0, 0, false
	}
	return int(data[4]), int(data[5]), true
}

// AssembleQRMulti reassembles multi-QR chunks into the original
// encrypted blob.
// Each chunk must have the format produced by ChunkBlob.
// Chunks can be passed in any order; they're reordered internally.
func AssembleQRMulti(chunks [][]byte) ([]byte, error) {
	if len(chunks) == 0 {
		return nil, errors.New(i18n.T("keystore.err_no_chunks"))
	}
	const hdrLen = 10 // "NTR3"(4) + part(1) + total(1) + session_id(4)
	for _, c := range chunks {
		if len(c) < hdrLen || string(c[:4]) != exportQRMulti {
			return nil, errors.New(i18n.T("keystore.err_chunk_bad_magic"))
		}
	}
	total := int(chunks[0][5])
	sessionID := chunks[0][6:10]
	if len(chunks) != total {
		return nil, errors.New(i18n.T("keystore.err_chunk_count_mismatch", total, len(chunks)))
	}
	ordered := make([][]byte, total)
	for _, c := range chunks {
		part := int(c[4])
		if part >= total {
			return nil, errors.New(i18n.T("keystore.err_chunk_out_of_range", part, total))
		}
		// Every chunk carries its own total field (byte 5), only
		// chunks[0]'s is used above to size ordered/validate part;
		// without this check a chunk with a different total (corrupted,
		// or swapped in from another session with a matching
		// session_id by coincidence) would go unnoticed here, the
		// error would only surface later, indirectly, from AES-GCM
		// failing on the badly concatenated result, instead of a direct
		// message here.
		if chunkTotal := int(c[5]); chunkTotal != total {
			return nil, errors.New(i18n.T("keystore.err_chunk_diff_total", part, chunkTotal, total))
		}
		if !bytes.Equal(c[6:10], sessionID) {
			return nil, errors.New(i18n.T("keystore.err_chunk_diff_session"))
		}
		ordered[part] = c[hdrLen:]
	}
	var out []byte
	for _, payload := range ordered {
		out = append(out, payload...)
	}
	return out, nil
}

// ImportFromBackupFile decrypts a backup file (NTRINO01) or QR export
// (NTRINO02) using the seed derived from the 24 BIP-39 words.
// Restores the full keystore: identity, contacts, groups.
func ImportFromBackupFile(words []string, data []byte) (*Keystore, error) {
	seed, err := SeedFromMnemonic(words)
	if err != nil {
		return nil, err
	}
	if len(data) < 8+12 {
		return nil, errors.New(i18n.T("keystore.err_file_too_short"))
	}

	magic := string(data[:8])
	compressed := false
	switch magic {
	case backupMagic:
		// standard uncompressed format
	case exportQRMagic:
		compressed = true
	default:
		return nil, errors.New(i18n.T("keystore.err_format_unrecognized"))
	}

	nonce := data[8:20]
	ct := data[20:]

	key, err := backupKey(seed)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_wrong_words"))
	}

	if compressed {
		gr, err := gzip.NewReader(bytes.NewReader(plain))
		if err != nil {
			return nil, errors.New(i18n.T("keystore.err_gzip_decompress", err))
		}
		plain, err = io.ReadAll(gr)
		if err != nil {
			return nil, errors.New(i18n.T("keystore.err_gzip_read", err))
		}
	}

	ks := Keystore{mu: &sync.Mutex{}}
	if err := json.Unmarshal(plain, &ks); err != nil {
		return nil, errors.New(i18n.T("keystore.err_parse_json", err))
	}
	var extra struct {
		Siblings    []SiblingEntry      `json:"backup_siblings"`
		Invite      *Invite             `json:"backup_invite"`
		ModelOrigin *keymodel.DevicePub `json:"backup_model_origin"`
	}
	if err := json.Unmarshal(plain, &extra); err != nil {
		return nil, errors.New(i18n.T("keystore.err_parse_json", err))
	}
	ks.backupSiblings = extra.Siblings
	ks.backupInvite = extra.Invite
	if extra.ModelOrigin != nil {
		id := extra.ModelOrigin.ID()
		ks.RestoreOrigin = id[:]
	}

	// The origin device hosts this identity too: it becomes a known
	// device.
	if len(ks.DeviceID) > 0 && len(ks.DevicePub) > 0 {
		origin := DeviceRecord{DeviceID: append([]byte(nil), ks.DeviceID...), DevicePub: append([]byte(nil), ks.DevicePub...), Label: ks.DeviceLabel, RootAddress: !ks.AdditionalDevice, ModelDevice: extra.ModelOrigin}
		ks.KnownDevices = append(ks.KnownDevices, origin)
	}

	// This restore (24 words + file) is the BIRTH of an additional
	// device, unlike ImportFromMnemonic (just the 24 words, the total
	// disaster path, never touched here), here the file carries a
	// DeviceID/DevicePriv/DevicePub that belong to the backup's ORIGIN
	// device, never to this one: without regenerating them, two devices
	// would end up sharing the same DeviceID (duplicate device identity,
	// contrary to "one file = one device"). Regenerated
	// ALWAYS, unconditionally: even a restore done on the exact same
	// origin device (e.g. after a reinstall) is still a "new" device
	// from the keystore file's point of view.
	deviceID := make([]byte, 16)
	if _, err := rand.Read(deviceID); err != nil {
		return nil, errors.New(i18n.T("keystore.err_gen_device_id", err))
	}
	_, devicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	ks.DeviceID = deviceID
	ks.DevicePriv = []byte(devicePriv)
	ks.DevicePub = []byte(devicePriv.Public().(ed25519.PublicKey))
	ks.AdditionalDevice = true
	ks.resetModelDevice()

	// The trust state reached by the origin device is never inherited:
	// whoever holds the 24 words and the backup file (legitimate or
	// stolen, not distinguishable) gets a device every contact verifies
	// again. Nothing is assumed about the origin device (broken, lost,
	// stolen, or simply a second device).
	for i := range ks.Contacts {
		c := &ks.Contacts[i]
		c.Verified = false
		c.KnownDevicePub = nil
	}

	if _, err := ks.ensureModelLocked(time.Now().UTC().Unix()); err != nil {
		return nil, err
	}
	return &ks, nil
}

// backupKey derives the key of a backup file or animated QR backup from
// the seed of the 24 words.
func backupKey(seed []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, seed, nil, "neutrino-backup-v1", 32)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_hkdf", err))
	}
	return key, nil
}

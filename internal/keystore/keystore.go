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

// Package keystore is the encrypted slot file: identities, contacts and
// their device graphs, groups, the sibling network, the settings section,
// duress access, backups and the RAM vault for the root secrets.
package keystore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/argon2"

	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
	"neutrino/internal/transport"
)

const (
	// version is the current keystore format; migrateVersion upgrades
	// identities stored in an earlier one.
	version      = 6
	saltLen      = 16
	nonceLen     = 12
	keyLen       = 32
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MB
	argonThreads = 4
)

// Contact represents a contact in the keystore.
// Username is the contact's network name (immutable, used in the protocols).
// LocalName is the personal name the user chose for this contact
// (optional, local only, e.g. "Al" for a contact whose username is "Albert").
type Contact struct {
	Username  string `json:"username"`
	LocalName string `json:"local_name,omitempty"` // personal name, empty = use Username
	// IdentityPub is the contact's identity key (Ed25519, 32 bytes):
	// the key the contact is identified by everywhere, and the base of
	// the security code.
	IdentityPub []byte `json:"identity_pub"`
	// ReaddedAt is when the user added this contact again by hand after
	// deleting it, zero otherwise. A tombstone older than it no longer
	// applies, on this device and on every sibling the contact reaches
	// by sync (see Keystore.admitContactLocked).
	ReaddedAt time.Time `json:"readded_at,omitempty"`

	LastAckAt    time.Time `json:"last_ack_at"`             // local clock: last probe_ack received from this contact (zero = never)
	LastSeenAt   time.Time `json:"last_seen_at"`            // local clock: last time reached over TCP in a probe cycle (zero = never)
	Verified     bool      `json:"verified,omitempty"`      // full safety number comparison done out of band and confirmed by the user (see /sec-verify)
	IntroducedBy string    `json:"introduced_by,omitempty"` // display name of whoever introduced this contact via a card, at that time; empty = added directly (knock, QR, manual)
	// IntroducedByPub is the identity key of whoever introduced this
	// contact via a card, the introducer's identity; IntroducedBy only
	// labels it.
	IntroducedByPub []byte `json:"introduced_by_pub,omitempty"`
	// MLKEMPub is the contact's durable ML-KEM-768 encapsulation key
	// (1184 bytes), learned from the nu:// QR/URI at exchange time.
	MLKEMPub []byte `json:"mlkem_pub,omitempty"`

	// MLDSAPub is the contact's durable ML-DSA-65 signing public key
	// (1952 bytes packed). Learned from the nu:// QR/URI at exchange
	// time (same treatment as MLKEMPub above) and propagated via
	// root_rotate. Empty when the URI didn't carry it, until the QR is
	// re-exchanged: the parallel ML-DSA signatures remain
	// verifiable only with Ed25519 until then, never blocking.
	MLDSAPub []byte `json:"mldsa_pub,omitempty"`

	// KnownDevicePub is the Ed25519 half of the device this contact last
	// signed a room message with, updated on every valid message. A
	// device different from the last one only marks the message's
	// device tag, never a rejection. Distinct concept from
	// Keystore.KnownDevices (that one lists ONE'S OWN devices hosting
	// the identity; this one is for recognizing a CONTACT's device).
	KnownDevicePub []byte `json:"known_device_pub,omitempty"`

	// ModelRoot is the contact's identity root in the key model, from the
	// card it showed.
	ModelRoot *keymodel.RootPub `json:"model_root,omitempty"`

	// ModelGraph is the contact's device graph as this identity sees it.
	ModelGraph *keymodel.Graph `json:"model_graph,omitempty"`

	// ModelOldRoot and ModelOldGraph are the contact's root and graph
	// before the substitution this identity applied: the contact keeps
	// tagging and signing its knocks with them until it receives the
	// confirmation (root_rotate_ack), so they are still accepted until
	// a knock under the new root arrives.
	ModelOldRoot  *keymodel.RootPub `json:"model_old_root,omitempty"`
	ModelOldGraph *keymodel.Graph   `json:"model_old_graph,omitempty"`

	// ModelSubstitutions are the substitutions of the contact's root
	// received and not applied: without the endorsements of enough of its
	// devices, or concurrent; they wait for an out-of-band verification.
	ModelSubstitutions []keymodel.RootSubstitution `json:"model_substitutions,omitempty"`
}

// DisplayName returns the name to display: LocalName if set, otherwise Username.
func (c Contact) DisplayName() string {
	if c.LocalName != "" {
		return c.LocalName
	}
	return c.Username
}

// TrustLevel is a small trust level (unknown/marginal/full), derived
// from two independent facts already present on the contact, whether
// it was verified out of band (Verified) and whether it came from a
// third-party introduction (IntroducedBy), with no transitive trust
// computation: trust in the introducer doesn't automatically propagate
// to Verified, it remains just provenance information.
type TrustLevel int

const (
	// TrustDanger, explicit value -1, below TrustUnknown: a danger in
	// the contact's device graph (Contact.InDanger) overrides any other level
	// computed from Verified/IntroducedBy, even the highest
	// (TrustVerifiedIntroduced), see TrustLevel() below. As a trust
	// VALUE it's the lowest possible; as URGENCY for the user it must be
	// treated with higher priority than a simply unverified contact
	// (TrustUnknown/TrustIntroduced) in every list/picker, a never
	// verified contact is normal, one with a key conflict is an anomaly.
	TrustDanger             TrustLevel = iota - 1
	TrustUnknown                       // never verified, direct provenance (knock, QR, manual)
	TrustIntroduced                    // introduced by another contact, not yet verified in person
	TrustVerified                      // verified in person (/sec-verify), direct provenance
	TrustVerifiedIntroduced            // verified in person, but originally introduced by a third party
)

// TrustLevel computes the contact's trust level from its persisted
// fields. A danger in the contact's device graph ALWAYS overrides,
// before evaluating Verified/IntroducedBy, see TrustDanger above.
func (c Contact) TrustLevel() TrustLevel {
	if c.InDanger() {
		return TrustDanger
	}
	switch {
	case c.Verified && c.IntroducedBy != "":
		return TrustVerifiedIntroduced
	case c.Verified:
		return TrustVerified
	case c.IntroducedBy != "":
		return TrustIntroduced
	default:
		return TrustUnknown
	}
}

// RootTag returns the last 8 hex digits of the ID of the contact's
// identity root, empty while its root is unknown.
func (c Contact) RootTag() string {
	if c.ModelRoot == nil {
		return ""
	}
	id := c.ModelRoot.ID()
	h := hex.EncodeToString(id[:])
	return h[len(h)-8:]
}

// InDanger reports whether, from the contact's graph, someone else may
// speak as the contact: a device still to confirm, a contested device
// that spoke while contested, or a substitution of its identity's key
// waiting for the out-of-band choice.
func (c Contact) InDanger() bool {
	if len(c.ModelSubstitutions) > 0 {
		return true
	}
	return c.ModelGraph != nil && c.ModelGraph.Danger(time.Now().UTC().Unix())
}

// DeviceRecord describes a device known to (also) host this same
// identity, learned through "indoor" sync (LAN). It never lists the
// other identities present on that device.
type DeviceRecord struct {
	DeviceID  []byte    `json:"device_id"`
	DevicePub []byte    `json:"device_pub"` // device's Ed25519 pubkey (32 bytes)
	Label     string    `json:"label,omitempty"`
	AddedAt   time.Time `json:"added_at"`
	// RootAddress reports that the device publishes at the address of
	// the identity's root key (the device the identity was created on),
	// not at the one derived from its DeviceID.
	RootAddress bool `json:"root_address,omitempty"`
	// ModelDevice is the device's key for the identity in the key model:
	// its identity address derives from it.
	ModelDevice *keymodel.DevicePub `json:"model_device,omitempty"`
	// ModelCerts, only in the record a device sends of itself, are the
	// certificates of its own graph: the receiving sibling adds them to
	// its own.
	ModelCerts []keymodel.DeviceCert `json:"model_certs,omitempty"`
	// ModelValid, only in the record a device sends of itself, lists the
	// devices of the identity it holds valid, signed by its device key: the
	// receiving sibling keeps it (ConfirmHintFor).
	ModelValid *keymodel.ValidView `json:"model_valid,omitempty"`
	// Binding binds ModelDevice to the device's file device; set by the
	// device itself and relayed unchanged.
	Binding *DeviceBinding `json:"binding,omitempty"`
}

// DeletedContact is a permanent tombstone for a contact deleted by this
// identity, on any of its sibling devices, see
// Keystore.DeletedContacts.
type DeletedContact struct {
	IdentityPub []byte    `json:"identity_pub"`
	DeletedAt   time.Time `json:"deleted_at"`
	// ReaddedAt is the latest manual re-add of the contact. The row
	// applies only while DeletedAt is after ReaddedAt (a later deletion
	// applies again, a later re-add lifts it).
	ReaddedAt time.Time `json:"readded_at,omitempty"`
	// ConfirmedSiblings lists the DeviceIDs (from KnownDevices) known to
	// have already adopted this same tombstone, never this device's
	// own DeviceID, which is implicitly always confirmed. Grows only.
	ConfirmedSiblings [][]byte `json:"confirmed_siblings,omitempty"`
}

// SavedGroupMember is a member of a locally saved group.
type SavedGroupMember struct {
	Username    string `json:"username"`
	IdentityPub []byte `json:"identity_pub"` // Ed25519 pubkey (32 bytes)
}

// SavedGroup is a chat group with a known membership, saved locally.
// The secret is NOT saved: it's regenerated on every session.
// LocalName is the user's personal name for this group (may differ between members).
// GroupID is the stable identifier shared by all members.
type SavedGroup struct {
	LocalName string             `json:"local_name"`
	GroupID   string             `json:"group_id"`
	Members   []SavedGroupMember `json:"members"`
}

// Keystore holds the local identity, contacts and saved groups.
// In memory it's plaintext; on disk it's encrypted with Argon2id + AES-256-GCM.
//
// A keystore file can hold several independent identities (each with
// its own Username/IdentityKey/Contacts/SavedGroups), each in its own
// slot (UnlockedSlot); a Keystore is always the content of one slot.
type Keystore struct {
	Version  int    `json:"version"`
	Username string `json:"username"`
	// IdentityKey/MLKEMKey/MLDSAKey are the identity key and its
	// companions, by which the contacts know the identity (the hidden
	// service and the knocks use the device key, ModelDeviceKey). It
	// never authenticates the WebSocket handshake: that role belongs to
	// the device keys. On a replacement of the identity key the previous
	// key stays in the Old* vault below until every contact and device
	// has confirmed; each contact receives the substitution of the root,
	// confirmed by the identity's devices (root_rotate).
	// They stay encrypted in the RAM vault (vaultBytes): their public
	// halves are computed once (pub), the private ones opened only for
	// the operations that sign with the root (SecretAccess).
	IdentityKey vaultBytes `json:"identity_key"` // current Ed25519 private key (64 bytes)
	MLKEMKey    vaultBytes `json:"mlkem_key,omitempty"`
	MLDSAKey    vaultBytes `json:"mldsa_key,omitempty"`

	// pub holds the public halves of the keys above and of the roots.
	pub *rootPubs

	// OldIdentityKey/OldMLKEMKey/OldMLDSAKey, temporary vault of the
	// PREVIOUS root, retained ONLY for the propagation window of a
	// replacement of the identity key, not for hosting
	// (the new root is already live in IdentityKey/MLKEMKey/MLDSAKey
	// above as soon as rotation starts), but to declare the old key in
	// the announcements still outbound toward those who haven't
	// confirmed yet (see applyRootRotate/probeContacts) and to sign the
	// rotation blobs to the other devices hosting the identity
	// (EmitRootRotations). Cleared only by MaybeFinalizeRootRotation when both
	// pending lists below are empty, no time-based expiry.
	OldIdentityKey vaultBytes `json:"old_identity_key,omitempty"`
	OldMLKEMKey    vaultBytes `json:"old_mlkem_key,omitempty"`
	OldMLDSAKey    vaultBytes `json:"old_mldsa_key,omitempty"`

	// RootRotationPendingContacts lists the identity keys of contacts not
	// yet confirmed (root_rotate_ack) for the latest in-progress root
	// rotation: retried on every probe cycle toward whoever appears online, no expiry, no
	// forced closure.
	RootRotationPendingContacts [][]byte `json:"root_rotation_pending_contacts,omitempty"`

	// RootRotationPendingDevices lists the DeviceIDs of the other
	// devices hosting the identity (KnownDevices) not yet known to hold
	// the new root of the latest in-progress root rotation: confirmed by
	// an identity update of theirs that opens under the new root. They
	// receive the new private material in full (a rotation blob
	// encrypted to their device key, EmitRootRotations), not just an
	// announcement: unlike a contact, they share the exact same root
	// bit-for-bit. A device outside the sibling network leaves the list.
	RootRotationPendingDevices [][]byte `json:"root_rotation_pending_devices,omitempty"`

	// DeviceID identifies the keystore FILE, not the physical hardware.
	// For a real identity it lives in the file-level devices section
	// (devices_section.go), created once with the file and shared by
	// every real identity in it: here it is only an in-memory copy,
	// filled at unlock and never written to the slot. Duress, which
	// cannot read the devices section, keeps its own in its slot. Never
	// rotates with IdentityKey/MLKEMKey, a device survives an identity
	// rotation.
	//
	// DevicePriv/DevicePub are per identity, stored in the slot: the
	// Ed25519 half of this device's key for the identity (ModelDeviceKey),
	// so every device-level record names the same device
	// (Contact.KnownDevicePub on the contacts' side).
	DeviceID   []byte `json:"device_id,omitempty"`
	DevicePriv []byte `json:"device_priv,omitempty"` // Ed25519 private, 64 bytes
	DevicePub  []byte `json:"device_pub,omitempty"`  // Ed25519 public, 32 bytes

	// AdditionalDevice, false for D1 (an identity created here with
	// New(), or restored from a bare 24 words with ImportFromMnemonic,
	// the total-disaster path, canonical address unchanged). true for an
	// additional device (D2, D3...) born from ImportFromBackupFile (24
	// words + file), the "birth" of THIS device, which at that point
	// receives a fresh DeviceID (never cloned from the backup, see
	// ImportFromBackupFile) and its own device key, from which its
	// address derives.
	AdditionalDevice bool `json:"additional_device,omitempty"`

	// DeviceLabel is the name the user chose for THIS device (e.g.
	// "Galaxy S22", "work laptop"), the same role as Contact.LocalName
	// but for a device, not a contact. File-level like DeviceID: for a
	// real identity an in-memory copy of the devices section's value,
	// for duress its own copy in its slot, kept equal by
	// UnlockedSlot.SaveDeviceLabel. Asked at first startup (wizard, a
	// new file's first identity, never for a second identity added
	// with add-identity, which shares the same device) and always
	// renamable (`/dev-label`).
	// Without a name chosen by the user, a device's only identifier is
	// its DeviceID (16 random bytes): two or three different devices
	// would become indistinguishable on screen, the reason the name
	// choice isn't optional in the wizard. Transmitted to the other
	// side of an "indoor" sync (DeviceRecord.Label) so a device knows
	// the names of the OTHER devices of the same identity, not just its
	// own.
	DeviceLabel string `json:"device_label,omitempty"`

	// LockSecret/LockSecretIsPIN/LockDuressMarker/LockDuressPosition,
	// the interface lock on inactivity. File-level like
	// DeviceLabel/DeviceID (same propagation treatment to siblings):
	// the lock concerns the whole process's session, not a single
	// identity. Ordinary fields inside the keystore's already-encrypted
	// blob, NOT a separate Argon2id verifier like DuressConfig: the
	// check always happens AFTER the keystore is already decrypted in
	// RAM (never at bootstrap), so a direct comparison is already
	// instant, as needed for a lock unlocked far more often than the
	// keystore's real password.
	//
	// LockSecret is NEVER derived from the keystore's real password or
	// from the duress password, an independent secret (a numeric PIN
	// on Android, a PIN or free-choice password on desktop). Empty =
	// lock not configured (feature disabled).
	LockSecret string `json:"lock_secret,omitempty"`

	// LockSecretIsPIN distinguishes the applicable rules: true for a
	// numeric PIN (native character+position duress, see
	// LockDuressMarker/LockDuressPosition below), false for a desktop
	// free-choice password (no native duress, the lock's duress in
	// that case coincides with the decoy password,
	// UnlockedSlot.CandidateIsDuressPassword, shared with the initial
	// unlock).
	LockSecretIsPIN bool `json:"lock_secret_is_pin,omitempty"`

	// LockDuressMarker/LockDuressPosition, native duress for a PIN
	// only: one extra character, inserted at the configured position
	// inside LockSecret, triggers duress. LockDuressPosition encoding: 1
	// = before the first character (at the start); 0 = after the last
	// character (at the end); a value N (2..PIN length) = right before
	// the Nth character of the real PIN. Ignored when LockSecretIsPIN
	// is false.
	LockDuressMarker   string `json:"lock_duress_marker,omitempty"`
	LockDuressPosition int    `json:"lock_duress_position,omitempty"`

	// KnownDevices lists the devices known to (also) host this identity
	// (learned through "indoor" sync), the targets of the device_sync
	// channel (root rotation propagation, remote contact-list sync).
	// Distinct from the file's sibling list in the devices section,
	// which remote_nuke uses.
	KnownDevices []DeviceRecord `json:"known_devices,omitempty"`

	// DeletedContacts is the permanent list of tombstones for contacts
	// this identity has deleted, on any of its sibling devices, never
	// removed, regardless of how many KnownDevices have confirmed one
	// (ConfirmedSiblings): a sibling device unknown at deletion time can
	// surface later still holding a live copy, so a row must stay
	// available to block it indefinitely, not just until the
	// currently-known siblings confirm.
	DeletedContacts []DeletedContact `json:"deleted_contacts,omitempty"`

	Contacts    []Contact    `json:"contacts"`
	SavedGroups []SavedGroup `json:"saved_groups,omitempty"`

	// SlotPendingNoise/ContactPendingIdx/ContactMirrorDuressIdx/
	// DuressAccess are the N-slot keystore's bookkeeping fields, kept
	// inside the identity's own already-encrypted content, never as
	// file-level plaintext metadata.
	//
	// SlotPendingNoise is set only on the shared duress identity: a
	// plausible-looking growth pool (see growth_pool.go) unrelated to
	// the real one, which lives in the devices section
	// (DeviceSection.SlotPool). The real one is never placed here:
	// otherwise a holder of only the duress password could subtract
	// its pending count from the file's total slot count, always
	// visible to anyone with the raw file, and learn exactly how many
	// real identities exist. Empty on a real identity.
	SlotPendingNoise growthPool `json:"slot_pending_noise,omitempty"`

	// ContactPendingIdx is the growth pool over this identity's own
	// still-empty Contact placeholder indices (see
	// slot_mirror_contact.go), on a real identity, its own pool; on
	// duress, the AGGREGATE pool mirroring every real identity combined
	// (duress is the single shared decoy).
	ContactPendingIdx growthPool `json:"contact_pending_idx,omitempty"`

	// UpdateHash is the hash of this identity's state last sent to, or
	// received from, the sibling devices (identity update).
	UpdateHash []byte `json:"update_hash,omitempty"`

	// ModelRootSeed is the seed of the identity root in the key model:
	// the identity key's seed when the identity was created or restored
	// from the 24 words. A rotation of the identity key leaves it as is.
	ModelRootSeed vaultBytes `json:"model_root_seed,omitempty"`

	// ModelRootTags keeps the root's knock tag toward each device (root
	// ID and device ID), computed once: later knocks toward that device
	// do not open the root's private key.
	ModelRootTags map[string][]byte `json:"model_root_tags,omitempty"`

	// ModelDeviceKey is this device's key for the identity in the key
	// model (keymodel.DeviceKey): a hybrid signing pair and a hybrid
	// encryption pair, random, never derived from the root, never in a
	// backup and never sent to the siblings.
	ModelDeviceKey []byte `json:"model_device_key,omitempty"`

	// ModelGraph is the identity's own device graph in the key model, as
	// this device sees it.
	ModelGraph *keymodel.Graph `json:"model_graph,omitempty"`

	// ModelSubstitution is the substitution of the identity's root in
	// progress, announced to the contacts until each applies it; with it,
	// ModelOldRootSeed and ModelOldGraph keep the root replaced and its
	// graph, the identity a contact that has not applied it still knows.
	ModelSubstitution *keymodel.RootSubstitution `json:"model_substitution,omitempty"`
	ModelOldRootSeed  vaultBytes                 `json:"model_old_root_seed,omitempty"`
	ModelOldGraph     *keymodel.Graph            `json:"model_old_graph,omitempty"`

	// ModelRenewal is this device's latest renewal of its certificate,
	// sent to the contacts in the probes.
	ModelRenewal *keymodel.Renewal `json:"model_renewal,omitempty"`

	// ModelKnownBy lists the devices (key ID in hex) a knock was received
	// from: they know this device, so knocks to them use the tag between
	// the two devices instead of the root's.
	ModelKnownBy map[string]bool `json:"model_known_by,omitempty"`

	// ModelEntered records, for each device of the own graph (key ID in
	// hex), when this device first saw it, by its own clock: a seizure
	// declaration lists as legitimate only the devices seen before the
	// seizure (Graph.LegitBefore). A device never seen live, such as one
	// inherited from a backup, is noted when first saved, which is later
	// than its real entry: the prudent side.
	ModelEntered map[string]int64 `json:"model_entered,omitempty"`

	// ModelDecided lists the items of the own identity this device
	// decided (signed, applied or refused): a contact forwarding them
	// again does not show them as new.
	ModelDecided []keymodel.KeyID `json:"model_decided,omitempty"`

	// ModelKept lists, for a device of the own identity (key ID in hex),
	// the removal requests of other devices on it (item and time) this
	// device answered "in use" with its code: it keeps sending it the
	// identity's updates while they are the only ones. Local to this
	// device, never sent to the siblings.
	ModelKept map[string][]string `json:"model_kept,omitempty"`

	// ModelRestoreAsk: this device was restored with no other device of
	// the identity left; the questions on the state of the identity's
	// devices are still to ask.
	ModelRestoreAsk bool `json:"model_restore_ask,omitempty"`
	// RestoreOrigin is the key ID of the device that made the backup this
	// device was restored from with the file, so the questions after the
	// restore tell it apart; cleared once they are answered.
	RestoreOrigin []byte `json:"restore_origin,omitempty"`
	// ModelAwaitConfirm records, at a restore from the 24 words alone
	// whose user answered that other devices of the identity are left,
	// that this device is to confirm although its graph holds only
	// itself: it sends its sibling card until its graph holds another
	// valid device.
	ModelAwaitConfirm bool `json:"model_await_confirm,omitempty"`

	// OnForwarded, when set, receives the items of the own identity a
	// contact forwarded that are new for this device; called on a
	// goroutine of its own.
	OnForwarded func([]Forwarded) `json:"-"`

	// OnContactRoot, when set, receives every substitution of a
	// contact's root this device applied or keeps waiting; called on a
	// goroutine of its own.
	OnContactRoot func(ContactRootChange) `json:"-"`

	// OnContactToConfirm, if set, is called with the name and identity
	// key of a contact whose new device, which no other device of the
	// contact introduced, asks to be confirmed out of band.
	OnContactToConfirm func(name string, pub []byte) `json:"-"`

	// OnClockSuspect, if set, is called with the difference in minutes
	// when this device has refused for the time the renewals of at least
	// two different contacts: its own clock is likely wrong.
	OnClockSuspect func(minutes int64) `json:"-"`

	// roomMembers holds, per open room (group ID), the members shown by
	// its host that are neither this identity nor a contact: their root
	// and the device they are connected with. RAM only, dropped when the
	// room closes (ForgetRoom); their knocks are accepted only to report
	// a member in danger.
	roomMembers map[string][]roomMember

	// clockRefused holds, per contact (hex identity key), the difference
	// of the last renewal refused for the time; clockReports, per
	// contact, the difference it reported in a probe_ack; clockShown the
	// warnings already shown in this run. Never saved.
	clockRefused map[string]int64
	clockReports map[string]int64
	clockShown   map[string]bool

	// renamed maps, for this run, the identity key a contact had before
	// replacing its root to the one it has now: a check bound to the old
	// key, such as a room's host, resolves to the contact.
	renamed map[shared.HexKey][]byte

	// netKind is the network addresses are computed for (SetNetKind).
	netKind transport.Kind

	// RootRotationSentDevices lists the pending devices of the current
	// root rotation a rotation blob was already stored for.
	RootRotationSentDevices [][]byte `json:"root_rotation_sent_devices,omitempty"`
	// UpdateEmittedAt is when this device last emitted the identity's
	// state to the siblings: the state is emitted again, unchanged, once
	// half of sibling_update_expiry has passed, so a sibling never keeps
	// only an expired copy.
	UpdateEmittedAt time.Time `json:"update_emitted_at,omitempty"`
	// SiblingCardHash is the hash of the sibling card this device last
	// emitted for the identity while still to confirm in it, and
	// SiblingCardAt when: the card is emitted again when it changes, or
	// unchanged once half of sibling_update_expiry has passed.
	// OwnBinding is the binding of this device's record for the
	// identity, signed again when the root or the file device key
	// changes.
	OwnBinding      *DeviceBinding `json:"own_binding,omitempty"`
	SiblingCardHash []byte         `json:"sibling_card_hash,omitempty"`
	SiblingCardAt   time.Time      `json:"sibling_card_at,omitempty"`
	// UpdateRecipientIDs are the IDs of the identity's devices the last
	// update this device emitted was sealed for.
	UpdateRecipientIDs []string `json:"update_recipient_ids,omitempty"`

	// ContactMirrorDuressIdx maps one of THIS identity's own Contacts
	// indices (key) to the duress Contacts index that mirrors it
	// (value), populated only on real identities, consulted when a
	// real contact is deleted (see slot_mirror_contact.go,
	// EmptyMirroredContact) to find and identically empty the matching
	// duress contact. Meaningless on duress itself (duress has no "its
	// own real contacts" to mirror elsewhere).
	ContactMirrorDuressIdx map[int]int `json:"contact_mirror_duress_idx,omitempty"`

	// DuressAccess is K_i_duress sealed directly under this identity's
	// own K_i on a real identity (available in RAM as soon as this
	// identity's own login succeeds, no further
	// password needed at trigger-time, see duress_access.go). On
	// duress itself, random noise of the identical shape (see
	// DuressAccessField's doc comment), duress has no further duress
	// to reach.
	DuressAccess DuressAccessField `json:"duress_access,omitempty"`

	// SettingsAccess is the file-level settings key K_settings sealed
	// under this identity's own K_i, on every real identity and on
	// duress alike (see settings_section.go): any successful login
	// reaches the file's single encrypted settings section, which lives
	// outside every slot. On a noise slot's filler, random bytes of the
	// identical shape.
	SettingsAccess SettingsAccessField `json:"settings_access,omitempty"`

	// DevicesAccess is the file-level devices key K_devices sealed under
	// this identity's own K_i, only on real identities (see
	// devices_section.go). On duress and on a noise slot's filler,
	// random bytes of the identical shape.
	DevicesAccess SettingsAccessField `json:"devices_access,omitempty"`

	// IsDuress marks the shared decoy identity itself, so the running
	// process can tell its own role apart once logged in (real
	// identities carry the default false), visible only to whoever
	// already decrypted this specific identity's own content with its
	// own password, so it adds nothing to what that password already
	// reveals.
	IsDuress bool `json:"is_duress,omitempty"`

	// BackupName is the name last given to this identity's backup file
	// (BackupFileName), proposed at the next backup.
	BackupName string `json:"backup_name,omitempty"`

	// mu protects Contacts and the rotation state (IdentityKey/
	// OldIdentityKey/MLKEMKey/OldMLKEMKey/MLDSAKey/OldMLDSAKey/
	// RootRotationPendingContacts/RootRotationPendingDevices) against
	// concurrent access: the package is reached by concurrent
	// goroutines (the knock opener passed to server.RunOnListener runs
	// on an HTTP goroutine for every incoming knock, while AddContact/DeleteContactByPub/StartRootRotation
	// run on the UI goroutine or an event-driven rotation goroutine).
	// Not serialized.
	mu *sync.Mutex
	// backupSiblings are the sibling entries carried by the backup this
	// keystore was restored from, adopted by CreateFile. Not serialized.
	backupSiblings []SiblingEntry
	// backupInvite is the invitation carried by that backup, which signs
	// this device's own sibling entry in CreateFile once opened with the
	// origin's network password. Not serialized.
	backupInvite *Invite
	// restoreHeard: a contact has answered with what it knows of this
	// identity since the start. Not serialized.
	restoreHeard bool
	// validViews holds, by device key, the latest view of the valid
	// devices each sibling signed (DeviceRecord.ModelValid); RAM only.
	validViews map[keymodel.KeyID]keymodel.ValidView
	// ownValidView is this device's latest signed view of the valid
	// devices, signed again only when that list changes; RAM only.
	ownValidView *keymodel.ValidView
	// knockSeen holds, until when, the fingerprints of the knocks opened
	// (knockKey): a copy within knockMaxAge is dropped; RAM only.
	knockSeen map[[32]byte]int64
}

// BackupOrigin returns the label of the device that made the backup this
// keystore was restored from, when the backup can bring this device into
// that device's sibling network (OpenBackupInvite).
func (ks *Keystore) BackupOrigin() (label string, ok bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if len(ks.backupSiblings) == 0 || ks.backupInvite == nil {
		return "", false
	}
	label = ks.backupInvite.IssuerLabel
	if label == "" {
		label = ks.backupSiblings[0].Label
	}
	return label, true
}

// OpenBackupInvite opens the backup's invitation with the network
// password of the device that made it; ErrNetPassword if wrong.
func (ks *Keystore) OpenBackupInvite(password string) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.backupInvite == nil {
		return ErrNetPassword
	}
	return ks.backupInvite.OpenKey(password)
}

// RestoredAllLost records the answer "no other device of this identity
// is left" at a restore: this device stays out of the backup's sibling
// network, and the questions on the state of the identity's devices are
// asked once the contacts have answered (ModelRestoreAsk).
func (ks *Keystore) RestoredAllLost() {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.backupInvite = nil
	ks.ModelRestoreAsk = true
}

// RestoredWithOthers records the answer "other devices of this identity
// are left" at a restore: when the graph holds no other device (the 24
// words alone), this device sends its sibling card as a device to
// confirm (ModelAwaitConfirm).
func (ks *Keystore) RestoredWithOthers() {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.ModelGraph != nil && len(ks.ModelGraph.Devices()) > 1 {
		return
	}
	ks.ModelAwaitConfirm = true
}

// New returns an empty keystore with a new Ed25519 identity key, a new
// durable ML-KEM-768 decapsulation key, and a new device-level
// DeviceID/signing key; a second identity added to an existing file
// (UnlockedSlot.AddRealIdentity) takes the file's device instead.
func New(username string) (*Keystore, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_gen_identity_key", err))
	}
	mlkemDK, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_gen_mlkem_key", err))
	}
	mldsaSeed := make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(mldsaSeed); err != nil {
		return nil, errors.New(i18n.T("keystore.err_gen_mldsa_key", err))
	}
	deviceID := make([]byte, 16)
	if _, err := rand.Read(deviceID); err != nil {
		return nil, errors.New(i18n.T("keystore.err_gen_device_id", err))
	}
	_, devicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New(i18n.T("keystore.err_gen_device_key", err))
	}
	ks := &Keystore{
		Version:     version,
		Username:    username,
		IdentityKey: newVaultBytes([]byte(priv)),
		MLKEMKey:    newVaultBytes(mlkemDK.Bytes()),
		MLDSAKey:    newVaultBytes(mldsaSeed),
		DeviceID:    deviceID,
		DevicePriv:  []byte(devicePriv),
		DevicePub:   []byte(devicePriv.Public().(ed25519.PublicKey)),
		mu:          &sync.Mutex{},
	}
	if _, err := ks.EnsureModel(time.Now()); err != nil {
		return nil, err
	}
	return ks, nil
}

// IdentityPubKey returns the local identity's Ed25519 public key.
func (ks *Keystore) IdentityPubKey() ed25519.PublicKey {
	return ks.pubs().identity
}

// OwnDeviceRecord returns this device's record as sent to the other
// devices of the identity.
func (ks *Keystore) OwnDeviceRecord() DeviceRecord {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return DeviceRecord{
		DeviceID:    append([]byte(nil), ks.DeviceID...),
		DevicePub:   append([]byte(nil), ks.DevicePub...),
		Label:       ks.DeviceLabel,
		RootAddress: !ks.AdditionalDevice,
		ModelDevice: ks.modelDevicePubLocked(),
		ModelCerts:  ks.ownCertsLocked(),
		ModelValid:  ks.ownValidViewLocked(),
	}
}

// applyNewRootLocked is the common core of StartRootSubstitution (key
// generated here) and AdoptRootRotation (key received from a sibling
// device), the caller must already hold ks.mu. Stashes the current
// root into the Old* vaults, applies the new one, repopulates
// RootRotationPendingContacts/RootRotationPendingDevices from THIS
// device's own contact list/KnownDevices (independent of the ones held
// by whoever originated the rotation, this device behaves exactly like
// the device that started the rotation).
func (ks *Keystore) applyNewRootLocked(newIdentityKey, newMLKEMKey, newMLDSAKey []byte) {
	ks.OldIdentityKey, ks.OldMLKEMKey, ks.OldMLDSAKey = ks.IdentityKey, ks.MLKEMKey, ks.MLDSAKey
	ks.setIdentityKeysLocked(append([]byte(nil), newIdentityKey...), append([]byte(nil), newMLKEMKey...), append([]byte(nil), newMLDSAKey...))

	pendingContacts := make([][]byte, 0, len(ks.Contacts))
	for _, c := range ks.Contacts {
		pendingContacts = append(pendingContacts, append([]byte(nil), c.IdentityPub...))
	}
	ks.RootRotationPendingContacts = pendingContacts

	pendingDevices := make([][]byte, 0, len(ks.KnownDevices))
	for _, d := range ks.KnownDevices {
		pendingDevices = append(pendingDevices, append([]byte(nil), d.DeviceID...))
	}
	ks.RootRotationPendingDevices = pendingDevices
	ks.RootRotationSentDevices = nil
}

// AckRootRotationContact removes the contact with identity key pub from
// RootRotationPendingContacts
// on receiving a valid root_rotate_ack, returns false if it wasn't
// there (a late/duplicate ack, harmless). Internally calls
// MaybeFinalizeRootRotation.
func (ks *Keystore) AckRootRotationContact(pub []byte) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, p := range ks.RootRotationPendingContacts {
		if bytes.Equal(p, pub) {
			ks.RootRotationPendingContacts = append(ks.RootRotationPendingContacts[:i], ks.RootRotationPendingContacts[i+1:]...)
			ks.maybeFinalizeRootRotationLocked()
			return true
		}
	}
	return false
}

// AckRootRotationDevice removes deviceID from RootRotationPendingDevices
// on receiving a valid device_sync_ack, same semantics as
// AckRootRotationContact.
func (ks *Keystore) AckRootRotationDevice(deviceID []byte) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, d := range ks.RootRotationPendingDevices {
		if bytes.Equal(d, deviceID) {
			ks.RootRotationPendingDevices = append(ks.RootRotationPendingDevices[:i], ks.RootRotationPendingDevices[i+1:]...)
			ks.maybeFinalizeRootRotationLocked()
			return true
		}
	}
	return false
}

// MaybeFinalizeRootRotation clears the Old* vaults ONLY when both
// pending lists are empty (rotation confirmed by every contact and
// every sibling device), no time-based expiry, consistent with the
// absence of a forced closure (see the comment on StartRootRotation).
func (ks *Keystore) MaybeFinalizeRootRotation() {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.maybeFinalizeRootRotationLocked()
}

func (ks *Keystore) maybeFinalizeRootRotationLocked() {
	if len(ks.RootRotationPendingContacts) == 0 && len(ks.RootRotationPendingDevices) == 0 {
		ks.OldIdentityKey = vaultBytes{}
		ks.OldMLKEMKey = vaultBytes{}
		ks.OldMLDSAKey = vaultBytes{}
		ks.ModelSubstitution = nil
		ks.ModelOldRootSeed = vaultBytes{}
		ks.ModelOldGraph = nil
		ks.pubs().reset()
	}
}

// RootRotationPendingSnapshot returns copies of RootRotationPendingContacts
// and RootRotationPendingDevices, contacts and sibling devices that
// haven't confirmed the latest root rotation yet.
func (ks *Keystore) RootRotationPendingSnapshot() ([][]byte, [][]byte) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	contacts := make([][]byte, len(ks.RootRotationPendingContacts))
	for i, p := range ks.RootRotationPendingContacts {
		contacts[i] = append([]byte(nil), p...)
	}
	devices := make([][]byte, len(ks.RootRotationPendingDevices))
	for i, d := range ks.RootRotationPendingDevices {
		devices[i] = append([]byte(nil), d...)
	}
	return contacts, devices
}

// OldIdentityPub returns the public key of the identity key being
// replaced, nil without a replacement in progress.
func (ks *Keystore) OldIdentityPub() ed25519.PublicKey {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	var out ed25519.PublicKey
	ks.OldIdentityKey.open(func(priv []byte) {
		if len(priv) == ed25519.PrivateKeySize {
			out = append(ed25519.PublicKey(nil), priv[32:]...)
		}
	})
	return out
}

// RootRotationInProgress reports whether a continuity root rotation is
// currently in progress (at least one contact or sibling device not yet
// confirmed), used both by the caller that must decide whether to
// start a new one, and by tests.
func (ks *Keystore) RootRotationInProgress() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.OldIdentityKey.isSet()
}

// MLDSAPubBytes returns the network identity's ML-DSA-65 public key
// already packed (1952 bytes, mldsa65.PublicKeySize), ready for the
// identity URI/QR. nil if MLDSAKey is absent.
func (ks *Keystore) MLDSAPubBytes() []byte {
	return ks.pubs().mldsa
}

// MLKEMPubBytes returns the public ML-KEM-768 encapsulation key (1184
// bytes) derived from the durable decapsulation key, nil if absent.
func (ks *Keystore) MLKEMPubBytes() []byte {
	return ks.pubs().mlkem
}

// DeviceIDHex returns the file's DeviceID in hexadecimal, for display
// (e.g. /dev-list), empty string if absent.
func (ks *Keystore) DeviceIDHex() string {
	if len(ks.DeviceID) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", ks.DeviceID)
}

// DevicePrivKey returns the identity's device Ed25519 private key.
func (ks *Keystore) DevicePrivKey() ed25519.PrivateKey {
	if len(ks.DevicePriv) == 0 {
		return nil
	}
	return ed25519.PrivateKey(ks.DevicePriv)
}

// DevicePubKey returns the identity's device Ed25519 public key.
func (ks *Keystore) DevicePubKey() ed25519.PublicKey {
	if len(ks.DevicePub) == 0 {
		return nil
	}
	return ed25519.PublicKey(ks.DevicePub)
}

// SetDeviceLabel sets THIS device's name (e.g. "Galaxy S22"). The
// caller saves afterward (UnlockedSlot.SaveDeviceLabel).
func (ks *Keystore) SetDeviceLabel(label string) {
	ks.DeviceLabel = label
}

// SetLockSecret sets (or replaces) the interface lock's secret, isPIN
// true for a numeric PIN (native character+position duress,
// marker/position below), false for a desktop free-choice password
// (marker/position ignored, the lock's duress coincides with the decoy
// password, UnlockedSlot.CandidateIsDuressPassword). The caller saves
// the slot afterward.
func (ks *Keystore) SetLockSecret(secret string, isPIN bool, duressMarker string, duressPosition int) {
	ks.LockSecret = secret
	ks.LockSecretIsPIN = isPIN
	ks.LockDuressMarker = duressMarker
	ks.LockDuressPosition = duressPosition
}

// ClearLockSecret disables the interface lock (no secret configured).
func (ks *Keystore) ClearLockSecret() {
	ks.SetLockSecret("", false, "", 0)
}

// HasLockSecret reports whether the interface lock is configured.
func (ks *Keystore) HasLockSecret() bool {
	return ks.LockSecret != ""
}

// LockCheckResult is the outcome of comparing a candidate input against
// the lock's secret, see CheckLockSecret.
type LockCheckResult int

const (
	LockCheckWrong LockCheckResult = iota
	LockCheckOK
	LockCheckDuress
)

// CheckLockSecret compares candidate against the configured lock secret
// (LockSecret) and, if it's a PIN, against its native duress variant
// (candidate with one extra character at the configured position, see
// LockDuressPosition). Never compares against the decoy password
// (UnlockedSlot.CandidateIsDuressPassword), that comparison stays the
// caller's responsibility, kept separate by design.
func (ks *Keystore) CheckLockSecret(candidate string) LockCheckResult {
	if ks.LockSecret == "" {
		return LockCheckWrong
	}
	if candidate == ks.LockSecret {
		return LockCheckOK
	}
	if !ks.LockSecretIsPIN || ks.LockDuressMarker == "" {
		return LockCheckWrong
	}
	if stripped, ok := stripDuressMarker(candidate, ks.LockDuressMarker, ks.LockDuressPosition); ok && stripped == ks.LockSecret {
		return LockCheckDuress
	}
	return LockCheckWrong
}

// stripDuressMarker removes the marker character from candidate at the
// position encoded by position (1 = at the start, 0 = at the end, N =
// right before the Nth character of candidate WITHOUT the marker, see
// the comment on LockDuressPosition) and returns the resulting string.
// ok is false if candidate doesn't have the expected length
// (len(real)+1) or the character at that position isn't the marker.
func stripDuressMarker(candidate, marker string, position int) (string, bool) {
	cr := []rune(candidate)
	mr := []rune(marker)
	if len(mr) != 1 || len(cr) == 0 {
		return "", false
	}
	var idx int
	switch {
	case position == 1:
		idx = 0
	case position == 0:
		idx = len(cr) - 1
	case position >= 2 && position <= len(cr)-1:
		idx = position - 1
	default:
		return "", false
	}
	if cr[idx] != mr[0] {
		return "", false
	}
	return string(append(append([]rune{}, cr[:idx]...), cr[idx+1:]...)), true
}

// AddContact adds or updates a contact in the keystore. Deduplication
// by IdentityPub, a contact's real unique identity, never by Username:
// two contacts can legitimately share the same self-declared username
// (e.g. a contact did a nuke and reappeared with a new identity under
// the same name they chose, there can be countless contacts sharing a
// display name in the address book, each with a different URI, and the
// check must be on that, not on the name), the same convention used by
// AddMirroredContacts (address-book sync between devices).
func (ks *Keystore) AddContact(c Contact) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, existing := range ks.Contacts {
		if bytes.Equal(existing.IdentityPub, c.IdentityPub) {
			ks.Contacts[i] = c
			return
		}
	}
	ks.Contacts = append(ks.Contacts, c)
}

// ContactsSnapshot returns a copy of Contacts, safe to iterate over
// without holding any lock, for every caller not already guaranteed
// to run in mutual exclusion with AddContact/DeleteContactByPub (e.g.
// event-driven probe/rotation on a network goroutine, or a UI building
// a list while a network goroutine mutates the contact list in
// parallel), instead of iterating ks.Contacts directly. The fields'
// individual []byte values aren't duplicated: a caller must never write
// into one in place, changes go through
// UpdateContactByPub/SetContactDevice/AddContact.
func (ks *Keystore) ContactsSnapshot() []Contact {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	out := make([]Contact, len(ks.Contacts))
	copy(out, ks.Contacts)
	return out
}

// SiblingContactsSnapshot returns the address book as sent to another
// device of this identity (sync, device_sync, update blobs): per contact
// its identity, its root and its device graph as this device holds it.
func (ks *Keystore) SiblingContactsSnapshot() []Contact {
	full := ks.ContactsSnapshot()
	out := make([]Contact, 0, len(full))
	for _, c := range full {
		if len(c.IdentityPub) == 0 {
			continue
		}
		sc := Contact{
			Username:        c.Username,
			LocalName:       c.LocalName,
			IdentityPub:     c.IdentityPub,
			MLKEMPub:        c.MLKEMPub,
			MLDSAPub:        c.MLDSAPub,
			IntroducedBy:    c.IntroducedBy,
			IntroducedByPub: c.IntroducedByPub,
		}
		if c.ModelRoot != nil && c.ModelGraph != nil {
			root := *c.ModelRoot
			sc.ModelRoot, sc.ModelGraph = &root, c.ModelGraph.Clone()
		}
		out = append(out, sc)
	}
	return out
}

// LiveContacts returns a copy of the real contacts: the entries with an
// IdentityPub, without the empty placeholders.
func (ks *Keystore) LiveContacts() []Contact {
	all := ks.ContactsSnapshot()
	out := all[:0]
	for _, c := range all {
		if len(c.IdentityPub) == ed25519.PublicKeySize {
			out = append(out, c)
		}
	}
	return out
}

// AppendKnownDevice registers or updates (by DeviceID) a device known
// to also host this identity, learned through "indoor" sync or
// inserted manually. A later sync overwrites the record entirely
// (DevicePub/Label may have changed meanwhile), never
// a simple field-by-field merge. A no-op if rec.DeviceID is this same
// device's own: a device never lists itself among its own KnownDevices.
func (ks *Keystore) AppendKnownDevice(rec DeviceRecord) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.appendKnownDeviceLocked(rec)
}

func (ks *Keystore) appendKnownDeviceLocked(rec DeviceRecord) {
	if bytes.Equal(rec.DeviceID, ks.DeviceID) {
		return
	}
	rec.ModelCerts = nil
	rec.ModelValid = nil
	for i, d := range ks.KnownDevices {
		if bytes.Equal(d.DeviceID, rec.DeviceID) {
			if rec.ModelDevice == nil {
				rec.ModelDevice = d.ModelDevice
			}
			ks.KnownDevices[i] = rec
			return
		}
	}
	ks.KnownDevices = append(ks.KnownDevices, rec)
}

// KnownDevicesSnapshot returns a copy of KnownDevices, safe to read
// while a sync updates the list.
func (ks *Keystore) KnownDevicesSnapshot() []DeviceRecord {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	out := make([]DeviceRecord, len(ks.KnownDevices))
	for i, d := range ks.KnownDevices {
		d.DeviceID = append([]byte(nil), d.DeviceID...)
		d.DevicePub = append([]byte(nil), d.DevicePub...)
		out[i] = d
	}
	return out
}

// hostsKnownDevice reports whether deviceID is among KnownDevices.
func (ks *Keystore) hostsKnownDevice(deviceID []byte) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, d := range ks.KnownDevices {
		if bytes.Equal(d.DeviceID, deviceID) {
			return true
		}
	}
	return false
}

// ForgetKnownDevice removes the device deviceID from KnownDevices.
func (ks *Keystore) ForgetKnownDevice(deviceID []byte) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, d := range ks.KnownDevices {
		if bytes.Equal(d.DeviceID, deviceID) {
			ks.KnownDevices = append(ks.KnownDevices[:i], ks.KnownDevices[i+1:]...)
			return true
		}
	}
	return false
}

// revokedOwnDeviceLocked reports whether rec names a device revoked in
// the own graph: it never comes back through another sibling's list.
func (ks *Keystore) revokedOwnDeviceLocked(rec DeviceRecord) bool {
	if rec.ModelDevice == nil || ks.ModelGraph == nil {
		return false
	}
	st, ok := ks.ModelGraph.State(rec.ModelDevice.ID(), time.Now().UTC().Unix())
	return ok && st == keymodel.Revoked
}

// UpdateContactsLastAck updates in bulk the last-ack timestamp for the
// given contacts, map keys are string(IdentityPub), not Username (two
// contacts can share the same Username, never the same IdentityPub).
// Meant to be called once per probe cycle (not per single ack): every
// save rewrites the file, so the caller accumulates acks in memory and
// passes them here in a single batch. Returns true if at least one contact was updated (the
// caller saves only in that case).
func (ks *Keystore) UpdateContactsLastAck(acks map[shared.HexKey]time.Time) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	changed := false
	for i := range ks.Contacts {
		if t, ok := acks[shared.KeyOf(ks.Contacts[i].IdentityPub)]; ok {
			ks.Contacts[i].LastAckAt = t
			changed = true
		}
	}
	return changed
}

// UpdateContactsLastSeen updates in bulk the last-time-reached-over-TCP
// timestamp from a probe cycle (a weaker signal than LastAckAt: it only
// proves the onion address responds, not an authenticated round-trip),
// map keys are string(IdentityPub), same reason as UpdateContactsLastAck
// above. Same batching reason: a single save per cycle, not one per
// reached contact.
func (ks *Keystore) UpdateContactsLastSeen(seen map[shared.HexKey]time.Time) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	changed := false
	for i := range ks.Contacts {
		if t, ok := seen[shared.KeyOf(ks.Contacts[i].IdentityPub)]; ok {
			ks.Contacts[i].LastSeenAt = t
			changed = true
		}
	}
	return changed
}

// GetContactByPub returns a copy of the contact with this exact
// IdentityPub, UNIQUE by construction (see AddContact): a contact is
// identified by its identity key, never by its self-declared username,
// which several contacts can share. A change must go through
// UpdateContactByPub or AddContact.
func (ks *Keystore) GetContactByPub(pub []byte) (Contact, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i := range ks.Contacts {
		if bytes.Equal(ks.Contacts[i].IdentityPub, pub) {
			return ks.Contacts[i], true
		}
	}
	return Contact{}, false
}

// UpdateContactByPub runs fn on the live contact with this exact
// IdentityPub, under ks.mu, the only way to change a contact's fields
// in place without racing a concurrent save, read or
// other update. fn must not call any other Keystore method (ks.mu is not
// reentrant) and must not retain c beyond its own call. Returns false,
// without calling fn, if no such contact exists.
func (ks *Keystore) UpdateContactByPub(pub []byte, fn func(c *Contact)) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i := range ks.Contacts {
		if bytes.Equal(ks.Contacts[i].IdentityPub, pub) {
			fn(&ks.Contacts[i])
			return true
		}
	}
	return false
}

// findContactIdxByPubLocked assumes ks.mu is already held, used for
// the automatic/knock-driven case (never a command typed by the user)
// where the contact's real IdentityPub is already known in the call's
// context (see GetContactByPub).
func (ks *Keystore) findContactIdxByPubLocked(pub []byte) int {
	for i := range ks.Contacts {
		if bytes.Equal(ks.Contacts[i].IdentityPub, pub) {
			return i
		}
	}
	return -1
}

// DeleteContactByPub removes the contact with the given IdentityPub,
// the key is a contact's only truly unique identifier.
func (ks *Keystore) DeleteContactByPub(pub []byte) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, c := range ks.Contacts {
		if bytes.Equal(c.IdentityPub, pub) {
			ks.dropRootTagsLocked(c.ModelGraph)
			ks.dropRootTagsLocked(c.ModelOldGraph)
			ks.Contacts = append(ks.Contacts[:i], ks.Contacts[i+1:]...)
			return true
		}
	}
	return false
}

// dropRootTagsLocked forgets the root's knock tags toward the devices of
// g, the graph of a contact being deleted. Caller holds ks.mu.
func (ks *Keystore) dropRootTagsLocked(g *keymodel.Graph) {
	if g == nil {
		return
	}
	for _, id := range g.Devices() {
		suffix := ":" + id.String()
		for k := range ks.ModelRootTags {
			if strings.HasSuffix(k, suffix) {
				delete(ks.ModelRootTags, k)
			}
		}
	}
}

// AddSavedGroup adds or updates a saved group (looked up by GroupID).
func (ks *Keystore) AddSavedGroup(g SavedGroup) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, existing := range ks.SavedGroups {
		if existing.GroupID == g.GroupID {
			ks.SavedGroups[i] = g
			return
		}
	}
	ks.SavedGroups = append(ks.SavedGroups, g)
}

// GetSavedGroup returns a copy of the saved group with this LocalName or
// GroupID (Members included): a change goes through AddSavedGroup.
func (ks *Keystore) GetSavedGroup(nameOrID string) (SavedGroup, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, g := range ks.SavedGroups {
		if g.LocalName == nameOrID || g.GroupID == nameOrID {
			g.Members = slices.Clone(g.Members)
			return g, true
		}
	}
	return SavedGroup{}, false
}

// SavedGroupsSnapshot returns a copy of SavedGroups (each Members slice
// included), safe to iterate without holding any lock, same role as
// ContactsSnapshot for the saved groups.
func (ks *Keystore) SavedGroupsSnapshot() []SavedGroup {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	out := make([]SavedGroup, len(ks.SavedGroups))
	for i, g := range ks.SavedGroups {
		g.Members = slices.Clone(g.Members)
		out[i] = g
	}
	return out
}

// DeleteSavedGroup removes the saved group with the given LocalName or GroupID. Returns true if found.
func (ks *Keystore) DeleteSavedGroup(nameOrID string) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, g := range ks.SavedGroups {
		if g.LocalName == nameOrID || g.GroupID == nameOrID {
			ks.SavedGroups = append(ks.SavedGroups[:i], ks.SavedGroups[i+1:]...)
			return true
		}
	}
	return false
}

// ── crypto primitives ─────────────────────────────────────────────────────────

func deriveKey(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, keyLen)
}

func aesgcmEncrypt(key, nonce, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plain, nil), nil
}

func aesgcmDecrypt(key, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errBadNonce
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// errBadNonce is returned by aesgcmDecrypt for a nonce of the wrong
// length, which cipher.AEAD.Open would treat as a panic.
var errBadNonce = errors.New("keystore: nonce of the wrong length")

// DefaultPath returns the keystore's default path (~/.config/neutrino/keystore).
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New(i18n.T("keystore.err_config_dir", err))
	}
	return filepath.Join(dir, "neutrino", "keystore"), nil
}

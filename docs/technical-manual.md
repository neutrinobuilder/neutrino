# Technical Manual, Neutrino

## General architecture

`neutrino` is a single Go binary that, on every startup, simultaneously performs three roles:

1. **Tor node**: starts an embedded Tor process (`linux/amd64` and `linux/arm64` binaries included via `go:embed`; falls back to the system daemon on other platforms) and publishes a v3 hidden service with this device's key for the open identity
2. **WebSocket server**: accepts connections from contacts on the hidden service; routes encrypted messages between clients connected to the same room
3. **Client**: connects to its own local server and, at the user's request, to contacts' servers via Tor

No state is written to disk outside the keystore and the config file. Messages live exclusively in RAM; restarting the process permanently erases them.

> **macOS.** The macOS builds are in testing and not distributed yet. Sections and references about them describe those builds.

### Topology: star per room, not mesh

Inside each individual room (two people or a larger group, same mechanism for both) there is **only one host**: whoever creates it by launching `/grp-invite` opens it on their own local server. All other participants connect as clients to that host's hidden service. The `Hub` (see §Server) lives there and acts as a relay: in a group of N people, messages don't go directly from one participant to another, they all pass through the host, which redistributes them via broadcast. No participant connects directly to another participant who isn't the host.

It is therefore not a P2P mesh in the strict sense, but it remains decentralized for three reasons:

- **No fixed third-party server**: every `neutrino` binary simultaneously performs the three roles above; the host role is not dedicated infrastructure, it is simply whoever created that room.
- **The host is a member, the relay only routes**: the `Hub` forwards encrypted frames (sender key messages, one sealed `FileOfferEnvelope` per recipient for files) with the sender's session ID; the host reads the room's messages as a member, like everyone else, and nothing else. For a `file_offer` (including a contact card via `/grp-contact-send`) the `to_user_ids` list travels in the clear for routing; file name, size and key are sealed to each recipient's device (see `cryptography-manual.md` §5.5).
- **The role flips room by room**: in the next room, the host can be any other participant.

---

## Module layout

```
cmd/main.go                      CLI entry point: wizard, unlock, Tor/I2P, server, TUI; backup/restore
cmd/netconn.go                   Network of the process (netConn): Tor/I2P, identity publication, room server, device channel, disconnection, identity swap
cmd/pod.go, pod_spawn.go         Rescue pod: self-exec (__pod), snapshot over stdin
cmd/androidapp/                  Android app (Fyne), separate Go module, same keystore and protocols

internal/keymodel/               The key model, pure logic, no I/O: hybrid signatures, root, device
                                 keys, certificates, device graph (states, threshold, renewals,
                                 removals, declarations), root substitution, knocks and tags, room
                                 messages, sibling network messages, confirmation codes
internal/keystore/               Keystore (one identity): contacts and their graphs, own graph,
                                 knocks (SealKnockTo/OpenKnock), room auth (RoomAuth/AuthorizeDevice),
                                 removals, substitution, N-slot container, settings and devices
                                 sections, network key, backup, rescue pod snapshot, RAM vault
internal/devchan/                Channel between sibling devices: hybrid handshake, sealed identity
                                 updates, opaque marks
internal/devicenet/              Sibling network logic shared by desktop and Android: heartbeats,
                                 alerts, orders, updates, indoor sync glue
internal/indoor/                 LAN sync between devices of the same identity (multicast + TCP)
internal/podrevoke/              Delivery of the rescue pod's knocks, shared by desktop and Android
internal/shared/
  crypto.go                      AES-256-GCM, hybrid ECIES, session key, HKDF helpers, safety code,
                                 KnockPayload/KnockEnvelope
  handshake.go                   ClientHello / ServerHello / HandshakeResult
  relbootstrap.go                RelPromotePayload (/grp-promote)
  pack.go                        PackData/UnpackData (LZMA2/XZ pack with a raw fallback)

internal/server/
  hub.go                         Hub, per-peer asynchronous writers, broadcast/multicast
  delivery.go                    roomDelivery: room-wide gseq, per-member reliable queues
  rooms.go                       RoomRegistry: invited members by identity key, one device per
                                 identity per room
  handshake.go                   DoServerHandshake
  handlers.go                    appCtx, handleHealth, handleKnock, handleDeviceSync
  ws.go                          handleWS: upgrade → handshake → message loop; wire frame types
  ratelimit.go, server.go        RateLimiter; RunOnListener, shutdown

internal/client/
  handshake.go                   DoClientHandshake
  client.go                      Client: Connect, Send, DecryptMsg, RotateSenderKey, member devices,
                                 signatures (VerifyMsg), SendFileOffer, …
  pending.go                     Client-side reliable delivery queue
  commands.go                    CmdID, slash commands shared by desktop and Android
  tui/                           bubbletea TUI

internal/transport/              Tor/I2P abstraction: publishing, dialing, AddressOf
internal/tornode/, i2pnode/      Embedded Tor (with in-process obfs4/webtunnel bridges) and i2pd
internal/config/                 Config (encrypted in the settings section), params.go
internal/i18n/                   Translation catalog (Neutrino-i18n-data.json, 7 languages)
internal/qrscan/                 QR decoding, V4L2 camera on Linux
internal/fountain/, qroptical/   LT codes and animated QR transfer
internal/version/                AppVersion/Build/Dev, shared by TUI and Android
```

---

## Keystore

### Data structure

```go
type Keystore struct {
    Version  int    `json:"version"`
    Username string `json:"username"`
    IdentityKey []byte       `json:"identity_key"`        // seed of the 24 words (Ed25519 private key)
    Contacts    []Contact    `json:"contacts"`
    SavedGroups []SavedGroup `json:"saved_groups,omitempty"`

    ModelRootSeed  []byte          `json:"model_root_seed,omitempty"`  // seed of the identity root
    ModelDeviceKey []byte          `json:"model_device_key,omitempty"` // this device's key for the identity, never in a backup
    ModelGraph     *keymodel.Graph `json:"model_graph,omitempty"`      // the identity's own device graph
    ModelRenewal   *keymodel.Renewal                                  // latest renewal of this device
    ModelSubstitution *keymodel.RootSubstitution                     // root substitution in progress, with
    ModelOldRootSeed, ModelOldGraph                                   // the old root and its graph
    ModelKnownBy   map[string]bool                                    // devices that know this one (device tag)
    ModelEntered   map[string]int64                                   // when each own device was first seen
    ModelDecided   []keymodel.KeyID                                   // own items already decided
    // Other fields (decoy mirror pools, update hash), see keystore.go.
}
```

`Username` is the network identity label to which all the lists are bound. The `Keystore` struct is that of a **single identity**: multiple identities in the same file (see "Multiple identities" below) are handled at the `Load`/`Save` boundary.

```go
type Contact struct {
    Username    string `json:"username"`
    LocalName   string `json:"local_name,omitempty"`  // personal alias, empty = use Username
    IdentityPub []byte `json:"identity_pub"`          // the root's Ed25519 key: the contact's identifier
    ModelRoot   *keymodel.RootPub                       // the contact's identity root
    ModelGraph  *keymodel.Graph                         // the contact's devices as this device sees them
    ModelSubstitutions []keymodel.RootSubstitution      // root substitutions waiting for the user's choice
    ModelOldRoot, ModelOldGraph                         // root and graph before an applied substitution, accepted
                                                        // until a knock arrives under the new root
    LastAckAt, LastSeenAt time.Time                     // local clock: last probe_ack, last reached
    Verified    bool                                    // safety number compared out of band
    IntroducedBy string; IntroducedByPub []byte         // who introduced it with a card, if anyone
}

type SavedGroup struct {
    LocalName string             `json:"local_name"`
    GroupID   string             `json:"group_id"` // stable identifier shared among members (4 random bytes, hex)
    Members   []SavedGroupMember `json:"members"`
}

type SavedGroupMember struct {
    Username    string `json:"username"`
    IdentityPub []byte `json:"identity_pub"` // the member's identity key
}
```

A contact and a member are always identified by identity key, never by username. Their devices live only in `ModelGraph`: valid, to confirm, contested, revoked, expired (`cryptography-manual.md` §7).

Every map indexed by a binary value has the value's lowercase hex encoding as key (`shared.HexKey`, `internal/shared/mapkey.go`), in memory and on disk: raw bytes used as a JSON object key are not valid UTF-8 and `encoding/json` would replace them with U+FFFD.

The decrypted payload is **always an array** of identities, even with a single one (see "Multiple identities").

### Multiple identities

A keystore file can contain **multiple independent identities** (each with its own `Username`, root, device key and address, `Contacts`, `SavedGroups`). The `Keystore` struct itself never changes to express this: it remains that of a single identity, and a file's full list is only ever handled at the disk read/write boundary, every place in the code that reads `ks.Contacts`/`ks.Username`/etc. works on a single identity. Desktop, Termux (same binary) and Android (`cmd/androidapp`) all use the same N-slot container with a per-identity password, described below; the Android specifics follow it.

#### N-slot container, per-identity password

**On-disk format**: `slotFileOnDisk{Slots []slotEntry, Settings settingsSection}` (`internal/keystore/slot_file.go`), a container of independently wrapped slots, not a single JSON array decrypted under one shared password. Each `slotEntry` has the same on-disk shape whether it holds a real identity, the structurally-mandatory decoy identity, or pure random "noise", indistinguishable from outside. `WriteSlotContainer`/`ReadSlotContainer` do pure container I/O; no slot is opened at this stage.

**Unlocking (`UnlockSlot`/`LoadAndUnlock`, `slot_unlock.go`/`slot_save.go`)**: the two passwords entered at launch, `password_file` (shared by the whole file) and `password_identity` (specific to one identity), are tried together against every slot. Whichever slot the combination opens **is** the identity for that session: there is no separate "choose an identity" step and no way to distinguish "wrong password" from "this opened the decoy" from the outside. A brand-new file (`CreateFile`, `slot_create.go`) always starts with exactly 3 slots: the real identity, the mandatory decoy, and one noise slot.

**Growth, never a flat count**: adding a real identity (`add-identity` → `(*UnlockedSlot).AddRealIdentity`, `slot_add_identity.go`) consumes one pending noise slot and creates two new noise slots in its place, doubling (1→2→4→8 pending noise slots over successive additions), never a linear +1, so the total slot count by itself never reveals how many real identities a file holds, only an upper bound on activity. `SlotPendingNoise []int` tracks which indices are still noise; on the decoy identity this list is unrelated to the real one's, by construction. `AddRealIdentity` also takes the device network password: from a real identity it must open the network key of the devices section (`ErrNetPassword` otherwise), since the new identity joins this device's network. From the decoy it is accepted only once every other slot has been overwritten (`othersObliterated`, set by `ObliterateOtherSlotsAndWrite` and carried by `PromoteDuress` from an obliterating session): every slot but the decoy's is then noise, so the call replaces the devices section, whose key no slot holds any more, with a new one (new key `K_devices`, network key sealed under the given password, no siblings, the pool over every other slot, the new identity's `DeviceID`, copied into the decoy's own slot), sealed at the old section's size: slot count and section size stay those of the file before, which the obliteration already left unchanged. `AddRestoredIdentity` (`slot_restore_identity.go`) adds an identity rebuilt from its 24 words (`ImportFromMnemonic`, `ImportFromBackupFile`) the same way: it takes the address book out (`TakeLiveContacts`), calls `AddRealIdentity`, writes the file, then inserts the contacts into the new slot through `RestoreAddressBook` (a decoy mirror per contact), with a session for the new slot sharing the same container in memory; a decoy session reloads its own address book afterwards, since the mirrors were written into its slot. The backup's siblings and invitation are ignored: the device already belongs to its own sibling network. The restored identity's device key is new, so the device is still to confirm in that identity.

**Saving touches only what changed**: `SaveSlot` re-wraps and persists only the caller's own slot, rewriting the whole container file but leaving every other slot's ciphertext byte-for-byte untouched; `SaveWithDuress` additionally re-seals the decoy's mirrored content. A slot's sealed content is a 4-byte big-endian length, the JSON, then random padding up to the slot's previous sealed size (`sealSlotContent`, `slots.go`): a slot never shrinks, so emptying contacts or a nuke overwrite leave no size difference between two copies of the file.

**Settings section (`settings_section.go`)**: outside the slots, the container holds one encrypted section with every setting except the language (`slotContainer.Settings`, `settings` in `slotFileOnDisk`), a fixed 16 KiB of plaintext (length prefix, payload, random padding) sealed with AES-256-GCM under `K_settings`. `K_settings` is a random file-level key, wrapped under the `K_i` of every real identity and of the decoy (`Keystore.SettingsAccess`, `SealSettingsAccess`/`OpenSettingsAccess`); noise slots carry a random field of the same shape. Any login, decoy included, opens it (`UnlockedSlot.SettingsKey`, opened by `LoadAndUnlock`), so every identity sees the same values; without a login the section is unreadable and its size never changes. `CreateFile` receives the initial payload; `Settings`/`SaveSettings` read and replace it.

**One lock per container**: `slotContainer.mu` serializes every read and change of the slots and of the settings section, and every write of the file, across all the sessions sharing the container (a promoted decoy session shares it with the session it came from). Every `UnlockedSlot` method that touches the container takes it, always before `Keystore.mu`; the methods that change the identity's contacts (`AddMirroredContacts`, `AddPlainContacts`, `EmptyMirroredContact`, `EmptyPlainContact`, `OverwriteAllContacts`) also take `Keystore.mu`. `ObliterateAllButDuressAndWrite` marks the session as obliterated, so every later save through it fails (`keystore.err_slot_obliterated`) and a save still in flight can never reseal a destroyed slot; `ObliterateOtherSlotsAndWrite` and `RewrapDuress` do their whole read-change-write under the same lock. Changing a password (`/sec-passwd`, a popup choosing the identity, decoy or device network password, `passwdChoiceMode`; Android: one "Change password" button with the same choice, `screens/passwords.go`; identity: `UnlockedSlot.ChangePasswordIdentity` → `RewrapSlot`) only re-wraps that identity's own key under the new password, the slot's encrypted content itself is never re-encrypted.

**The decoy identity "with the hammer already cocked" (`DuressAccess`, `internal/keystore/duress_access.go`)**: every real identity's slot carries a small field sealing the decoy's own symmetric key (`K_i_duress`) directly under the real identity's own key, no password needed to read it once a real identity is already unlocked. This is what lets `/sec-passwd`, decoy choice (`SetDuress` closure in `cmd/main.go`, `RewrapDuress`) change the decoy's password, and what lets the interface lock (`CandidateIsDuressPassword`, `slot_duress_check.go`) recognize the decoy's password at the unlock prompt, without that session ever having to know the decoy's *old* password. The decoy's own copy of this same field is indistinguishable random bytes, opening it from the decoy side would require the real identity's key, which the decoy, by design, never has.

**Deleting the open identity from this device** (`/sec-del-local-identity`, `slot_delete.go`): slots are never removed under this format, and no identity can touch another's slot without that identity's own password, "deleting someone else's identity" has no safe meaning. `DeleteOwnSlot` overwrites the session's own slot with random bytes of the same size, field by field, and puts its index back at the end of the growth pool (`DeviceSection.SlotPool.Pending`), as a deleted contact's index goes back to its `ContactPendingIdx`: the next identity added reuses it before the file grows. `LocalIdentityStatus` tells whether the identity is the file's last one (the real slots are those neither pending in the pool nor the decoy's; always true for the decoy session) and whether this is its only valid device. Opening the decoy at login (below) overwrites every other slot with random bytes. No trigger deletes the whole file, see "Self-destruction" below.

**The swap into the decoy identity mid-session**, triggered by `/sec-nukex`, the automatic `time` trigger, `remote_nuke` on the target side, and the duress PIN recognized at the interface lock, all four funnel into the same two-step sequence inside `runOnce`'s own loop (`cmd/main.go`):

```go
func (u *UnlockedSlot) OverwriteAllContacts() (duressIdx int, duressKi, duressPlain []byte, emptied int, err error)  // slot_overwrite.go
func (u *UnlockedSlot) PromoteDuress() (*UnlockedSlot, error)                                                        // slot_promote_duress.go
```

`OverwriteAllContacts` empties every one of the identity's contacts in place, batched `EmptyMirroredContact`, never removing a slot, mirroring each emptied entry onto the decoy's own copy exactly like an ordinary single contact deletion already does. `PromoteDuress` then reuses `DuressAccess` (already in RAM, no password) to open the decoy's own content and hands back a new `UnlockedSlot` bundle for it, `runOnce`'s loop adopts it (`session = promoted`) and `continue`s, instead of returning: the function that unlocked a password prompt once never unlocks a second one, and the already-bootstrapped Tor/I2P node is never torn down and rebuilt. The abandoned real identity's own hidden service is left running, unpublished-from-use but not explicitly closed, closing it would itself be a new, observable, correlatable signal ("this onion address went dark at this instant"), see "Self-destruction" below for the full reasoning.

A session already running as the decoy identity manages its own contacts with a dedicated pair that never touches `DuressAccess` at all:

```go
func (u *UnlockedSlot) AddPlainContacts(incoming []Contact, fromDevicePub []byte) (added, updated int, rejected [][]byte, err error)  // slot_mirror_contact.go
func (u *UnlockedSlot) EmptyPlainContact(realContactIdx int) error
```

The decoy's own `DuressAccess` field holds structurally-mandatory random noise, never a real wrapped key (it has no further decoy beneath it to reach), calling the mirrored pair (`AddMirroredContacts`/`EmptyMirroredContact`) on a decoy session would deterministically fail AES-GCM authentication. `AddPlainContacts`/`EmptyPlainContact` mirror the same merge/recycle logic but operate on `u.Identity` alone, persisted with `SaveSlot`.

Before the swap, `runNukeOverwriteInPlace` (`cmd/main.go`) overwrites every slot but the decoy's, every real identity (the triggering one included) and every noise slot, with random bytes of the same size and writes the container back (`ObliterateAllButDuressAndWrite`, `slot_obliterate.go`): the decoy slot is found through the active identity's `DuressAccess`, the other slots are replaced without being decrypted. A cold restart can no longer open any real identity. The revocations of the destroyed identities' contacts are left to the sibling devices.

Typing the decoy password directly at login takes a different path (`openKeystoreSession`, `cmd/main.go`): the moment the opened slot is the decoy (`Identity.IsDuress`), `ObliterateOtherSlotsAndWrite` overwrites every other slot in the container, every real identity and every noise slot, with fresh random bytes, and the container is written back before the session starts. No other slot's password is needed: the slots are simply replaced, never decrypted. `DuressAccess` stays one-way (real → decoy, never the reverse), so the decoy session itself never holds a key able to reach a real identity.

#### Android (`cmd/androidapp`)

Same container and the same `UnlockedSlot` API as desktop. `appstate.State.Session` holds the unlocked slot and `State.KS` its identity (`SetSession`/`ClearSession`); every save goes through `State.SaveKS` (`SaveSlot`).

- **Wizard** (`screens/wizard_*.go`): username, file and identity passwords, decoy username and password (always created, its password different from the identity's), device network password (different from the other three) and device name, then `CreateFile` with the Android default settings. A restore goes through the same steps without the device name.
- **Unlock** (`screens/unlock.go`): the two passwords, `LoadAndUnlock` off the UI goroutine; opening the decoy runs `ObliterateOtherSlotsAndWrite` before the session starts. No identity list or picker: the password selects the identity. "Add identity" asks a username and the new identity's password (`AddRealIdentity`, refused when the password already opens another slot).
- **Contacts** (`security/contacts.go`): `AddContacts` (`AddMirroredContacts` + `SaveWithDuress` on a real identity, `AddPlainContacts` on the decoy) and `DeleteContact` (tombstone, `EmptyMirroredContact`/`EmptyPlainContact`); a contact added by hand goes through `MarkManualReadd` first. Tombstones: a row (`DeletedContact`) applies while `DeletedAt` is after `ReaddedAt`; a manual add sets `Contact.ReaddedAt` to now, so the add is admitted and the row stops applying; a contact arriving by sync is admitted over a row only if its own `ReaddedAt` is later than the deletion, so a re-add travels to the siblings with the contact itself; merging rows (`AdoptDeletedContact`) keeps the latest deletion and the latest re-add, and a live contact is emptied only if the merged row applies. Same code on desktop and Android. Used by every path that adds, merges or deletes contacts; lists skip the emptied entries (`State.LiveContacts`); syncs between own devices send `SiblingContactsSnapshot`.
- **Triggers** (`screens/nuke.go`, `security/nuke.go`): `/sec-nukex`, the `time` trigger and the duress PIN at the interface lock run `NukeToDecoy` (`OverwriteAllContacts`, `ObliterateAllButDuressAndWrite`, `PromoteDuress`), then, when connected, `netboot.Republish` publishes the decoy on the network already running: the previous identity's knock forwarder and probe cycle stop, its hidden service stays up. Rooms close, invites are cleared, the Console keeps only what a swap keeps (`State.SwapConsole`, same rules as the desktop: neutral lines stay, the own-address line is rewritten with the decoy's address, the rest is removed) and the republication writes nothing to it; the shell is rebuilt and only then the interface unlocks. On the decoy session the triggers do nothing.
- **Settings** (`netboot/settings.go`): read from the settings section at every session open (`LoadSettings`), written by `SaveSettings`; the language, network and theme stay in the Fyne preferences.
- **Backup** (`screens/backup.go`): `.bin` file or animated QR (`ExportBackupFile`/`ExportQRAnimated`) with the invitation for the devices that may be born from it (`NewInvite`, `SignSiblings`, device network password).
- **Device channel** (`internal/devicenet`, shared with the desktop; `netboot/devices.go`): started after a real identity is published, on the device hidden service of the file, once per network; never from the decoy. The device hidden service is published in the background, on desktop as well: startup waits only for the identity's hidden service, and until the device one is up siblings see this device as offline and retry at their next heartbeat. A nuke trigger signs the self-alert before the overwrite and hands it to the rescue pod, then withdraws the device hidden service once the decoy is up. Indoor sync asks for the device network password and exchanges sibling entries, known devices and tombstones (`devicenet.RunIndoorSync`); `device_sync`, `contact_tombstone` and identity updates merge through the same functions as the desktop.
- **Parameter explanations**: every parameter has a one-line description (`settings.<name>`, `Param.DescKey`) and a full explanation (`settings.<name>_help`, `Param.HelpKey`) in the 7 languages, shown by `?` in `/cfg-settings` (`model.cfgSettingsHelp`) and by the **?** button next to each parameter in the app (`withParamHelp`); `TestCfgSettingsHelpEveryParam` fails for a parameter without it. When a change applies is listed in code: on desktop the parameters read again at each use (`cfgSettingsLive`), in the app those read only when their loop or server starts (`androidRestartParams`); the note above the keys and above **Save** is built from those lists.
- **Settings page** (`screens/app_settings.go`): one page by section, Appearance, Lock and privacy, Nuke, Identity, then Your devices, Advanced settings and one reset of every setting (`resetAllSettings`). The parameters of the first sections (`settingsPageParams`) apply at once through `paramSetting` (check box saved on change, duration with its Apply button, each change written to the Console as `/cfg-settings` does) and are not repeated in Advanced settings. The parameter groups are shared with `/cfg-settings` (`config.Params`): Interface, Network, Messages, Files, Lock and privacy, Nuke, Devices, Decoy identity, QR.
- **Device channel interface** (`screens/devices.go`): in Settings → Your devices (`BuildDevices`), the devices list (`showDevicesList`, in the order of `/dev-list`: the situation, then a row per other device of the identity, a button with its name and beside it `devicenet.DeviceDetail` and its fingerprint, then the help), remote wipe of a sibling and marking an alert as done, each with a picker, a confirmation and, where the desktop asks it, the device network password; the same actions from Console (`/dev-list`, `/sec-remote-nuke`, `/sec-alert-done`). The alert popup (`devicenet.AlertPopupText`, the same text as the desktop) opens when an alert opens and when an identity with open alerts is published; the detach question opens once per session for a sibling silent beyond `sibling_detach_after`. Both wait for the interface lock to be released.
- **Device network password** (`security.ChangeNetPassword`): current, new and confirmation in the same section; on success the siblings not signed yet are signed with the new password, as on desktop.
- **Window protection** (`securewindow`): the window starts with `FLAG_SECURE` (`GoNativeActivity.onCreate`, in the local Fyne copy): no screenshot, no screen recording, a black preview among the recent apps. `secure_window` (default on) turns it off and on at once through `setSecureWindow` over JNI (`netboot.ApplySettings`); a new session starts with it on. The Java of the local Fyne copy reaches the APK because `inject_jnilibs.sh` compiles it and replaces the APK's `classes.dex`: the `fyne` command of the build image embeds its own compiled `GoNativeActivity`.
- **Text fields and scrolling** (local Fyne copy, `widget/entry.go`, `internal/driver/mobile/canvas.go`): a text field takes the focus, and opens the keyboard, when the touch is released without dragging (`Entry.TouchUp`), not when it goes down; a mostly vertical drag that starts on a field without focus, or on a focused single-line field (`Entry.PassesVerticalDrag`), scrolls the page around it (`scrollInsteadOfTextDrag`). Every field asks the keyboard not to learn what is typed (`IME_FLAG_NO_PERSONALIZED_LEARNING`).
- **Rescue pod** (`security/rescuepod.go`): `NukeExpress` builds the snapshot before `NukeToDecoy`, only when no sibling hosts the identity, and delivers it from a goroutine of the app over `st.Transport`, whichever identity the app runs with afterward (§ "Salvation pod").

### Encryption on disk

Each slot (`slotEntry`, `internal/keystore/slots.go`) wraps a random content key `K_i` with AES-256-GCM under a key derived with Argon2id from the two passwords together (`password_file ‖ 0x00 ‖ password_identity`, `deriveSlotWrapKey`), so neither password is verifiable on its own; the slot content is encrypted directly under `K_i` (length, JSON, padding). The container is written atomically via a temporary file + rename.

```
Argon2id: time=3, memory=64 MB, threads=4, keyLen=32, salt 16 random bytes per slot
slotEntry: Salt, WrapNonce, WrappedKi = AES-256-GCM(wrapKey, K_i), ContentNonce, Content = AES-256-GCM(K_i, length ‖ JSON ‖ padding)
```

No migration runs on a slot's content: a file written in an older format does not open.

### Path

`~/.config/neutrino/keystore`, `os.UserConfigDir()` + `neutrino/keystore`.

---

## Configuration

**Desktop/Termux.** `~/.config/neutrino/config.json` holds only `lang`, in plaintext: it's read before the login, to translate the password prompts (`config.LoadLang`, written by `config.SaveClear`, `internal/config/settings.go`). Every other parameter lives in the keystore's encrypted settings section (see "Settings section" in the Keystore section), marshaled by `config.Marshal` (the `Lang` field left empty) and read back by `config.Unmarshal(raw, lang)`, which overlays the stored values on `config.Default()`. `cmd/main.go` reads it after the login (`sessionSettings`) and saves it through `saveSessionSettings`; inside `runOnce` every access goes through `currentCfg`/`updateCfg`, serialized by `cfgMu`, because the TUI changes it while background goroutines (contact sync, decoy name generation) read it. `updateCfg` applies a change to a copy, saves it, and keeps it only if the save succeeded.

How each parameter is changed:

- `lang`: `neutrino lang` (§CLI) or the first row of `/cfg-settings` (group "Interface", kind `KindLang`, one of the 7 codes), which also writes `config.json` (`config.SaveClear`); effective on the next start.
- `net`, `bridges_enabled`, `bridge_default`, `bridge_fallback`: the connection popup of the TUI (`internal/client/tui/netattach.go`, see "Tor bridges" below), effective on the next connection.
- Every other parameter: `/cfg-settings` and `/cfg-reset` in the TUI (`internal/client/tui/cfgsettings.go`), effective on the next start, except `interface_lock_timeout` and `time_nuke_timeout`, which the TUI applies at once. The editable parameters are listed in one table, `config.Params` (`internal/config/params.go`): name (the field's json tag), kind and group; `ParamValue`/`SetParam` read and write a field by name, `NormalizeParam` validates and normalizes the input (Go durations greater than zero, durations where `0` disables, integers greater than zero, percentages 0-100, switches, comma-separated language codes). The one-line description of each parameter is the i18n key `settings.<name>`, the group title `settings.group_<group>`; `config` tests check that every field but `net` and the three bridge fields is in the table and that every entry has its text. Android builds its settings page from the same table.

`qr send`/`qr receive` don't log in and use `config.Default()`.

**Android** keeps the same parameters in the same encrypted settings section (`netboot.LoadSettings`/`SaveSettings`, `cmd/androidapp/netboot/settings.go`), read at every session open, network and bridge fields included (`netboot.NetKind` reads `net`); the language and theme stay in the Fyne preferences. Settings → Advanced settings lists `config.Params` by group with the same `settings.*` texts, minus the language, which has its own page, and the parameters set on the Settings page itself; network and bridges are chosen on the "Connection" page. Every parameter has the same effect as on desktop: the warm-up (`security.RunWarmupLoop`), the resend of a file acceptance (`RoomState.AcceptIncoming`), the warning on unconfirmed messages (`RoomState.OnPendingEscalation`), the animated QR timings (`qrSendOpts`, `startQRReceiveRaw`), the queue of an invite accepted before its host is ready (`State.QueuePendingJoin`). They apply at once, except those read when their loop or server starts (`androidRestartParams`), at the next start.

All duration fields use the Go format (`"30s"`, `"5m"`, `"1m30s"`). Missing or invalid stored values are replaced with the default via `parseDur`.

| Field | Default | Meaning |
|---|---|---|
| `lang` | `"en"` | Interface language (`en`/`it`/`fr`/`de`/`es`/`ro`/`ru`), the only plaintext field |
| `net` | `"tor"` | Transport network: `tor` or `i2p`, chosen in the connection popup |
| `ping_interval` | `1m` | WebSocket keepalive (ping/pong), 2 consecutive missed cycles tolerated before closing, see §Keepalive |
| `cleanup_interval` | `5m` | Periodic cleanup of the in-RAM rate limiter |
| `sender_key_interval` | `5m` | senderKey rotation, time-based hygiene backstop, even in a silent room (OR criterion with `sender_key_message_budget` below, whichever fires first) |
| `sender_key_message_budget` | `25` | senderKey rotation, count-based criterion, messages sent under the current generation (OR criterion with `sender_key_interval` above) |
| `pending_slot_limit` | `5` | How many broadcast messages can stay without the server's take-charge (one's own self-echo, which carries the assigned `gseq`) before the next send is blocked (backpressure) |
| `message_retry_delay` | `20s` | Backoff (doubles on each attempt) between one retransmission and the next for an unconfirmed message, same value reused server-side for the per-contact delivery queue |
| `pending_escalation_age` | `90s` | Age of the oldest unconfirmed message beyond which the UI shows a soft warning in Console |
| `message_ttl` | `3m` | How long a message may stay unconfirmed by a connected recipient before the sender rotates its senderKey and re-encrypts every unconfirmed message under the new generation; twice this value bounds how long a retired DH ephemeral is kept in two-member rooms |
| `active_interval` | `1m` | Interval between periodic contact probes |
| `active_initial_delay` | `1m` | Delay from launch to the first contact probe |
| `probe_contacts_timeout` | `90s` | Global timeout for a contact probe cycle |
| `probe_retry_count` | `3` | Number of attempts per contact in a probe cycle |
| `probe_retry_delay` | `20s` | Wait between one attempt and the next for the same contact |
| `tor_probe_interval` | `5m` | Interval between periodic Tor circuit checks |
| `tor_probe_initial_delay` | `10s` | Delay from launch to the first Tor check |
| `self_probe_interval` | `5m` | Re-check of inbound reachability while confirmed: a self-knock that must arrive within `self_knock_timeout` |
| `warmup_interval` | `5m` | Interval between circuit pre-warming cycles |
| `warmup_initial_delay` | `20s` | Delay from launch to the first warmup |
| `warmup_timeout` | `1m` | Global timeout for a warmup cycle |
| `self_knock_timeout` | `1m` | Timeout for the inbound-verification self-knock |
| `knock_http_timeout` | `15s` | HTTP timeout for automatic background knocks |
| `knock_retry_delay` | `20s` | First wait between attempts of an invite knock (`postUntil`), doubled each time up to 30s; attempts continue for `invite_queue_timeout` within the room's context (closing the room stops them), past the `groupNoJoinTimeout` prompt (2 minutes): right after a start, or with a slow network, the peer may take minutes to become reachable |
| `invite_timeout` | `30s` | HTTP timeout for the invite lifecycle (invite, re-invite, decline, etc.), on Android this field covers the same role for every knock sent by `knock.Send` |
| `invite_queue_timeout` | `10m` | Wait of a queued invite (sent, or accepted on desktop) for contacts with no valid device known yet; it starts on its own when one is. Also the retry window of the invite/group lifecycle knocks (invite, recall, reinvite, add member, decline) At most 1 hour. |
| `bridges_enabled` | `false` | If `true`, loads `tor_bridges` at bootstrap. Chosen in the connection popup (`b`) |
| `bridge_default` | `"obfs4"` | Bridge type used when `bridges_enabled: true`, filters `tor_bridges`, keeping only lines whose first field matches this transport. Chosen in the connection popup, swapped with `bridge_fallback` by `t` |
| `bridge_fallback` | `"webtunnel"` | Bridge type automatically used if bootstrap with `bridge_default` doesn't complete within `tornode.DefaultBridgeBootstrapTimeout` (90s), see § "Tor Bridges" for the retry mechanism (`tornode.StartTorBridges`). Chosen in the connection popup, like `bridge_default` |
| `file_warp_chunk_size_kib` | `64` | Chunk size (KiB), `warp` preset |
| `file_warp_max_inflight_chunks` | `8` | Sliding window (chunks without ack), `warp` preset |
| `file_slow_chunk_size_kib` | `16` | Chunk size (KiB), `slow` preset |
| `file_slow_max_inflight_chunks` | `2` | Sliding window (chunks without ack), `slow` preset |
| `file_slow_delay_ms` | `250` | Fixed delay between chunks, `slow` preset |
| `file_transfer_max_size_mib` | `512` | Maximum size of the original (uncompressed) file for `/grp-file-send`, a constraint on the sender's RAM, not the server's (real peak ~2× because plaintext+ciphertext coexist during encryption) |
| `strong_compression_enabled` | `true` | Enables the strong pack `shared.PackData` (LZMA2/XZ, with automatic raw fallback if it doesn't pay off) before symmetric encryption of file/contact-card content, see the "File transfer" section. `runQRSend` (no login) proposes the built-in default in its compression prompt |
| `file_transfer_offer_timeout` | `90s` | How long the sender waits for a FIRST acceptance before cancelling the whole send, the sole fallback deadline for "nobody ever responded", never the moment sending actually begins (see `file_offer_batch_window`) |
| `file_offer_batch_window` | `10s` | How long the sender waits AFTER sending the offer (not after the first acceptance: a fixed window, anchored to the offer itself) before actually starting to send toward whoever has accepted by then, collects whoever accepts nearly at once into a single pass instead of chasing each one with a full resend. If nobody has accepted by the time this window elapses, nothing happens: the sender simply keeps waiting until `file_transfer_offer_timeout`. If every recipient responds even before this window elapses, sending starts immediately (the "all responded" fast path). A recipient who accepts past this window is still covered, re-admitted into the already-running sliding window via the same reconnection resume mechanism |
| `file_transfer_reconnect_timeout` | `2m` | How long the sender waits for a recipient's ack before isolating them (excluding them from subsequent chunks, while the others continue) |
| `file_accept_retry_interval` | `30s` | RECIPIENT side: how often to resend its own `file_accept` if the first chunk hasn't arrived yet, and its own `file_announce_ack` if the `file_offer` hasn't arrived yet (the latter until `file_transfer_offer_timeout`); either frame can be silently lost (`Hub.Send`, no backlog for a recipient not registered at that instant). Must stay under 1/3 of `file_transfer_reconnect_timeout`; the default guarantees at least 4 resends before the sender isolates the recipient. Not derived automatically from the other value, sender and recipient are separate processes, each with its own settings, and this value is never exchanged over the wire |
| `interface_lock_timeout` | `0s` | Inactivity threshold before the interface locks itself (`/sec-lock-timeout`); `0s` disables it |
| `time_nuke_timeout` | `0s` | How long the interface may stay locked before the automatic self-destruction fires (`/sec-nuke-timeout`); `0s` disables it |
| `usb_nuke_enabled` | `false` | Connecting a USB data device triggers the `/sec-nukex` sequence, interface unlocked or locked (§ "usbNuke") |
| `sibling_heartbeat_interval` | `15m` | Interval between two rounds with every sibling on the device channel (§ "Sibling list and device channel") |
| `sibling_detach_after` | `720h` | How long a sibling may go without a sign of life before it is marked silent and no longer waited for, until its next sign of life (§ "Detach") |
| `sibling_update_expiry` | `360h` | How long an identity update received from a sibling is kept at most (§ "Message types", P7) |
| `sibling_update_envelopes` | `8` | Envelopes in every identity update this device emits, at least 2 (§ "Message types") |
| `revoke_retry_limit` | `168h` (7 days) | How long the rescue pod keeps retrying the contacts not reached yet (§ "Salvation pod") |
| `decoy_secondary_langs` | `""` | Comma-separated language codes added to the interface language for the names of the decoy identity's generated contacts (`keystore.DecoyContactName`); empty disables |
| `decoy_secondary_lang_pct` | `8` | Share (0-100) of generated names drawn from `decoy_secondary_langs`; ignored when empty |
| `decoy_intl_pct` | `4` | Share (0-100) of generated names drawn from the international list, rolled first, independently of `decoy_secondary_lang_pct` |
| `decoy_initial_pct` | `20` | Share (0-100) of generated contacts whose local name gets a surname initial, on top of the mandatory case (two generated contacts with the same first name) |
| `qr_fountain_display_timeout` | `5m` | Closes every animated QR display on its own, CLI and TUI (`sendAnimatedQRLoop`, `qrShowTick`) |
| `qr_scan_timeout` | `10m` | How long a webcam scan of an animated QR waits for the whole payload (`receiveAnimatedQR`) |
| `qr_frame_delay` | `350ms` | Interval between two frames of an animated QR |

### Tor bridges

Bridges are managed in the connection popup of the TUI (`updateConnPopup`, `internal/client/tui/netattach.go`), opened at start and by `/net-connect` while not connected, as the Android "Connection" page does:

1. `g` (`downloadBridgesCmd`) downloads obfs4 and webtunnel bridges from `https://bridges.torproject.org/bridges/en?transport=<type>` with no CAPTCHA (`tornode.FetchBridges`, lines extracted after HTML stripping) and saves them to `~/.config/neutrino/tor_bridges` (`bridgesPath`, permissions 0600), replacing its content
2. `a` decodes a QR from an image file chosen in the file browser (`f`) or from the webcam (`c`, `qrscan.ScanCamera`, Linux desktop only) and ADDS the lines to `tor_bridges` (`mergeBridgesFromQR`, `tornode.MergeBridgeLines`, exact duplicates discarded)
3. `b` turns `bridges_enabled` on or off, offered only on Tor and with saved bridges; `t` swaps `bridge_default` and `bridge_fallback` (`obfs4`/`webtunnel`) while they are on
4. `x` deletes `tor_bridges` after confirmation and turns `bridges_enabled` off
5. `r` changes `net`; on I2P only `r`, `i` (indoor sync, see the indoor (LAN) synchronization in the Sibling network section), Enter and Esc are offered

Each choice goes through `TUIParams.UpdateNetConfig` and applies to the next connection. Enter calls `TUIParams.Connect`, Esc closes the popup without network.

The interface opens right after the login, before any network: the network is the object `netConn` (`cmd/netconn.go`), which starts Tor/I2P, publishes the open identity (hidden service, room server, device channel, graph news written while not connected) and hands the interface a `tui.NetAttach` through `TUIParams.NetEvents`; `/net-disconnect` closes the rooms and calls `netConn.Disconnect`. While not connected, the commands listed by `client.NeedsNetwork` (shared with Android) answer "not connected"; the device-channel actions read the running channel at call time. A nuke without network hands the rescue pod an empty proxy address, and the pod starts its own node (on Android, `security.runRescuePod` starts one through `transport.Start`). Android follows the same scheme: `enterShell` installs the shell right after the unlock, `BuildBootstrap` connects inside it (`State.NetCancel`), `netboot.Stop` disconnects. The agent passes the transport explicitly and connects before the interface opens, without the popup. If `bridges_enabled` is on but `tor_bridges` is missing, the connection warns in Console and proceeds without bridges instead of blocking.

When `bridges_enabled: true`, `netConn.connect` filters `tor_bridges` with `filterBridgesByTransport` (`cmd/netconn.go`) both for `bridge_default` and `bridge_fallback`, keeping only lines whose first field matches. If the `bridge_default` set doesn't complete bootstrap within `tornode.DefaultBridgeBootstrapTimeout` (90s), `tornode.StartTorBridges` closes that attempt and retries with `bridge_fallback`, if that also fails (or isn't configured), an explicit error suggests downloading updated bridges with `g` before connecting. The retry exists because `tornode.StartTor` returns as soon as the Tor process authenticates the control port, not when bootstrap reaches 100%: `StartTorBridges` adds the wait-with-timeout needed to tell "succeeded" from "stuck forever" before deciding whether to fall back.

**In-process pluggable transports, no separate `lyrebird` binary.** obfs4/webtunnel bridges don't spawn an external executable (unlike the classic Tor model, where `ClientTransportPlugin <name> exec <path>` has Tor itself fork a child process): `internal/tornode/ptclient.go` imports the Go packages `gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/{obfs4,webtunnel}` directly (not the `lyrebird/transports` registry package, which would drag in Snowflake/Meeklite and their heavy dependency tree, AWS SDK v2, pion/webrtc, unneeded by Neutrino) and starts each requested transport as a local SOCKS listener (`goptlib`, same scheme Orbot uses via `github.com/tladesignz/IPtProxy`). Tor connects to that listener in "unmanaged" mode (`ClientTransportPlugin <name> socks5 <addr>`, torrc(5)), encoding the bridge's destination and arguments (`cert=`, `iat-mode=`...) into the SOCKS request exactly as it would with `exec`, `ptClient.Start(name)` returns the local address, `ptClient.Close()` stops everything. Identical mechanism on every platform (Linux/macOS/Android/Termux): no cross-compilation, no binary to extract at runtime, no dedicated APK packaging, this also resolves the Android case, where Tor runs `exec.Command`-based (see above) but no lyrebird had ever been published in bundlable form.

---

## Handshake protocol

The first two frames of every WebSocket connection, signed by device keys both ways; full message layout and key derivation in `cryptography-manual.md` §4.

```
Client                                          Server (host)
  │── ephemeral X25519 + ML-KEM-768, nonce_client                │
  │── signs ClientHelloMsg with its device key                   │
  │──── ClientHello ──────────────────────────────▶│
  │   version, room_id, nonce_client, session_pub,│
  │   mlkem_pub, username, ecies_pub, device,     │
  │   chain, sig                                  │
  │                                        checks version and ML-KEM length
  │                                        checks sig against `device`
  │                                        AuthorizeDevice(device, chain):
  │                                          valid device of itself or a contact
  │                                        RoomRegistry.Member(room_id, identity):
  │                                          invited, label assigned at invite time
  │                                        ClaimIdentitySlot: one device per identity
  │                                        ML-KEM-768.Encapsulate(mlkem_pub)
  │                                        signs ServerHelloMsg with its device key
  │◀──── ServerHello ─────────────────────────────│
  │   nonce_server, session_pub, mlkem_ciphertext,│
  │   device, sig                                 │
  │── checks sig, VerifyHost(device): valid device of the host's identity
  │── Decapsulate, X25519, HKDF(transcript) → session_key
```

`HandshakeVersion` is 6; a peer on another version, or missing the ML-KEM fields, is refused. `HandshakeResult.IdentityPub` and `DeviceID` identify the member and its device; the host relays the member to the others as `keymodel.Member` (root and certificate of the connected device), which each member checks (`DeviceAuth.VerifyMember`). The host's `DeviceKeys.StillValid` lets it expel a device that stops being valid while connected.

---

## Message encryption

### Broadcast, per-message HMAC ratchet

Each client generates a random 32-byte `senderKey` at startup and derives its initial `chainKey` from it:

```
chainKey₀ = HKDF-SHA256(senderKey, nil, "neutrino-chain-v1")
```

For each message sent, the client advances the ratchet by one step:

```
msgKey_n     = HMAC-SHA256(chainKey_n, 0x01)   ← used to encrypt message n
chainKey_n+1 = HMAC-SHA256(chainKey_n, 0x02)   ← replaces chainKey in memory
```

`msgKey_n` is zeroed immediately after encryption. The ratchet is **one-way**: knowing `chainKey_n+1` does not allow recomputing `msgKey_n` or any previous key.

The wire frame includes `idx` (integer message index, in the clear):

```
wireformat = { "text": Base64(nonce[12]||AES-256-GCM(msgKey_n, plaintext, aad=idx_be64)||tag[16]), "idx": n }
```

`idx` is encoded as 8 big-endian bytes (`seqBytes(idx)`) and passed as **AEAD associated data** (AAD) to AES-256-GCM. The authentication tag covers both the plaintext and the index: any attempt to replay or reorder frames produces an invalid tag and decryption fails at the cryptographic level, with no need for application-level checks.

The recipient also uses `idx` to advance its own copy of the ratchet, but **never more than one step at a time**:
- if `idx == expected`: advances one step, decrypts
- if `idx > expected`: not its turn yet, the caller (TUI/Android, not `DecryptMsg` itself) holds it in a local reorder buffer (keyed on `kid`+`idx`, still-encrypted ciphertext) and resubmits it only once `idx` genuinely becomes the next expected, unlocking, in the same pass, any subsequent messages already buffered
- if `idx < expected`: behind the chain, no advancement; an ack is sent again only if the `msg_id` was already shown (`SeenIDs.Has`: the original ack, not the message, may have been the one lost). One never shown, such as the backlog of a member back with a new session whose chain starts after it, gets no ack, and the sender re-encrypts it past `message_ttl`

No fast-forward, no tolerance threshold on the gap: a future `idx` is never "recovered" by skipping intermediate steps: in two-member rooms every step depends on the DH mix of the immediately preceding message (below), so a skipped step can't be recomputed. What makes "wait instead of guessing" safe is the sender's reliable delivery (§ "Reliable delivery and global numbering" below): with that, a packet is never lost for good as long as the channel stays alive.

The `senderKey` is distributed to each peer via `HybridECIESEncrypt` (X25519+ML-KEM-768, details in `cryptography-manual.md` §7.3) right after connecting (`sender_key` frame). The initial send uses `SendSenderKeyReliable` (also on Android), which reuses the same reliable delivery channel as text (`msg_id`/`msg_ack`, § "Reliable delivery and global numbering" below) instead of a fire-and-forget send: if `peerSessionPubs`/`peerMLKEMPubs` aren't populated yet for that peer at connection time (a real race at room join), the send fails silently but a periodic retry cycle (`cmdRetrySenderKeyDistribution`/`RetrySenderKeyDistribution`) retries it until it's marked as sent (`senderKeySent`, per peer, never a network ack: only "the first write succeeded", reset on every rotation). The recipient uses it **only** to initialize its own `chainKey` via `InitChainKey`; the raw `senderKey` is zeroed immediately after.

**Receiving chains per member.** A peer's receiving chain is tracked under its member key (`Client.peerKeyIDs`, `peerChainOwner`), not under its session `userID`: a reconnection gives the same member a new `userID`, and the next `sender_key` from that member, whichever session it comes from, replaces and zeroes the chain of the previous one. A member that leaves (`UnregisterUser`) loses its session keys (X25519 and ML-KEM) at once, while its chain stays under its member key: coming back with the same `senderKey` (resent unchanged after a reconnection) it resumes from where it was. The state kept for a room is therefore bounded by its members, never by the number of reconnections.

**Rotation (intra-session forward secrecy):** fires on the first of two independent criteria (OR), a count of messages sent under the current generation (`sender_key_message_budget`, default 25) or a fixed time interval as a hygiene backstop even in a silent room (`sender_key_interval`, default 5 minutes), plus the user's explicit request (`/grp-reconnect`). The client generates a new random `senderKey` and activates it IMMEDIATELY for outgoing traffic (new `chainKey`, `senderMsgIdx` zeroed), but distribution to each peer follows independent paths: if there are no messages still pending toward that peer, the new key goes out right away on the reliable delivery channel (below); if a backlog remains, or keys are already deferred for that peer, distribution is deferred behind them, otherwise the peer, upon receiving the new key, would immediately zero the previous generation (`StorePeerSenderKey` replaces, it does not accumulate) right while it still needs the queued steps to decrypt it. The deferred keys of a peer form an ordered list: each goes out once no message of an earlier generation is pending toward that peer, one at a time; a newer rotation replaces the latest deferred key only while no message was sent under it, since the peer needs every generation under which a message is waiting for it. Peers, upon actually receiving the `sender_key` frame, reset their `chainKey` from the new senderKey.

**Security properties:**
- **Per-message**: compromising `chainKey_n` exposes only `msgKey_n` (one message), not previously-consumed past keys
- **K=25 messages OR X=5-minute rotation**: limits future exposure if the current `chainKey` is compromised, both for traffic bursts and for silent rooms
- **No post-compromise security** (for N>2 members): whoever obtains `chainKey_n` keeps computing `chainKey_n+1`, `n+2`... indefinitely, until an explicit rotation occurs, see the following subsection for the two-member exception

### DH ratchet for rooms with exactly two members (post-compromise security)

Only when `Client.ratchetDH == true`, a DH ratchet is incorporated into the same state as the symmetric ratchet above, the two classic Double Ratchet components, rebuilt on top of SenderKey instead of as a separate subsystem. No new frame: `dh`/`dhr` are two additional fields inside the sealed plaintext (§ Sealed Sender below), so they are encrypted with the same `msgKey` as every other field.

**When `ratchetDH` is true**: decided once, at `Client` creation, based on the number of room members at that moment, never recalculated afterward:
```go
cmdInvite:   ratchetDH = len(members) == 2       // host + a single invitee
acceptInvite: ratchetDH = len(knock.Members) == 2
cmdRecall: ratchetDH = len(found.Members) == 2 // saved group
```
For N>2 it stays `false`, identical behavior to the previous section.

**Additional state in `Client`** (active only if `ratchetDH`):
```go
outEphPriv  *ecdh.PrivateKey              // ephemeral in use for the next send
outEphPub   *ecdh.PublicKey
outEphRing  map[string]*ecdh.PrivateKey   // EphID → retired ephemerals
outEphOrder []retiredEph                  // retirement order and time, oldest first
peerEphPub  *ecdh.PublicKey               // peer's last known ephemeral
```

**Send step** (`Send`, `client.go`): if `peerEphPub` is known,
```
dhShared      = ECDH(outEphPriv, peerEphPub)
msgKey        = HMAC-SHA256(chainKey_n, 0x01)                 // same as before
chainKey_n+1 = HMAC-SHA256(chainKey_n ‖ dhShared, 0x02)       // DeriveChainStepDH instead of DeriveChainStep
```
otherwise (bootstrap) the plain step remains. The plaintext always carries `dh = base64(outEphPub)` (starts/continues the exchange) and `dhr = EphID(peerEphPub)` only once the mix has happened. After sending, `retireOutEph()` moves `outEphPriv` into `outEphRing` and generates a new one for the next message. A retired ephemeral is dropped as soon as the peer references a newer one (`pruneOutEphBefore`), and in any case twice `message_ttl` after its retirement (`expireOutEph`). A sender_key rotation leaves `outEphRing` untouched.

**Receive step** (`DecryptMsg`): a message whose `dhr` names an ephemeral no longer in `outEphRing` is refused, nothing committed, no line shown, no `msg_ack`, because the sender mixed it into its next chain key. Past `message_ttl` the sender re-encrypts it under a new generation (§ "Reliable delivery and global numbering").

**Receive step** (`DecryptMsg`): after decrypting with `msgKey` (unchanged, does not depend on DH) and reading `dh`/`dhr` from the plaintext, if `dhr` matches an entry still in `outEphRing`:
```
dhShared     = ECDH(outEphRing[dhr], parse(dh))    // = ECDH(outEphPriv, peerEphPub) of the sender, by ECDH identity
chainKey_n+1 = HMAC-SHA256(chainKey_n ‖ dhShared, 0x02)
```
otherwise (entry outside the retention window, e.g. reordering beyond 5 rotations) the plain step remains for that message. In both cases `peerEphPub` is updated to `parse(dh)`, for the next send in the opposite direction.

**Guarantee**: an attacker who steals `chainKey_n` can compute `msgKey_n+1` (one more message, forward-derivable) but not `chainKey_n+1`, that requires the private key of an ephemeral generated *after* the theft. With ordered delivery, healing occurs from message n+2. With reordering beyond the retention window, that specific step remains on plain forward secrecy and healing slips to the first subsequent step with a successful mix. Like every ratchet, the guarantee assumes an instantaneous theft of state, not persistent access to the device. Full details and formulas: `cryptography-manual.md` §5.1.

**Reset**: `RotateSenderKey`/`StorePeerSenderKey` also zero `outEphRing`/`outEphPriv`/`outEphPub`/`peerEphPub` along with the chain key.

### Contact card, a file

`/grp-contact-send` is a special case of file sending, the same pipeline as `/grp-file-send` (§ "File transfer" below), the same socket-level routing (`ToUserIDs`, § File transfer), the same encryption to each recipient's device and the same device signature. No constraint on member count: a card can be shared with multiple members of a group in one go.

### Message frame

The display name, the text and the optional reply reference travel **inside the encrypted text**:

```json
// plaintext before encryption:
{ "f": "alice", "t": "hello everyone", "rt": 26 }

// client → server frame:
{ "text": "<base64 ciphertext>", "idx": 42, "kid": "a1b2c3d4", "mseq": 17, "msg_id": "...", "sig": "<hybrid device signature>" }

// server → client frame (relay, received by every member INCLUDING the sender itself, self-echo):
{ "type": "message", "data": { "kid": "a1b2c3d4", "text": "<base64>", "idx": 42, "mseq": 17, "gseq": 28, "timestamp": "...", "from_user_id": "...", "msg_id": "...", "sig": "..." } }
```

The `kid` field (key identifier) is a 4-byte HMAC hash derived from the current `senderKey`:
```
kid = hex(HMAC-SHA256(senderKey, "neutrino-key-id-v1")[:4])
```

`mseq` is the SENDER's own counter (`Client.outMsgSeq`), never reset by a rotation, unlike `idx`, internal to the ratchet and always zeroed at every new generation. `gseq` is the ROOM's counter, assigned by the server on arrival (§ "Reliable delivery and global numbering" below): it is the number shown to the user and the basis for the explicit reply reference `rt`.

The receiver uses `kid` as an index into its own ratchet maps (`peerChainKeys[kid]`, `peerMsgIdx[kid]`). When a new `senderKey` arrives from a peer, the new `kid` is computed, the old entry is zeroed and removed, and `peerKeyIDs[userID]` is set to the new key ID.

`sig` is the sender device's hybrid signature of `keymodel.RoomMsgMsg(room, kid, idx, mseq, msg_id, ciphertext)`; every member checks it against the device the host showed for `from_user_id` (§ "Message signing").

### senderKey distribution

`sender_key` frame:
```json
{ "type": "sender_key", "to_user_id": "...", "payload": "<ECIES(newSenderKey)>" }
```

The server routes the frame only to the specified `to_user_id`. This control frame still carries `from_user_id` (added by the server) because it is needed for routing; it is not a message frame and exposes no content. This frame is never fire-and-forget: it travels on the reliable delivery queue (below), numbered like any other message (`msg_id`), retransmitted verbatim if unconfirmed.

### Reliable delivery and global numbering

**Client side, `internal/client/pending.go`.** Every broadcast message written to the wire stays "pending" until the server takes charge of it, signalled by the sender's own self-echo, which carries the assigned `gseq` (below), tracked in `pendingState.out[msgID]` with the EXACT frame already written (`frame map[string]any`): within `message_ttl` a retransmission rewrites it verbatim, never a new ratchet step. Four configurable parameters (`config.json`):
- `pending_slot_limit` (default 5), how many messages can stay without the server's take-charge before `Send`/`SendReply` return `BackpressureError`; a message written meanwhile waits in the room's outbox (below);
- `message_retry_delay` (default 20s, doubles on each attempt), backoff between one retransmission and the next (`RetryDue`, called periodically by a `tea.Tick` on the TUI, an equivalent ticker on Android);
- `pending_escalation_age` (default 90s), age of the oldest unconfirmed message beyond which the UI shows a soft warning in Console (`OldestPendingAge`);
- `message_ttl` (default 3m), see below.

**Messages written without a connection.** While the room has no connection (`Client.Connected` false: reconnecting, or the first join still in progress) a message the user writes is not sealed: it waits in the room's outbox (`roomTab.outbox` on the TUI, `chat.RoomState` outbox on Android), with a Console notice. The same holds while backpressure is on (`Client.Backpressured`, `pending_slot_limit` messages without take-charge), with its own Console notice (`tui.send_queued_backpressure`): the message is never refused. The outbox is flushed in order on the first `init` of the new connection, after the rekey of a `/grp-reconnect` has been scheduled, and again after each `HandleServerAck` and each retry tick if backpressure stopped it; a new message written while the outbox is not empty goes behind it, never ahead. One flush at a time, and each message leaves the outbox only once sent. `/grp-reconnect` empties the member list until that `init`, as the automatic reconnect does.

**Message TTL, `reencryptExpired`, run at the start of every `RetryDue`.** Skipped while the client has no connection (`Client.Connected`, false after a read error until the next successful `Connect`): neither the new key nor the re-encrypted messages could be sent, and the messages are re-encrypted at the first round after reconnecting. When a chat message has stayed unconfirmed by a connected recipient (`waiting` holds a member key with a connected session) longer than `message_ttl`, the recipient may have refused it (DH ratchet, above) and would keep refusing the same ciphertext. The sender:
- rotates its senderKey (`rotateSenderKeyLocked` with no deferral), sending the new key to every peer at once and dropping any older key still pending or deferred toward it (`dropSupersededKeys`);
- re-encrypts EVERY unconfirmed chat message under the new generation, in `mseq` order, with the same `msg_id` and `mseq` (each pending entry keeps its plaintext and reply reference in `pendingSource`, and is signed again by the device). The re-encrypted messages count toward the new generation's `sender_key_message_budget`.

The receiver shows a `msg_id` only once (`roomTab.seenMsgIDs`/`RoomState.seenMsgIDs`, `client.SeenIDs`): a copy of a message already shown is acknowledged again and dropped. An entry lasts as long as the room, with no expiry: the host keeps the queue of a member offline for any length of time, so the sender may re-encrypt an unacknowledged message long after its first arrival. A message that fails to decrypt is neither shown nor acknowledged. System announcements (`/grp-add-member`) are acknowledged like chat messages.

The recipients a chat message waits on are the member keys of every member seen in the room (`knownKeys`, filled by `RegisterUser`), connected or not, minus our own (`knownMemberKeys`), as the server queues the message for every member: a member that leaves or crashes keeps its unconfirmed messages, and when it comes back with a new session, whose chain starts after them, they are past `message_ttl` and re-encrypted for it at the next `RetryDue`. A message waiting only on members not connected is not re-encrypted until one of them is back, and does not count in `PendingTotal`. Only a member banned from the room (`user_left` with reason `banned`) stops being waited on (`ForgetMember`). A `sender_key` frame waits on the session it was sealed for, dropped when that session leaves (`dropPendingWaiter`). Our own session is recognized by our session key, which the server lists in `init` with the others; we never confirm our own message (its self-echo is `HandleServerAck`), so waiting on our own key would keep every message pending until `message_ttl` re-encrypted it.

A message leaves the pending queue in two independent stages: `HandleServerAck` (recognition of one's own self-echo, `TakeSentText`; only unblocks backpressure) and `HandleAck` (arrival of a real `msg_ack` from a recipient, also updates `chatLine.ackedBy`/`Line.AckedBy` for the checkmark+count in the UI). The same queue also carries the deferred distribution of a new `senderKey` (`deferredKeys`, § "Broadcast, per-message HMAC ratchet" above).

**Server side, `internal/server/delivery.go`, `roomDelivery`.** A ROOM-wide global sequence number (`gseq`, a single increasing counter, independent of who is writing) is assigned once per message, on arrival (`Dispatch`). For each known member of the room, keyed by root identity key, connected or not, `roomDelivery` maintains an independent FIFO queue (`contactQueue`), server↔contact "pairwise flattening," no synchronization between different queues, a slow or temporarily isolated contact accumulates messages in its own queue without blocking or delaying anyone else. Same retry schema as the client side (20s doubling), on a separate server ticker every 5 seconds (`RoomRegistry.RetryDelivery`, `server.go`). A contact whose queue reaches `outboundQueueSize` (256 unconfirmed messages) is evicted (`Hub.KickOverloaded`, a dedicated WS close code `4001`, never `StatusPolicyViolation`, that stays reserved for `/grp-ban`, so other members never see a false "banned" reason for a benign, reconnect-friendly kick) and its queue cleared (`Forget`). The queue belongs to the identity, not to a session: a reconnection of the same identity (`roomState.ClaimIdentitySlot` → `SetLive`) points it at the new connection, and the backlog is delivered there instead of being lost.

**Self-echo, tracked in the sender's own queue like any other member.** The sender is a member of the room like any other inside `roomDelivery`'s per-member queues (keyed by stable identityPub, not the ephemeral session userID), it receives its own broadcast back as a self-echo and confirms it to the server itself with a dedicated frame, `self_relay_ack` (recognized via `Client.TakeSentText`, populated before the write to the wire), rather than being excluded from the queue. This is deliberate, not incidental: without it, a disconnection in the exact instant between `gseq` assignment and delivery of the self-echo would lose that slot forever, never retransmitted, since nothing outside `roomDelivery` would ever retry it. A retransmission of the same `msg_id` (self-echo/`self_relay_ack` not received in time by the sender, who retries from `pending.go`) reuses the already-assigned `gseq` instead of consuming a new one for a message already dispatched (`roomDelivery.dispatched`, a 5-minute dedup window counted from the latest dispatch of that `msg_id`, `internal/server/delivery.go`). The latest frame for a `msg_id` also replaces the copy still queued for any member that hasn't acknowledged it: a message re-encrypted past `message_ttl` keeps its `gseq` and its place in the queue.

### Explicit reply reference (`/grp-msg N`)

A message can carry an optional reference to a previous message, the `rt` field inside `sealedMsg` (§ above), therefore encrypted like any other field, never visible to the server. Always chosen by the user, never inferred from arrival timing: `/grp-msg N` (TUI) sets the reference for the **next** send (one-shot, consumed and cleared after a successful send, never reapplied to the next one), rejected if `N` does not match any line currently shown in that tab (`chatLine.gseq`). On Android the same function is a tappable ↩ icon on each received/sent message, setting the same `pendingReplyTo` shown in a persistent indicator above the text field, with a dedicated button to cancel it before sending.

The value used as a reference is `gseq` (never `mseq` nor the sender's identity): by itself it is already unique within the room, and whoever shows the reply finds it in their own already-seen history, guaranteed by the strict-order reorder buffer (§ above), the reference can only point to a message already shown, never a future or never-arrived one. In the UI, a message with a non-zero `rt` shows an extra line above the text (`↩ #N <preview>` if the referenced message is still in the visible history, otherwise just `↩ #N`).

---

## Safety Numbers

### Code derivation

```
seed     = SHA-256(sort(myPub, theirPub))           // sorted keys → 32-byte hash
expanded = HKDF-SHA256(seed, salt=nil, info="neutrino-safety-b62-v1")[0:40]
chars[i] = alphabet[expanded[i] % 62]               // alphabet = "0-9A-Za-z" (62 symbols)
code     = chars[0:8] + " " + chars[8:16] + " " + chars[16:24] + " " + chars[24:32] + " " + chars[32:40]
```

The code is **symmetric**: both parties compute it independently and get the same result (the keys are sorted before hashing). The format is 40 characters split into 5 groups of 8, shown by `/sec-safety`, `/sec-verify`, `/cnt-info` (for a single contact), and `/grp-info` (for all members of a room at once).

**Collision probability** (two different keys producing the same code by chance): with 62 symbols and 40 characters, negligible.

### Manual verification only, out-of-band

No verification mechanism runs inside the app itself: a confirmation computed and exchanged entirely inside the connection it would verify proves nothing useful, because an attacker who controls the entire connection (e.g. a spoofed initial QR, see "The security hole" below) would answer exactly as the real contact would, it would only prove that the two apps in that session computed the same code, not that the real person you believe is behind the pseudonym is actually there. This is why the only verification offered is explicit and out-of-band:

- `/sec-safety [contact]` and `/sec-verify [contact]`, show the code for manual comparison (see "Commands" below for `/sec-verify`).
- `/cnt-info [contact]`, also includes the safety code in the contact summary.
- `/grp-info` (`cmdRoomInfo`, `internal/client/tui/tui.go`), inside a room, shows the status of all room members at once (connection dot, name colored by whether the member's device is recognized, trust tag, safety code or device). The code is computed for **anyone in the room**, even if not yet saved as a contact, their `IdentityPub` is known from the invite/knock (`tab.groupMembers`), it does not need to already be in the address book.
- **Mandatory out-of-band contact info in `/grp-contact-send`** (`contactCard.OffbandHint`, non-omitempty field), when introducing a contact to someone, the sender must write a way to reach them out-of-band (phone, email, Telegram...), making a genuinely independent comparison possible even with contacts introduced by third parties. The field travels inside the same blob already encrypted and signed as `/grp-file-send`, shown once upon receipt, **never persisted** either in `ContactInfo` or in `keystore.Contact`.

### Explicit contact verification

#### The security hole

Neither the device signatures nor the safety code (even if compared) protect against forgery of the **first identity exchange** (QR code). Concrete scenario:

1. Alice generates her own QR (`nu://alice/<card>`: her root and the certificate of the device showing it) and distributes it (image, message, website).
2. An attacker intercepts the distribution and creates a forged copy with a root and a device of their own.
3. Bob imports the forged QR with `/cnt-add`, believing it is Alice's.
4. From that moment on, **everything verifies correctly** from Bob's point of view: the attacker's devices are certified by the attacker's root, and if Bob compared the safety code with the attacker (thinking he's talking to Alice), it would match: it is computed on the root in the forged QR.

**Conclusion**: every check is anchored to "whatever root was in the scanned QR." The only defense is comparing the safety number with the real person over a channel independent of the QR.

#### The solution: explicit per-contact state

New field on `Contact` (`internal/keystore/keystore.go`):
```go
Verified bool `json:"verified,omitempty"` // full safety number comparison done out-of-band and confirmed by the user
```

Every contact, **however it was added** (`/cnt-add`, contact card via `/grp-contact-send`+`/cnt-save`, a backup), starts with `Verified = false`. It becomes `true` **only** after an explicit user attestation, never automatically. The new state is purely informational, it does not block any functionality (a deliberate choice: identity verification remains the user's responsibility, the app only makes it visible).

**When `Verified` is kept or reset.** A substitution of the contact's root accepted with the endorsements of enough devices already known keeps `Verified`: the known devices certify continuity (`cryptography-manual.md` §8.4); the safety number changes and Neutrino says so. Contacts restored from a backup start unverified on the new device. A `LocalName` change never resets it.

#### Commands

**`/sec-verify [contact]`** (`CmdVerifySafety`, en: `/sec-verify`), guided flow:
1. Computes the **full** code (40 characters) with `shared.SafetyCode`, same algorithm as the previous section.
2. Shows it in the confirmation popup itself (`verifySafetyPopupContent`, closed only by the answer, so no tab keeps it), with an explicit instruction to compare it in full with the contact over an **external** channel (phone call, video, in person), never inside the app. Below the code, the fingerprints of the contact's valid devices and this device's own (`Keystore.VerifyFingerprintLines`, `TUIParams.VerifyFingerprintLines`): the safety number is the same for whoever holds the contact's root, the device fingerprint is not. `/dev-list` shows this device's fingerprint under its line (`OwnSummary.Fingerprint`, `devicenet.IdentityLines`), so the person can read it to a contact that is not in their address book. Android: the same lines under the safety number in the contact's page (`screens/contacts.go`).
3. Enters `verifySafetyConfirmMode`, a dedicated modal in `Update()` (same pattern as `quitMode`: Ctrl+C/Esc cancel, a single key compared against `i18n.T("common.yes")`/`i18n.T("common.no")`) that replaces the textarea with the prompt "Do you consider contact X secure? [y/n]".
4. On "yes": `MarkContactVerifiedByPub(pub)` on the contact resolved by identity key + save, and updates `m.contacts` in memory without needing to restart the app.

**A contact in danger first.** If the resolved contact has a root substitution waiting for the user's choice (`ContactSubstitutions`), `/sec-verify` shows the code of each candidate root and lets the user pick the one that matches out of band, or none (`rootChoiceTrigger`); if a device of theirs is to confirm (`ContactDevicesToConfirm`), it shows the device's fingerprint to compare with the screen of that device (`devChoiceTrigger`). The usual safety number follows on a second run.

Without an argument it always opens the address-book popup, listing every contact, verified or not.

**`/sec-unverify [contact]`** (`CmdUnverifySafety`), removes the mark: `MarkContactUnverifiedByPub(pub)` sets `Verified = false` on the contact resolved by identity key and saves the keystore. Useful when a verification was confirmed by mistake, or when the contact's device may have been compromised. Without an argument, or with one that doesn't resolve to exactly one contact, it opens the address-book popup restricted to verified contacts (`pickerItems()`, filter `if m.contactPickerCmd == CmdUnverifySafety && !c.Verified { continue }`). On a contact not verified it only reports so. Android: **Remove verification** button on the contact detail page (`security.MarkUnverified`).

**`/sec-safety [contact]`**: without an argument, if the current room already has a code computed for its peer (`tab.safetyCode`, populated by `/cnt-save` when the just-saved contact is a room member) it shows it directly; otherwise it opens the address-book popup (all contacts, no filter).

#### Visible label

Always present, regardless of the safety code, in the address book (`renderContactList`), in `/cnt-info` (for a single contact), and in `/grp-info` (for all room members, `cmdRoomInfo`). `ContactInfo.TrustTag()` derives the label from `TrustLevel()` (`Verified bool` + `IntroducedBy string`):

| `TrustLevel` | Condition | Italian label | English label | Style |
|---|---|---|---|---|
| `TrustDanger` (-1) | `Contact.InDanger()`: a root substitution waiting, or danger in the contact's graph (a contested device that speaks, a device to confirm) | `[IN PERICOLO]` | `[IN DANGER]` | red (`styleErr`) |
| `TrustUnknown` (0) | `!Verified && IntroducedBy == ""` | `[NON VERIFICATO]` | `[UNVERIFIED]` | red (`styleErr`) |
| `TrustIntroduced` (1) | `!Verified && IntroducedBy != ""` | `[INTRODOTTO DA %s, NON VERIFICATO]` | `[INTRODUCED BY %s, UNVERIFIED]` | red (`styleErr`) |
| `TrustVerified` (2) | `Verified && IntroducedBy == ""` | `[VERIFICATO]` | `[VERIFIED]` | green (`styleOwnMsg`) |
| `TrustVerifiedIntroduced` (3) | `Verified && IntroducedBy != ""` | `[VERIFICATO, INTRODOTTO DA %s]` | `[VERIFIED, INTRODUCED BY %s]` | green (`styleOwnMsg`) |

Color follows only `Verified` (red/green), not the full level, `IntroducedBy` is informational, it does not change the style.

The "UNVERIFIED" label is distinct from "unknown": here the contact **is** saved in the address book, you simply have never confirmed their identity over an independent channel (safety code). "Unknown" (`tui.tag_unknown_suffix`, § Signature tag in messages below, and in `/grp-info` for unsaved room members) instead indicates that person is not in the address book at all, neither label implies the *channel* is insecure (encryption is always the same, always active): the doubt concerns only identity.

#### Grouping in the Contacts tab

`renderContactList()` doesn't iterate `m.contacts` linearly: `groupContactsByTrust()` partitions it into a `map[TrustLevel][]ContactInfo`, then `renderContactList` shows the `TrustDanger` group first if non-empty (always at the top, ahead of every other group), then walks the four ordinary levels in descending order (`TrustVerifiedIntroduced` → `TrustUnknown`), printing a header (`tui.contacts_group_*`) only for non-empty groups, no blank line if a group has no contacts.

Within each group, `groupContactsByTrust` sorts with `sort.SliceStable` on three cascading keys:
1. A contact with a valid device known (`ContactDeviceCounts(pub).Ready > 0`) before those without one
2. Ascending `reachabilityRank()`, score `dot1*3+dot2` (each 0=●/best, 1=◌/unknown, 2=✗/worst), covers all 9 possible combinations, since dot2 is independent of dot1: 0=`●●`, 1=`●◌`, 2=`●✗`, 3=`◌●`, 4=`◌◌`, 5=`◌✗`, 6=`✗●`, 7=`✗◌`, 8=`✗✗`
3. Alphabetical username, as the final stable tie-break

`renderContactLine()` ends with the contact's root tag (`[xxxxxxxx]`, last 8 hex characters of the root's ID, green with a valid device known, grey otherwise) and does not append `c.TrustTag()`, redundant, since the group a contact belongs to already conveys the trust level once, in the header. `TrustTag()` is still used elsewhere (`cmdInfo`/`cmdRoomInfo`, `internal/client/tui/tui.go`, `/cnt-info` and `/grp-info` respectively).

The headers (`tui.contacts_group_*`) are colored by level, the same styles already used for the app's other trust indicators, not new styles: `styleErr` (red, color 9) for `TrustDanger` and `TrustUnknown`, `styleWarnName` (yellow, color 11) for `TrustIntroduced`, `styleOwnMsg` (green, color 10) for `TrustVerified` and `TrustVerifiedIntroduced`, the latter two share green because they differ only in whether there's an introduction, not in verification level.

---

## WebSocket Frames

### Client → Server

| `type` | Additional fields | Purpose |
|---|---|---|
| *(absent)* | `text`, `idx`, `kid`, `mseq`, `msg_id`, `sig` | Broadcast message; `mseq` is the sender's own counter, never reset by a rotation; `sig` is the sender device's hybrid signature (§ "Message signing") |
| `sender_key` | `to_user_id`, `payload` | senderKey for a peer, `payload` encrypted with `HybridECIESEncrypt` (X25519+ML-KEM-768, § "Handshake Protocol") |
| `rel_promote` | `to_user_id`, `payload` | `/grp-promote`: the sender's identity card, signed by its device (`keymodel.PromoteMsg`), sealed to the recipient's session |
| `rel_promote_ack` | `to_user_id` | Confirmation that a received `rel_promote` was applied; no automatic retry (explicit human action on both sides) |
| `ping_probe` | `to_user_id`, `seq`, `sent_at` | RTT probe, unique `seq`, `sent_at` Unix nanoseconds (sender's clock) |
| `pong_probe` | `to_user_id`, `seq`, `sent_at` | Probe response, `sent_at` echoed verbatim; RTT = `now - sent_at` |
| `msg_ack` | `to_user_id`, `msg_id` | Acknowledgment of a broadcast message, routed to the original sender |
| `self_relay_ack` | `msg_id` | The sender confirms its own self-echo to the server, which removes the entry from the sender's own delivery queue, never forwarded (§ "Reliable delivery") |
| `file_announce` | `to_user_ids[]`, `transfer_id`, `hash`, `sig`, `sig_ts` | Lightweight announcement BEFORE any real file_offer: `hash` is the SHA-256 of the shared ciphertext, `sig` the sender device's hybrid signature of `keymodel.FileAnnounceMsg`; no file name/size/key |
| `file_announce_ack` | `to_user_id`, `transfer_id` | Confirms the announcement's signature verified, only after this ack does the sender send the real `file_offer` to THAT recipient |
| `file_offer` | `to_user_ids[]`, `transfer_id`, `envelopes{}` | The real offer (or contact card, via `/grp-contact-send`), `envelopes` carries one `shared.FileOfferEnvelope` (`meta_blob` only, no signature: authenticity was already established by `file_announce`) per recipient; the server routes one envelope each with a single `Send` per recipient, not a multicast |
| `file_accept` / `file_reject` | `to_user_id`, `transfer_id` | Recipient's response to the offer, toward the original sender |
| `file_offer_expired` | `to_user_id`, `transfer_id` | Sender toward a recipient: the offer is closed (deadline passed without an answer from that recipient, a late `file_accept`, or a `file_accept` for a transfer the sender no longer knows); the recipient closes the offer and writes a Console line |
| `file_chunk` | `to_user_ids[]`, `transfer_id`, `seq`, `payload` | Byte-range slice of the ciphertext (encrypted once with a symmetric `fileKey`), targeted multicast toward those who accepted |
| `file_chunk_ack` | `to_user_id`, `transfer_id`, `seq` | Acknowledgment of a received chunk, toward the sender, drives the sliding window |
| `file_resume` | `to_user_id`, `transfer_id`, `from_byte` | Resume announcement toward the original sender: how many bytes the recipient already has (after its own reconnect or the sender's) |
| `file_verify_result` | `to_user_id`, `transfer_id`, `verify_ok` | Final outcome (integrity+decryption) toward the original sender, after the last chunk, independent of delivery acks, which only confirm transport |

### Server → Client

| `type` | Fields | When |
|---|---|---|
| `init` | `users[]` (each `user_id, username, session_pub?, mlkem_pub?, identity_pub?, member?`) | Right after the handshake: list of connected users |
| `message` | `data.{kid, text, idx, mseq, gseq, timestamp, from_user_id, msg_id?, sig?}` | Every broadcast message. `from_user_id` is the sender's session ID: the client resolves it to the member and its device. `gseq` is assigned by the server on arrival (§ "Reliable delivery and global numbering") |
| `user_joined` | `user_id, username, session_pub?, mlkem_pub?, identity_pub?, member?` | When a new user joins |
| `user_left` | `user_id`, `reason` | When a user disconnects; `reason`: `"left"` = clean `/grp-exit`, `"lost"` = crash/timeout, `"banned"` = `/grp-ban`, `"overloaded"` = kick for an overloaded delivery queue (§ "Reliable delivery", a dedicated WS close code `4001`, never the same as `/grp-ban`, so other members never read a false "banned" reason for a benign, reconnect-friendly kick) |
| `member` | `user_id, member` | The member with the device it is connected with (`keymodel.Member`, encoded), as the host shows it; the client checks it (`Client.RegisterMember`) and uses that device to verify the member's signatures |
| `sender_key` | `from_user_id, payload` | Forwarding of a senderKey from a peer |
| `rel_promote` | `from_user_id, payload` | Forwarding a promotion to a real contact |
| `rel_promote_ack` | `from_user_id` | Forwarding the application confirmation to the original `rel_promote` sender |
| `ping_probe` | `from_user_id, seq, sent_at` | Forwarding an RTT probe to the recipient |
| `pong_probe` | `from_user_id, seq, sent_at` | Forwarding an RTT response to the original sender |
| `msg_ack` | `from_user_id, msg_id` | Forwarding delivery ACK to the message's original sender |
| `file_announce` | `from_user_id, transfer_id, hash, sig, sig_ts` | Forwarding the lightweight announcement, verified right away against the sender's device |
| `file_announce_ack` | `from_user_id, transfer_id` | Forwarding the confirmation to the original sender, only now does it send the real `file_offer` |
| `file_offer` | `from_user_id, transfer_id, meta_blob` | Forwarding ONE envelope: `meta_blob` is sealed to this device (`Client.OpenSealed`, async) and holds name, size and `fileKey`; authenticity was established by `file_announce` |
| `file_accept` / `file_reject` | `from_user_id, transfer_id` | Forwarding the response to the original sender |
| `file_offer_expired` | `from_user_id, transfer_id` | Forwarding the sender's closure of the offer to the recipient, relayed like `file_reject` |
| `file_chunk` | `from_user_id, transfer_id, seq, payload` | Forwarding a chunk (multicast) |
| `file_chunk_ack` | `from_user_id, transfer_id, seq` | Forwarding a chunk ack to the original sender |
| `file_resume` | `from_user_id, transfer_id, from_byte` | Forwarding a resume announcement to the original sender |
| `file_verify_result` | `from_user_id, transfer_id, verify_ok` | Forwarding the final outcome to the original sender |
| `server_shutdown` | n/a | The server is about to shut down |

**`identity_pub` and `member` in `init`/`user_joined`.** The member's identity key is relayed to every other member: it is the only identifier of a member on the client side. The member key is `client.MemberKeyOf(identityPub)`; the sender of any relayed frame is resolved from `from_user_id` with `Client.LookupMemberKey`, and matched to an address-book contact with `GetContactByPub`. `member` carries the root and the certificate of the device the member is connected with; a member that is a contact is checked against the local graph of that identity, any other member against the host's check (`Keystore.VerifyMember`), and recorded in RAM for the room (`NoteRoomMember`, see § "Knock").

**`mlkem_pub` in `init`/`user_joined`.** The ML-KEM-768 encapsulation key the member declared in its own `ClientHello.MLKEMPub` (`HandshakeResult.PeerMLKEMPub` server side) is relayed to all other already-connected members. The receiving side registers it with `Client.RegisterMLKEMPub` (`peerMLKEMPubs`, keyed by `user_id`, pruned on the same peer's reconnect like `peerSessionPubs`) and uses it to encrypt its own `senderKey` toward that peer with `HybridECIESEncrypt`, no second keypair generated specially for this, details in `cryptography-manual.md` §7.3.

---

## Server

### `appCtx`, dependency container

```go
type appCtx struct {
    registry            *RoomRegistry
    limiter             *RateLimiter
    keys                Keys                       // KnockOpener + RoomAuth: this device's key for the identity (keystore.DeviceKeys)
    knockCh             chan<- shared.KnockPayload // nil if the server doesn't support knocks
    pingInterval        time.Duration              // WS keepalive interval
    cleanupInterval     time.Duration              // rate limiter + stale session cleanup interval
    sessionStaleTimeout time.Duration              // threshold for RoomRegistry.CleanupStaleSessions
    silenced            func() bool                // nil = never silenced; if true, every entry point closes immediately with no protocol response
}
```

All HTTP/WebSocket handlers are methods on `appCtx`. No global state. `keys` opens knocks (tag filter, then decryption, `keystore.DeviceKeys.Open`) and authenticates room handshakes (`Authorize`, `Sign`, `StillValid`), always with this device's key for the open identity.

### `RoomRegistry` (`internal/server/rooms.go`)

```go
func (r *RoomRegistry) AddMember(roomID string, identityPub []byte, label string)  // invite
func (r *RoomRegistry) RemoveMember(roomID string, identityPub []byte)            // /grp-ban
func (r *RoomRegistry) RenameMember(oldPub, newPub []byte)                        // a member's root substituted
func (r *RoomRegistry) Member(roomID string, identityPub []byte) (label string, ok bool)
func (r *RoomRegistry) MemberIdentities(roomID string) [][]byte                   // delivery recipients
func (r *RoomRegistry) GetOrCreateRoom(roomID string) *roomState
func (r *RoomRegistry) KickMember(roomID, userID string) bool
func (r *RoomRegistry) ReleaseRoomIfEmpty(roomID string)
func (r *RoomRegistry) CleanupStaleSessions(timeout time.Duration) int
```

A room holds the identity keys of the members the host invited, each with the label the host chose. At the handshake (§ "Handshake protocol") the host authorizes the device, then looks up its identity in the room (`Member`): the label overwrites the self-declared `Username` in `ClientHello`. `roomState.ClaimIdentitySlot` keeps one device per identity per room: another device of the same identity takes the slot and the previous connection is evicted. `RenameMember` moves a member, its queue included, to its new root when the host applies a substitution of that member's root.

**Stable roomID**: `KnockPayload.GroupID` (`shared.RandomBytes(4)` hex-encoded, generated once by `cmdInvite`/`acceptInvite`), always set. `/grp-recall` reopens a saved group with the same `GroupID`.

**`roomState.delivery`, the room's reliable delivery queue.** Every `roomState` carries a `*roomDelivery` (`internal/server/delivery.go`, § "Reliable delivery and global numbering"): `KickMember` also calls `delivery.Forget(userID)` before `Hub.Kick`, and `RoomRegistry.RetryDelivery()` (a server ticker every 5s, `server.go`) retries every queue.

### `Hub`

Manages active WebSocket connections for a room. Each registered peer (`Register`) gets a dedicated write goroutine (`outConn.writeLoop`) fed by its own FIFO queue (`outCh`, capacity 256), `Broadcast`/`Multicast`/`Send` (and the `*Bytes` variants) never write directly: they enqueue (`enqueue`, non-blocking, a full queue means a dropped frame, the same treatment as a frame lost on the wire) and return immediately.

**Why writes aren't done inline.** Writing directly inside the sender's message loop (which reads a frame, routes it, then reads the next one) would tie how fast the sender can keep reading to how fast its slowest recipient can receive: a single peer on a congested Tor circuit would block the sender's read goroutine for the duration of that one write, not just for the frame addressed to that peer, but for **every** subsequent frame from the same sender, including a second transfer to a completely different peer or any chat message. The dedicated write goroutine decouples the two: a slow peer only fills its own queue, never another peer's queue nor the goroutine generating the frame.

**Guaranteed per-peer ordering.** Frame order toward the same peer stays guaranteed, required by the SenderKey ratchet, which needs messages from the same sender in order, because each peer has a single FIFO queue and a single writer.

A write error (dead connection or an expired `hubWriteTimeout` of 15s) removes the peer from the hub right away (`Unregister`), without waiting for its own read loop to notice on its own, this also covers the case where that read loop is stuck waiting for a frame that will never arrive from a connection that's already dead only on the write side.

`Hub.Kick(userID)` forcibly closes a peer's connection (used by `/grp-ban`, host only), with a dedicated close code (`StatusPolicyViolation`, reason `shared.CloseBanned`) that lets its read loop distinguish "removed" from a normal disconnection. The removed member's client reads it as `client.ErrNotRoomMember`, the same error as a handshake refused with `not_member` (removed, or the room no longer exists on the host): no reconnection (`ConnectWithRetry` returns at once), delivery queue emptied (`Client.DropPending`), nobody shown online, the reason in the Console (desktop `leaveRemovedRoom`, Android `RoomState.endMembership`/`OnNotMember`). Only a new invitation lets it back in. `Hub.KickOverloaded(userID)` is the analogous call for a contact whose delivery queue (§ "Reliable delivery") reached `outboundQueueSize` (256), same principle, a different close code (`statusQueueOverloaded`, never `StatusPolicyViolation`) because it is not a ban: reconnection always stays free, no secret is revoked. `roomDelivery.Dispatch` receives its recipients explicitly, as root identity keys (every known member of the room, `RoomRegistry.MemberIdentities`, connected or not), it never reaches into the hub's internal state.

Each peer's write loop (`outConn.writeLoop`) zeroes every frame right after writing it (`zeroBytes`), and, on a write error, drains and zeroes the frames still queued, so as not to leave ciphertext on the heap longer than necessary.

### Rate limiting

`RateLimiter`: sliding window per IP. Configured at 10 connections/minute per IP. Loopback addresses (`127.0.0.1`, `::1`) are always allowed, all Tor connections arrive from the local daemon.

Periodic cleanup (`cleanupInterval`, default 5 min) removes expired entries.

### Keepalive

A goroutine per connection sends a WebSocket ping every `pingInterval` (default 1m). A single missed pong within `pingInterval/2` (30s) is not enough on its own: a per-connection counter tolerates `pingMissThreshold` (2) consecutive misses, reset by any pong received, before canceling the connection's context and terminating the message loop. A single late pong is common on a Tor circuit under momentary stress and is not a reliable sign of a truly dead connection, a one-strike rule would cause self-inflicted reconnect storms (see the `roomErrMsg` note below). The client-side watchdog (`pingWatchdogTickMsg`, `internal/client/tui/tui.go`) follows the identical scheme and timing: at most one probe per minute, skipped if a frame arrived in the last minute, 30s to answer, 2 consecutive misses before forcing a reconnect. Android's probe (`runRoomWatchdog`, `pingWatch`, `cmd/androidapp/screens/roomconnect.go`) uses the same values.

### Disconnection type detection

When the message loop (`wsjson.Read`) terminates with an error, the server checks the WebSocket close status:

```go
if s := websocket.CloseStatus(err); s == websocket.StatusNormalClosure || s == websocket.StatusGoingAway {
    exitReason = "left"        // clean disconnect via GracefulClose
} else if s == websocket.StatusPolicyViolation {
    exitReason = "banned"      // Hub.Kick, /grp-ban
} else if s == statusQueueOverloaded {
    exitReason = "overloaded"  // Hub.KickOverloaded, overloaded delivery queue (roomDelivery)
}
// none of the above: stays "lost" (default), crash, ping timeout, network down
```

The reason is included in the `user_left` broadcast via the `reason` field. `"banned"` and `"overloaded"` deliberately use distinct WS close codes (`websocket.StatusPolicyViolation` vs `statusQueueOverloaded`, a dedicated code in RFC 6455's private range): a kick for overload must never look like a ban to the room's other members.

### Graceful shutdown

> **Note:** the TUI intercepts and **ignores** SIGINT, SIGTERM, and SIGHUP while running (see `RunTUI, Blocking OS signals`). The server shutdown therefore only happens when the TUI exits normally (via `/quit`/`/sec-nukex`), which cancels the root context.

On `SIGTERM`/`SIGINT` (or context cancellation for `RunOnListener`), the server:
1. Broadcasts the `server_shutdown` frame to all rooms
2. Calls `http.Server.Shutdown` with a 5-second timeout

The client, upon receiving `server_shutdown`, sets the `tab.serverShutdown = true` flag. When the connection drops, the flag prevents the automatic reconnection attempt.

---

## Client

### `Client`

```go
type Client struct {
    host, port, username string
    roomID               string
    auth                 DeviceAuth  // device key, chain, Sign/Open, VerifyHost/VerifyMember
    dialContext          func(ctx, net, addr) (net.Conn, error)  // nil = local loopback; non-nil = via Tor
    sessionPriv          *ecdh.PrivateKey
    mlkemDecap           *mlkem.DecapsulationKey768  // from HandshakeResult.ClientMLKEMDecap

    // Sender side, own ratchet
    senderKey      []byte           // distributed to peers via HybridECIESEncrypt; zeroed on every rotation
    senderKeyID    string           // 8-char hex derived from senderKey; included in the clear in frames
    senderChainKey []byte           // current state of the HMAC ratchet
    senderMsgIdx   uint64           // idx of the next message; reset to 0 on every rotation
    outMsgSeq      uint64           // mseq, sender's external counter, NEVER reset by a rotation
    lastRotationSeq uint64          // value of outMsgSeq at the last rotation, count-based criterion K

    // DH ratchet, only rooms with exactly 2 members, see "DH ratchet for two-member rooms" above
    ratchetDH   bool
    outEphPriv  *ecdh.PrivateKey
    outEphPub   *ecdh.PublicKey
    outEphRing  map[string]*ecdh.PrivateKey // EphID → retired ephemeral
    outEphOrder []retiredEph                // retirement order and time, oldest first
    peerEphPub  *ecdh.PublicKey             // peer's last known ephemeral

    // Receiver side, per-peer ratchet (all protected by peerMu), indexed by keyID.
    // No skip cache: DecryptMsg always advances by exactly one step, never a
    // fast-forward, see "Reliable delivery and global numbering" above.
    peerChainKeys   map[string][]byte           // keyID → current chain key
    peerMsgIdx      map[string]uint64            // keyID → next expected idx
    peerKeyIDs      map[string]string            // userID → current keyID (for cleanup on rotation)
    peerSessionPubs map[string]*ecdh.PublicKey   // userID → X25519 session pub
    peerMLKEMPubs   map[string]*mlkem.EncapsulationKey768 // userID → ML-KEM-768 pub
    peerMu          sync.RWMutex

    // sentTexts/sentOrder, FIFO cache (msgID → plaintext + rt) to recognize
    // our own self-echo without feeding it through the reception ratchet,
    // see "Reliable delivery and global numbering" above.
    sentTexts map[uint64]sentTextEntry
    sentOrder []uint64

    // pending, reliable delivery queue for broadcast messages sent by this
    // client (numbering, acks, retransmission, backpressure), see "Reliable
    // delivery and global numbering" above and pending.go.
    pending pendingState
    // …
}
```

`SetDialer(fn)`, configures the connection via Tor or I2P (`ws://` scheme without application-level TLS, protected by the underlying transport; generic across both transports).

`ConnectWithRetry(ctx, maxAttempts, onRetry)`, `maxAttempts` attempts (decided by the caller), exponential backoff starting at 20s (doubles each attempt), 90s timeout per attempt.

`GracefulClose()`, sends a WebSocket close frame with `StatusNormalClosure` before closing the connection. Called by `/grp-exit` before `tab.cancel()`, allows the server to distinguish a voluntary exit from a crash.

`RotateSenderKey(ctx)`, generates a new `senderKey`, computes the new `senderKeyID`, activates it IMMEDIATELY for outgoing traffic (zeroes `senderMsgIdx`, reinitializes `senderChainKey`, updates `lastRotationSeq`), then distributes it peer by peer: right away via `HybridECIESEncrypt` (on the reliable delivery channel, § "Reliable delivery and global numbering") if `PendingCountFor(peer) == 0`, otherwise, or while keys are already deferred for it, deferred (`deferKeyDistribution`) behind them, each key going out once no message of an earlier generation is pending toward that peer (`FlushDeferredKeyDistributions`, same periodic cycle as `RetryDue`). The old keys are explicitly zeroed in memory. `peerMu`/`sendMu` protect the ratchet state from race conditions between `Send` and rotation. Called both by the periodic ticker (OR K/X criterion, below) and by `/grp-reconnect`.

`RegisterMLKEMPub(userID, pubBytes)`, analogous to `RegisterSessionPub`, but for the peer's ML-KEM-768 encapsulation key (`mlkem_pub` field of `init`/`user_joined`); populates `peerMLKEMPubs`, pruned by `RegisterUser` on the same peer's reconnect like `peerSessionPubs`.

### TUI

bubbletea architecture (Elm): `Init` → `Update` → `View`.

**Lines kept per tab.** Every line of a tab goes through `model.addLines`, which drops the oldest lines past `room_max_lines` (a room) or `console_max_lines` (Console and the Tor/I2P tab), 1000 by default. Our own messages are tracked for their acks per tab (`roomTab.ackLines`, msgID → absolute line number, `droppedLines` + index), so a dropped line also leaves the tracking. On Android `chat.RoomState.AppendLine` and the room page drop the same oldest lines (with their entries in `pendingAckLines`, `ackTexts`, `gseqIndex`), and the Console keeps `console_max_lines` (`State.SetConsoleMaxLines`); the Android network log keeps its own 50 lines.

**`TUIParams`**: initial configuration for the bubbletea model. Fields relevant to the Tor node connection:

```go
DialTor       func(ctx, net, addr) (net.Conn, error)
CheckCircuits func() bool   // nil = probe disabled
MyAddr        string        // own network address (.onion or .b32.i2p) for self-probe
```

**Fixed tabs:**

| Index | Name | Flag | Purpose |
|---|---|---|---|
| 0 | `Console` | `isConsole` | Session event log; `/pgm-debug on\|off` writes here; pre-populated with `TUIParams.BootLog` (Tor bootstrap, hidden service publication); page open at startup (`active: consoleIdx`) |
| 1* | `Tor` / `I2P` | `isTor` | Own node status (`Tor: ● out ● in`, `H.S.:`) + log of the active network process (Tor or `i2pd`, depending on the network chosen in the connection popup), tab name comes from `TUIParams.NetworkName`, the internal flag stays `isTor` for both networks |
| 2/1 | `Contacts` | `isContacts` | Contact list with reachability status |
| 3/2 | `Groups` | `isGroups` | List of saved groups (`/grp-save`) |
| 4/3 | `File` | `isFiles` | File transfer progress bars, read-only |

\* Present only if a network process was started (`torTabIdx`, −1 otherwise, in that case the following indices shift down by one, "Index" column shows both values). Order built in `newModel`, Console, then Tor if active, then Contacts/Groups/File, always in this sequence on both platforms (see also `cmd/androidapp/screens/shell.go`). Fixed tabs cannot be closed with `/grp-exit`. `waitForRoom` returns `nil` for tabs with `cli == nil` (including `Contacts`), avoiding a nil-pointer on `ReadMsg`.

**Tor status in the Tor tab:** `model.torUp *bool` (nil / true / false) is updated by `torProbeResultMsg`. The check uses `checkCircuits()`, a synchronous call to Tor's control port via `GETINFO circuit-status`, response in < 1 ms. If `checkCircuits` is not configured, it falls back to a TCP connection to its own onion (less reliable, 60s timeout). The probe starts at warmup (20s) and repeats every 5 min; a state change is logged in the Tor tab. Contact probing starts at T+1 min and repeats every minute (`active_interval`, default `1m`, configurable in `config.json`) with backpressure: if a cycle is still in progress, the next tick is skipped (at most 1 probe in flight).

**Contacts tab:** `model.contactStates map[string]contactState` (key: network username) is updated on every `probeResultMsg`, and synchronously on every `probe_ping`/`probe_ack` received (see below). `renderContactList()` reads `m.contacts` + `m.contactStates` and regenerates the viewport; `refreshViewport()` calls `renderContactList()` for `isContacts` tabs. The Tor tab's WS/Tor header does not appear in the contacts tab (no `extra` in `calcVpH`, gated on `tab.isTor`).

```go
type contactState struct {
    online       *bool     // nil=never probed, true=online, false=offline
    seenByPeer   *bool     // nil=unknown, true=confirmed, false=asymmetry, INDEPENDENT of online
    seenByPeerAt time.Time // moment of the last transition to seenByPeer=true
    onlineStreak int       // consecutive online cycles, reset when offline
    probedAt     time.Time
}
```

`seenByPeer` is independent of `online`: it can be `true` even when `online` is `false`/`nil` (direct proof received regardless of our ability to reach them), and it never decays to `nil` on its own. It becomes `false` only when `onlineStreak >= m.probeRetryCount` without ever a confirmation, never while `online` isn't `true`.

**Console tab:** collects system events. It is a permanent tab (`isConsole`, index `consoleIdx`): it is open from startup and cannot be closed.

**Automatic reconnect:** upon receiving a `roomErrMsg`, if a reconnect is not already in progress and the server has not sent `server_shutdown`, `reconnectTab` is launched: creates a new context, calls `ConnectWithRetry(5)`. If it fails, the tab moves to a definitive error state. Applies to ANY connected tab, not just Tor/I2P, including the host's own connection to its local server in loopback (`tab.cli.IsRemote() == false`, `cmdInvite`/`cmdRecall` never call `SetDialer`).

**`roomErrMsg.gen`:** every `roomErrMsg` carries the generation (`roomTab.pingGen`) active when the attempt that produced it started, read by `waitForRoom`/the ping watchdog AT THE MOMENT the read/ping starts, not when the error comes back. `reconnectTab`/`cmdReconnect` increment `pingGen` at the START of the attempt (not just on success, as `roomConnectedMsg` already did). The `roomErrMsg` case silently discards any message whose `gen` no longer matches the tab's current `pingGen`, before any other logic, this prevents a late error from a connection already superseded by a more recent reconnect from being treated as a fresh failure (it would zero out `tab.reconnecting` mid-way through an ongoing reconnect, or trigger a superfluous one on an already-healthy connection).

**Host↔local-server connection: connect and knock-sending decoupled.** In `cmdInvite`/`cmdRecall`, `cli.Connect(ctx)` to the host's own local server and sending the encrypted knocks to invitees over Tor are two **separate** `tea.Cmd`s (`connectCmd`/`knocksCmd`), run in parallel via `tea.Batch`, the host's connection does not wait for every knock to finish before it starts reading. Reason: the WebSocket library in use (`coder/websocket`) requires `Conn.Ping` to be called **concurrently** with an ongoing `Read` to receive the pong (explicitly documented in its own `conn.go`); if `roomConnectedMsg` (and thus the start of `waitForRoom`, that connection's read loop) were delayed until every knock had been sent, the server's periodic ping toward this connection (`internal/server/ws.go`, every `pingInterval`=1m, 30s timeout, 2 missed cycles tolerated) could still go unanswered for long enough during a lengthy knock-sending run (`postUntil`, retried for up to `invite_queue_timeout` per target), leading the server to cancel the connection's context and close it (`conn.go`: `setupReadTimeout`/`context.AfterFunc`) before the host had ever started reading. Each knock goes through `postUntil` (`internal/client/tui/tui.go`): retried with `knock_retry_delay` doubling up to 30s until `invite_queue_timeout` (`inviteQueueTimeout`, default 10 minutes), so a destination lookup that fails fast right after an I2P router starts doesn't use up the attempts in a few seconds. `knocksCmd` returns one Console error (`tui.err_invite_not_delivered`, contact name) per target still unreached when the window closes, none when the room's context was cancelled first. `/grp-reinvite`, `/grp-add-member` and the decline (`declineInvite`) use the same function.

**Circuit pre-warming:** 20 seconds after startup, `cmdWarmupCircuits` opens short TCP connections to port `:80` of each contact to force Tor to build and cache circuits before first real use. Silent, 60s timeout.

**RTT probe (`/grp-ping`):** available in any chat tab (`isChatTab`, not just two-member rooms). Without an argument it always opens a picker to choose whom to ping (`pingPickerMode`). Sends 5 `ping_probe` frames 1 second apart with unique `seq` values (base = `UnixNano() &^ 0xFFFF`) and `sent_at = time.Now().UnixNano()`. The peer responds immediately with `pong_probe`. RTT computed as `now - sent_at` (sender's clock; `sent_at` echoed verbatim). On completion of the 5 pongs: min/avg/max.

**`/grp-exit`:** first calls `tab.cli.GracefulClose()` (sends WebSocket close frame → server receives `StatusNormalClosure` → `reason: "left"`), then `tab.cancel()` and removes the tab from the slice. Adjusts `consoleIdx`, `pingTabIdx`. Rejected for the fixed tabs (`isContacts`, `isGroups`, `isTor`, `isConsole`, `isFiles`).

**senderKey rotation:** ticker at `senderKeyInterval` (default 5 min, hygiene backstop). `cmdRotateSenderKeys` calls `RotateSenderKey` on every connected tab (skips: console tab, contacts tab, disconnected, reconnecting, server shut down) if the ticker fired OR if `Client.MessagesSinceRotation() >= SenderKeyMessageBudget()` (default 25, count-based criterion, checked after every successful send), whichever comes first.

**Reorder buffer on receive (`roomTab.msgBuffer`):** a `message` frame whose `idx` is higher than the next expected one (`Client.ExpectedIdx`) is held in full (ciphertext, not plaintext) in `bufferMsg(tab, keyID, idx, mm)`, never decrypted until it is genuinely its turn. When the missing message arrives, `handleIncomingMessage` processes it and then checks, in the same pass, whether the next expected `idx` is already buffered, unlocking it (and so on) up to the first remaining gap. `maxBufferedPerKey` (1000) is only a memory ceiling against a malicious/buggy `idx`, it should never be reached under normal conditions, since the sender's reliable delivery (below) guarantees nothing stays lost forever.

**One's own self-echo bypasses this gate entirely, BEFORE any check on `idx`.** `Client.ExpectedIdx` only tracks a PEER's chain-ratchet (populated by `StorePeerSenderKey`/`DecryptMsg`): one's own `senderKeyID` never enters it, because one's own self-echo never goes through the reception ratchet (`TakeSentText`, not `DecryptMsg`). `handleIncomingMessage` recognizes a self-echo BEFORE consulting `ExpectedIdx` (`Client.HasSentText(msgID)`, a non-destructive check) and routes it straight to `parseMessage`, skipping `bufferMsg`/`ExpectedIdx` entirely, routing it through the per-peer gate would buffer it forever, since no condition would ever make it "expected": from the second send onward the sender would stop seeing their own messages.

**Reliable delivery on the client side (`pending.go`):** every message sent with `Send`/`SendReply` stays "pending" (`Client.pending.out`) until the server takes charge of it (its own self-echo). A periodic cycle (`tea.Tick`, same cadence as `RetryDue`) retries every not-yet-taken-charge-of message with backoff (default 20s, doubling), and drains `FlushDeferredKeyDistributions` for any deferred `sender_key`. Beyond `pending_slot_limit` (default 5) messages without take-charge, `Send`/`SendReply` return `BackpressureError` (`errors.Is(err, client.ErrPendingBackpressure)`): the UI never sends such a message, it queues it in the room's outbox with a Console notice (`tui.send_queued_backpressure`) and sends it, in order, once the server takes charge of the earlier ones (§ "Messages written without a connection"). Beyond `pending_escalation_age` (default 90s) of waiting on the oldest unconfirmed message, a separate soft warning appears in Console (`Client.OldestPendingAge`), non-blocking, purely informational.

**Explicit reply reference (`/grp-msg N`):** sets the reference for the NEXT send in the active tab (`roomTab.pendingReplyTo`), consumed and cleared after a successful send (one-shot), rejected with a Console error if `N` does not match any line currently shown (`chatLine.gseq`). A persistent indicator above the input field shows the set reference (`renderReplyIndicator`, with a preview of the referenced message if still visible in this tab).

**Questions that open by themselves (`autoask.go`):** `Update` wraps the loop (`update`). `autoAskID` names the question or notice on screen that opened without a command (`choice`, file offer, invite, no-join, restore and threshold questions, `confirmShow`, an alert text popup); a question still below a device popup the user opened (`renderDevicePopup` order, for example the `/dev-cosign` picker) does not count until it shows. On every message the wrapper runs the self-healing openers (`openAutoAsks`); when the id changes to a new non-empty one it sets `inputBlockedUntil` to one second later (`autoAskBlock`) and schedules `autoAskUnblockMsg` to redraw. A key arriving while blocked is dropped and restarts the block, and a key that itself causes the opening is dropped too, so typing never reaches the answers: they show after `autoAskBlock` without keys. The answers are rendered by `renderAnswers`: each option gets a letter (`answerKeys`, the first unused letter of its label, lowercase, else a digit), hidden while blocked behind `tui.ask_keyboard_blocked`; `answerPick` maps a key to an option, Enter never does. Android (`screens/autoask.go`): the buttons of the same questions are hidden and the dialog is covered by a transparent veil (`blockVeil`) that takes every touch and restarts the block; both go after `autoAskBlock` without touches (`armAfterBlock`, `autoAskDialog`, `choiceDialog`).

**Group invite popup (`inviteModalMode`/`inviteModalKnock *pendingKnock`):** a knock with `GroupID != ""` immediately opens a foreground popup (`m.showNextInviteModal()`, called both on receiving the knock and from a "self-healing" gate at the top of `case tea.KeyMsg:`, before any other mode check: it promotes the next queued invite as soon as nothing else is blocking, without having to touch every other popup's exit points one by one). `blockingModalActive()` lists every other popup mode that takes precedence (quit, confirmations, backup, etc.), if one of those is active, the invite stays queued. Answers: the letter of Accept (`m.acceptInvite(groupID)`) or of Reject (`m.ignoreInvite(groupID)`, removes the entry from `m.pendingKnocks`), see the keyboard block below. If more than one arrives they're shown one at a time, in arrival order. A knock with an empty `GroupID` produces neither a popup nor a Console line, no sender produces this shape (§ "Knock" below).

**`memberState` / `departures`:** an `int` type with four constants (`memberCrashed`, `memberLeft`, `memberDeclined`, `memberBanned`). Each `roomTab` has a `departures map[string]memberState` field, keyed by member key, tracking how disconnected members left the room (or never reached it). It is updated by the `user_left` handler (extracts `reason` from the JSON frame, `memberLeft` or `memberCrashed`), by the `"invite_declined"` case (`memberDeclined`, § "Knock" below), and reset on `user_joined` (deletes the entry). Absence of a key = never connected, or the host went down without a `user_left` → treated as `memberCrashed`.

**`renderGroupBar(tab *roomTab, width int) string`** (members, connection states and `departures` are read from `tab`): header for **every** chat tab, groups and two-member rooms alike, there is no separate header for the latter. Visual states per member:

| State | Dot | Name |
|---|---|---|
| self, connected | green `●` | cyan (`stylePeerMsg`) |
| connected, device recognized | green `●` | green (`styleOwnMsg`) |
| connected, device not recognized yet | green `●` | yellow (`styleWarnName`), only Safety Number available |
| `memberLeft`, `memberDeclined`, or `memberBanned` | red `●` | gray (`styleMeta`) |
| `memberCrashed` or absent | red `●` | red (`styleErr`) |

`m.memberDeviceKnown(tab, key)` checks whether the device the member is connected with has arrived and been accepted (`Client.MemberDevice`). For details that color alone doesn't convey (trust tag, safety code, device) see `cmdRoomInfo`, hooked to `/grp-info` (§ "Safety Numbers" above).

**Tab bar colors:** chat tabs (`isChatTab`: not Console, Contacts, Groups, Tor, File) use `styleTabChat` (green, inactive) and `styleTabChatActive` (green + purple background, active). The name turns gray (`styleTab`) when `tab.reconnecting == true`, preceded by a red `●`. The yellow `●` dot signals unread messages and is independent of the name: dot and name are rendered separately to preserve their respective colors.

**Identity prefix (`"<username>:"`, `renderTabBar`, `identityPrefix`).** Always the first element of the row, `styleTab` style, a "fake tab": never present in `m.tabs`, navigates nowhere, and unlike real tabs it never enters the sliding window (its width is subtracted from `avail` BEFORE that window is computed), so it stays visible regardless of how many tabs are open or how narrow the terminal is. Introduced because the terminal window title (`tea.SetWindowTitle("Neutrino - <user>")`, set in `Init()`) depends on the terminal/multiplexer to actually be shown, on some setups it never appears; this prefix is text inside the TUI's own content, always visible regardless. `tea.SetWindowTitle` is still set, a bonus for terminals that do show it. Equivalent of the persistent "Neutrino - \<user\>" header already present on every screen of the Android app (`screens/shell.go`).

**Red error dot on the Console tab** (`roomTab.hasError`, `renderTabBar`): lights up when a message flagged as an error lands in the Console tab while it isn't the active one, turns off as soon as the user views it (centralized cleanup at the start of `Update()`, before the message switch, safe because `m.tabs` is a slice of pointers, so the mutation persists even with a value receiver). Propagated via `localDisplayMsg.isError` and the `isError` parameter of `appendToConsole`; `consoleErrTab(consoleIdx, text)` is the helper for errors meant only for the Console (analogous to `localTab(tabIdx, text)` but with `isError: true`). Not everything that ends up in Console is flagged as an error: debug logs, startup lines (`BootLog`), and the "unreachable" outcome of periodic probes (routine status, not a failure) stay `isError: false` to avoid false alarms.

**Convention for general commands (not tied to a specific chat)**: `/cnt-add`, `/cnt-del`, `/grp-add-member`, `/grp-del`, `/cnt-edit`, `/sec-passwd`, confirmation always goes to Console (`m.defaultTabIdx()`), any error always to Console with `consoleErrTab` (red dot), **never** tied to `m.active`. Commands intrinsically tied to a tab type (`/grp-reinvite`, `/grp-save`: require `tab.groupID`; `/grp-reconnect`, `/grp-ping`: require an actual chat, `isChatTab`) remain tied to `m.active` instead, since they make no sense outside that context. `/grp-contact-send`/`/cnt-save`/`/cnt-ignore` remain tied to `m.active` for the same reason (they act on the current tab) and work in any room, regardless of member count (see "Contact card" below).

**Contact cards:** mechanism for sharing address-book entries, a special case of file sending (§ "File transfer"), usable in any room regardless of member count.

```go
const contactCardPrefix = "\x00CC\x00"  // invisible sentinel, impossible to type

type contactCard struct {
    Username    string `json:"username"`
    LocalName   string `json:"local_name,omitempty"`
    IdentityPub string `json:"identity_pub"`        // standard base64, the subject's identity key
    Card        string `json:"card,omitempty"`       // the subject's identity card (keymodel.Card): root and device certificates
    OffbandHint string `json:"offband_hint"` // out-of-band contact info, mandatory (not omitempty)
}
```

`OffbandHint`, free text written by the sender at send time (phone, email, Telegram...), **never** read from a saved field: `cmdSendContact` opens a mandatory prompt (`sendContactHintMode`/`sendContactHintBuf`, Enter blocked until the buffer is non-empty) before building the card, handled in `finishSendContact`. It lets the recipient contact the card's subject out-of-band to compare the safety code, without this channel, verification would be impossible (see § "Safety Numbers"). There is no equivalent field on `ContactInfo`/`keystore.Contact`: the text is seen only once, upon receipt, then it's gone.

Send flow: `/grp-contact-send <name>` → `cmdSendContact` looks up the contact in the address book, checks eligible recipients, then opens the out-of-band contact-info prompt; only after confirmation does `finishSendContact` serialize `contactCard` to JSON with the `contactCardPrefix` prefix and reuse the entire `/grp-file-send` pipeline (`m.sendFileData`/`m.sendFileDisplayName` instead of a disk path, with a single eligible recipient it skips the picker, with more than one it opens it; same encryption to each recipient's device and the same device signature, one `FileOfferEnvelope` each). No direct client call: the rest of the flow (offer, acceptance, chunks) is indistinguishable from a regular file.

Receive flow: after `finalizeIncomingTransfer` (full decryption + signature verification), the `fileReadyToSaveMsg` handler checks `bytes.HasPrefix(msg.data, []byte(contactCardPrefix))` on the plaintext; if present, it unmarshals it and sets `tab.pendingCard = &card` and `tab.pendingCardFrom = m.fileOfferFromKey` (the real sender's member key, resolved via `Client.LookupMemberKey`, **not** a field of the card itself) instead of opening the "save to disk" prompt; the out-of-band contact info is shown as an extra system line. `/cnt-save` (`cmdSaveCard`) first decodes `card.IdentityPub` and checks with `contactExists(pub []byte)` (by `IdentityPub`, never `Username`, a contact's unique identifier is its key, never the self-declared name) whether a contact with that exact key is already present: if so, it **rejects** the operation with a message suggesting `/cnt-del` first (no silent overwrite); only if the key doesn't exist does it call `ks.AddContact` with the card's data, uses `pendingCardFrom` to determine `IntroducedBy` (empty if the sender coincides with the card's subject, self-introduction), and clears `pendingCard`/`pendingCardFrom`. `/cnt-ignore` clears both without saving anything. The same `IdentityPub` check applies to `/cnt-add` (`startAddContact`/`resolveContactByPub`). `Keystore.AddContact` dedupes on `bytes.Equal(existing.IdentityPub, c.IdentityPub)`, never on `Username`: two contacts sharing a name but with different keys coexist correctly, each resolvable via `Keystore.GetContactByPub`.

---

## Tor

### `Node`

```go
type Node struct {
    t               *tor.Tor
    mu              sync.Mutex
    svcs            []*tor.OnionService
    cleanup         func()    // removes the extracted tor binary from a temp dir (if embedded)
    ptc             *ptClient // in-process pluggable transport (nil if no bridge)
    logCh           chan string             // Tor process log, one line per element (buffered to 2000, LogCh())
    dialer          *tor.Dialer            // shared generic dialer
    isolatedDialers map[string]*tor.Dialer // token → dialer with a dedicated circuit
}
```

`StartTor(ctx, cfg StartConfig)`, starts Tor with full configuration (`StartConfig{OnProgress func(int), Bridges *BridgeConfig}`). If `cfg.OnProgress` is non-nil, it's called on every `"Bootstrapped XX%"` line in the logs; parsing happens in `torWriter`, an `io.Writer` that buffers by lines and redirects the entire Tor process output to `node.LogCh()` instead of stdout/stderr. If `cfg.Bridges` is non-nil, the requested transports (obfs4/webtunnel) start in-process (`ptclient.go`), see § "Tor Bridges". A single attempt, no retry: returns as soon as the Tor process authenticates the control port, not when bootstrap reaches 100% (see `StartTorBridges` below for the wait-with-timeout and the fallback-bridge retry).

`StartTorReady(ctx, cfg, stall, onRestart)`, the entry point used by `transport.Start` without a bridge fallback, desktop and Android: starts Tor and returns only when bootstrap reaches 100%, so phase 1 of the startup ("[1/3] Starting Tor") ends with Tor actually ready. If the percentage stays unchanged for `stall` (`DefaultBootstrapStallTimeout`, 90s), the process is closed and a new one started; `onRestart` (`transport.StartConfig.OnBootstrapRestart`) writes the notice to the Console, on desktop and Android. The reason is a guard that accepts directory requests and never answers them: Tor keeps assigning it requests, each abandoned after a timeout, and the bootstrap can stay stalled for minutes; a new process with a new temporary data directory samples new guards. On desktop the 3-minute bootstrap limit counts from the last advance or restart: a slow bootstrap that keeps advancing is never cut. `transport.StallWatch` tells the startup screen how long the percentage has been still: after `StallShowAfter` (10s), once a second, the time stalled and the time left to the restart (`transport.StallTimeout`: 90s where `StartTorReady` applies, 0, so nothing shown, on I2P and with two bridge sets); a new percentage or a restart clears it. On desktop it is one Console line when the stall starts (`cli.net_bootstrap_stall`, `netConn.connect`); on Android a label below the progress bar.

`AddHiddenService(ctx, privKey)`, creates a v3 hidden service on port 80 with the given Ed25519 key. Returns a `net.Listener`, `.onion` address, and local TCP address. `netConn.publish` (`cmd/netconn.go`) and `netboot.Start` (`cmd/androidapp/netboot/bootstrap.go`) call it in a loop with up to 3 attempts, to handle the rare case where the control port connection is not yet stable immediately after bootstrap. The key is `Keystore.ModelServiceKey()` (below), this device's own key, never the root.

**Address of each device.** Every device publishes the identity at the address of its own key for the identity (`Keystore.ModelServiceKey`, `transport.AddressOf`): two devices of the same identity online together never collide, and a substitution of the root changes no address.

**`ImportFromBackupFile`** (`internal/keystore/backup.go`), a restore from the 24 words and a backup is by construction the birth of a new device: it records the origin device among the known devices, regenerates the file-level device identity (`DeviceID` and its key) and the device key for the identity (`resetModelDevice`), and clears `Verified` on every contact: whoever holds the words and the file, legitimate or not, gets a device every contact verifies again. A backup made through a real session also carries the file's sibling entries under `backup_siblings` and the invitation (sealed also with the network password of the origin device); `CreateFile` merges the entries into the new devices section. Restoring from just the 24 words (`ImportFromMnemonic`, address book lost) rebuilds the root, with a new device key as well.

**Address book of a restored identity.** The backup carries the origin file's address book as it is: empty rows, contact growth pool (`ContactPendingIdx`) and duress mirror map (`ContactMirrorDuressIdx`), all tied to that file. Before `CreateFile`, the restore takes the real contacts out (`Keystore.TakeLiveContacts`, which empties the three); after it, `UnlockedSlot.RestoreAddressBook` inserts them back through `AddMirroredContacts`, the same path as a sync, so each contact gets a row from the new pool and a decoy mirror in the new duress identity (`devicenet.DecoyContact`), as if added on this device. The restore also asks the name of the new device, desktop and Android alike.

`HasCircuits() bool`, queries the control port with `GETINFO circuit-status` and returns true if at least one circuit is in the `BUILT` state and new circuits are not failing (`torHealth.buildsFailing`, below). No SOCKS5 connection needed, response in < 1 ms. Exposed as `TUIParams.CheckCircuits`.

**Process health from Tor's events** (`internal/tornode/health.go`). Each Tor process gets a second control connection used only for `CIRC` and `HS_DESC` events (`watchEvents`): the process's own controller is never left reading for an event while a request waits for its reply. `torHealth` counts the circuits failed in a row with none built in between (client circuits to other onion services excluded: they say that service is unreachable), the introduction point circuits (`HS_SERVICE_INTRO`) failed in a row, and the failed uploads of our own descriptors (a `FAILED` counts only after an `UPLOAD` to the same HSDir, a failed fetch of our own descriptor is not an upload). Three circuits failed in a row make `HasCircuits` false; `HSHealthy()` is true while a descriptor of ours was uploaded by the process, fewer than eight uploads failed in a row and fewer than three introduction point or general circuits failed in a row. `HSHealthy` is the H.S. indicator on desktop (`TUIParams.CheckHS`) and Android (`State.HSUp`, kept by `RunTorHealthLoop`).

**Requests on the control connection** (`internal/tornode/tornode.go`). The process's controller is a `bine` `control.Conn`, which deadlocks on two concurrent requests: one takes the read lock and waits for its reply turn, which belongs to the other, waiting for the lock. `Node.ctlMu` serializes every request on it (`HasCircuits`, `SocksAddr`, dialer creation, `HSFETCH`, rendezvous circuit closes, `ADD_ONION`, `DEL_ONION`, `HALT`). Publishing an onion service adds it without waiting (`NoWait`) and follows the uploads of its descriptor on the event connection (`torHealth.waitUpload`, registered before the service is added): it returns at the first descriptor stored by an HSDir, with an error once every upload seen failed or the event connection closed; without an event connection it does not wait.

**Restart** (`Node.Restart`, `/net-tor-restart`, Android `security.RestartNetwork`). The node owns the local TCP listener of every onion service (`onionListener`, created by `AddHiddenService` and passed to bine as `ListenConf.LocalListener`), so the process can change under it: Restart cancels the process, releases its event connection, extracted binary and pluggable transports, starts a new process with the same bridges and the same log channel (`startReady`, the `StartTorReady` loop with its stall restart), then publishes every onion service again with the same key on the same listener (`publish`, waiting up to three minutes for each descriptor upload). Addresses do not change and the servers accepting on the listeners keep running. Dialers are looked up at every dial (`watchedDial`, `dialerFor`), so the ones already handed out (knocks, transfers, the self-check) reach the new process; Restart drops the old ones. On error the node has no process, every dial fails and `HasCircuits`/`HSHealthy` report false until a new Restart. `transport.Transport.Restart`: on I2P an error (the SAM sessions of every destination would have to be created again), a no-op on the loopback network of the e2e tests.

`DialContext`, generic shared SOCKS5 dialer, lazily created on first use.

`DialerForToken(token)`, returns a `DialContext` with SOCKS5 credentials `{User: token, Password: token}`. Tor applies `IsolateSOCKSAuth`: different tokens get separate circuits; the same token reuses the circuit. The dialer is created once per token and cached.

**Stale rendezvous circuit after a failed dial.** When a dial to a `.onion` address fails, `refetchAfterDialFailure` first closes (`CLOSECIRCUIT`) the joined client rendezvous circuits to that address opened by the same dialer (same SOCKS username, read from `GETINFO circuit-status`), at most once a minute per address and dialer. Tor attaches every new stream to an existing joined rendezvous circuit and never closes one whose streams time out: when the contact's Tor process went away and the teardown never reached us, every later connection would wait on a dead circuit, whatever descriptor is cached. Closing it makes the next attempt build a new rendezvous. Circuits of other dialers (another room's isolated circuit to the same contact) are left alone.

**Fresh descriptor after a failed dial.** When a dial through either dialer to a `.onion` address fails (not when the caller cancelled it), `refetchAfterDialFailure` sends `HSFETCH <address>` on the control port, at most once a minute per address. Tor's client keeps a cached descriptor while any of its introduction points counts as usable, and forgets an introduction point's failure after two minutes: when a contact restarts Neutrino (same address, new Tor process, new introduction points) the stale descriptor would never be refetched, and the contact would stay unreachable. Likewise a pending descriptor request that never gets an answer blocks every new attempt. `HSFETCH` launches a new request to an HSDir not queried recently, regardless of the pending one, and a newer descriptor replaces the cached one.

### `.onion` address derivation

```
pubkey = Ed25519 pubkey (32 bytes)
checksum = SHA3-256( ".onion checksum" || pubkey || 0x03 )[0:2]
payload = pubkey[32] || checksum[2] || 0x03
onion = base32_lower(payload) + ".onion"
```

### Contact visibility and Tor status, timings and timeouts

#### Tor connectivity status (tab bar and Tor tab's status bar)

Two independent fields in the TUI model:

| Field | Type | Meaning |
|---|---|---|
| `torUp` | `*bool` | **outbound** circuits active (self-probe via control port or TCP) |
| `torIn` | `*bool` | **inbound** connectivity confirmed (knock received from outside) |
| `torInAt` | `time.Time` | arrival of the latest inbound knock, any type |

| `torUp` | `torIn` | Tor tab dot (tab bar) | Status bar (inside the Tor tab) |
|---|---|---|---|
| nil | nil | 🔴 red | `Tor:` + 🔴 `out` + 🔴 `in` |
| false | nil (reset) | 🔴 red | `Tor:` + 🔴 `out` + 🔴 `in` |
| true | nil/false | 🟡 yellow | `Tor:` + 🟢 `out` + 🔴 `in` |
| true | true | 🟢 green | `Tor:` + 🟢 `out` + 🟢 `in` |

Android keeps the same state (`State.TorIn`/`TorInAt`, set at every inbound knock in `security.Dispatch`), the same re-check (`security.RunSelfProbeLoop`) and writes the changes of `out` and the loss of `in` in the network log (`checkTorHealth`), as the desktop Tor tab.

`Tor:` is always in the standard color (styleMeta). The two `out`/`in` dots are shown separately, but `in` depends on `out`: 🟢 green if the respective circuit is active, 🔴 red otherwise. The dot in the tab bar can be 🟡 yellow (only out active); in the status bar inside the tab there is no yellow, just green/red for each dot.

#### Startup sequence (one-time)

| Time | Event | Timeout | Updates |
|---|---|---|---|
| T+10s | `probeTorSelf` | 60s TCP / <1ms control port | `torUp` → yellow dot if ok |
| T+10s+Δ | `probeSelfKnock` (started by `torProbeResultMsg{ok:true}`) | **60s** HTTP POST to own `/knock` | `torIn=true` → green dot if `knockMsg{self_probe}` arrives |
| T+20s | `cmdWarmupCircuits` | 60s global context | nothing, pre-builds Tor circuits to contacts |
| T+1m | silent `probeContacts` | 90s global context | `contactStates.online`, `probedAt`; triggers `probe_ping` toward those online |

#### Recurring timers

| Interval | Event | Timeout | Updates |
|---|---|---|---|
| every **5 min** | `probeTorSelf` | 60s TCP / <1ms control port | `torUp` |
| every **5 min** (if `torIn=nil`) | `probeSelfKnock` (after each `probeTorSelf{ok:true}`) | **60s** HTTP POST | `torIn=true` |
| every `self_probe_interval` (**5 min**, if `torUp` and `torIn` true) | `tickSelfProbeMsg`: `probeSelfKnock`, then `selfProbeCheckMsg` after `self_knock_timeout` + 5s | **60s** HTTP POST | `torIn=nil` and "tor_in_lost" in the Tor tab when `torInAt` is older than the re-check |
| every **1 min** | silent `probeContacts` | 90s global context | `contactStates.online`, `probedAt` |
| every **5 min** | `cmdWarmupCircuits` | 60s global context | nothing, warms up circuits |

#### `probeSelfKnock` flow

```
torProbeResultMsg{ok:true} && torIn==nil
  → POST http://<myOnion>/knock  [KnockEnvelope{tag, ECIES payload}, type="self_probe", 60s timeout]
      → server decrypts → knockCh
          → knockMsg{Type:"self_probe"}
              → torIn=true  (green dot)
              → case "self_probe": silent, no TUI notification
```

No dependency on contacts: the POST goes to its own hidden service over a separate Tor circuit.

#### Sub-events for each `probeContacts`

| Order | Event | Timeout | Notes |
|---|---|---|---|
| 1 | connection to `A:80` and `GET /health` answered (dot1 contacts) | 90s shared context | parallel goroutine per contact; up to `probe_retry_count` attempts, the delay doubling from `probe_retry_delay`. The answer is required because on I2P a `STREAM CONNECT` reports OK as soon as the destination's lease set is known, which stays cached for minutes after the contact is gone (`shared.PeerAnswers`) |
| 2 | `sendProbePing` → A | 15s HTTP | fire-and-forget; only if A is online |
| 2b | only toward a contact that has not applied the substitution of this identity's root yet: `root_rotate` to each valid device of A (`ContactAddresses`) | 15s HTTP | the substitution itself travels in the knock envelope (`cryptography-manual.md` §8.4) |
| 3a | A receives our `probe_ping`, verifies known sender+address (`probeAckCmdFor`) | n/a | A marks **immediately, synchronously**, `seenByPeer[us]=true` in `A.contactStates`, direct proof, doesn't wait for its own ack |
| 3b | `sendProbeAck` A → us | 15s HTTP | A still posts to our `/knock`; can fail independently of 3a (A's circuits toward us not ready yet) |
| 4 | `applyProbeAck` (us), if the POST in 3b succeeds | n/a | `seenByPeer[A]=true`, `seenByPeerAt=now` → dot2 ● in the Contacts tab |
| n/a | If neither 3b nor a `probe_ping` from A ever arrives, for `onlineStreak >= probeRetryCount` cycles | n/a | `seenByPeer[A]` expires from `nil` to `false` → dot2 ✗ (never a diagnosis, see below) |

#### Contacts tab indicators (dot1 / dot2)

```
dot1 (I see A):     ◌ never probed   ● reachable (online==true)   ✗ unreachable (online==false)
dot2 (A sees me):   ◌ unknown (seenByPeer==nil)   ● confirmed (seenByPeer==true, round-trip OR direct proof)   ✗ no confirmation after probeRetryCount consecutive online cycles (seenByPeer==false)
```

`dot2` is not subordinate to `dot1`: it can be `●` even with `dot1` at `◌`/`✗` (A reached us even though we don't reach them right now), and once `●` it never reverts to `◌` on its own. It becomes `✗` **only** while `dot1` is `●` with continuity, never while `dot1` isn't `●`, since in that case we never gave A the chance to respond. `✗` doesn't imply a specific cause: the same observation ("no confirmation despite repeated attempts") is indistinguishable from a genuine network asymmetry, from a failure of the application-level POST alone (independent of the answer at step 1), or from A having removed us from their address book, the tag check before opening (`OwnTag` and the known device and root tags, § Knock below) always responds 202 whether it matches or not, precisely so whoever sends a knock can't tell if they were recognized.

**Backpressure:** the `model.probing` flag is set when each `probeContacts` starts and reset upon receiving `probeResultMsg`. If `tickActiveMsg` fires while `probing==true`, the cycle is skipped, at most 1 probe in flight. `/cnt-active` also respects the gate. The gate's safety is guaranteed by `probe_contacts_timeout` (90s): even if a goroutine hangs, the context expires and `probeResultMsg` arrives within 90s.

**Drain on timeout:** when the context expires, the collection loop exits with `collected = len(contacts)`. A subsequent non-blocking drain recovers goroutines that completed exactly at the timeout boundary but whose result was already in the buffered channel.

| Indicator | Depends on contacts? | Source | Critical timeout |
|---|---|---|---|
| dot1 "I see A" | Yes | `probeContacts` → `GET /health` on A:80 | 90s (global context) |
| dot2 "A sees me" | Yes | `probe_ack` from A via `/knock` | 15s (often insufficient over Tor) |
| Tor dot 🟡 | **No** | `probeTorSelf` | 60s TCP / <1ms control port |
| Tor dot 🟢 | **No** | `probeSelfKnock` → self-knock | 60s HTTP |

---

## Traffic correlation resistance, Tor vs I2P

**Why this section exists:** the cryptography does not solve, for either transport network, real-time observation of who is talking to whom at that exact moment.

**Tor.** The project states the limit explicitly as a design choice, not a bug: *"The Tor design doesn't try to protect against an attacker who can see or measure both traffic going into the Tor network and also traffic coming out of the network"*, such an observer can decide whether the two sides match using "some simple statistics" on timing and volume. The stated reason is practical: stronger protections would require overhead and delay incompatible with low-latency browsing. Source: [Tor Project blog, "Traffic correlation using netflows"](https://blog.torproject.org/traffic-correlation-using-netflows/). For a hidden service, the rendezvous path joins two three-hop circuits (~6 hops total), always **bidirectional**: request and response share the same path.

**I2P.** The official "threat model" documentation is equally explicit about its own remaining limits: a "global active adversary" (same category as Tor above) "can gain substantial information" absent defenses not yet deployed ("protocol scrubbing", "nontrivial delays and batching strategies"). Source: [I2P threat model](https://i2p.net/en/docs/overview/threat-model/). One real architectural difference from Tor: I2P uses **unidirectional** tunnels (separate inbound and outbound), so each participant only ever sees half of a flow, which, per the official comparison documentation, makes basic timing correlation on a single observed tunnel "significantly harder". Source: [I2P vs Tor comparison](https://i2p.net/en/docs/overview/comparison).

**Conclusion, not a compromise between the two sources:** neither network claims to solve correlation by a global/sophisticated observer, it's the same limit, acknowledged by both projects in their own official documentation, not an omission by Neutrino. I2P has one specific structural advantage (unidirectional tunnels) that Tor lacks, but I2P's own primary source does not present it as an equivalent or superior guarantee against a sophisticated adversary, only as a partial mitigation.

---

## Message signing

Every broadcast message carries **one hybrid signature by the sender's device** (`sig`, Ed25519 + ML-DSA-65, both mandatory) of:
```
keymodel.RoomMsgMsg(room_id, kid, idx, mseq, msg_id, ciphertext)
```
outside the ciphertext, relayed untouched by the server. Every member checks it against the device the host showed for the sender (`member` frame, `Client.RegisterMember`, `Client.VerifyMsg`). A message arriving before the sender's device is known is shown as pending and checked again once the device arrives. File announces (`keymodel.FileAnnounceMsg`) and promotions (`keymodel.PromoteMsg`) are signed the same way. Crypto details: `cryptography-manual.md` §5.

### Signature tag in messages (`chatLine.render`)

Each chat line shows, after the sender's name, a tag computed from `sigStatus` (`internal/client/tui/tui.go`, `chatLine.render`), then `[PQC]` and, on one's own messages, the ack marker:

- `sigOwn`, one's own message → `your message` (`tui.tag_own`)
- `sigOK`, valid signature → `DEV:` + last 8 hex digits of the sender device's ID; yellow (`styleWarnName`) when it is a device of the contact other than the one it last wrote from (`deviceTagNew`)
- `sigPending`, the sender's device not known yet → `DEV:........` (`tui.tag_sig_pending`)
- `sigFailed`, the signature doesn't match the device → `signature invalid` (`tui.tag_sig_invalid`), red (`styleErr`)
- `sigNone`, no signature → `no signature` (`tui.tag_no_sig`)

`[PQC]` is green when both halves of the hybrid signature hold (valid signature, or one's own message), red otherwise. Whether the sender is in the address book is conveyed by `/grp-info`, which shows `[UNKNOWN]` (`tui.tag_unknown`) for anyone not saved as a contact, distinct from "UNVERIFIED," a saved contact whose identity was not yet confirmed with the safety code.

---

## File transfer

`/grp-file-send`, sends an encrypted+signed file to one or more explicitly selected recipients: with a single eligible recipient (a member whose device is recognized, `memberDeviceKnown`) the recipient is implicit, no popup; with more than one it opens the selection popup (`eligibleFileRecipients`).

### Encryption and signing, multi-recipient scheme

1. **`fileKey`**: 32 random bytes, generated once per transfer.
2. The file content is packed (`shared.PackData`, see below) and encrypted **once** with `fileKey` (AES-256-GCM), the same blob goes to every recipient. `hash := sha256(ciphertext)`.
3. **Announce phase, before any heavy data**: one `file_announce` with `hash` and the sender device's hybrid signature of `keymodel.FileAnnounceMsg(room, transfer_id, hash, ts)`, routed to each recipient; no file name, size or `fileKey`.
4. Only after a given recipient's announce ack, `{file_name, file_size, file_key}` is sealed to that recipient's device (`Client.SealForMember`, `DevicePub.Seal`, hybrid X25519 + ML-KEM-768), producing a `shared.FileOfferEnvelope{MetaBlob}`: only that device can open it.

`shared.PackData`/`UnpackData` (`internal/shared/pack.go`): strong pack used by file transfer/contact cards. `PackData` always tries compressing `data` with LZMA2/XZ (`github.com/ulikunitz/xz`, pure Go) when `strongCompression` is `true`, compares the resulting size with the original, and uses whichever is smaller, never worse than not compressing. A one-byte marker at the head of the plaintext lets `UnpackData` exactly reverse whichever operation the sender chose, regardless of how it set `strongCompression`, correct even between a sender and a recipient on different platforms or versions. `strongCompression` is driven by the encrypted settings (`strong_compression_enabled`, default `true`, `/cfg-settings`) on desktop; on Android it is always on (no dedicated setting). The same `PackData`/`UnpackData` (with `NowTS`) is also used by the generic animated-QR channel (`neutrino qr send`/`qr receive`), which encrypts symmetrically with a password instead of toward a ContentKey.
### Delivery, targeted multicast

`internal/server/hub.go` has `MulticastBytes` alongside `Broadcast`: same per-peer queue/write/clean-up-dead-connections pattern, but toward an explicit list of `to_user_id` instead of everyone. The encrypted blob travels only to the selected recipients, never in broadcast, even though an excluded recipient couldn't open it anyway, this avoids making even the traffic transit through them. The server never accumulates the entire file in memory: it forwards chunks as they arrive.

### Flow

1. Sender picks the file (hand-rolled filesystem browser, `listDir`/`fsEntry`, not `bubbles/filepicker`: that library exposes no external filtering hook, needed for the type-to-search filter during navigation), checked against `file_transfer_max_size_mib`.
2. Picks the recipients (popup filtered by recognized device, pre-selected, Space deselects) and the speed preset (`slow` default, `warp` explicit).
3. Generates `fileKey`, encrypts the content once (blob kept in RAM for the whole transfer duration), computes `hash := sha256(ciphertext)`, signs it with the device and sends `file_announce`; no file name/size/key at this stage.
4. Each recipient verifies the announce signature (§"Verification moved before the transfer" below) and, if valid, replies immediately with `file_announce_ack`, ONLY THEN does the sender encrypt and send the real metadata envelope (`{file_name, file_size, file_key, chunk_count}`, `file_offer`, §WebSocket Frames), name, size, and `fileKey` never travel in the clear or shared between recipients; `chunk_count` is the total number of chunks the sender split the ciphertext into (§"Weighted per-group scheduling" below), declared once here and never recomputed by the recipient. Chunk sending starts toward whoever has already accepted at the first of two moments: when `file_offer_batch_window` (10s by default) elapses after the offer is sent, or immediately if EVERY recipient has already responded even before that, never at the very first isolated accept, to avoid chasing whoever accepts just an instant later with a full resend. Whoever accepts past this window is still re-admitted into the already-running sliding window via the same resume mechanism used for reconnections (`fileResumeEvent{isNewAccept: true}`, "Weighted per-group scheduling" section below). If nobody EVER responds within `file_transfer_offer_timeout` (90s by default, the sole fallback budget, reused for the whole announce→ack→offer→accept round trip), the whole send is cancelled. At that deadline every recipient still without an answer gets `file_offer_expired` and leaves the send for good (`outgoingFileTransfer.expired` on the TUI, `OutgoingTransfer.Expired` on Android): a `file_accept` arriving later is answered with `file_offer_expired` again instead of readmitting it, and so is a `file_accept` for a transfer the sender no longer has. The recipient honors `file_offer_expired` only from the offer's sender and only before any byte was written, closing the accept/reject prompt if it is still open.
5. Recipient receives `file_offer` only after having verified the matching announce, registers the plaintext fields (sender, transfer_id) and opens its own envelope in the background (`Client.OpenSealed`, never inline in the `Update()` loop) before showing the accept/reject prompt.
6. If accepted: chunks are sent with a **sliding window** (up to `..._max_inflight_chunks` chunks without ack in flight at once, not lockstep), see below.
7. Recipient writes the **raw** encrypted chunks (not decrypted) to a temporary file on disk, sending a `file_chunk_ack` for each one, ALWAYS in position order (`idx`, the chunk index declared by the sender, never arrival order): a catch-up burst can make a higher index arrive before a lower one, never retransmitted, is finally recovered. A chunk that arrives ahead of the already-written contiguous frontier is buffered in RAM (indexed by its own `idx`) instead of written right away; as soon as the frontier reaches it, it's written in a chain together with any already-buffered chunk that follows, never an `os.File.WriteAt`, writes stay sequential by construction, only ever deferred when needed. Without this reordering, writing blindly in arrival order would silently corrupt the file: it would reach "100% written" with the content in the wrong order, caught only by the final hash check.
8. Once the full size is reached: decryption (with `fileKey`, derived from its own envelope) and an integrity check `sha256(received ciphertext) == hash already verified at announce time`, cheap, no public-key crypto here: authenticity is already established, a mismatch at this point is always transport corruption/tampering. Only if it matches does the decrypted file enter the files waiting for an answer (`model.receivedFiles`, `receivedfiles.go`; on Android `appstate.State` `ReceivedFiles`), in RAM only. The oldest one opens a mandatory question, Save or Cancel (`askReceivedFile`, a `choiceAsk` with `noLater`; Android `askReceivedFile`, a dialog with no other way to close), one file at a time (`recvAsking`). Cancel discards the file; Save opens a popup to rename it (name proposed by the sender, editable, `saveRenameMode`), followed by the folder browser to choose where to save it (`saveDirMode`, subdirectories only plus a synthetic "save here" entry); `Esc` there, a cancelled Android save page or a failed write bring the question back. Saving is independent of the room and of the network: the write runs in its own command (`writeReceivedFileCmd`), never waiting for messages. While any file waits, new file offers are not shown (`showNextFileOfferModal`; Android `offerIncomingFile`, `heldOffers`) and appear once every file has its answer; the RAM held is at most the files accepted before the first question opened. A file leaves only after a successful write (`receivedFileSavedMsg`) or Cancel, its content zeroed when it leaves, and every waiting file is dropped when the session ends. On Android the save page is the system's document page (`ACTION_CREATE_DOCUMENT`) started directly, never through a chooser dialog that a touch outside would dismiss; otherwise the temp file is discarded and the error is reported, either way a `file_verify_result` (§WebSocket Frames) goes back to the sender with the real outcome, independent of whatever the individual chunk delivery acks already confirmed.
9. If a file with the same name already exists in the chosen folder, an automatic numeric suffix is added instead of overwriting or asking for confirmation.

"File" tab (permanent, like Console/Tor): one row per group of recipients at the same point of progress, sftp/scp-style (`renderFileProgressView`), direction, sender, file name, recipient(s), three fixed dots, the right-aligned percentage and, whenever `chunksTotal > 0`, a chunk-level detail appended to the row (send side `n. sent - total`; receive side `n. received - n. non-contiguous - total`, where "non-contiguous" means chunks that arrived ahead of the written frontier and are still buffered awaiting placement, §"Weighted per-group scheduling" below), no colors (no graphical bar, no dependency on `bubbles/progress`), updated by a lightweight tick (300ms, active only while at least one transfer is in progress) that reads a mutex-protected shared state (`fileTransferProgress`) written by the send/receive goroutines. As long as every recipient of a send stays in step, only one row is shown (the one created at offer time); as soon as one or more fall behind or resume from a different point, each separated group gets its own row with its own name subset and its own percentage, merging back into a single row once they catch up, see below.

### Weighted per-group scheduling, isolation, and resume per recipient

**Chunk indexing.** Every chunk is identified by `idx = byteOffset/chunkSize` (a stable position within the file, never a send-order counter), the total count (`chunkCount`) is declared once in the `file_offer` (step 4 above) and never recomputed. This decouples a chunk's position from the order it's actually sent in, a precondition for the group scheduling below: two recipients at the same `idx` are by definition at the same point in the file, regardless of how many chunks have actually crossed the wire to reach them.

**Groups ordered by index.** `startSendingChunks` (`internal/client/tui/tui.go`) groups current recipients into `sendGroup{index, members, sent, progress}`, kept in a slice sorted by ascending `index`: the last element (`groups[len-1]`) is always the **front**: the most advanced group, the only one that generates new data from the ciphertext via multicast, every other group ALWAYS chases the one immediately ahead of it in the ordering (never the front directly); when it catches up (same `index`) the two merge (`mergeAdjacent`, cascading upward until nothing more can merge), until everyone is back merged into the front and sending returns to a single multicast. A straggler with a large backlog therefore never blocks progress for everyone else.

**7:3 weight.** Among groups with pending work at a given instant (the front if it hasn't exhausted the ciphertext, a trailing group if its index hasn't yet caught up to the one it's chasing), the scheduler picks, for each free slot in the sliding window, the group with the lowest `sent/weight` ratio (float-free cross-multiplied comparison): the single most-behind group (`groups[0]`, only when there's more than one) gets weight 7, every other group, front included, gets weight 3 individually, never a percentage split of a shared pool (with 5 groups it's 7 against 3+3+3+3=12, not 70/30). This converges to a 7:3 ratio over time regardless of the configured sliding-window size, catch-up never gets absolute priority.

**Fairness reset on every topology change.** Each group's `sent` counter is zeroed (`resetSent`) every time the set of groups changes, a merge, a new arrival, an isolation. Without this reset, a freshly (re)created group (`sent=0`) would first have to "pay off" a historical ratio against a front with hundreds of sends already accumulated before the scheduler actually applied 7:3 from that point on, starving the front for as long as that ratio took to even out.

**Per-group progress rows.** The front always reuses the progress row created at offer time; a group that splits off from the front (isolation, or resume from a different point) gets its own, removed once it merges back, except when it's the very last group left: in that case the whole transfer has failed, and the row stays visible marked failed instead of vanishing without a trace.

**`everAccepted`/`isNewAccept`: a real accept, not a premature resume.** A recipient enters the scheduler only after a genuine `file_accept`, a genuine `file_resume` arriving BEFORE one (e.g. the recipient reconnecting for an unrelated reason while the offer is still an unanswered popup) is ignored, never treated as an implicit acceptance, otherwise a recipient who hadn't decided yet, reconnecting for some other reason, would receive the entire never-requested file, then a second full round at the real acceptance. The "re-admitted" branch (a late acceptance, once sending has already started) always sets `isNewAccept: true`, the recipient has nothing yet, so it's inserted at the front's `idx = 0`, never at a byte offset announced by the frame itself (which doesn't exist on this path).

**Isolation and acks.** `startSendingChunks` sends up to `file_warp_max_inflight_chunks`/`file_slow_max_inflight_chunks` chunks without waiting for an ack, tracking for each in-flight chunk the set of recipients that still need to confirm it (a `file_chunk_ack` arriving via `handleRoomMsg` is routed to a per-transfer channel, `model.outgoingTransfersSending`, not `outgoingTransfers`, which is cleared the instant real sending starts). A recipient that confirms **no** in-flight chunk within `file_transfer_reconnect_timeout` is isolated, removed from its group, which is dropped from the list if it becomes empty, while the others continue independently.

**Retry on acceptance (`fileAcceptRetryMsg`/`scheduleFileAcceptRetry`, `tui.go`).** `Hub.Send` (`internal/server/hub.go`), used to forward `file_accept` to the sender, like any point-to-point frame, silently drops the frame if the recipient isn't registered in the Hub at that exact instant: no error, no backlog. To avoid leaving a lost acceptance unrecovered, `incomingFileTransfer.acceptRetryDeadline` is set at acceptance time (`time.Now().Add(fileTransferReconnectTimeout)`, the same value the sender uses, read locally); a self-rescheduling `tea.Tick` checks every `fileAcceptRetryInterval` whether `it.written` is still zero (no chunk ever arrived) and, if so, resends `file_accept` and reschedules itself, until either the first chunk arrives or the deadline expires. On the sender side, the mirror branch (`case "file_accept"` in `handleRoomMsg`, when `m.outgoingTransfersSending[transferID]` already exists) re-admits a late acceptance into the already-running sliding window instead of silently discarding it.

**Resume after reconnection**: an isolated recipient (or one only briefly disconnected, either their own reconnect or the sender's) announces how far it's gotten with `file_resume` (single-target, same pattern as `file_chunk_ack`), sent on every `"init"` (own reconnect) and every `"user_joined"` (the other side's reconnect), idempotent. The sender re-admits it as a separate group at position `idx = fromByte/chunkSize` (clamped to the front's current index), which catches up to the group it chases and merges with it per the scheme above instead of blocking everyone else's progress, the full ciphertext stays in RAM for the whole transfer, so any range already sent to others can always be resent with fresh `seq` values.

### Verification moved before the transfer (self-heal)

An incoming `file_announce` is verified against the sender's device (`settleFileAnnounce`). Valid: immediate `file_announce_ack`, the hash stays in `verifiedFileHashes` awaiting the real `file_offer`. The ack or the offer can be lost (`Hub.Send` drops a frame toward a session not connected): the recipient resends the ack every `file_accept_retry_interval`, to the sender's current session, until the offer arrives or `file_transfer_offer_timeout` passes (then the hash is dropped); the sender answers every ack of a recipient that has neither answered nor expired with the offer again (`fileAnnounceAckRetryMsg` on the TUI, `RoomState.ackFileAnnounce` on Android). Sender's device not known yet: the announce waits (`pendingFileAnnounces`, only hash and signature, a few dozen bytes) and is checked again once the device arrives, until `file_transfer_offer_timeout`. Invalid: dropped. No file byte is ever transferred before authenticity is established.

On completion (`finalizeIncomingTransfer`) there is no signature left to re-verify: only a `sha256(received ciphertext) == hash already verified at announce time` comparison, a mismatch here is always transport corruption/tampering, never a key problem.

---

## Knock (room invite)

The knock is the initial P2P invite mechanism, unified for any room, from two people upward, via `/grp-invite`.

**Flow:**
1. Alice runs `/grp-invite Bob` (or multiple users: `/grp-invite Bob Carol …`)
2. Alice's client registers the room and its invited members on her local server (`RoomRegistry.AddMember`, by identity key), and sends each invitee a knock to each of the invitee's valid devices (`ContactAddresses`), sealed to that device and signed by hers (`Keystore.SealKnockTo`).
3. Bob's device (`handleKnock`) checks the tag against the devices and roots it knows (its own identity and its contacts), **before** any decryption; only after a match does it open the knock, check the sender device's signature and that the sender is a valid device of Alice's identity, then deliver it to the TUI via `knockCh`.
4. Bob's TUI opens a popup with the invite (`showNextInviteModal`), with the `groupID` and the other invitees.
5. Bob presses the letter of Accept (`acceptInvite`), which opens the WS connection to the device of Alice that sent the invite, the letter of Reject ignores it instead.

An invite toward a contact with no valid device known yet is not an error: it is queued (`queuePendingInvite`) and leaves as soon as a device of that contact becomes valid (after a probe answer or a `graph_news`, `retryQueued`), within `invite_queue_timeout`.

**`KnockPayload`** (the body, inside the sealed envelope):
```go
type KnockPayload struct {
    Type            string        // "" (invite) | "probe_ping" | "probe_ack" | "self_probe" | "wake" |
                                  // "invite_declined" | "graph_news" | "root_rotate"/"_ack" |
                                  // "device_sync"/"_ack" | "contact_tombstone"/"_ack" | "member_danger"
    FromUsername    string
    FromIdentityPub []byte        // set by the receiver from the checked sender, never taken as declared
    FromAddr        string        // the sending device's address
    Now             int64         // probe_ack: the sender's UTC clock, for the clock warnings
    GroupID         string        // always set for an invite and for member_danger
    Members         []MemberInfo  // invited members, including the host
    Danger          *DangerNotice // member_danger: the member reported in danger
    TargetDeviceID  []byte        // device_sync: the sibling it is meant for
    DeviceSync      *DeviceSyncPayload
    ContactTombstone *ContactTombstonePayload
}
```

**Envelope.** The `POST /knock` body is a `KnockEnvelope{Tag, Payload}`: the tag in the clear, the payload sealed to the receiving device; inside it, besides the body, the sender device's key, its certificates, its latest renewal, the news of its graph (removals, declarations, revocations), what it knows of the recipient's own identity (`Forward`) and a root substitution in progress, each checked by the receiver against its own graphs (`Keystore.OpenKnock`). Tags, sealing and checks: `cryptography-manual.md` §6.

**Members of an open room that are not contacts** are added to the tag index only while the room is open, and only a `member_danger` knock of that room passes from them (`Keystore.NoteRoomMember`, `openRoomMemberKnockLocked`; `cryptography-manual.md` §6.4).

**Explicit invite decline (`invite_declined`):** when the invitee presses `Esc` on the invite popup (`ignoreInvite`), besides dropping it from their own local queue (`m.pendingKnocks`) it also fires `declineInvite`, a fire-and-forget knock toward the host, same pattern as `probe_ack` (retried by `postUntil` with `m.knockRetryDelay` for `invite_queue_timeout`; no response expected), encrypted with `k.FromIdentityPub` and sent to `k.FromAddr` (both already known from the original invite knock). Payload: just `Type`, `FromUsername`, `GroupID`. On the host's side, the `"invite_declined"` case in `case knockMsg:` looks up its own tab by `GroupID` (same lookup pattern as `"wake"`), accepts it only if `client.MemberKeyOf(k.FromIdentityPub)` is in `tab.invitedKeys`, then sets `tab.departures[<that key>] = memberDeclined` (the third `memberState` value, rendered the same as `memberLeft`, gray name, not red, in `renderGroupBar`) and shows a message in Console, the host can thus distinguish "invite not seen yet" from "explicitly declined".

**"No one has joined yet" popup (`groupNoJoinConfirmMode`/`groupNoJoinConfirmGroupID`):** host-side only. Triggered two ways: (a) `groupNoJoinTimeout` (2 minutes, a `tea.Tick` scheduled by `cmdInvite`/`cmdRecall` alongside the connect) expires with no member ever having joined (`tab.memberJoined`, set by `addOnline` as soon as another member is connected, never cleared: a member who joined and left doesn't count as "no one"); (b) the `"invite_declined"` case detects that the last still-pending invitee has now responded (`tab.invitedKeys`, all either `memberDeclined` or online), in this case the host is prompted right away, without waiting for the timeout. Both triggers go through `queueGroupNoJoinPrompt`/`showNextGroupNoJoinModal` (same queue + "self-healing" gate pattern as `showNextInviteModal`/`showNextFileOfferModal`); the popup follows its room by group ID (`noJoinTabIdx`), and `dropResolvedNoJoinPrompt` closes it as soon as a member joins. `c` closes the room (`closeTabAt`, extracted from `cmdExit` so it can close a tab other than the active one); `k` just dismisses it, a later decline that exhausts the remaining invitees can still bring it back. Android: `promptCloseNoJoinRoom` (`screens/roomconnect.go`) with the same rule (`RoomState.AnyoneJoined`).

**Deleting a contact who hosts open rooms (`cmdDelContact`):** before banning the removed contact from the rooms this identity hosts, every open room tab whose host is that contact (`tab.hostKey == client.MemberKeyOf(removed.IdentityPub)`) is closed, highest index first, and Console shows one `tui.left_room_host_deleted` line per room before `tui.contact_removed`. Those rooms live on the removed contact's own server: staying in them would keep a session open with someone no longer in the address book. Android: the Delete button of the contact page does the same (`leaveRoomsHostedBy`, rooms with `RoomState.HostKey` equal to the contact's member key), with the same Console lines.

**Recalling a saved group with members no longer among the contacts (`recallGroup`):** a saved member whose key is no longer in the address book is never invited. Before sending the invites, a popup (`tui.recall_absent_prompt`) names those members (`name ·fingerprint`) and asks whether to remove them from the saved group: `y` removes them (`saveGroup`, Console `tui.recall_absent_removed`) and sends the invites, `n` sends them without those members and asks again at the next `/grp-recall`, `Esc` cancels. Fewer than 2 members left gives `tui.err_recall_nobody`. A recall queued because a member has no valid device known yet (`queuePendingInvite`) is retried with the same skipped members. Android: **Recall** on the saved group page asks the same question with Yes, No and Cancel buttons (`recallSavedGroupSkipping`, `askRecallAbsent`).

---

## QR reading, adding a contact

`/cnt-read-qrcode` (`cmdReadQR`) and `/cnt-add` with a `nu://` URI both funnel into the same entry point, `startAddContact`/`startAddContactFromURI` (`internal/client/tui/tui.go`): after parsing, both first show a confirmation summary (`addContactConfirmMode`, username/key, `[y/n]`) and only after an explicit `y` do they ask for the local name (`addContactMode`), always showing the user what is actually about to be saved before asking for the name, identical behavior on desktop and Android. Saving immediately generates the two relationship-key pairs toward the new contact (§Relationship keys) and starts the automatic exchange.

**Choosing the source (`qrChooseMode`):** `/cnt-read-qrcode` opens an `f`/`c` popup (image file or camera). `f` leads to `qrFileMode` (the same file browser as `/grp-file-send`, with multi-selection for multi-part QR codes, then `qrscan.DecodeQRFromImage`). `c` leads to `cmdReadQRCamera`.

**Linux camera, pure-Go V4L2, no external process:** `internal/qrscan/camera_linux.go` (build tag `linux && !android`) drives `/dev/video*` via `github.com/blackjack/webcam`, verified free of `import "C"` in the vendored source (compiles with `CGO_ENABLED=0`, consistent with `build_neutrino.sh`). Alternative considered and dropped after checking the source: `github.com/vladimirvivien/go4vl`, which despite its own documentation claiming "pure Go, no cgo" actually uses `import "C"` in over 20 files (only for `linux/videodev2.h` kernel header constants, but still requires `CGO_ENABLED=1`). YUYV pixel format is preferred over MJPEG when the webcam supports both (direct luminance, byte at `row[x*2]`), some UVC webcams omit the standard Huffman tables that the standard library's `image/jpeg` won't synthesize on its own. `internal/qrscan/camera_other.go` (`!linux || android`) is a stub returning an error, on Android the camera goes through the native Fyne/CameraX path (`cmd/androidapp`), not through this package.

**Live in-terminal preview:** `cmdReadQRCamera` launches `qrscan.ScanCamera(ctx, onFrame)` in a goroutine; `onFrame` (called for every captured frame) renders it via `renderCameraPreview`, nearest-neighbor downsampling to the grid computed by `qrCameraPreviewSize(termW, termH)`, then half-block `▀` characters with truecolor ANSI escapes (`\x1b[38;2;r;g;bm` for the top pixel, `\x1b[48;2;r;g;bm` for the bottom one, doubling effective vertical resolution), and sends it non-blockingly on a channel with a drop-oldest-if-full pattern (`qrCameraPreviewCh`), consumed by `waitForQRCameraFrame` and shown in the popup (`qrCameraPreviewMode`, `Esc` cancels). No separate graphical window: works even over a plain SSH session. Column cap 44 (min 16), row min 8, formula `(termW-8)/2` / `(termH-10)/2`.

---

## Devices of contacts and of this identity

A contact is its identity root (`Contact.ModelRoot`) plus its device graph as this device sees it (`Contact.ModelGraph`); this identity has its own root (`ModelRootSeed`), its device key (`ModelDeviceKey`) and its own graph (`ModelGraph`). Rules (states, threshold, renewals, removals, declarations, root substitution): `cryptography-manual.md` §7-§8; what the user does: `user-manual.md` § "Your devices".

**How a contact's devices arrive.** The card read with `/cnt-add` or `/cnt-read-qrcode` (`ContactFromCard`) carries the root and the certificate of the device that shows it. The rest arrives in the knocks: every probe carries the whole own graph (certificates and renewal of the sender), the answer to a probe hands back what the receiver knows of the sender's identity (`Forward`), and `graph_news` carries a new item of the own graph as soon as it exists. A device to confirm of a contact is kept (at most `maxContactToConfirm`) and reported in Console; `/sec-verify` then offers its fingerprint.

**Probes renew this device.** `probe_ping` and `probe_ack` carry the sender's renewal (`renewModelLocked`, at most `MaxRenewal`); a contact holding a renewal more than one hour from its own clock refuses it and, if that happens with several contacts, warns that this device's clock may be wrong (`OnClockSuspect`).

**Members introduced in a group.** A member that is not a contact is known only from the host (`keymodel.Member`): root and the certificate of the connected device, in RAM, bound to the room. `/grp-promote <username>` turns it into a contact: an explicit action on **both** sides, each sending its identity card (`rel_promote`, `shared.RelPromotePayload{Card, Ts, Sig}`, signed by its device with `keymodel.PromoteMsg`, sealed to the recipient's session) and confirming with `rel_promote_ack`.

**Substitution of this identity's root** (`/sec-rotate-key ROTATE`, `internal/keystore/model_rootsub.go`). New 24 words, the state of each device, the new root sealed to each device marked "in use" (`root_rotation_delivery.go`) and confirmed by them with their codes (`/dev-cosign`), then announced to contacts in the knock envelope, and with `root_rotate` toward a contact that still knows only the old root, until it applies or chooses. While a contact has not applied it, knocks to it are signed and tagged under the old root and graph (`ModelOldRootSeed`, `ModelOldGraph`). Device addresses do not change.

**Own-device-to-own-device channel (`device_sync`/`device_sync_ack`)**, a knock to a sibling hosting the identity, through its address: address-book synchronization and the introduction a device restored from a backup sends to the devices of that backup, reusing `indoor.SyncPayload`.

---

## Sibling network

The devices of the same owner (keystore files, whatever identities they host) form a **sibling network**: they confirm each other, carry identity updates, alerts and destructive orders, never through a contact. Crypto details: `cryptography-manual.md` §10; user side: `user-manual.md` § "Your devices".

### Two device levels

**File level, the devices section** (`internal/keystore/devices_section.go`): an encrypted region outside every slot, under `K_devices` (wrapped in every real slot, never in the decoy's), holding `DeviceID` (16 random bytes), `DeviceLabel`, the file-level device key (Ed25519 + ML-KEM-768 + ML-DSA-65), the network key sealed under Argon2id(device network password), the sibling list, the stored updates, the open alerts and the pending orders.

**Identity level, in the slot**: the device key for the identity (`ModelDeviceKey`), certified by the root, which gives the device its address and signs everything it sends for that identity (§ "Devices of contacts and of this identity").

### Network key, entry and confirmation

**Network key** (`internal/keystore/net_key.go`): hybrid, one per device, opened only with the device network password, asked at file creation (wizard, `restore`) and refused if equal to the file, identity or decoy password; `/sec-passwd` seals the same key again under a new password.

**The network is a graph** (`internal/keymodel/network.go`) with the same rules as an identity's device graph, without a root: a member is a file-level device key, its endorsements are signed with the network keys of members. The first member enters alone, the second with the first's endorsement, every later one with the **network threshold** (the same formula as S). A device that entered without enough endorsements is "to confirm": it signs no order and does not count.

**Confirmation by code** (`internal/keystore/sibling_confirm.go`): a member seals a random nonce to the new device's file-level key; only that device opens it and shows the code derived from it; the user types the code on the member (`/dev-confirm`), which endorses the device with its network key and, in every identity the two devices share whose card of that device it holds, with its device key for the identity (`CodeConfirmed`, `EndorseCodeConfirmed`); never because a device is valid in the network. `/dev-confirm` offers the siblings to confirm in the network and those valid in it but still to confirm in the open identity (`ConfirmableByCode`): a device born from a backup enters the network with the invitation alone, never the identity. The request for the code is retried every few seconds for up to 2 minutes while the new device is not reachable yet (just published over Tor/I2P); an answer other than the acknowledgement, or a device with no address, ends it at once. The same mechanism (`StartRequesterCheck`/`CheckRequesterCode`) guards `/dev-cosign`: a request made on another device is confirmed only with the code shown on that device.

**Invitation in the backup**: `neutrino backup` asks the device network password and carries an invitation key (`keymodel.InviteMsg`), its private halves in the encrypted backup, sealed also under that password: a device restored from it enters with the invitation's endorsement and introduces itself to the devices of the backup hosting the identity (`backup_siblings`, `device_sync`).

Console reports `new device X entered the network, presented by Y` on every device.

**A file belongs to one network.** The wizard founds a network; a restore with the backup's invitation and the origin's network password enters the origin's network; any other restore (words only, the origin no longer existing, the origin's network password skipped, no other device of the identity left) founds a network of its own at birth. Networks never merge: confirming a device in an identity never brings it into a network (§ "Indoor" below), and the same identity may live on devices of different networks, between which only the identity's own channels pass (knocks, `device_sync` for the introduction, `/net-indoor-sync` for the confirmation), never updates, root rotations or nukes. `SiblingStates` reports `SiblingNone`, its zero value, for a device that is not a sibling, so data from a device of another network is never taken as a sibling's.

**Entry into another network** (`internal/keystore/net_entry.go`, `internal/devicenet/net_entry.go`): a device E with no siblings shows its network card (`devicenet.NetworkCard`: its own `SiblingEntry` and its channel address; text form `nu-net://` + base64url JSON), as an animated QR, a copied URI or a TXT file (`/net-show-card`); a device with siblings is refused (`keystore.ErrNetEntrySiblings`), and `/net-show-card` then proposes the exit from the network (§ "Exit from the network") and shows the card once out. While the card is open (`Channel.OpenEntry`) E's channel admits one session from a device not in its list, with the device keys that device's hello carries and proves (`devchan.AcceptAdmit`). A valid member A reads the card (`/net-add-device`), checks that its address is the one its keys give on the network in use, and connects:

| Frame | From | Content |
|---|---|---|
| `net_entry` | A | A's own entry, challenge sealed to E's file device key (`StartNetworkEntry`) |
| `net_entry_reply` | E | challenge sealed to A's file device key, A's entry checked against the keys A proved in the handshake (`StartHostCheck`) |
| `net_entry_checked` | both | whether the code typed on this device matched (`CheckNetworkEntryCode` on A, `CheckHostCode` on E) |
| `net_entry_done` | A | A's sibling list, once both codes matched and A admitted and endorsed E (`AdmitNetworkEntry`) |
| `net_entry_done_ack` | E | E took the network (`JoinNetwork`) |

**Exit from the network** (`internal/keystore/net_leave.go`, `devicenet.Channel.Leave`, `/net-leave`): ordered on the device E itself with its network password. E signs a `leave` proof with its network key alone (emitter and target are E), then replaces its devices section: new file device key, new network key sealed under the same password, a network of its own; the `DeviceID`, the label, the slot pool and the envelope settings stay. The device hidden service is published again for the new key (`Channel.Publish`) and the old one withdrawn. The proof travels as a `network_exit` with a copy of the former file device key, delivered like a self-alert (`podrevoke.DeliverSelfAlert`) to every former sibling for at most `LeaveDeliveryTime` (10 minutes); each former sibling checks it against E's network key in its list, detaches E with the proof (relayed to the others like any exit) and reports it as left (`DetachedLine`), recording it in `DeviceSection.Left`: while the open identity has a device hosted by it, the user is asked whether the exit was theirs (`LeftAsks`, `devicenet.LeftLine`; TUI `choiceTrigger`, Android `askAfterProbe`); "it was me" asks the leave code (`keymodel.LeaveCode` over the notice and its Ed25519 signature, kept by the leaving device in `DeviceSection.LeaveCode` and shown in `/dev-list`, checked by `CheckLeftCode` with at most `keymodel.ChallengeAttempts` wrong codes, through `devicenet.Channel.LeftCosign` and `Cosign.Check`), "lost or seized" opening the seizure procedure from the exit time. In that procedure the remote nuke step is offered only for a current sibling; for any other device it is replaced by a guide (`tui.remove_nuke_outside`: destroy it with `/dev-remove` on a device of its network, its data stay until then; TUI step `removeOutside`, Android `startSeizedFrom`). A device that left on its own stays in the identities it shares (`ForgetDetachedDevices` skips it, `DeviceSection.LeftItself`); a device detached by the others is forgotten there.

Each user types on one device the code shown on the other. The code typed on A proves E to A; the code typed on E proves A to E: the card is public, and without the second code a device of another network holding it could endorse E's entry and bring E into its network. `JoinNetwork` takes the list only from the A whose code matched and only with E's own entry endorsed by A; E takes the network's order with itself last; the other members confirm E with `/dev-confirm` up to the network threshold. The session lasts at most a challenge's lifetime plus one minute; a device with siblings cannot show a card (`ErrNetEntrySiblings`).

### Sibling list and device channel

**Sibling entry** (`SiblingEntry`): `DeviceID`, `DeviceLabel`, the file-level public keys, the public key of that device's decoy identity, the network public keys, the endorsements, and the latest sign of life signed by the sibling's file-level key. Addresses are derived from the keys with the network in use.

**Device hidden service**: published once per process with a real identity open, keyed by the file-level device key (`AddIsolatedHiddenService`, `internal/transport`), withdrawn on the swap to the decoy, never published by a decoy login. On I2P it has its own SAM session.

**Handshake** (`internal/devchan`): three messages, ephemeral X25519 + ML-KEM-768, hybrid signatures of the file-level keys over the transcript, both checked against the sibling list; an unknown device or any failed check closes the connection without a reply, except the one entry session an open network card admits (§ "Entry into another network"). One message type per connection (`internal/devicenet/channel.go`), answered by its `*_ack` in the same connection, only to the device that delivered it.

### Message types

- **Heartbeat**: the sender's `DeviceID` and a timestamp signed with its file-level key (`"neutrino-heartbeat-v2"`), at every round (`sibling_heartbeat_interval`, default 15 minutes) to every sibling; the reply is the receiver's own heartbeat, and carries a pending remote nuke for the sender, if any. Toward each sibling at most one heartbeat round, one introduction and one self-alert delivery are in flight at a time: a slow network never piles up attempts.
- **Device data**: one full `SiblingEntry`, only on a change (a device enters, changes its name, gains an endorsement); retried until acknowledged; an entry whose endorser is not known yet waits until the chain resolves.
- **Network exit** (`network_exit`): a signed proof (`"neutrino-net-action-v3"`, kind `detach`, `remote_nuke` or `leave`) carrying the network signatures the network threshold asks (a `leave` only the leaving device's own, § "Exit from the network"); a device leaves the network only with it. The leaving device stays recorded with its proof, so data still carrying it never adds it back.
- **Orders to confirm**: remote nuke, detach, a root substitution, a lower threshold; each confirmed on the other devices with `/dev-cosign` and the code of the device that asked.
- **Removal of a device of an identity** (`RemovalQuestions`, `internal/devicenet/cosign.go`): one question on each other device, at the arrival of the request and at every opening of the identity: confirm with the code of the device that asked (`CosignRemoval`), or "in use" with the code of the target (`KeepDevice`, `ModelKept`: this device keeps sending the target the identity's updates, only on this device, until a request it did not answer arrives). "In use" about a device this one asked to remove withdraws its request (`WithdrawRemoval`). "No longer in use or broken" (`DismissCheck`) asks the code of a target that answers now; one heard from within `sibling_detach_after` but silent now offers "type its code" or "it is broken"; one silent for longer is asked at once.
- **Alert** (`alert`): the origin (remote nuke, self-alert, duress alarm), target, issuer, signed by the issuer; relayed to every sibling but the target. A self-alert carries the target's self-revocation for the identity open when it destroyed itself, sealed to the siblings' devices for that identity. Every identity opened on a device applies it to its graph and, for every destroyed device it knows (a self-alert, or a decoy this device itself saw running), asks that device's removal, with no code (`ApplySelfAlerts`, `RemoveDestroyedSibling`): the identities the target did not have open lose it too once S siblings have asked. The knocks carry the news to the contacts. `/sec-alert-done` marks it done; when every sibling but the target has marked it, the alert closes and the target leaves the network.
- **Wipe command** (`remote_nuke`), toward the target only, delivered by every sibling holding the order, retried at every round with no expiry; the target executes it only with valid network signatures of known siblings, as many as the network threshold asks, then runs the `/sec-nukex` sequence.
- **Identity update** (`identity_update`): one blob for every sibling (`devchan.Blob`), its content key sealed to the device key for the identity of each recipient device in `sibling_update_envelopes` envelopes at least, the unused ones random (`sealForDevices`), with the identity's address book, deleted-contact rows, known devices and the news of its graph; 2 seconds after a change, relayed and acknowledged identically whether it opens or not; stored with opaque marks; kept at most `sibling_update_expiry`.
- **Sibling card**: same form, every envelope random, the content sealed under `HKDF(root seed, "neutrino-sibling-card-v1")` (`EmitSiblingCard`, `internal/keystore/sibling_card.go`), sent by a device still to confirm in the open identity, or restored from the 24 words alone with the answer that other devices are left while its graph holds no other valid device (`ModelAwaitConfirm`) (`SiblingCardDue`: at once, at every change, after half of `sibling_update_expiry`, until it is valid there). It carries the device's record with only its root certificate and its binding. Each identity opened on a sibling tries every stored blob as a card once per session, before trying it as an update, whatever the emitter's state in the network (`TrySiblingCards`), checks the record is the emitter's, the certificate and the binding, and takes the device as to confirm in its graph and known devices; `/dev-confirm` then offers it, and the code confirms it in that identity too.
- **Binding of device records** (`internal/keystore/device_binding.go`): every record a device sends of itself carries its binding (`OwnBoundRecord`: device key for the identity over the `DeviceID` of the file device, file-level key over the device key, root ID and time), kept on the identity (`OwnBinding`) and signed again when the root or the file-level key changes. Records received in updates, device syncs and indoor syncs go through `MergeKnownDevices` with a `BindingCheck` (file-level keys of the siblings, current and replaced root, clock within `ClockWindow`): a checked record replaces an unchecked or older one, an unchecked one never replaces a checked one nor changes a device key. `EndorseCodeConfirmed` confirms a sibling in the identity only when its record checks at that moment (`EndorseSiblingDevice`).
- **Empty update**: same form, the envelope count and size of the last real update with random content, after each blob of the device, real or empty, at a wait drawn log-uniform between 1 minute and 5 days (`emptyWait`, `internal/devicenet/updates.go`), so nobody tells when an identity changes its data: short gaps hold empty updates as often as real ones.

### Self-alert and duress alarm

At every trigger the self-alert leaves with the rescue pod. From the trigger the device channel answers no sibling: every incoming connection is closed before the handshake (`withdraw`). **Self-alert** (`PrepareSelfAlert`/`PodSelfAlert`, `podrevoke.DeliverSelfAlert`): signed with the file-level key while the devices section is still readable, carrying the device's self-revocation for the open identity, sealed to the device keys of the siblings hosting it, and the reason; handed to the pod with a copy of the file-level key and the siblings' addresses, retried toward every sibling (2 s, doubled up to 1 minute) until as many as the network threshold acknowledged it (all when fewer) or `revoke_retry_limit` passes, then the key is wiped. The device hidden service is withdrawn once the decoy is up (`WithdrawWhenUp`). **Duress alarm** (`probeSilent`/`duressProbe`): toward a sibling whose latest exchange failed, each device connects to its decoy service and its device service; decoy answering and device silent → the device issues the alert itself, records what it saw (`DuressSeen`) and asks the target's removal in the open identity and in every identity it opens later. A device that receives the alarm from another sibling asks nothing until it sees the same itself (`checkDuressAlarms`, at every round): a seized sibling could forge the alarm.

### Silent siblings and detach

A sibling whose latest sign of life is older than `sibling_detach_after` (default 30 days) is marked silent on this device (`MarkSilentSiblings`, Console `X has given no sign of life since …: no longer waited for until it is back`): nobody waits for it, and it comes back by itself at its next sign of life, when the user is asked its state. Any valid sign of life ends the silence the same way, its own heartbeat or one carried by device data (its introduction, an entry relayed by another device, indoor sync): Console `X is back` and the question about its state, every time (`DeviceSection.seen`). Silence never removes a device. `/dev-detach` removes a device from the network with an exit proof confirmed by the network threshold.

### Remote nuke

`/sec-remote-nuke` opens a picker over the sibling list, asks an explicit confirmation (y/n) and the device network password (checked with `CheckRemoteNuke` together with the network threshold), then the time of the seizure; it signs the order with that time (`NetProof.Since`, inside the network signature) and opens the alert; the order holds once enough siblings confirm it (`/dev-cosign`). `/dev-remove` with the state "lost or seized" goes through the same steps. The issuer marks the target seized (`SeizedMark`) and, when the target hosts the open identity, asks its removal as seized from that time; its other identities ask it at their opening. A sibling confirming the order marks the target seized from the issuer's time, `Confirmed`, and asks its removal in the open identity at once and in every other identity at its opening with no question (`ApplySelfAlerts`, `RemoveDestroyedSibling`). The removal applies at the contacts with S requests even if the target never executes the wipe.

### "Indoor" (LAN) synchronization

Package `internal/indoor/`, two devices of the same identity on the same LAN discover each other and exchange address books, known devices, sibling entries and the news of the identity's graph.

```go
const MulticastAddr    = "239.255.42.99:42424"  // organization-local scope, never routed beyond the LAN
const TCPPort          = 42425                   // preferred port of the session, after the rendezvous
const SyncWindow       = 60 * time.Second        // duration of one /net-indoor-sync window
const AnnounceInterval = 2 * time.Second
const DialGrace        = 2 * AnnounceInterval
```

`AnnouncePacket{Version, IdentityHash, InstanceID, Port}` carries only `IdentityHash = SHA-256(identity key)[:16]`, never the identity in the clear; `InstanceID` lets a process discard its own announcements. The side with the lower `InstanceID` connects as soon as it hears the other; the other connects after `DialGrace`, only if no session came from that address meanwhile: two devices run one session, also when the announcements reach only one of them. A different `ProtocolVersion` (currently 3) is ignored silently. On Android the app holds the Wi-Fi multicast lock (`WifiManager.MulticastLock`, permission `CHANGE_WIFI_MULTICAST_STATE`, package `multicastlock`) for the whole sync window: without it many phones drop the multicast packets arriving over Wi-Fi.

A host firewall must let through, from the LAN: UDP 42424 toward `239.255.42.99`, new TCP connections to the session port (42425), and IGMP in both directions. Without outgoing IGMP the switch or router never learns that the device joined the group and, with IGMP snooping, does not forward the group's announcements to it.

**Hybrid handshake** (`runHandshake`, `session.go`), three messages over TCP: ephemeral X25519 and ML-KEM-768 keys, the root's hybrid signature of the transcript on both sides (`keymodel.IndoorProofMsg`, with the role), session key from HKDF over both shared secrets and the nonces (`"neutrino-indoor-v2"`); details in `cryptography-manual.md` §10.5. `initiator` (whoever received the announcement and connected) only decides the message order.

**Gate** (`indoor.Gate`, `devicenet.indoorGate`), right after the handshake, inside the encrypted session:
1. each side sends its file device key and its signature of the transcript with it, in its role (`keymodel.IndoorDeviceProofMsg`, `keystore.IndoorHello`/`CheckIndoorHello`): only the file device key of a known sibling makes the peer trusted, the root alone does not;
2. each side says whether it is valid itself (in the sibling network and in the identity, `IndoorSelfValid`; in the identity alone, `IndoorIdentityValid`), whether it holds the peer valid, and whether the peer is in its network. Two devices of the same network valid for each other go on to the payload below; two devices valid in the identity but of different networks end here (`IndoorOtherNetwork`), with nothing exchanged;
3. otherwise each side sends its card (`keystore.IndoorCard`: its sibling entry and its record for the identity). A device of this network (a sibling, or an entry a member endorsed, `CardInNetwork`) is to confirm while it is not valid here in the network and in the identity; a device of another network while it is not valid here in the identity (`CardIdentityValid`). The side that holds the other to confirm and is valid where that counts takes the card (`TakeIndoorCard`), seals a challenge to the card's file device key, and asks for the code the other device shows (8 characters, `keymodel.ConfirmationCode`), in the same session, whose deadline moves to the challenge's lifetime (10 minutes, 5 attempts); both sides may do so, each showing its own code and asking the other's in the same prompt. For a device of this network the right code confirms it in the network and in the identity (`ConfirmSibling`), and only then the valid device sends it its sibling list and its record for the identity (`JoinIndoorNetwork`), so it takes the network's order and sees its own confirmation at once. For a device of another network the right code confirms it in the identity only (`ConfirmIdentityDevice`): its record joins the known devices, the sibling list stays as it is, and both sides say the other device is in another network. Address book, known devices and news reach a confirmed device later, with the identity updates, only from its network.

**Encrypted payload** between two valid devices (AES-256-GCM, AAD `"neutrino-indoor-payload-v1"`, length-prefixed frames, at most 4 MiB):
```go
type SyncPayload struct {
    Contacts        []keystore.Contact
    Device          keystore.DeviceRecord   // the sender's device; never the other identities it hosts
    KnownDevices    []keystore.DeviceRecord
    Siblings        []keystore.SiblingEntry
    DeletedContacts []keystore.DeletedContact
    News            *keymodel.News
}
```
Then the tombstone rounds of deleted contacts. Each side merges what it receives: the sibling entries, contacts, known devices, the certificates and news of the identity's graph. Nobody is confirmed there: a confirmation comes only from a code. `/net-indoor-sync` asks the device network password, then blocks until the first successful session or `SyncWindow` expires; a confirmation in progress goes on past it. The same sync runs without network, from the connection popup (`i`, `cmdIndoorSync`) and on the Android "Connection" page (`indoorSyncControls`): it uses only the local network.

### Identity card URI and multi-QR

`nu://username/<card>`: `card` is the identity card (`keymodel.Card`, base64url JSON: root, certificates, the device shown). Parsing: `client.ParseIdentityURI` (desktop and Android). A card larger than one QR frame is split into numbered parts (`keystore.ChunkBlob`/`AssembleQRMulti`, `IsMultiQRChunk`/`QRMultiPartTotal`); `handleQRDecoded` (desktop) and `showQrSourceDialog` (Android) accumulate the parts until all have arrived.

---

## Backup, sync, and secure deletion

### BIP-39 seed and identity key

The identity seed is the **first 32 bytes** of `IdentityKey` (the Go private key has layout `seed[32] || pubkey[32]`), encoded into 24 BIP-39 words via `github.com/tyler-smith/go-bip39`; the identity root comes from it (`keymodel.RootFromSeed`). The words change only with a substitution of the root (`/sec-rotate-key`).

### Binary formats

| Magic | Length | Content | Description |
|---|---|---|---|
| `NTRINO01` | 8 B | `magic[8] \| nonce[12] \| AES-256-GCM(json(keystore))` | Backup file (uncompressed) |
| `NTRINO02` | 8 B | `magic[8] \| nonce[12] \| AES-256-GCM(gzip(json(keystore)))` | Animated QR backup (gzip) |
| `NTR3` | 4 B | `magic[4] \| part[1] \| total[1] \| session_id[4] \| data[≤1500 B]` | Multi-QR chunk (identity card URI) |

The AES key for `NTRINO01`/`NTRINO02` is derived with:
```
key = HKDF-SHA256(seed, salt=nil, info="neutrino-backup-v1")
```

The backup file is named `keystore.BackupFileName`: `neutrino-backup-YYYYMMDD-<name>.bin`, with no position of the device in its network (it would be the same in different networks and false after a reorder), and `<name>` from `SanitizeBackupName` (letters, digits, `-`, `_`; anything else `_`; never empty), proposed by `BackupNameDefault` (the last name, `Keystore.BackupName` in the identity's own slot, or the username) and recorded by `SaveBackupName`. Desktop `backupSaveBin`, TUI `startFullBackup` (rename step on the name, then the folder), Android `BuildBackup`.

The backup carries the identity, the address book, the saved groups, the sibling entries (`backup_siblings`) and the invitation (`backup_invite`), the latter sealed also under the network password of the device that made it.

### Multi-QR chunking

The maximum capacity of a QR code (level L) is 2953 binary bytes, but `ChunkBlob` (`internal/keystore/backup.go`) targets a much lower ≤1500-byte segment, well below that ceiling. This isn't a safety margin against corruption, the chunks are never damaged in transit, it's margin for `qrscan.EncodeVerified` (`internal/qrscan/encode.go`): encoding a segment near the 2953-byte ceiling selects a QR version right at the format's hard maximum (40), leaving the self-verify-and-retry mechanism almost no room to pick a different version/mask if the one go-qrcode auto-selects happens to be one the decoder struggles with (measured directly: a real, content-dependent gozxing limitation at near-maximum versions, roughly 5-10% of otherwise-valid renders per version). At ≤1500 bytes a full identity's segments land around version 31 instead of 39, leaving enough versions of retry headroom to measure zero failures across hundreds of real round-trips.

Bytes are split EVENLY across however many segments the ≤1500-byte ceiling requires (not greedily filled segment-by-segment), every segment ends up a similar size, not one pinned at the ceiling and the rest small:

```
session_id = 4 random bytes                 // matches chunks of the same session
total      = ⌈len(data) / 1500⌉
chunkSize  = ⌈len(data) / total⌉             // even split, never exceeds 1500
chunk[i]   = "NTR3" || byte(i) || byte(total) || session_id || data[i*chunkSize:(i+1)*chunkSize]
```

`AssembleQRMulti` checks the magic, uniform session_id, reorders by `part`, and concatenates the payloads.

`ChunkBlob` is used by the multi-part identity QR.

### Optical transfer via animated QR (`internal/fountain`, `internal/qroptical`)

An alternative to the static QR codes above, for a purely optical channel (screen → camera, no network involved): the sender shows a continuous stream of changing QR codes (~3/s, `qr_frame_delay`, default 350ms), the recipient captures frames with a camera until it has gathered enough to reconstruct the payload, it tolerates lost, duplicate, or out-of-order frames, with no need to capture every single one or in any particular order.

`internal/fountain` implements **LT codes** (Luby Transform, robust soliton distribution, Luby 2002, c=0.1, δ=0.05) in pure Go: a peeling decoder and its own deterministic PRNG (`splitmix64`, not `math/rand`, whose exact sequence for a given seed isn't guaranteed stable across toolchain versions, a real risk for a wire format meant to stay compatible over time). Typical overhead is ~1.1× the number of blocks for large payloads, higher (1.4-1.9×) for small payloads (few blocks), a known property of LT codes at low *k*, not a defect.

`internal/qroptical` provides `Sender`/`Receiver` on top of `internal/fountain`: every frame is plain ASCII text (prefix `NQF1:` + base64 of a binary header + symbol), never raw bytes, because the QR decoding library in use doesn't guarantee preserving bytes beyond 7-bit ASCII.

**Two uses, two different encryption keys** (fountain coding by itself encrypts nothing, it transports payloads already encrypted by the caller):
- **Generic file transfer** (`neutrino qr send/receive`, Android "Send/Receive file via QR" screens), the payload is encrypted with a password chosen by the sender and shared out of band (Argon2id + AES-256-GCM, same parameters as the keystore), because the optical channel is by definition visible to anyone watching the screen during transmission.
- **Backup via animated QR** (`neutrino backup`/`restore`, Android "animated QR" buttons), no additional password: the payload is already the blob encrypted with the identity's 24 BIP-39 words (`Keystore.ExportQRAnimated()`).

The sender picks the block size for its screen (`qroptical.BlockSizeFor`): the largest whose frame, encoded at recovery level M, gives a QR code no wider than the space available, quiet zone included, capped by `qr_max_block_size` (800 by default). In the terminal the space is the window (two modules per row with `ToSmallString`, less the lines around the QR: `sendAnimatedQRLoop`, `model.qrShowBlockSize`); on Android it is the largest QR version, the screen showing any of them large enough. The block size travels in every frame's header, so the receiver needs no setting and reads any sender. `/cnt-show-qr` shows only the header and the address above the QR, never the identity URI, which wrapped to the popup's width would push the QR off the screen.

Reception shows two counters, everywhere an animated QR is read (TUI, `neutrino qr receive`, Android): the frames read (`Receiver.Frames`, distinct symbols, a frame read again counted once, `fountain.Decoder.Received`) and the blocks reconstructed out of the total (`Receiver.Progress`). The second one grows slowly and then jumps: the peeling decoder resolves many blocks at once when the last missing symbols arrive.

On desktop, `sendAnimatedQRLoop`/`receiveAnimatedQR` (`cmd/main.go`) are the shared core for the generic file and the backup; on Android, `runQRSendAnimationRaw`/`startQRReceiveRaw` (`cmd/androidapp/screens/qroptical.go`) play the same role. Reception on Android goes through `camera.ScanContinuous` (dedicated Java Activity, `CameraQrActivity`), with automatic closing when `qroptical.Receiver.Done()` signals it has gathered enough frames.

### Merging address books

Indoor sync and identity updates merge address books with `devicenet.MergeSyncData`, deduplicating by identity key: a contact not present is added, a present one takes a non-empty, different `LocalName`, and its device graph merges the certificates and news it carries, each checked against the contact's root. No contact is deleted by a merge, except through the deleted-contact rows (tombstones, `AdoptDeletedContact`). `Username` and `Verified` are never overwritten.

### Self-destruction, overwrite and identity swap, never file deletion or process exit

No *trigger* (`/sec-nukex`, the automatic `time` trigger, `remote_nuke` on the target side, the duress PIN at the interface lock) deletes the keystore file or ends the process, Android can't delete its own installed app, and the design generalizes that constraint to every platform. The one deliberate, explicitly-confirmed exception is `/sec-clear-all` (see below), which is not part of this trigger grid at all. `runOnce` (`cmd/main.go`) wraps its own body in a `for {}` loop precisely to make the trigger case possible without a password re-prompt or a network restart:

```go
func RunTUI(params TUIParams) (nukeOnExit bool, duressWipeOnExit bool, clearAllOnExit bool, err error)
```

`/sec-nukex`, the `time` trigger and a `remote_nuke` received on the device channel set `nukeOnExit` (via `cmdNukeX`); the duress password recognized at the interface lock on an already-active session sets `duressWipeOnExit` (via `armDuressWipe`, `internal/client/tui/tui.go`); `/sec-clear-all`, confirmed, sets `clearAllOnExit` (via `cmdClearAll`), all three `tea.Quit` out of the TUI, but from here on only the first two are handled identically:

```go
for {
    // ... unlock, publish hidden service, run the server ...
runTUI:
    nukeOnExit, duressWipeOnExit, clearAllOnExit, err := tui.RunTUI(tui.TUIParams{ ... })
    if clearAllOnExit {
        netCleanup()
        session.ObliterateAllAndWrite(ksPath) // every slot, under the container lock
        wipeConfigDir(ksPath) // deletes the file, the one case that does
        os.Exit(0)
    }
    if nukeOnExit || duressWipeOnExit {
        if ks.IsDuress {
            // A second trigger on the decoy: nothing left to destroy. The
            // TUI runs again on the same session and hidden service
            // (publishing the same address again would fail).
            goto runTUI
        }
        // Self-alert signed here, while the devices section is readable.
        // Pod spawn happens here, only if no sibling hosts the identity,
        // while ks is still the real identity's own (pre-overwrite) contact
        // list, see "Salvation pod" below.
        runNukeOverwriteInPlace(session, ksPath) // contacts emptied, every slot but the decoy's overwritten
        session, err = session.PromoteDuress()
        if err != nil { netCleanup(); os.Exit(0) } // should never happen in practice
        continue // same node/ctx, same TCP/Tor/I2P circuits, no re-authentication
    }
    netCleanup()
    return
}
```

`node`/`ctx`/`netCleanup`/the lock-watcher goroutine are all set up once, OUTSIDE the loop: a `continue` never triggers `defer node.Close()`, so Tor/I2P genuinely never restart across a swap. The loop republishes a new hidden service for the newly-promoted decoy identity and runs the TUI again on the same already-open node, printing nothing on the terminal. The new TUI takes the Console, the network tab and the outbound circuit state of the previous one (`tui.Carry`): the interface must look like the one that was running, never like a fresh start. Every Console line carries a kind set by the code that writes it (`client.ConsoleKind`, shared with Android): neutral lines (version, components, network start, probe activation, interface toggles, file settings) stay, the own-address line ("Ready! Listening on …") is rewritten with the decoy's address at its original time, every other line, and any line written without a kind, is removed (`client.SwapConsoleLine`). The network tab is kept unchanged: Tor scrubs addresses from its log. The self-alert is delivered to the siblings as soon as the slots are overwritten, without waiting for the decoy's hidden service (a device isolated soon after the trigger must have sent it already); from the trigger the device channel answers no sibling, and the device hidden service is withdrawn once the self-alert is delivered (the decoy has no access to the devices section), § "Duress alarm and self-alert"; the real identity's own hidden service from before the swap is deliberately left running, abandoned, explicitly tearing it down would itself be a new, observable, correlatable signal ("this onion address went dark at this exact instant"), worse than leaving an abandoned service answering to an empty contact list.

`runNukeOverwriteInPlace` (`cmd/main.go`) is the data-mutation half only, no process control:

```go
func runNukeOverwriteInPlace(session *keystore.UnlockedSlot, ksPath string) {
    duressIdx, duressKi, duressPlain, emptied, err := session.OverwriteAllContacts()
    if err == nil && emptied > 0 {
        _ = session.SaveWithDuress(ksPath, duressIdx, duressKi, duressPlain)
    }
    _ = session.ObliterateAllButDuressAndWrite(ksPath)
}
```

It never prints anything: an anti-forensic wipe visible on screen or left in scrollback/a log would itself be evidence that it just happened.

**`secureDelete`/`secureWipeDirFiles`** (10-pass random overwrite + `fsync` + `os.Remove`, `secureWipeDirFiles` deciding which files via `os.ReadDir` on the keystore's directory) back `wipeConfigDir(ksPath string, keep ...string)` (`cmd/main.go`). The behavior grid above forbids `nuke`/`nukex`/`remote_nuke`/duress from ever deleting the file, so it is wired to two confirmed commands outside the trigger grid: `/sec-clear-all` (see `clearAllOnExit` above) and the deletion of the file's last identity with `/sec-del-local-identity`, which keeps `config.json` and with it the language (below). Falls back to just the keystore and its config file if enumerating the directory fails, then removes the now-empty directory itself. Mirrors `cmd/androidapp/screens/nuke.go`'s `wipeConfigDir` (same name and signature, no directory-removal step there, the app's private directory is owned by the OS, never removed by the app itself).

```go
func wipeConfigDir(ksPath string)
func secureDelete(path string, passes int) error
```

> **SSD limitation:** hardware wear leveling can map logical writes onto different physical blocks, potentially leaving previous data recoverable even after an overwrite. On a traditional HDD, overwriting is effective.

### Salvation pod, the device's revocation to the contacts

The overwrite-and-swap above is local: it says nothing to the device's own contacts. A self-exec'd child process (the "pod") delivers to every contact device of the identities of this device a `graph_news` knock already sealed with this device's self-revocation, retrying each one until its node answers or `revoke_retry_limit` ends.

```go
func BuildPodSnapshot(identities []*Keystore, proxyAddr string, netKind transport.Kind, retryLimit time.Duration) PodSnapshot  // internal/keystore/pod_snapshot.go
func Deliver(ctx context.Context, dial DialFunc, targets []keystore.KnockTarget) int                                         // internal/podrevoke, shared with Android
func spawnPod(exePath string, args, env []string, snap PodSnapshot) error                                                     // cmd/pod_spawn.go
func runPod()                                                                                                                  // cmd/pod.go, entered via the hidden "__pod" argv[1]
```

`BuildPodSnapshot` runs on the parent, BEFORE the overwrite, and collects the open identity's self-revocation (`RevokeSelf`) and the knocks already sealed to each valid device of each of its contacts with their addresses (`GraphNewsTargets`); the parent adds the self-alert (`PodSnapshot.SelfAlert`: the alert message, a copy of the file-level device key, each sibling's device-channel identity and address, the number of acknowledgements needed). The snapshot crosses to the pod over stdin, never argv or environment; the parent and the pod clear the serialized copy once written and read. `runPod` calls `podrevoke.DeliverSelfAlert` and `podrevoke.Deliver`: every target in parallel, each retried (first wait 2s, doubled up to 1 minute, 90s per attempt) until the recipient's node answers, any HTTP answer, since a node answers every knock the same way, or until `revoke_retry_limit`.

On Android the same `podrevoke.DeliverSelfAlert` and `podrevoke.Deliver` run in a goroutine of the app (`security.StartRescuePod`), dialing through `st.Transport`.

**Scope**: the pod reaches contacts with the knocks and siblings with the self-alert. Siblings deliver its self-revocation for the identity it had open; for its other identities they ask its removal (`ApplySelfAlerts`).

### Deleting an identity from this device

`/sec-del-local-identity` (`CmdDelLocalIdentity`) deletes the open identity from this device only; the siblings hosting it keep it. The TUI asks the identity password (`pwdMode` 15, `CheckPassword`), then a y/n confirmation (`delIdentityStep` 1) with the only-device warning when `LocalIdentityStatus.OnlyDevice`, and for the file's last identity a further one (`delIdentityStep` 2). Once confirmed it sets `TUIParams.DeleteIdentity` and quits; `deleteLocalIdentity` (`cmd/main.go`) then:

1. `BuildPodSnapshot` adds this device's self-revocation (`Keystore.RevokeSelf`) to the identity's own graph and seals a `graph_news` knock carrying it to every device of every contact.
2. With another identity in the file, `devicenet.Channel.LeaveIdentity` emits the identity's state, which carries the revocation, delivers it to the siblings within `leaveTimeout` (30 s) and withdraws the channel; an update not delivered stays in the devices section, sent by the channel of the next identity opened. For the file's last identity, `PrepareSelfAlert(SelfReasonDeleted)` signs the self-alert instead: the revocation sealed to the identity's other devices, and this device's exit from the sibling network.
3. The rescue pod (`spawnPod`) delivers the knocks and the self-alert, on a node of its own once the process exits.
4. The network and the device channel close (`netConn.Disconnect`).
5. `DeleteOwnSlot` (above) overwrites the slot under the container lock and closes the session to writes: a save still running in a goroutine of the closed network is refused (`errSlotObliterated`) and never writes the slot, or the file, again. For the file's last identity, `wipeConfigDir(ksPath, configPath(ksPath))` follows, so the next start is the first-run wizard (new identity or restore). The process prints `cli.identity_deleted` and exits.

The decoy session is always the file's last identity, with nothing to revoke, and cannot use `DeleteOwnSlot` (it holds no key to the devices section, where the growth pool is): once the network is closed, `ObliterateAllAndWrite` overwrites every slot of the file under the container lock and closes the session to writes, then its files are wiped. `/sec-clear-all` follows the same order: network closed, `ObliterateAllAndWrite`, `wipeConfigDir`. Android (`screens/delete_identity.go`, Settings → Identity and the Console command): one page with the same texts, the identity password and the further confirmation for the last identity; the rescue pod runs on the app's network for up to `leaveTimeout` (`security.StartRescuePod`'s channel), then `closeSession` closes the rooms, the device channel, the network and the keep-alive, `DeleteOwnSlot` overwrites the slot, and `showAfterSession` drops the session and shows the unlock screen; for the last identity the files are wiped first and the first-run screen follows, and the pod goes on with the network of the next session. The decoy session and "Secure wipe" go through `wipeAndReset`: `closeSession`, `ObliterateAllAndWrite`, `wipeConfigDir`, then the first-run screen.

### usbNuke, USB data device trigger

`internal/syslock` (Linux desktop; `Watch` returns nil elsewhere) subscribes to the `Lock` signal of the process's own `org.freedesktop.login1.Session` (systemd-logind, system bus, session resolved with `Manager.GetSessionByPID`); `cmd/main.go` passes it as `TUIParams.SysLockCh` and the TUI runs `cmdLock` at each signal. Never an action on `Unlock`. Android: `ScreenOffReceiver` (`cmd/androidapp/screenlock_java/`, a `BroadcastReceiver` for `ACTION_SCREEN_OFF`, which is delivered only to receivers registered at runtime) is compiled into `classes2.dex` by `inject_jnilibs.sh` and registered from Go via JNI once the main loop runs (`screenlock.Watch`, class loaded through the app's class loader); its native method signals a channel and `State.SystemLock` locks the interface. As on desktop the Android lock is always available: the lock screen (`screens/lockscreen.go`) checks the PIN or its duress variant (`CheckLockSecret`, entered on a keypad with the digits in a random order), then the identity password (`Session.PasswordIdentity`, typed in a password field), then the decoy's password (`CandidateIsDuressPassword`), which runs `NukeExpress`. The PIN and its duress variant are set by the same flow (`Keystore.SetLockSecret`, PIN, character and position together) and removed together (`Keystore.ClearLockSecret`): `/sec-lock-pin` and the Android "Lock PIN" button start the setup when no PIN exists, otherwise they offer replace or remove.

`internal/usbwatch` (Linux desktop; `Watch` returns nil elsewhere) listens to the kernel's uevents on a `NETLINK_KOBJECT_UEVENT` socket (multicast group 1, no privilege needed) and reports every USB interface added (`ACTION=add`, `SUBSYSTEM=usb`, `DEVTYPE=usb_interface`) whose class is mass storage (08), still image/PTP/MTP (06), CDC data (0a) or vendor-specific (ff): the class comes from the uevent's `INTERFACE` field, or else from `bInterfaceClass` in sysfs. HID (03) is never reported. `cmd/main.go` subscribes once per process, like `syslock`, and forwards an event to the TUI (`TUIParams.USBNukeCh`) only while `usb_nuke_enabled` (setting, off by default) is on, read at that moment, so a change from `/cfg-settings` applies at once. The TUI runs `cmdNukeX`, with the interface unlocked or locked; a session already on the decoy ignores it like every trigger. Agent mode replaces the source (`usbEvents`) with a file the tests create. Android: `UsbDataReceiver` (`cmd/androidapp/usbnuke_java/`, compiled into `classes2.dex` by `inject_jnilibs.sh`, registered from Go via JNI by `usbnuke.Watch` like the screen-off receiver) reports two cases: `USB_STATE` turning to connected with a data function (`mtp`, `ptp`, `rndis`, `ncm`, `adb`, `accessory`), the phone on a computer, edge-triggered and with the sticky state at registration taken as the baseline, so a connection already present is not new; and `USB_DEVICE_ATTACHED` for a device with an interface of the same four classes as the desktop, attached through OTG. `main.go` runs `screens.NukeExpress` on the UI thread while `usb_nuke_enabled` is on, read at that moment; the parameter is on the Advanced settings page.

### Blocking OS signals

`RunTUI` intercepts `os.Interrupt` (SIGINT), `syscall.SIGTERM`, and `syscall.SIGHUP` with `signal.Notify` and **deliberately ignores** them. Neutrino cannot be closed with `Ctrl+C` nor with `kill`. The only normal exit is `/quit` (interactive confirmation) or `/sec-nukex`. When `p.Run()` returns, `signal.Stop` removes the interception.

### Address book popup (`contactPickerMode`)

Thirteen commands open the popup when run without an argument (or with an argument that doesn't resolve to a valid contact/group): `/cnt-edit`, `/cnt-del`, `/cnt-info`, `/grp-add-member`, `/grp-ban`, `/grp-contact-send`, `/grp-del`, `/grp-promote`, `/grp-recall`, `/grp-reinvite`, `/sec-safety`, `/sec-unverify`, `/sec-verify`. `/grp-info` is not among them: it takes no argument, it always and only shows the status of every member of the current room (see § "Safety Numbers").

**State in the model:**
```go
contactPickerMode   bool
contactPickerCmd    CmdID  // e.g. CmdInfo or CmdEdit, not a string, the CmdID itself
contactPickerFilter string // typed text used to filter
contactPickerIdx    int    // highlighted row in the filtered list
```

**`pickerItems() []string`** builds the filtered list based on `contactPickerCmd`:
- `CmdRecall`, `CmdDelGroup`: saved groups (`savedGroups`)
- `CmdReinvite`: current group's members not currently connected
- `CmdBan`: current group's members, excluding self
- `CmdPromote`: current group's *ephemeral* members only (no pre-existing direct contact, `resolveContactByPub` returns nil), excluding self
- default (`CmdInfo`, `CmdEdit`, `CmdDelContact`, `CmdAddMember`, `CmdSendContact`, `CmdSafety`, `CmdVerifySafety`): address book contacts, alphabetical order, `CmdInfo`/`CmdSendContact` with `"self"` on top; `CmdVerifySafety` excludes already-verified contacts; `CmdAddMember` excludes contacts already in the current room. `/grp-ping` without an argument uses a similar but dedicated popup (`pingPickerMode`), because the source is the current room (`groupMembers`), not the address book. `/grp-info` (`cmdRoomInfo`) always computes the safety code from the member's self-declared `IdentityPub` in the room (`tab.groupMembers`), never from whatever may already be saved in the address book for the same contact, it therefore works even for a member never saved, since their network identity is already known from the invite/knock.

**`/cnt-info self`** always shows output in a popup (`m.textPopupMode`), regardless of the active tab.

**`/help`** opens a scrollable overlay (`helpMode bool`, `helpScroll int`). The width is `termW - 4`; the page height is not a fixed count of commands but a budget of physical lines (`termH - 6`) measured line by line with the same wrap engine as lipgloss, a long description wraps across multiple lines instead of being truncated, and pagination accounts for that (see `renderHelp()`, `internal/client/tui/tui.go`). The `↑`/`↓` keys scroll by one entry, `PgUp`/`PgDn` by an approximate page step, `Esc`/`Enter` closes.

---

## HTTP API

| Method | Path | Purpose |
|---|---|---|
| GET (WS) | `/ws/chat` | WebSocket connection |
| GET | `/health` | `{"status":"ok","users":N}` |
| POST | `/knock` | Receiving a `KnockEnvelope{tag, payload sealed to this device}`, tag checked against the known devices and roots before any decryption (§ "Knock (room invite)") |
| POST | `/device-sync` | A knock from another device of this same identity, larger than a knock (an address book); the tag in a header is checked before reading the body |

---

## Main dependencies

| Package | Role |
|---|---|
| `github.com/coder/websocket` | WebSocket server and client |
| `github.com/charmbracelet/bubbletea` | TUI event loop (Elm architecture) |
| `github.com/charmbracelet/bubbles` | `viewport` (scroll) + `textarea` (input) |
| `github.com/charmbracelet/lipgloss` | Terminal styles and colors |
| `github.com/cretz/bine` | Go bindings for the Tor daemon |
| `github.com/google/uuid` | UUIDv4 for session user_id |
| `github.com/skip2/go-qrcode` | Identity, backup, and sync QR generation |
| `github.com/tyler-smith/go-bip39` | BIP-39 mnemonic encode/decode for the identity seed |
| `golang.org/x/crypto` | Argon2id, HKDF, SHA3 |
| `golang.org/x/net/proxy` | SOCKS5 proxy for Tor circuit isolation |
| `filippo.io/edwards25519` | Ed25519↔X25519 birational map for the I2P address |
| `github.com/cloudflare/circl` | ML-DSA-65, post-quantum half of every signature (ML-KEM-768 comes from the stdlib `crypto/mlkem`) |
| `github.com/ulikunitz/xz` | LZMA2/XZ compression for the file-transfer strong pack (`shared.PackData`) |
| `gitlab.torproject.org/tpo/.../goptlib` + `.../lyrebird` | In-process obfs4/webtunnel pluggable transport (Tor bridges) |
| `github.com/blackjack/webcam` | Pure-Go V4L2 webcam capture (camera QR reading, Linux desktop) |
| `github.com/makiuchi-d/gozxing` | QR code decoding (contacts, backup/sync, optical transfer) |

---

## CLI, available commands

```
neutrino                        Start: first run wizard, otherwise login; then the TUI without network,
                                 with the connection popup (network, bridges, indoor sync)
neutrino add-identity           Adds a new identity to the same keystore (new identity password)
neutrino backup                 Shows the 24 BIP-39 words and generates an encrypted file
neutrino debug <file>           Normal startup (wizard/TUI) with internal debug logging active, written to
                                 <file> instead of Console
neutrino lang [it|en|fr|de|es|ro|ru]  Shows or sets the interface language (effective on next restart)
neutrino qr send                Sends a file chosen in the file browser as an animated QR stream (fountain coding), password-encrypted
neutrino qr receive             Receives a file sent with "qr send" from the webcam, then asks name and folder
neutrino restore                Restores identity from 24 BIP-39 words (.bin file, QR chunks, or animated QR)
neutrino show-qr                Login, your own identity as an animated QR, exit (no file written)
neutrino version                Shows the version and the embedded components (also --version, -v)
neutrino --help                 Shows command usage (also -h, help)
```

No command-line flag chooses the network or the bridges: both are set in the connection popup of the TUI (see "Tor bridges" in the Configuration section). `lang`, `restore` (no keystore yet), `version`, `--help` and `qr send`/`qr receive` don't log in; every other command opens the keystore with the file and identity passwords first.

`neutrino show-qr` (`runShowQR`) logs in, shows the identity as an animated QR (`sendAnimatedQRLoop`) and exits on Enter or after `qr_fountain_display_timeout`; the PNG/PDF/text forms exist only in the TUI's `/cnt-show-qr` (`identityQRFiles`, `cmd/identity_qr.go`, built in memory and saved only into a folder the user picks, `internal/client/tui/showqr.go`).

The transport network: `internal/transport` holds the `Transport` abstraction (`tor.go` wraps `internal/tornode`, `i2p.go` speaks SAM with an `i2pd` process managed by `internal/i2pnode`, embedded via `go:embed` on linux/amd64, linux/arm64 and darwin/amd64, system PATH elsewhere); `internal/shared/i2p.go` derives the `.b32.i2p` address from the identity's Ed25519 key alone (Edwards25519↔X25519 birational map, same property as `OnionAddressFromPub`: a contact computes another contact's address from their public key alone, never their private key).

`neutrino add-identity` (`runAddIdentity`, `cmd/main.go`), see "Multiple identities" in the Keystore section for implementation details (consumes a noise slot and asks a new identity password and the device network password, on Android too). It first asks whether the identity is new or restored: the restore (`addRestoredIdentity`; Android `BuildAddIdentityChoice`, `buildAddRestoredIdentity` in `screens/add_identity.go`) asks the 24 words and the backup source as `neutrino restore` does, whether another device of the identity is left (without the backup's origin network password), then calls `(*UnlockedSlot).AddRestoredIdentity`. Requires the keystore to already exist (fails with an explicit message otherwise, suggesting to run `neutrino` first for the wizard).

**Android** (`screens/preconnect.go`, "Connection" page, the page of the network button while not connected; **Connect** starts `netboot.Start` in `BuildBootstrap`): the same choices as buttons, saved with `netboot.SaveSettings`. **Tor**/**I2P** set `net`; with Tor, **Use bridges** (only with saved bridges) sets `bridges_enabled` and shows two lists for `bridge_default`/`bridge_fallback`; **Download bridges** runs `tornode.FetchBridges` for each type through `dohresolver.HTTPClient` (names resolved via DNS-over-HTTPS, TLS checked against the embedded CA bundle: Go has no system resolver on Android), with a Cancel button; **Add bridges from a QR** decodes with `showQrSourceDialog` (file via the Storage Access Framework, or camera via `androidapp/camera`) and merges with `tornode.MergeBridgeLines`; **Remove saved bridges** deletes the file after confirmation and turns `bridges_enabled` off. The file is `androidfs.BridgesPath`, in the app's private storage. The same screen has the indoor sync (`indoorSyncControls`) and, like every page of the shell, the page "⋮" menu (`generalPageMenuButton`); the application menu is the shell's. The network button is labelled with the network in use once connected, with the configured one (`netboot.NetKind`) before (`netLabel`), as the network tab on desktop.

`neutrino qr send` / `neutrino qr receive` (`runQRSend`/`runQRReceive`, `cmd/main.go`), file transfer via animated QR, with no argument: the sender picks the file with `tui.PickFiles` (one file only), the recipient saves it with `tui.PickSaveLocation` (the TUI's rename and folder steps run on their own, `internal/client/tui/filepicker.go`, name proposed from the payload, `tui.UniqueDestPath` never overwrites). The plaintext before compression is `len16(name) ‖ name ‖ file` (`packQRPayload`/`unpackQRPayload`), the name reduced to its last path element on reception; see "Optical transfer via animated QR" in the Keystore section for the mechanism shared with backup/sync. Here the payload is encrypted with a password read from the terminal (`qrOpticalDeriveKey`, Argon2id), never the 24 BIP-39 words, since this isn't an operation tied to a specific identity. No login: `receiveAnimatedQR` gives up after the default `qr_scan_timeout` (10 minutes), the sender closes on Enter or after the default `qr_fountain_display_timeout`.

---

## Agent mode and end-to-end tests

`neutrino agent` exists only in binaries built with the `neutrino_agent` build tag (`cmd/agent_neutrino_agent.go`, `internal/client/tui/agent_neutrino_agent.go`); a normal build rejects the subcommand. It runs the same `runMain` as an interactive session, with the terminal replaced by a local Unix socket:

```bash
XDG_CONFIG_HOME=<dir> neutrino agent --sock <path> --creds <file> [--net loopback|tor|i2p] [--loopback-dir <dir>]
```

- `--creds`: JSON file, mode `0600`, replacing the wizard's and the login's terminal input (username, passwords, device label, language, optional `restore_from`, optional `config` overrides of settings fields, written into the encrypted settings section). Never passed on the command line.
- `XDG_CONFIG_HOME` must be set explicitly: an agent instance never touches `~/.config/neutrino`.
- `--net` (default `loopback`), the agent's own option, the only way to force the transport: it connects before the interface opens, without the connection popup. `loopback` (`internal/transport/loopback_neutrino_agent.go`): no anonymity network; each "hidden service" is a plain listener on `127.0.0.1`, and its address (the same `.onion` string Tor would publish for that key) resolves through `--loopback-dir`, shared by every instance of a run (one file per published address). Indoor LAN discovery uses the same directory. Never part of a release.
- `--export-backup <dir>` writes the identity's 24 words and backup file and exits, so a second device of the same identity can be born with `restore_from`.

**Protocol:** one JSON request per line, one JSON reply per line (`{"ok":true,...}` / `{"ok":false,"error":"..."}`). Keystrokes are injected into the bubbletea program as a keyboard would deliver them; state is read inside the bubbletea loop, never from a copy.

| `cmd` | Fields | Effect |
|---|---|---|
| `type` | `text` | Types text into the input, no Enter |
| `send` | `text` | Types text, then Enter |
| `key` | `key` | One named key (`enter`, `esc`, `tab`, arrows, `pgup`/`pgdown`, `ctrl+c`, ...) |
| `state` | n/a | Tabs, active tab, input line, open modes |
| `lines` | `tab`, `from` | Lines of a tab (`""` = active) from index `from` |
| `screen` | n/a | Rendered screen (160×50), ANSI stripped |
| `contacts` | n/a | Address book with each contact's device state |
| `wait` | `tab`, `pattern`, `from`, `timeout` | Waits for a line matching the regexp (`tab` `"*"` = any tab; default timeout 30 s) |

**End-to-end scenarios** (`internal/e2e`, same build tag): `TestMain` builds the agent binary once, each scenario starts several real instances on the loopback transport and drives them through the socket exactly as a person would drive the TUI.

```bash
go test -tags=neutrino_agent ./internal/e2e/
NEUTRINO_E2E_RACE=1 go test -tags=neutrino_agent ./internal/e2e/   # agent binary built with -race
```

`TestCommandCoverage` maps every slash command of `client.CommandList()` to the scenario that exercises it and fails for any command left without one. Without the tag the package is empty and `go test ./...` skips it.

---

## Build

```bash
go build -o neutrino ./cmd/
```

On platforms without an embedded Tor binary (see below), Neutrino simply runs `tor` as a subprocess, looking for it in the system `PATH`, no "silent" fallback: if it's missing, `StartTor` returns an error with a hint (`tornode.hint_install_tor`).

### Why an embedded Tor binary

The project's stated goal is *single binary, no external services*: the user downloads a single executable and doesn't have to install or configure anything. This requires that the `tor` process itself travel inside the Go binary (`go:embed`) and be extracted to a temporary file at startup, connecting to a system daemon isn't enough, because most users don't have (and don't want to install) `tor` separately.

The platforms with an embedded binary in the released builds are **linux/amd64** and **linux/arm64** (including Android/Termux, see `termux-manual.md`); the macOS builds in testing also embed it on **darwin/amd64** and **darwin/arm64**. Other combinations fall back to the system `tor` until someone adds the binary and the corresponding `embed_<GOOS>_<GOARCH>.go` for that platform (see below), on Linux with `download_build_tor-core.sh`; the macOS script (`download_tor-browser_macos.sh`) belongs to the builds in testing and is not part of this repository.

The two platforms don't share the same embedding strategy, because Tor Project's official binaries don't behave the same way on Linux and macOS, this difference is the reason the macOS builds in testing use a separate script (`download_tor-browser_macos.sh`) instead of `download_build_tor-core.sh`.

### linux/amd64 and linux/arm64, static build (`download_build_tor-core.sh`)

The official `tor-expert-bundle-linux-x86_64-*.tar.gz` bundle is **dynamically linked** against `libssl.so.3`, `libcrypto.so.3`, `libevent-2.1.so.7`, `libzstd.so.1`, etc., **without** an `RPATH`/`RUNPATH` pointing to `$ORIGIN` (verifiable with `readelf -d`: no `RPATH`/`RUNPATH` entry). In practice, that binary only runs on a machine that already has exactly those libraries, in a compatible version, installed system-wide, not portable across different distributions, exactly the problem *single binary* is meant to eliminate. For `linux/arm64` the problem is even sharper: the official Tor Expert Bundle publishes no `linux-aarch64` build, only `linux-x86_64`/`linux-i686` and separate `android-*` bundles, so for that architecture there isn't even a dynamic bundle to start from.

`download_build_tor-core.sh [amd64|arm64]` solves the problem by recompiling `tor` from source **from scratch**, inside an `alpine:3.21` Docker container (a clean, reproducible musl environment, without touching the local machine's toolchain), with:

```
--enable-static-tor           # static linking of tor itself
LDFLAGS='-static'              # no dynamic linker in the final binary
--with-libevent-dir / openssl-dev / zlib-dev (-static)   # static musl libraries
```

For `arm64` the build runs under `docker run --platform linux/arm64`, emulated via QEMU on an amd64 host (the binfmt handlers must first be registered once: `docker run --privileged --rm tonistiigi/binfmt --install arm64`), slower than the native amd64 build, but with no difference in the result: Alpine provides native `aarch64` packages inside the emulated container, it isn't cross-compilation in the strict sense.

The result is a `statically linked` ELF (verified with `file`: no `Requesting program interpreter` line in `readelf -l`, `not a dynamic executable` in `ldd`) that depends on **nothing** present on the target system, consistent with `torBinary` being embedded in `embed_linux_amd64.go`/`embed_linux_arm64.go` and used with no other supporting files in `internal/tornode/tornode.go`. A truly static binary also has no dynamic linker to resolve at runtime: it runs identically on Android/Termux too (Bionic libc, not glibc/musl) under the same Linux kernel, see `termux-manual.md`.

This approach **is not reproducible on macOS**: Darwin has no equivalent of musl (no fully static libc), and cross-compiling `tor` from source for macOS would require the Apple SDK inside the Docker container, an SDK Apple does not allow redistributing in a public image. Hence the need for a different strategy on macOS.

### macOS, official bundle + `libevent.dylib` + ad-hoc signing (`download_tor-browser_macos.sh`)

Applies to the macOS builds in testing, not part of the current releases.

Properties of the official `tor-expert-bundle-macos-{x86_64,aarch64}-<version>.tar.gz` bundles (version pinned in `download_tor-browser_macos.sh`) (inspected with `file`, `llvm-otool -L`/`-l`, `strings`):

- **OpenSSL is statically compiled inside the `tor` binary** (the symbols contain `OPENSSL_BUILDING_OPENSSL`): no external dependency for crypto.
- The only two dynamic system dependencies are `/usr/lib/libSystem.B.dylib` and `/usr/lib/libz.1.dylib`, both part of the operating system itself, with an ABI stability guaranteed by Apple across every supported macOS version: no need to bundle them.
- **Only one** non-system external dependency: `@executable_path/libevent-2.1.7.dylib`, present in the `tor` binary's `LC_LOAD_DYLIB` load command. `@executable_path` is the Mach-O equivalent of `$ORIGIN`: dyld looks for the file in the **same directory as the running executable**, whatever its name or path. Identical on amd64 and arm64 (same libevent version in both bundles).
- **The `tor` binary has no `LC_CODE_SIGNATURE`**: it is not signed, not even ad-hoc. On **Apple Silicon (arm64)** the XNU kernel requires that *any* page mapped as executable belong to a Mach-O with at least an ad-hoc signature: a completely unsigned binary receives **SIGKILL** on the first execution attempt. On Intel (amd64) the absence of a signature does not block local execution, but for uniformity the signature is applied on both architectures.

Conclusion: the official bundle is already "almost static" (a single external dependency, nothing to recompile), a `download_build_tor-core.sh` for macOS is **not needed**, it's enough to complete `download_tor-browser_macos.sh` to also extract the missing dylib, and sign the binary at runtime (not at build time, see below).

`download_tor-browser_macos.sh` (no arguments) downloads both official macOS bundles (x86_64 and aarch64) and extracts two files from each: `tor_darwin_<arch>` (the `tor` binary) and `libevent_darwin_<arch>.dylib` (its dynamic dependency). On Linux, `tor_linux_<arch>` comes only from `download_build_tor-core.sh` (the static build above). obfs4/webtunnel bridges require no extraction from any bundle: they run in-process (see "Tor bridges" above).

Extracting the dylib is required on macOS: without it, `tor` fails to start (`Library not loaded: @executable_path/libevent-2.1.7.dylib`).

### Embedding architecture (`internal/tornode/embed_*.go`)

Every supported GOOS/GOARCH combination has a file with a dedicated build tag that declares the `torBinary`, `dylibBinary` (`[]byte`) variables via `go:embed`; unsupported platforms get a stub with the same variables empty, so the rest of the package compiles everywhere without `#ifdef`s scattered through the code:

| File | Build tag | Variables |
|---|---|---|
| `embed_linux_amd64.go` | `linux && amd64 && !android` | `torBinary` ← `tor_linux_amd64` |
| `embed_linux_arm64.go` | `linux && arm64 && !android` | `torBinary` ← `tor_linux_arm64` |
| `embed_darwin_amd64.go` | `darwin && amd64` | `torBinary` ← `tor_darwin_amd64`, `dylibBinary` ← `libevent_darwin_amd64.dylib` |
| `embed_darwin_arm64.go` | `darwin && arm64` | `torBinary` ← `tor_darwin_arm64`, `dylibBinary` ← `libevent_darwin_arm64.dylib` |
| `embed_android.go` | `android` | `torBinary = nil`, Tor never travels via `go:embed` here: on the native Android app the real binary is `libtor.so` (guardianproject/tor-android), injected into the APK's `jniLibs/<abi>/` by `cmd/androidapp/inject_jnilibs.sh` and resolved at runtime via `internal/androidnative.Resolve()` (see `StartTor`), not this package's extraction path at all |
| `embed_stub.go` | everything else | `torBinary = nil` |
| `embed_dylib_stub.go` | everything except darwin/amd64 and darwin/arm64 | `dylibBinary = nil` (includes linux/amd64 and linux/arm64: being static, they have no dynamic dependencies) |

No equivalent for pluggable transports: `ptclient.go` is ordinary Go code, always compiled, on every platform, not a binary to embed.

The build tags are written in explicit mutual negation (e.g. `!(linux && amd64) && !(linux && arm64) && !(darwin && amd64) && !(darwin && arm64) && !android` in the stub) because Go doesn't allow two `var torBinary []byte` in the same constraint set, with partially-overlapping tags you get `torBinary redeclared in this block` at compile time on that combination. `GOOS=android` also satisfies the plain `linux` constraint (`go help buildconstraint`), so `embed_linux_amd64.go`/`embed_linux_arm64.go` both add an explicit `&& !android` to stay out of `embed_android.go`'s way, this is a separate concern from Termux (§ below), which builds this same CLI/TUI binary with `GOOS=linux` (not `android`) and therefore does go through the ordinary static-embed path.

### Runtime extraction and ad-hoc signing

`extractBinary()` in `tornode.go` creates a dedicated temporary directory (`os.MkdirTemp`, permissions `0700`) and writes into it:

- `tor`, permissions `0700`;
- on macOS, also `libevent-2.1.7.dylib` **in the same directory**: necessary because `@executable_path` resolves relative to the directory of the executable currently running, not a fixed path.

The dylib filename is fixed in the constant `macDylibRuntimeName = "libevent-2.1.7.dylib"`: it must match **exactly** what Tor Project's compiler wrote in the official binary's load command at the time the bundle was built, and it cannot be derived at runtime without parsing the Mach-O load commands (out of scope for this project). If a future bundle version updates the libevent version, this constant must be updated by hand, `download_tor-browser_macos.sh` prints the original name found in the bundle precisely to flag any discrepancy to whoever regenerates the binaries.

Right after writing, if `runtime.GOOS == "darwin"`, every extracted Mach-O file goes through `adhocSignDarwin`, which invokes `codesign --force --sign - <path>`. Notes:

- `codesign` is part of the macOS base operating system (does not require Xcode or the Command Line Tools), so it's always available on the target machine with no extra dependencies to install.
- The signature is **ad-hoc** (identity `-`): it does not require an Apple Developer certificate, it only serves to satisfy the kernel's minimum requirement for mapping executable pages on Apple Silicon.
- No Gatekeeper quarantine applies to the extracted files: they are written by `os.WriteFile` from within the process, not downloaded by a browser or by `curl` with the `com.apple.quarantine` xattr, so the "unidentified developer" prompt does not trigger on first run.

Cleanup accordingly changes from `os.Remove(file)` to `os.RemoveAll(dir)`: on the Tor node's `Close()`, the entire directory (binary + dylib) is removed, not just the single file.

### `build_neutrino.sh`, build script

```bash
bash build_neutrino.sh ux                # linux/amd64 static, Tor+i2pd embedded (requires tor_linux_amd64/i2pd_linux_amd64 already present)
bash build_neutrino.sh ux pack           # + upx compression
bash build_neutrino.sh ux-arm            # linux/arm64 static, Tor+i2pd embedded (e.g. Termux/Android, requires tor/i2pd arm64 already present)
bash build_neutrino.sh all               # linux/amd64 + linux/arm64 (builds any missing Tor/i2pd binary first)
bash build_neutrino.sh tor               # regenerates tor_linux_amd64 (download_build_tor-core.sh, requires Docker)
bash build_neutrino.sh tor arm64         # regenerates tor_linux_arm64 (download_build_tor-core.sh, requires Docker + QEMU binfmt for arm64)
bash build_neutrino.sh i2p               # regenerates i2pd_linux_amd64 (download_build_i2pd.sh, requires Docker)
bash build_neutrino.sh i2p arm64         # regenerates i2pd_linux_arm64 (download_build_i2pd.sh, requires Docker + QEMU binfmt)
bash build_neutrino.sh apk               # Android APKs, arm64 + x86_64 (requires Docker, see "Android app")
bash build_neutrino.sh apk arm64         # Android APK, arm64 only
```

The `ux`/`ux-arm` targets refuse to proceed (with an explicit message) if the respective `tor_linux_<arch>`/`i2pd_linux_<arch>` are missing; `all` builds them first in that case. The Tor/i2pd scripts always build exactly the versions pinned for the current release: integrating a newer upstream Tor or i2pd is a step of the project's own release process, never done by this script. For arm64, the QEMU `binfmt` handler is registered automatically (pinned `tonistiigi/binfmt` image, run privileged) when not already present.

#### Build requirements

`requirements.sh` (repository root) lists the host tools each build step needs; `build_neutrino.sh` and every download/build script source it and check them before doing anything, reporting all missing tools at once:

| Step | Host tools |
|---|---|
| `ux`, `ux-arm`, `all` | `go`, exactly the version in `go.mod` (a different Go release produces a different binary); `upx` only with `pack` |
| `tor [arm64]`, `i2p [arm64]` | `docker`, `curl` (build-dependency and source download), `git` (i2p only, to bundle the signed release tag), `file`, `sha256sum` |
| `apk [arch]` | `docker`, `go` (version in `go.mod`); the first run also builds the Docker build image, which needs `curl`, `tar`, `unzip`, `awk`, `sha256sum` |

Everything else the Tor/i2pd builds need (compiler, libraries, `gpg`, `git`) runs inside the pinned Alpine container, not on the host, and the container runs without network. Those Alpine packages, with all their dependencies, come from a build-dependency archive per architecture (`<BUILD_DEPS_TAG>-<arch>.tar`, published as an asset of the GitHub release `<BUILD_DEPS_TAG>`): the build script downloads it once into `build-deps/`, checks it against the sha256 pinned in the script (`BUILD_DEPS_SHA256_AMD64`/`BUILD_DEPS_SHA256_ARM64`) and installs it inside the container with `apk add --no-network`, apk still verifies Alpine's own signature on every package. A missing archive or a sha256 mismatch stops the build; there is no fallback to the Alpine mirror, which only keeps the latest revision of each package.

The TLS trust store embedded for DNS-over-HTTPS and the bridges download, `internal/dohresolver/cacert.pem`, is the Debian `ca-certificates` bundle. `bash internal/dohresolver/update_cacert.sh` regenerates it from the host bundle, after verifying with it the TLS chain of every host reached through it (`cloudflare-dns.com`, `dns.quad9.net`, `dns.google`, `bridges.torproject.org`); `--check` only compares. A test fails when an embedded root has expired.

The upstream files every build starts from are kept the same way, because upstream removes old versions over time (dist.torproject.org keeps only recent Tor and Tor Browser releases). For each component and pinned version, the files are stored unchanged, with their original signatures and, where the key is not in the repository, the signing key, in `upstream/<tag>/` and in the GitHub pre-release `<tag>` of this repository:

| Tag | Files | Verified with |
|---|---|---|
| `upstream-tor-<version>` | `tor-<version>.tar.gz`, `.sha256sum`, `.sha256sum.asc` | `internal/tornode/tor-release-key.asc` |
| `upstream-i2pd-<version>` | `i2pd-<version>.bundle`, a git bundle of the signed release tag and its history | `git tag -v` with `internal/i2pnode/i2pd-release-key.asc` |
| `upstream-tor-android-<version>` | `tor-android-<version>.aar`, `.aar.asc`, Guardian Project key, `LICENSE` | key fingerprint pinned in `download_tor_android.sh` |
| `upstream-i2pd-android-<version>` | `i2pd_<version>_android_binary.zip`, `SHA512SUMS`, `SHA512SUMS.asc`, R4SAS key, `LICENSE` | key fingerprint pinned in `download_i2pd_android.sh` |

The scripts take each file from `upstream/<tag>/` if present, else from its upstream location, else from the pre-release, and always verify it against the upstream keys, whatever its source: the copy is never trusted more than upstream. The Tor source and the i2pd tag are fetched on the host and enter the container read-only. `download_build_tor-core.sh --fetch-only` and `download_build_i2pd.sh --fetch-only` collect and verify the sources without building. The shared logic is in `internal/upstream_fetch.sh`.

### Signing release binaries

Motivation: an unsigned `neutrino-*` binary carries nothing proving its provenance, a user who downloads it has no way to know whether it was actually produced by the project or altered along the way. `build_neutrino.sh` only compiles; every published release is signed by the maintainer at release time, after building with this same `build_neutrino.sh`, using two independent, complementary mechanisms:

1. **A GPG signature appended directly to the tail of each individual binary.** An ELF loader never reads past the segments it actually references, so bytes appended after the end of the file are inert, the same technique self-extracting installers use to append a payload after their own stub. This must run **before** the manifest step below, not after: once the signature is appended, the file's SHA-256 changes, so the manifest has to hash the *final* on-disk content, not the pristine pre-signature binary, reversing the order would make `sha256sum -c` fail against the manifest.
2. **A shared manifest**: `neutrino-manifest`, one SHA-256 line per file (already including its appended signature from step 1), signed once with GPG:

```bash
# 1. per-binary, tail-appended signature (repeated for every released binary)
gpg --local-user 0x6BE2C8ABD7701EB4 --detach-sign --armor --output neutrino-ux-amd64-v<version>-b<build>.sig.tmp neutrino-ux-amd64-v<version>-b<build>
cat neutrino-ux-amd64-v<version>-b<build>.sig.tmp >> neutrino-ux-amd64-v<version>-b<build>
rm neutrino-ux-amd64-v<version>-b<build>.sig.tmp

# 2. shared manifest, hashing the now-signed files
sha256sum neutrino-ux-amd64-v<version>-b<build> neutrino-ux-arm64-v<version>-b<build> > neutrino-manifest
gpg --local-user 0x6BE2C8ABD7701EB4 --detach-sign --armor --output neutrino-manifest.asc neutrino-manifest
```

The Android APKs get no appended signature: bytes after the end of an APK would break its Android signature. They are listed in the same manifest, and they also carry the Android signature of the project's Android key (see "Android app"), which Android itself checks at install and update time.

Both use the same key, so this isn't a stronger cryptographic guarantee than the manifest alone (either one proves provenance equally well), it's a matter of what travels with the file. A binary redistributed on its own, detached from the release's other files, still carries its own proof; the manifest is more convenient when verifying several files at once, or when a redistribution channel does preserve the sibling `neutrino-manifest`/`.asc` alongside each download.

Unlike every signature used by the app's internal protocol (always in-process, never an external process), this release signature deliberately delegates to the local `gpg` binary, a key generated specifically for this purpose (ed25519, UID `Neutrino Build Signing Key <neutrinobuilder@proton.me>`, a dedicated anonymous address, no personal name attached), never managed by the project's own keystore: the system agent handles its passphrase, consistent with using a key that lives outside the app's keystore.

User-side verification, before running a downloaded binary, first fetch the key from a public keyserver and check its identity, then verify either the manifest (all files at once) or a single binary on its own:
```bash
gpg --keyserver hkps://keys.openpgp.org --recv-keys D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4
# alternative: gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4
gpg --list-keys D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4   # confirm UID: "Neutrino Build Signing Key <neutrinobuilder@proton.me>"

# manifest, all files at once
gpg --verify neutrino-manifest.asc neutrino-manifest && sha256sum -c neutrino-manifest

# a single binary on its own, using its own tail-appended signature
off=$(grep -aob -- '-----BEGIN PGP SIGNATURE-----' FILE | head -1 | cut -d: -f1)
head -c "${off}" FILE > FILE.verified
tail -c +$((off+1)) FILE > FILE.asc
gpg --verify FILE.asc FILE.verified
```
The first two commands prove the key you're about to trust really is the one published for this project, under the UID it claims (`Neutrino Build Signing Key <neutrinobuilder@proton.me>`), a dedicated anonymous address, not a personal identity to check. From there, either path proves the same two things: that a hash was signed by that key (full fingerprint: `D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4`), and that the file in hand matches it. All of this is needed regardless of which path is used: the signature alone doesn't bind the hash to *that* specific file, the hash alone proves nothing about provenance, and skipping the keyserver check means trusting a key you never verified. Neither mechanism protects against a key substitution attack, a tampered binary re-signed with a *different* key produces an equally "valid" signature under that key; the keyserver/UID check above is what stops that, not the presence of a signature by itself.

**macOS (not part of the current releases).** The GPG signature above proves provenance to a human/script that explicitly verifies it; it is never checked by the operating system. On Apple Silicon the kernel instead requires an *Apple code signature* (`LC_CODE_SIGNATURE` in the Mach-O), independent of GPG. A `darwin/arm64` binary cross-compiled from Linux has none, so anyone building it themselves must sign it ad-hoc once, on any Mac (no Apple Developer account needed):
```bash
codesign --sign - neutrino-macos-arm64-v<version>-b<build>
```

### Tests

```bash
go test ./...                 # all packages
go test -race ./...           # with race detector (important, RWMutex used everywhere)
go test ./internal/shared/... # crypto only
go test -run Attack ./...       # attack tests (cryptography manual, §1.1)
```

## Reproducible builds

Motivation: a GPG signature (above) proves the binary was produced by whoever holds the signing key, it does not prove the binary actually corresponds to the published source. Reproducible builds close that second gap: anyone can rebuild from the same git commit (the release tag, e.g. `git checkout v<version>`, never the tip of `main`, which moves on after a release) on their own machine and confirm, byte-for-byte, that they get the same binary the project published.

Determinism rests on these pinned inputs:

- **`-trimpath -buildvcs=false`** (`GO_BUILD_FLAGS` in `build_neutrino.sh`), strips the local filesystem's absolute paths from the binary (only module-relative paths remain, e.g. `neutrino/cmd/main.go`) and omits VCS stamping (commit hash, dirty-tree flag), both of which would otherwise make the binary depend on where and from which checkout state it was built, not just on its content.
- **The same Go toolchain version**: the one on the `go` line of `go.mod`; a different Go release produces different machine code from the same source.
- **The embedded Tor/i2pd binaries**: `tor_linux_<arch>`/`i2pd_linux_<arch>` are committed to the repository and embedded as-is, so a rebuild of the same commit embeds exactly the same bytes. Whoever wants to regenerate them too uses `download_build_tor-core.sh`/`download_build_i2pd.sh`, which build against a specific Alpine Docker image referenced by digest (`ALPINE_DIGEST_AMD64`/`ALPINE_DIGEST_ARM64`, not a floating tag), the exact Alpine packages frozen in the build-dependency archive (see "Build requirements"), upstream sources verified against the bundled release keys (`internal/tornode/tor-release-key.asc`, `internal/i2pnode/i2pd-release-key.asc`) and kept in the `upstream-*` pre-releases (see "Build requirements"), and their own fixed `SOURCE_DATE_EPOCH`.

Verifying a published binary against the source:
```bash
# 1. build the release's commit with the Go version on the "go" line of go.mod
bash build_neutrino.sh ux                      # or ux-arm for neutrino-ux-arm64-*

# 2. strip the tail-appended signature from the downloaded binary
off=$(grep -aob -- '-----BEGIN PGP SIGNATURE-----' FILE | head -1 | cut -d: -f1)
head -c "${off}" FILE > FILE.unsigned

# 3. compare
sha256sum FILE.unsigned dist/neutrino-ux-amd64-v<version>-b<build>
```
Matching hashes prove the published binary is exactly what the published source produces. The comparison is only meaningful against a build without `pack`: the released binaries are not `upx`-compressed.

The Android APKs are not covered by this procedure: their byte-for-byte reproducibility has not been verified yet, and a local build always differs from the published APK in its Android signature (see "Android app").

## Platforms and anonymous networks

Feasibility matrix for embedding Tor and I2P directly in the binary (`go:embed`, same scheme as `internal/tornode`/`internal/i2pnode`) versus relying on an external program installed separately by the user. "Embedded" means there is no technical obstacle, not that it has already been done; implementation status is in the column next to it.

| Platform \ Network | Tor | Tor, status | I2P | I2P, status |
|---|---|---|---|---|
| **Linux amd64** | Embedded | ✅ Done | Embedded | ✅ Done |
| **Linux arm64** | Embedded | ✅ Done | Embedded | ✅ Done |
| **macOS Intel** | Embedded | 🔶 In testing | Embedded | 🔶 In testing |
| **macOS Apple Silicon** | Embedded | 🔶 In testing | Embedded¹ | ⬜ To do |
| **Windows** | Embedded² | ⬜ To do | Embedded² | ⬜ To do |
| **Android APK** | Embedded³ | ✅ Done | Embedded³ | ✅ Done |
| **Android Termux** | Embedded⁴ | 🔶 Under verification⁷ | Embedded⁴ | 🔶 Under verification⁷ |
| **iOS** | Embedded⁵ | ✗ Not planned⁸ | **Not available**⁶ | ✗ Not planned⁸ |

¹ Requires compiling a native arm64 i2pd for macOS (not published by PurpleI2P today, but buildable in-house).
² Official `tor.exe` / `i2pd.exe`, same `go:embed` scheme as Linux/macOS, no technical obstacle.
³ Like Orbot/Tor Browser Android (tor) and "I2P for Android" (Java router): binary/library for the target ABI bundled inside the APK itself.
⁴ Termux is a complete Linux userland: a static binary can be shipped inside one's own package/installer instead of going through `pkg install`.
⁵ Only as a linked library (`Tor.framework`, no `exec` due to sandboxing), inside the app bundle.
⁶ No existing i2pd/I2P router port for iOS to start from.
⁷ Static arm64 binaries compiled and embedded (`build_neutrino.sh ux-arm`), clean build/vet/test, smoke test of both binaries (tor/i2pd) under QEMU emulation with no crash, not yet verified with a real bootstrap on a physical Termux device. See `termux-manual.md`.
⁸ A full Neutrino needs a reachable background service and child processes (`tor`/`i2pd`), neither allowed on iOS, and iOS distribution requires an identified developer account, see the README, "iOS" section.

## Android app

Native app with a graphical interface (`cmd/androidapp`, Fyne), a separate Go module (`cmd/androidapp/go.mod`, `replace neutrino => ../..`) that reuses the `internal/` packages of the desktop: same keystore format, protocol and cryptography described in this manual. Tor and i2pd are not embedded with `go:embed` here: they ship inside the APK as native libraries, `libtor.so` (guardianproject/tor-android) and `libi2pd.so` (PurpleI2P/i2pd-android), downloaded and verified against their publishers' signatures by `download_tor_android.sh`/`download_i2pd_android.sh`, extracted by Android into the app's native library directory and run from there.

### Building the APK

`bash build_neutrino.sh apk` (arm64 and x86_64; `apk arm64` for one architecture):

1. **Build image** (`build_fynecross_image.sh`, first run only): a Docker image derived from `fyneio/fyne-cross-images:android` (which already has `aapt2`, `zipalign`, `apksigner`), adding the Go version of `go.mod` and what the base image lacks (`android.jar`, `zxing-core.jar`, `r8.jar`, `libc++`), each download checked on the host against a pinned or published hash, no network inside the container.
2. **fyne-cross** compiles `cmd/androidapp` into an APK.
3. **`inject_jnilibs.sh`** post-processes it: replaces the manifest with `AndroidManifest.extractlibs.xml` compiled by `aapt2` (`android:extractNativeLibs="true"`, the Java services and activities, permissions, `minSdkVersion` 26), adds `libtor.so`/`libi2pd.so` under `lib/<abi>/`, compiles the Java parts (`KeepAliveService`, `CameraQrActivity`, `ScreenOffReceiver`, `UsbDataReceiver`) into `classes2.dex`, aligns and signs the APK. Zip entries carry a fixed date (1980-01-01).

Version: `versionName` is `AppVersion` (`internal/version`), `versionCode` is X·1000000 + Y·1000 + Z for `AppVersion` X.Y.Z, so it grows with every release (Android refuses an update with a lower `versionCode`).

### APK signing

Android installs only signed APKs, and accepts an update only when it is signed with the same key as the installed app.

- **A build from source** is signed by `inject_jnilibs.sh` with `cmd/androidapp/debug.keystore`, generated on the building machine at the first build (gitignored). It installs, but it cannot update the official app, nor the other way round.
- **The published APKs** are signed again, at release time, with the project's Android key, which never leaves the maintainer's machines. Certificate SHA-256: `f5caa4d8354f3c3e0942f9e0c51787c6010d06a4290b3f839b53d273ea842ab1` (RSA 4096). Users check it with `apksigner verify --print-certs` (user manual, "Installing and verifying the APK"); Android itself enforces it on every update.

The GPG key of the releases is a different, complementary mechanism: it signs the manifest that lists the APKs, it cannot sign an APK.

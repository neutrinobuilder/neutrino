# User Manual, Neutrino

## What it is

`neutrino` is an encrypted P2P communication terminal. Each instance is simultaneously server and client: it publishes a network address (`.onion` on Tor, or the equivalent on I2P) on which it receives connections and connects to the addresses of its contacts. There is no central server; no one other than the parties involved can know that the communication is taking place.

---

## Requirements

- Linux x86-64 (Tor and i2pd bundled)
- Linux arm64, including Android/Termux (Tor and i2pd bundled here too), see `termux-manual.md` for Termux-specific installation and usage
- Android 8.0 or later, native app (APK, Tor and i2pd bundled), see "Android app" below
- To verify the authenticity of the downloaded binary (optional but recommended): `gpg` in the PATH, see "Verifying the authenticity of the downloaded binary" below. This only concerns the signature on published binaries, a mechanism independent of your in-app identity
- macOS (Intel and Apple Silicon): in testing, not yet distributed, see "macOS (in testing)" below
- A terminal with UTF-8 support, for the `●` `✓` `⚠` symbols used in the interface (peer status, delivery confirmations, warnings). Verified on Debian with `terminator` and `xfce4-terminal`.

---

## Verifying the authenticity of the downloaded binary

Official Neutrino releases are only those published in the project's repository and signed with the key below; a fork, port or rebuilt binary distributed elsewhere is not an official release, whatever name it uses.

Every release (`neutrino-ux-amd64-v<version>-b<build>`, `neutrino-ux-arm64-v<version>-b<build>`) is signed with the project's dedicated release-signing key (`0x6BE2C8ABD7701EB4`, a key generated specifically for this purpose, UID `Neutrino Build Signing Key <neutrinobuilder@proton.me>`: a dedicated anonymous address, no personal name attached), in two ways at once: each binary carries its own signature appended directly to the end of the file, and a shared `neutrino-manifest`/`neutrino-manifest.asc` pair (one hash line per file, GPG-signed) ships alongside them. Either is enough to verify a download on its own, the manifest is convenient when checking several files together, the per-binary signature is convenient if you only have the one file and nothing else. Before running a downloaded binary, first fetch the key and confirm its identity:

```bash
gpg --keyserver hkps://keys.openpgp.org --recv-keys D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4
# alternative: gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4
gpg --list-keys D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4   # confirm UID: "Neutrino Build Signing Key <neutrinobuilder@proton.me>"
```

Then verify the file, using the manifest (if you have `neutrino-manifest`/`.asc` alongside it):
```bash
gpg --verify neutrino-manifest.asc neutrino-manifest       # proves the hash list is signed by that key
sha256sum -c neutrino-manifest                             # proves the downloaded file matches the listed hash
```

...or using the signature already appended to the binary itself (if that's all you have):
```bash
off=$(grep -aob -- '-----BEGIN PGP SIGNATURE-----' neutrino-ux-amd64-v<version>-b<build> | head -1 | cut -d: -f1)
head -c "${off}" neutrino-ux-amd64-v<version>-b<build> > verified-binary
tail -c +$((off+1)) neutrino-ux-amd64-v<version>-b<build> > verified-binary.asc
gpg --verify verified-binary.asc verified-binary            # proves that content is signed by that key
```

The Android APKs (`neutrino-android-arm64-v<version>-b<build>.apk`, `neutrino-android-amd64-v<version>-b<build>.apk`) are listed in the same manifest but carry no appended signature: bytes after the end of an APK would break its Android signature. Verify them with the manifest, then check their Android signature, see "Installing and verifying the APK" below.

All the checks in whichever path you use are required: the signature alone doesn't tie the hash to *that specific* file, the hash alone proves nothing about provenance, and skipping the keyserver lookup means trusting a key you never verified. If any check fails (unknown key, invalid signature, mismatched hash), **do not run the binary**.

### Verifying that the binary matches the source

The signature proves *who* produced a binary; it doesn't prove the binary was built from the published source. Neutrino's builds are reproducible: building the release's source with the same Go version produces exactly the same bytes as the published binary, minus the signature appended to its end. Anyone can check it:

```bash
# 1. from the source of the release tag (not from main, which may have moved on),
#    with the Go version named on the "go" line of go.mod
git clone https://github.com/neutrinobuilder/neutrino.git && cd neutrino
git checkout v<version>
bash build_neutrino.sh ux                      # or ux-arm for neutrino-ux-arm64-*

# 2. strip the appended signature from the downloaded binary
off=$(grep -aob -- '-----BEGIN PGP SIGNATURE-----' ../neutrino-ux-amd64-v<version>-b<build> | head -1 | cut -d: -f1)
head -c "${off}" ../neutrino-ux-amd64-v<version>-b<build> > downloaded.unsigned

# 3. the two hashes must be identical
sha256sum downloaded.unsigned dist/neutrino-ux-amd64-v<version>-b<build>
```

Compare against the unsigned binary, never against `neutrino-manifest`: the manifest lists the hashes of the *signed* files, and the signature changes at every signing. Details, the pinned inputs that make the build deterministic, are in the Technical Manual, "Reproducible builds".

### macOS (in testing)

macOS builds (Intel and Apple Silicon) are in testing and are not part of the releases yet. The notes below apply to them.

**On macOS Apple Silicon only**, before the first launch you must also run once:
```bash
codesign --sign - neutrino-macos-arm64-v<version>-b<build>
```
This is not an additional security check: it's a requirement of the macOS kernel on Apple Silicon, which refuses to run any program lacking a code signature, independent of, and complementary to, the GPG verification above (one proves provenance, the other is merely a condition for launching). The `codesign` command is available on **any** Mac, Intel included, it's only *necessary* to run it (on the `arm64` binary) if you're going to launch it on Apple Silicon; on Intel the `neutrino-macos-amd64-v<version>-b<build>` binary starts without needing a code signature.

**On macOS (Intel or Apple Silicon), if the binary was downloaded from a browser** (not copied via `scp`/USB drive): macOS automatically adds the extended attribute `com.apple.quarantine` to the file, and on first launch Gatekeeper shows an "unidentified developer" warning, on **both** architectures, and **regardless** of the ad-hoc signature made above (Gatekeeper on quarantined files requires an Apple Developer ID certificate plus notarization, neither of which is done here). To proceed anyway, once authenticity has been verified with `gpg`/`sha256sum` as above:

- right-click the file → **Open** (then confirm in the dialog), or
- from the terminal: `xattr -d com.apple.quarantine neutrino-macos-<arch>`

---

## First launch, configuration wizard

On first launch, with no arguments, the wizard starts:

```
neutrino
```

The wizard asks the questions below. While you type a password, here and everywhere else (terminal and chat interface), each character shows as `*`; Tab shows it in clear and hides it again.

1. **Language**: English, Italian, French, German, Spanish, Romanian or Russian; it's the only prompt shown in every supported language at once (no language is known yet). From this point on, the rest of the wizard and the app use the chosen language. To change it later see `neutrino lang` below, it is **not** a command available inside the TUI, only from the command line
2. **Username**: the name visible to others during chat (cannot be changed afterward)
3. **File password**: common to every identity you will ever keep in this file; protects it at rest. Before asking for it, the wizard offers to generate one automatically (`[y/N]`, recommended), a 7-word random passphrase from the same BIP-39 wordlist used for the identity backup, shown on screen for you to write down. If you decline, you type your own password: at the end a strength estimate is shown (very weak/weak/acceptable/strong/very strong), for information only
4. **Identity password**: a second, separate password for THIS specific identity: together with the file password, it's what opens it. Same offer to auto-generate a passphrase as above
5. **Decoy identity**: mandatory, cannot be skipped: choose a username and an identity password (must differ from the one just chosen, checked automatically) for a second, separate identity sharing the same file password. Later, unlocking with the file password and the decoy's identity password instead of your real one opens that separate identity instead, a believable, ordinary-looking account, with no visible sign that another identity exists in the same file. Useful under coercion: whoever makes you unlock it never sees a hint that a real identity exists. Opening the decoy at startup is also a wipe: the moment it unlocks, every other identity in the file, your real one included, is overwritten with random bytes and the file saved, before the session even starts; irreversible, and with no visible difference from an ordinary login. The decoy's password is changeable at any later time with `/sec-passwd` (the decoy identity itself can never be removed)
6. **Device name**: a label of your choosing (proposed: the system's hostname, the phone's model on Android and Termux; it cannot be empty, and you can change it later with `/dev-label`) to recognize this device among those known to your identity in the future, once you have more than one paired, see "Your devices" below. Viewable or changeable at any later time with `/dev-label`
7. **Device network password**: a third password, for this device in your network of devices (see "Your devices" below). It is asked to remove a device from your network (remote wipe, detach), to make a backup and for `/net-indoor-sync`, never at login; it must differ from the file, identity and decoy passwords. Changeable at any later time with `/sec-passwd`

At this point the wizard generates your identity, entirely in Go, no system keyring involved, no name, email or anything else to type: the identity key, born from 24 words you can write down (see "Identity backup and restore" below), and this device's own key for the identity, from which your network address (`.onion`/I2P) is computed. Each device of yours has its own key and its own address; the identity key certifies them (see "Your devices" below).

> **The username you choose here is your network identifier: seen by everyone, fixed forever.** Unlike WhatsApp, Telegram and similar apps, where using your real first and last name is the norm, because those apps already know your phone number, here it is **not recommended**: Neutrino neither asks for nor verifies any personal data, and is designed specifically to stay that way. Use a pseudonym. Accordingly, expect that you and your contacts will choose short, non-descriptive strings (`xy001`, `zzskd`...), that's normal. This is why the address book has a **local name** separate from the username (the `/cnt-edit` command, or when accepting a contact): an alias of your own, private, never shared with anyone, use it to recognize contacts at a glance (`the_blond_one`, `shorty`...). If a contact has already chosen a readable pseudonym on their own (e.g. "Lord Death"), you can also leave the local name blank: in the Contacts tab, contacts without a local name show only a placeholder (`"______________"`) as a reminder, setting it stays optional, see "Contacts Tab" below. The local name can be at most 14 characters long (truncated beyond that), to keep the name column always aligned instead of staggered row by row.

> **Why it's worth accepting the generated passphrase.** The file and identity passwords together are what protects identity, address book and groups at rest on disk: the keystore is encrypted with Argon2id + AES-256-GCM, and with Argon2id (memory-hard, resistant to GPU/ASIC) the factor that really matters against an offline attack is the entropy of the passwords themselves, not extra tricks. A 7-word random passphrase has far more entropy than almost any password "made up on the spot," while still being as easy to write down on paper as the 24 words of the identity backup. There is deliberately no OTP/2FA here: without a server able to verify or reset it, a lost second factor would make the keystore unrecoverable forever, a permanent-lockout risk for minimal benefit, given that anyone threatening an offline keystore already has the file in hand.

At the end, the keystore is saved to `~/.config/neutrino/keystore` and the language to `~/.config/neutrino/config.json` (on macOS: `~/Library/Application Support/neutrino/` instead of `~/.config/neutrino/`, see "Local files" below). Every other setting is stored encrypted inside the keystore, see "Settings" below.

No identity QR code is shown or saved by the wizard: a note points to `/cnt-show-qr`, which shows it on screen or saves it, only where and when you choose (see "Sharing your identity" below). The interface then opens with the connection popup, as at every later launch (see "Connection" below).

---

## Subsequent launches

```
neutrino
```

Asks for the file password, then the identity password. Whichever identity that combination belongs to is what opens, your real one (whichever one, if you have more than one, see "Multiple identities" below, by typing that one's own identity password), or the decoy's, with no separate selection menu and no visible difference in outcome (opening the decoy also overwrites every other identity in the file, see "First launch" above).

### Connection

Login and network are separate: right after the passwords the interface opens without network, and everything that needs no network works already (contacts, devices with `/dev-list`, backup, settings, nuke, indoor sync). Commands that reach other devices at once (rooms, invites, `/cnt-active`, remote nuke, device confirmations) answer `not connected: use /net-connect`. Console starts with the version and the embedded network components.

On the desktop, at start, the connection popup shows the transport network, the state of the Tor bridges and the choices:

```
Network: Tor · bridges: off, no saved bridges
  r       change network
  g       download bridges
  a       add bridges from a QR
  i       indoor sync with a device of yours (local network)
  Enter   connect
  Esc     stay without network (/net-connect to come back here)
```

| Key | Action |
|---|---|
| Enter | Connects with what is shown |
| Esc | Closes the popup without network; `/net-connect` opens it again |
| `r` | Changes the network: `tor` (default) or `i2p` |
| `b` | Turns the bridges on or off. Shown only on Tor and only with saved bridges |
| `t` | Swaps the main and the fallback bridge type (`obfs4`, `webtunnel`). Shown only with bridges on |
| `g` | Downloads `obfs4` and `webtunnel` bridges from `bridges.torproject.org` and saves them. Shown only on Tor |
| `a` | Adds bridges read from a QR code: an image file chosen in the file browser (`f`), or the webcam (`c`, Linux desktop only). Shown only on Tor |
| `x` | Removes the saved bridges, after confirmation, and turns them off. Shown only with saved bridges |
| `i` | Indoor sync with another device of yours on the same local network, as `/net-indoor-sync`. Needs no Tor or I2P |

`/net-disconnect` closes the open rooms, stops Tor or I2P and leaves the interface running without network; `/net-connect` connects again.

Each choice is saved, encrypted, and applies to the next connection; the popup shows again at the next launch with the values you left. Defaults: Tor, bridges off. On Android the same choices are on the "Connection" page, which the network button opens while not connected, with a **Connect** button; once connected the network page has **Disconnect** (see "Android app (graphical interface)" below). See "Tor bridges" below for when bridges are needed.

`tor` is the default and needs nothing extra. `i2p` is embedded in the binary on linux/amd64 and linux/arm64 (including Android/Termux, see `termux-manual.md`), no extra install, same principle as Tor. In the macOS builds in testing it is embedded on Intel too; on Apple Silicon macOS and other platforms it instead requires the `i2pd` daemon installed on the system. An instance always uses a single network at a time: two contacts who want to talk over I2P instead of Tor simply agree on when to do so, the same way they already agree on when to be online.

**Warning, active VPN.** If a VPN is active on the device, I2P bootstrap can fail to ever complete (error "bootstrap made no progress for 3 minutes"), on any platform, including Android/Termux. Likely cause: I2P relies mostly on UDP to maintain connections with many peers at once, while Tor uses a single TCP connection, many VPNs block or degrade UDP traffic, or filter P2P-like traffic patterns, while letting Tor through without issue. This is not a Neutrino malfunction: if I2P bootstrap doesn't complete, disable the VPN before trying again. If the VPN is a corporate one, or otherwise cannot be disabled, the practical alternative is to stay on `tor` (the default): unlike I2P, Tor bootstrap works normally even with the VPN active.

While connecting, Console shows the startup in three phases:

```
Oct 23 14:02:10.512 [1/3] Starting Tor: 100% ✓ (31s)
Oct 23 14:02:10.513 [2/3] Publishing hidden service… ✓ (12s)
Oct 23 14:02:22.904 [3/3] Ready! Listening on xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion (0s)
```

Each line starts with the local time; the value in brackets is how long that phase took. During phase 1 a line every 25% shows the percentage.

Tor bootstrap typically takes 30-90 seconds. Phase 1 reaches 100% only when the Tor bootstrap is complete. If the percentage stays unchanged for 90 seconds, Neutrino restarts Tor from scratch with a notice ("Tor bootstrap stalled at N%…"): a new Tor process chooses new entry relays, so a relay that stops answering cannot hold up the whole startup. Once the percentage has been still for 10 seconds, Console says how long it has been stalled and when the automatic restart comes ("stalled for 10s, automatic restart in 80s"); on Android the same line sits under the progress bar and is updated every second. It doesn't appear on I2P, nor with two bridge types, where the fallback type takes over instead of a restart. If the bootstrap makes no progress at all for 3 minutes, the connection fails with an error in Console and the interface stays without network.

---

## Interface

The TUI is made up of three areas:

```
[Console] [Tor] [Contacts] [Groups] [File] [Alice] [• group]   ← tab bar (• = unread messages)
─────────────────────────────────────── ← header (connection status or safety)
│                                      │
│  message area (scroll with           │
│  PgUp/PgDn)                         │
│                                      │
─────────────────────────────────────── ← separator
> type here…                            ← input textarea
```

The first five tabs are fixed, always in the same order, and stay open for the whole session: **Console** (the page open at startup), **Tor** (or **I2P**, depending on which transport network is active), **Contacts**, **Groups**, **File**. Every chat room you open (two-member or group) is added after these five, in the order you open them.

**Colors in the tab bar:**

Chat tabs (two-member and groups) use color to communicate connection status:

| Name color | Meaning |
|---|---|
| Green | Connection active, or reconnecting while this is the selected tab |
| Gray | Reconnecting, shown on a tab that isn't currently selected |

A colored dot may precede the tab name:

| Dot | Meaning |
|---|---|
| Yellow `●` | Unread messages |
| Red `●` | Connection lost (reconnect in progress) |

The Console, Contacts, Groups, Tor and File tabs never change color.

The full legend of every color used across the interface, tab bar, address book, room member bar, chat message tags, command palette, is kept in a standalone reference, [`color-map.html`](https://neutrinobuilder.github.io/neutrino/color-map.html).

**Tab navigation:**
- `Tab` / `Shift+Tab`, next / previous tab
- `→` / `←`, next / previous tab, only while the input line is empty (with text typed, they move the cursor)

**Quitting the application:**
Neutrino does not respond to `Ctrl+C` or any other OS signal (`SIGTERM`, `SIGHUP`). To quit use `/quit` from the TUI (asks for confirmation).

**Command palette:**
Starting to type `/` brings up the palette with the available commands and their descriptions. Navigate with `↑`/`↓`, select with `Enter`; `Esc` or `Tab` close it.

**Incoming room invites:**
A knock can only be decrypted by someone who already holds a private key recognized by the recipient: no one can forge one having only seen a public key (e.g. an intercepted QR code), and an unrecognized attempt produces no response different from a successful one, this keeps the mechanism itself from becoming a way to discover who's in your address book. A received invite (knock) immediately opens a popup in the foreground, the host's name, the room ID, any other members already known, with two choices, each with its letter: Accept joins the room, Reject ignores it. If more than one arrives, they're shown one at a time, queued: once the first is closed (accepted or rejected), the next one appears right away. Reject also notifies whoever sent the invite, who sees it reported as declined (the member's name turns grey in the room's member grid) instead of being left without any response.

---

**Questions that open by themselves.** A question or notice that opens without a command of yours (an invite, an incoming file, a received file to save, the questions and alerts about your devices, the state of the devices after a restore, a member in danger, a room nobody joined, a confirmation code to show) first blocks the keyboard for one second, counted again from every key you press meanwhile, so what you were typing (for example Enter to send a message) never answers it; meanwhile it reads "keyboard blocked for a moment". After a second without keys each answer appears with a letter in brackets, taken from its label in the chosen language, and that letter answers at once; Enter never answers such a question. On Android the answers are buttons, shown after a second without touches on the question.

## Types of communication

### Console Tab

The first tab, opened automatically at startup, **Console**: collects global system events: connections, disconnections, incoming knocks, senderKey rotations, network errors. Its first lines are already populated with the startup log (Tor bootstrap, hidden service publication) printed to the terminal before the TUI took control of the screen. It doesn't open with a command and cannot be closed with `/grp-exit`.

When a real error arrives (e.g. rejected key rotation, failed message send, failed safety verification) while you're not on the Console tab, a **red dot** lights up on the tab name, it turns off as soon as you open it. Routine log lines (startup lines, debug, "unreachable" status from periodic probes) don't light it up.

### Tor Tab

The second fixed tab, **Tor** (or **I2P**, depending on which transport network is active), shows your own node's status in real time:

```
Tor: ● out  ● in   H.S.: ●
```

The two `out`/`in` dots indicate outbound and inbound circuits respectively:

| Dot | Meaning |
|---|---|
| 🟢 green | Circuit active |
| 🔴 red | Circuit not active |

`out` is green when Tor has at least one built circuit and is still building new ones: it turns red also when every new circuit fails while old ones are still open (for example after the network of the device dropped).

`in` depends on `out`: it is checked with a knock Neutrino sends to its own address through Tor, so with `out` red `in` is red too. It turns green at the first knock that reaches your address, yours or a contact's, and is checked again every `self_probe_interval` (5 minutes) while green: when no knock arrives within `self_knock_timeout` it turns red and the Tor tab writes "in: our own address is no longer reachable from outside", the case of a `.onion` address no longer reachable while outgoing circuits still work (after a network change, for example). When a check toward your own address fails, the Tor tab writes why ("in: check toward our own address failed (attempt 1/3): …"), once until the reason changes or a check gets through. Changes of `out` are written in the same tab, on desktop and in the Android app.

`H.S.:` (hidden service) appears once your own `.onion` address is known: grey `◌` while the bootstrap confirmation is still in progress, green `●` while Tor reports your hidden service as published and reachable, red `✗` when it is not: its descriptor uploads fail, the circuits to its introduction points fail, new circuits fail, or Tor is restarting. Its changes are written in the same tab. Same indicator, same meaning, in the Android app.

Tor status is checked via the control port 10 seconds after startup, then every 5 minutes. The Tor tab cannot be closed with `/grp-exit`.

**Restarting Tor** (`/net-tor-restart`, in the Android app the "Restart Tor" button of the network page or the same command in the Console): when `out`, `in` or `H.S.` stay red, it stops Tor and starts it again without quitting Neutrino, with the same bridges, then publishes your hidden service again at the same address. Open connections drop and reopen on their own (rooms reconnect, unacknowledged messages are sent again). The Console shows the start and the outcome; on failure you can run it again. Not available on I2P.

### What Tor and I2P don't protect against

Both Tor and I2P hide **who** you're talking to from anyone observing the traffic from outside, by encrypting and routing messages through several intermediate computers (relays) before they reach their destination. This works very well against an observer who only sees a slice of the network, the most common scenario.

There is, however, a limit that **both projects state openly**: this is not a gap in Neutrino. If someone can observe *at the same time* both the traffic leaving your device and the traffic arriving at its destination, they can compare timing and data volume and infer that the two sides match, without decrypting anything. This is a limit of the underlying network infrastructure, not something an app running on top of it can fix no matter how well designed, an observer capable of watching both sides of a connection at once is a demanding scenario, typically an actor with access to large portions of network infrastructure, not something within reach of just anyone.

I2P has one extra property Tor doesn't: it uses separate paths for inbound and outbound data (instead of the same path in both directions), which makes it harder for someone watching a single hop to tell what corresponds to what. This is not, however, an absolute guarantee against the capable observer described above, the I2P project itself doesn't claim that it is.

The limit described here is about observation **at the exact moment** of the connection, a problem that neither network fully solves (technical detail and official sources in `technical-manual.md` § "Traffic correlation resistance").

### Contacts Tab

The third fixed tab, **Contacts**: shows the full address book with the reachability status of each contact, grouped by trust level, from most to least trusted, with one exception: a contact in danger (see below) always comes first, before every other group, because it needs more urgent attention than a contact that's simply never been verified:

```
IN DANGER
  14:35 ●◌ "Lord Death    " (LordDeath9    ) [4F2A91C0]

VERIFIED & INTRODUCED
  14:32 ●● "the_blond_one " (xy001         ) [AB12CD34]

VERIFIED CONTACTS
  14:20 ●◌ "Lord Death    " (LordDeath9    ) [77E0B5D2]

INTRODUCED CONTACTS (UNVERIFIED)
  --:-- ✗◌ "______________" (carol77       ) [9F8E7D6C]

UNVERIFIED
  --:-- ◌◌ "______________" (zzskd         ) [C3D41E88]
```

The code in brackets is the last 8 characters of the contact's identity key: green once you know a valid device of theirs, grey until then. A group appears only if it contains at least one contact. Within each group, contacts with a valid device known come first, then by reachability (from best to worst pair, see the table below), and among ties alphabetically by username.

Each group's header is colored according to its trust level:

| Header | Color |
|---|---|
| `IN DANGER` | red |
| `VERIFIED & INTRODUCED` | green |
| `VERIFIED CONTACTS` | green |
| `INTRODUCED CONTACTS (UNVERIFIED)` | yellow |
| `UNVERIFIED` | red |

**"IN DANGER"** means that someone other than the contact may be speaking as them: one of their devices is contested and speaks, a new device of theirs is waiting to be confirmed, or a new identity key of theirs is waiting for your choice (see "Verifying identity" below). When it happens a red line in the Console names the contact and the command to run, on desktop and Android. In every room shared with them a fixed notice is shown, and your first message there asks you to confirm.

The trust tag (`[VERIFIED]`, `[UNVERIFIED]`...) for each individual contact remains available via `/cnt-info <contact>` or, for all members of a room at once, via `/grp-info` while you're inside that room (see "### Group" below), and, only for those who were introduced, also the name of whoever presented them.

Each row starts with the time of the last probe (`--:--` if not yet probed), followed by two indicators that are independent of one another: the first tells whether **you** can reach the contact (a plain connection test, repeated every cycle), the second whether **the contact** can reach you (an application-level confirmation, which can arrive at a different moment than the first indicator).

| Pair | Meaning |
|---|---|
| `●●` | You see the contact, and they've confirmed seeing you |
| `●◌` | You see the contact, no confirmation has arrived yet |
| `●✗` | You see the contact, but no confirmation has arrived for a while despite reaching them continuously |
| `✗●` | You don't reach them right now, but they've reached you anyway (even just once, at a different moment) |
| `✗◌` | Not reachable, no confirmation |
| `◌◌` | Never probed in either direction |

The second indicator doesn't depend on the first: it can turn green even if you don't reach the contact right now (all it takes is them having reached you, even once), and once green it stays that way until a more recent proof arrives, it never turns gray back on its own. It only turns red if you keep reaching them continuously for a while without ever receiving any confirmation, never while you don't reach them, since in that case you haven't even given them the chance to respond.

**Red never points to a specific cause.** "No confirmation despite repeated attempts" is indistinguishable, from the outside, from at least three different situations: an asymmetric network problem (they reach you but you can't get a response back to them, or vice versa); they removed you from their own address book (the protocol always responds the same way to a contact attempt, matched or not, precisely so no one can tell whether they were recognized or discarded); or a plain delivery hiccup that resolves itself on the next cycle. None of these is distinguishable from the others, by design.

`/cnt-info <contact>` shows, alongside the safety code and trust status, the time of the last "seen by them" confirmation received (or that none has arrived yet), useful because the green dot alone doesn't say whether the confirmation is recent or days old.

The name shown is the **local name** in quotes if you've set one (`"the_blond_one"`, `"Lord Death"`...), or a placeholder `"______________"` in the same quotes if you haven't yet done so for that contact, identical treatment in both cases, so you can always spot at a glance where the local name is. Then follows the **real network username** in parentheses (without quotes), always visible (see the box about the username in the wizard chapter above). Both columns, local name/placeholder (quotes included) and real username, are always fixed at 16 and 14 characters wide (truncated beyond), to stay aligned the same way row after row instead of shifting. Trust level (whether you've already confirmed the contact's identity over an independent channel, see "Verifying identity" below) is the criterion by which the groups are composed, communicated once by the group's colored header.

The tab refreshes automatically every minute (periodic polling with backpressure: if the previous cycle hasn't finished yet, the new one is skipped). You can force an immediate refresh with `/cnt-active`. It cannot be closed with `/grp-exit`.

### Groups Tab

The fourth fixed tab, **Groups**: shows the list of groups saved with `/grp-save`:

```
● catechism      [a1b2c3d4]  4 members  [open]
    members: alice, bob, carol, dave

○ nightclubs     [f9e8d7c6]  7 members
    members: eve, frank, grace, ...
```

Unlike Contacts, there is no reachability probing for saved groups, probing them would require reopening them with `/grp-recall` (new invites to all members), too heavy an action just to show a status. The only indicator is `●`/`[open]` if the group already has an active tab in this session, `○` otherwise. The member list shows at most 8 usernames, `...` if there are more. It cannot be closed with `/grp-exit`; from here use `/grp-recall <name|ID>` to reopen a group.

### Two-person chat

This is not a different type of room from a group, it's a group with exactly two members (you and the other person), created with `/grp-invite <name>` exactly like a larger group. Header, colors and `/grp-info` are identical to what's described in "### Group" below: no bar or command dedicated solely to two-person rooms.

Two properties change only because there happen to be two participants, not because the underlying model is different:

- **No intermediary in the conversation.** The room's host is always the other person themself (never an unrelated third party), so every message you receive comes from someone you already know for certain, unlike a larger group, where the host may be unrelated to a conversation between any two given members.
- **Additional Diffie-Hellman ratchet** (post-compromise security beyond mere forward secrecy) kicks in automatically only when the room has exactly two members, see `cryptography-manual.md` §5.1.

For the out-of-band comparison of identity (manual safety number verification) see "Verifying identity" below: it must always be done over an independent channel (phone, video, in person), a comparison made only inside the app would prove nothing against someone controlling the entire connection.

### Group

A room with more than one participant. Only the members the host invited enter, each with a device of theirs the host knows as valid (see `/grp-invite` below): nobody can claim to be another member of the room.

The group tab's header shows all invited members with a colored marker from the moment of creation:

| Dot | Name | Meaning |
|---|---|---|
| `●` green | cyan | You |
| `●` green | green | Member connected, their device recognized |
| `●` green | yellow | Member connected, their device not recognized yet |
| `●` red | gray | Member left with `/grp-exit` |
| `●` red | red | Member crashed, dropped, or never joined |

The color alone tells you "who is online" and "whose device is recognized," but not the detail: trust tag, full safety code, device. For that, `/grp-info` shows a summary of all members (excluding yourself), two lines each, status on the first, identity detail on the second:

```
▸ room catechism
● alice  [VERIFIED]
    identity: [DEV:a1b2c3d4 ✓ device recognized]
● bob  [INTRODUCED BY alice, UNVERIFIED]  (/sec-safety to verify)
    safety: a1B2c3D4 e5F6g7H8 i9J0k1L2 m3N4o5P6 q7R8s9T0
● carol  [UNKNOWN]  (/cnt-add)
    safety: Z9y8X7w6 V5u4T3s2 R1q0P9o8 N7m6L5k4 J3i2H1g0
```

The safety code shown here applies to **anyone in the room**, even someone you haven't saved as a contact, their network identity is already known from the invite, adding them as a contact only lets you verify and remember the outcome, not "unlock" the code. `/cnt-info` with no argument opens the picker to choose a specific contact (see "Commands" below), inside or outside a room alike.

---

## Commands

Command names are always in English (`/grp-invite`, `/cnt-edit`...), regardless of the interface language chosen at first launch (or set later with `neutrino lang`, see below): only each command's argument hint and description, shown in `/help` and in the command palette, are translated, never the word itself typed after the slash.

Address book/group/identity management commands (`/cnt-add`, `/cnt-del`, `/grp-del`, `/cnt-edit`, `/grp-save`, `/sec-passwd`) always show confirmation and any error in the **Console** tab (with the red dot, see above), regardless of which tab you run them from.

### Contacts

**`/cnt-add <URI>`**
Adds a contact to the keystore from their identity card:
```
/cnt-add nu://username/CARD
```
The card (the URI in a contact's QR code, `/cnt-info self` on their side) carries their identity key and the certificate of the device that shows it, with its hybrid post-quantum keys: from it Neutrino knows the device to reach and how to check it. The rest of their devices arrives once the contact is mutual. The argument can also be the path of a text file holding the URI.
It also accepts a scanned/pasted QR code directly. After parsing, the TUI shows a summary (username, key) with the prompt `Save this contact? [Y/n]`: `y` (or Enter) moves on to the next step, `n`/Esc cancel without saving anything. Once the summary is confirmed, the TUI asks for the local name (default: network username); press Enter to confirm or Esc to cancel. A contact's unique identifier is its key (the full URI), not its name: two contacts can share the same username and coexist fine, as long as the key is different (for example after someone runs `/sec-nukex` and recreates themselves with a new identity but the same name). If the key exactly matches one already in the address book, the operation is rejected (no silent overwrite), use `/cnt-del` first if you want to replace it.

**`/cnt-read-qrcode`**
Reads an identity QR code and starts the same flow as `/cnt-add` (summary + local name). It first asks for the source:
```
Read QR from:

  f, image file (local)
  c, camera
```
With **f** it opens a filesystem browser (same one as `/grp-file-send`'s, rooted at the directory Neutrino was launched from) to pick a local PNG/JPEG image containing the QR, arrow keys navigate, typing filters by name, **→**/Enter opens a folder or confirms a file. With **c** it opens the system camera and shows a live preview rendered in ANSI characters directly in the terminal (no separate graphical window, useful over an SSH connection) until it recognizes a valid QR or you press Esc to cancel. On Linux the camera is driven directly via V4L2, no external program required (no `apt install` of any kind needed for this feature, consistent with the rest of the app).

> **An identity's QR is often more than one image.** Since a public key includes the post-quantum ML-KEM-768 and ML-DSA-65 components alongside the classical Ed25519 one, the full identity often doesn't fit in a single QR code. When it doesn't, the person sharing it gets **several numbered QR images** instead of one (same mechanism as the backup/address-book export below). From the file browser, **Space** toggles a file into a multi-selection (shown as `[x]`), select every numbered part (part1, part2...) and confirm once with Enter to read them all in one go, instead of reopening the browser after each one; selecting a single file (or just pressing Enter with nothing toggled) still works exactly as before. The same picker also simply reappears automatically after a camera scan that only resolved one part, so file and camera sources can be mixed freely across parts, a single-part identity works exactly as before either way, with no extra step.

> **Always read the original `.png` file.** These multi-part QR images sit at a very high density (near the maximum QR version) to fit all three keys, barely any margin is left for data loss. Saving or sharing one through a phone's gallery or a messaging/social app frequently re-encodes it as JPEG along the way, even though the file still ends in `.png` or looks unchanged; that compression is lossy and blurs exactly the fine module edges a QR decoder depends on, which can make an otherwise perfectly generated identity QR unreadable. If `/cnt-read-qrcode` fails on a file that came from anywhere other than the folder it was saved to with `/cnt-show-qr`, ask for the original `-partN.png` files instead of a re-saved or re-shared copy.

> **Best practice, exchanging the QR safely.** Adding a contact from a QR received via message, email or downloaded from a website **does not guarantee** that key really belongs to the person you think it does: anyone intercepting or substituting that file can create one with their own key, and nothing in the app would flag this on its own, not even verifiable possession of the keys would prevent it, because it only proves "I'm talking to whoever has this key," not "this key really is theirs" (see "Verifying identity" below for why). Because of this:
> - **Prefer exchanging in person** (showing/scanning each other's QR face to face) or over a channel you already know to be authenticated (e.g. a call where you recognize the voice).
> - If the QR arrives over a channel you don't fully control (message, email, download), **after** adding it use `/sec-verify <contact>` to compare the full code with the person over an independent channel (phone call, video call), only after that confirmation does the contact truly count as "verified" in the address book.
> - Until you do, the contact stays labeled `[UNVERIFIED]`, a reminder that this step is still missing.

**`/cnt-del <username|name>`**
Removes a contact from the keystore (by network username or local name). If that contact hosts rooms you're in, you leave them first: the Console shows one line per room, then the removal. Your other devices learn of the removal at the next sync and drop the contact too, and an old copy from one of them never brings it back. Adding the contact again by hand (`/cnt-add`, or a contact card) brings it back, also on your other devices at the next sync.

**`/cnt-edit [<contact>]`**
Edits a contact's local name (personal alias). With no argument opens the address book popup to choose the contact; then asks for the new local name (leave blank to remove the alias).

**`/cnt-info [<contact>]`**
Shows in a popup the `nu://` URI, the `.onion` address, the local name (if set), who (if anyone) introduced the contact (if they arrived via `/grp-contact-send`, see "Contact transfer" below), the safety code, the verification status and (for contacts) the last time seen online, all stored for a contact. `c` copies the URI to the clipboard and keeps the popup open, any other key closes it. If called with no argument, it first opens an address book popup with "self" at the top and contacts in alphabetical order; filter by typing, navigate with `↑`/`↓`, select with `Enter`, cancel with `Esc`, inside or outside a room alike. `/cnt-info self` shows your own data (URI and address only). On Android, `/cnt-info` from the Console opens the same picker ("self" on top, then the contacts) and the same popup, with a **Copy** button for the URI.

**`/grp-info`**
Inside a room, shows in a popup, for every member at once, connection status, trust tag, and the safety code or, once the device a member is connected with is recognized, that device (see "### Group" above): no need to pick a single member to see their identity in this room.

### Verifying identity

Every contact has a verification status, visible in the address book. It is independent of the automatic checks on their devices, see the "Best practice" box above for why: possessing and correctly using a given key only proves you're talking to whoever holds that key, not that this key really belongs to the person you think. Only a comparison you make yourself, over a channel independent of the app, closes this gap.

There are four possible labels, depending on verification and the contact's provenance:

| Label | Color | Meaning |
|---|---|---|
| `[UNVERIFIED]` | red | Not yet verified, added directly (knock, QR, manual) |
| `[INTRODUCED BY <name>, UNVERIFIED]` | red | Received as a card from another contact (see `/grp-contact-send` below), not yet verified in person |
| `[VERIFIED]` | green | Verified in person, added directly |
| `[VERIFIED, INTRODUCED BY <name>]` | green | Verified in person, but originally presented by another contact |

Provenance ("introduced by") is purely informational, to keep track of the trust chain: it does not affect cryptography and does not automatically propagate from the trust placed in the introducer, an introduced contact still needs to be verified in person like any other. `/cnt-info <contact>` always shows who (if anyone) presented them.

These four labels exist only for contacts who **are already** in the address book. Someone who isn't there at all, a room member never added as a contact, doesn't fall on this scale: `/grp-info` and chat show `unknown` instead (see "### Group" above and "Message signing" below, respectively), a deliberately different label so as not to confuse "not yet verified" (I know them, just missing confirmation) with "I have no idea who this is."

**`/sec-safety [<contact>]`**
Shows in a popup the full security code (40 characters) with a contact. With no argument opens the address book popup to choose the contact (inside a room, `/grp-info` instead shows the code for all members at once, see "### Group" above). Doesn't mark anything as verified, it's purely for viewing the code.

**`/sec-verify [<contact>]`**
Walks you step by step through full verification: shows the security code (40 characters) with instructions to compare it in full with the contact over a channel that is **secure and independent of the app**: phone call, video call, in person. Right after, it asks `Do you consider contact X secure? [y/n]`: answer `y` only if the code shown on your screen matches *exactly*, digit for digit, the one shown on your contact's screen. An affirmative answer marks the contact `[VERIFIED]`; `n`, `Esc` or `Ctrl+C` cancel without changing anything. With no argument it opens the address book popup.

Below the code it lists the fingerprints of the contact's devices and the one of this device. Ask the contact to read you the fingerprint of the device they use, shown in `/dev-list` under "this device": it must be in the list. The safety number alone cannot tell the contact from someone who has their 24 words; the device fingerprint can. In the Android app the same fingerprints are in the contact's page, under the safety number.

**`/sec-unverify [<contact>]`**
Removes the `[VERIFIED]` mark from a contact, who goes back to `[UNVERIFIED]` (or `[INTRODUCED BY …]`). Use it if you confirmed a verification by mistake, or if you suspect the contact's device has been compromised. With no argument it opens a popup listing only your verified contacts.

> **On a contact `IN DANGER`, `/sec-verify` first resolves the danger.** If the contact announced two different identity keys, or a new one not confirmed by enough of their devices, it shows the code of each key: compare them out of band and pick the one that matches (or none). If a new device of theirs is waiting to be confirmed, it shows that device's fingerprint: compare it with the one on the screen of their new device, in person or by video call, never through Neutrino, and confirm only if it matches. The safety number alone cannot tell these cases apart: whoever has only someone's 24 words has the same identity key, hence the same safety number. Run `/sec-verify` again afterwards for the usual safety number.

> **A new identity key keeps your verification only when enough of the contact's devices confirm it.** When a contact replaces their identity key (`/sec-rotate-key` on their side) and enough of their devices you already know confirm it, Neutrino applies it on its own and keeps `[VERIFIED]`: the devices certify the continuity. The safety number changes, and Neutrino tells you. Without enough confirmations the contact is `IN DANGER` until you choose.

### P2P connections

**`/cnt-active`**
Probes all contacts in the keystore in parallel via Tor/I2P to see who is online. The result updates the Contacts tab; each contact that can't be reached is also reported in the Console as `✗ unreachable: <name>`. The same cycle also resends a pending root IdentityKey rotation (`/sec-rotate-key`) to your own devices that haven't adopted it yet.


### Groups

**`/grp-invite <user1> [user2…]`**
Creates a new group with the listed users (they must be contacts in your address book), generates a unique `groupID` and sends the invites via encrypted knock. Automatically opens the group room in your own client. The room admits only the invited contacts, each recognized by their identity key and by the device they connect with: nothing is shared among the members, so no member can claim to be another. If an invitee explicitly declines (Esc on their own invite popup), their name shows up grey in the room's member grid. If after 2 minutes no one has joined yet, or, sooner, if every invitee has declined, a popup asks whether to close the room: `c` closes it, `k` keeps waiting (you can still close it at any time with `/grp-exit`). A member who joined and then left doesn't bring the popup.

**Receiving an invite**
A received invite opens a popup by itself, with who invites you, the groupID and the other invitees: Accept connects to the room, Reject declines it. An invite that arrives while another popup is open, or while the interface is locked, appears as soon as you are free; several invites appear one at a time. After Accept a "Connecting…" popup stays visible until the connection either succeeds or fails for good, useful because on I2P the first connection can take several seconds.

**`/grp-save <name>`**
Saves the current group's composition (local name + member list) to the keystore, so it can be reopened later with `/grp-recall`.

**`/grp-recall <name|ID>`**
Reopens a group previously saved with `/grp-save`. Members no longer among your contacts are not invited: before the invites, Neutrino names them and asks whether to remove them from the saved group. `y` removes them and sends the invites; `n` sends the invites without them and asks again at the next `/grp-recall`; Esc cancels. With fewer than two members left, nothing is sent.

**`/grp-del <name|groupID>`**
Removes a saved group from the keystore.

**`/grp-reinvite [<name>]`** *(group host only)*
Resends the encrypted knock to a member of the current group who appears offline, to bring them back into the room. With no argument, re-invites all offline members. Always generates a new invite for the re-invited member, the previous one stops working from that moment on.

**`/grp-add-member <contact>`** *(group host only)*
Adds a new member to an already-open group, without having to recreate it from scratch. The new member receives the invite via encrypted knock, like any other invite.

**`/grp-ban <user>`** *(group host only)*
Permanently removes a member from the current room. The removed member sees in the Console that they are no longer a member of the room, and their app stops reconnecting; only a new invitation lets them back in.

**`/grp-promote <user>`**
Promotes an "introduced" member of the current room, someone you know only through this room, never added directly as a contact, to a real, persistent contact in your address book. Opens a picker over eligible members if the argument is omitted or invalid. Requires the same explicit action on **both** sides (each of you runs `/grp-promote` toward the other): each sends the other their identity card, signed by the device they are connected with, and once both have arrived the new contact is created from it, with the full list of their devices exchanged from then on. No verification is implied: the resulting contact starts `[UNVERIFIED]` like any other (see "Verifying identity" below).

### Contact transfer

**`/grp-contact-send <name>`**
Shares the card of a contact from your own address book with one or more members of the current room, any number of members; the argument is only the local name or network username of the contact **to share**, not the recipient. Before sending it asks for a **mandatory out-of-band contact method** (phone, email, Telegram...): a way for whoever receives the card to reach the described person outside the app and compare the safety code, without that channel, verification would be impossible (see "Verifying identity" above). Enter does nothing until you've typed something; Esc cancels the send. The contact method is never saved anywhere, neither in your keystore nor the recipient's, it's only shown once, at the moment of receipt. The rest reuses exactly the same mechanism as `/grp-file-send` below: same recipient-picker popup (with more than one eligible recipient), same encryption, same requirement, the device of each recipient recognized. When the recipient receives the card, a system message appears with the contact's name, the out-of-band contact method, and instructions for saving or discarding it.

**`/cnt-save`** *(after receiving a card)*
Saves the contact received via `/grp-contact-send` to the keystore. As with `/cnt-add`, the existence check is on the key, not the name: if the key exactly matches one already in the address book, the operation is **rejected** (no silent overwrite), use `/cnt-del` first if you want to replace it; if the name matches but the key is different (a different identity with the same username), it's added as a separate contact. If whoever sent the card was describing themself, the contact ends up added directly (no "introduced" label); if they were describing a third party, the contact ends up "introduced" by whoever presented them (visible in `/cnt-info` and with the `[INTRODUCED BY <name>]` label in the Contacts tab, see "Verifying identity" above), in either case no automatic verification starts: it needs to be verified in person (using the out-of-band contact method received along with the card) whenever you actually want to trust it.

**`/cnt-ignore`** *(after receiving a card)*
Discards the received contact card without saving it.

### File transfer

**`/grp-file-send`**
Sends a file encrypted and signed to one or more members of the room: the file's name, size and key are encrypted to the device of each recipient, and your device signs it. Only members whose device is recognized show up as selectable. It's the only way to encrypt so that *only* the chosen recipients can open the file, even if someone else present in the same group room happened to receive the encrypted traffic by accident.

The command walks you through a few steps:
1. **File selection**: a browser opens to navigate the filesystem: `↑`/`↓` scroll the list, `→`/`Enter` enter a folder or select the file, `←`/`Backspace` go up to the parent folder, `Esc` cancels. Typing any letter filters the names visible in the current folder.
2. **Recipient selection**: a popup lists room members whose device is recognized, all preselected already; `Space` excludes anyone you don't want to include, `Enter` confirms.
3. **Send speed**: `slow` (default, gentler on the connection) or `warp` (maximum speed); `↑`/`↓` to choose, `Enter` to confirm.

Each recipient receives a confirmation request with your name, the file name, and its size, to accept or reject, before a single byte goes out.

Progress is shown in the **"File"** tab, always present in the tab bar: one row per group of recipients at the same point of progress, sftp/scp-style, direction (↑ send, ↓ receive), sender, file name, recipient(s), three fixed dots, the right-aligned percentage and, once available, a chunk count (send side: sent/total; receive side: received/non-contiguous awaiting placement/total), no colors (only the numbers change as the transfer progresses). As long as every recipient stays in step, only one row is shown; if one or more fall behind (a disconnect, or resuming from a different point) they get their own row with a separate percentage, merging back into a single row once they catch up. Once a transfer is received and the signature verified, the file waits in memory and a question opens: **Save** or **Cancel**; it must be answered, it has no other way to close. **Cancel** discards the file. **Save** opens a popup to rename it (name proposed by the sender, editable, `Enter` confirms), followed by the folder browser to choose where to save it, same navigation as step 1 above, plus a "» save in this folder «" entry at the top of the list; `Esc` in either popup brings the question back. Saving is local work: it never waits for the room or the network, and messages keep flowing meanwhile. Several files can be accepted and received at once; each completed file gets its question, one after the other in order of arrival, and while any file waits for its answer a red `●` marks the File tab and no new file offer is shown: offers arrived meanwhile appear once every received file has its answer (one whose sender's deadline passed in the meantime can no longer be accepted). A file leaves memory only once written to disk, or cancelled; nothing is written before, and every file still waiting is dropped when you quit. If the signature is invalid the file is discarded and the error reported, without opening anything.

> **Sending starts once whoever has already accepted is collected.** There's no need to wait for every recipient to respond: after the offer is sent, the app waits a short window (10 seconds by default) to collect whoever accepts nearly at the same time into a single start, instead of beginning at the very first accept and having to chase everyone else right after, if everyone has already responded before that window even elapses, sending starts immediately. Anyone who accepts later is still folded into that same send already in progress, receiving everything already sent to the others so far, without blocking anyone. If nobody accepts at all within a limited time (90 seconds by default), the whole send is cancelled. At that same deadline, every recipient who hasn't answered yet sees the offer close, with a line in the Console ("offer … expired"): an acceptance can no longer arrive late. A recipient who stops responding partway through a transfer is excluded from the rest of that send until they reconnect: on reconnection (theirs or the sender's), the app automatically announces where to resume from, with no need to resend from scratch, meanwhile the other recipients keep receiving normally, never blocked waiting on them.

### Tools

**`/help`**
Opens a scrollable overlay with the list of all commands. Navigate with `↑`/`↓` (line by line) or `PgUp`/`PgDn` (page); `Esc` or `Enter` to close. The overlay automatically adapts to the terminal's height.

**`/quit`**
Asks for confirmation before exiting the application (`y` to confirm, `n` or `Esc` to cancel). It's the only way to exit Neutrino: `Ctrl+C` and all OS signals are intentionally ignored.

**`/grp-exit`**
Closes the current tab (any tab except Console, Contacts, Groups, Tor and File, which are always permanent). Sends a clean exit notification to the server: other members will see your name turn gray (voluntary exit). If instead the process crashes without `/grp-exit`, others will see the name in red (sudden drop).

**`/grp-ping [<user>]`**
Measures round-trip time via Tor/I2P to a member of the current room. With a name, pings that member directly; with no argument, if there's only one other member it pings them right away, otherwise it opens a popup to choose who to ping among everyone present (a room with many members is pinged one at a time, not all at once). Sends 5 probes 1 second apart and shows the results in a popup, updated in real time as responses arrive, with a min/avg/max summary at the end. Any key closes the popup (if you close it before all 5 probes complete, the remaining results won't be visible):

```
ping alice via Tor/I2P  (5 probes, 1s interval)
ping 1/5  rtt=312.4 ms
ping 2/5  rtt=298.1 ms
…
--- ping: min=287.3ms  avg=304.0ms  max=321.7ms  (5/5 pong received)
```

**`/grp-msg <number>`**
Sets an explicit reply reference ("reply to") for the **next** message you send in this room, one-shot: after sending, the reference clears itself automatically, so it must be repeated for each new reply. `<number>` is the number shown at the end of each line's header (`#N`, assigned by the server as soon as the message is delivered), you can only reply to a message already shown in THIS tab: a number that doesn't exist, hasn't arrived here yet, or isn't yours to reference is rejected with an error in Console. After `/grp-msg N`, an indicator `↩ replying to #N, <preview>` appears above the text field until you send (or overwrite it with a new `/grp-msg`); the message sent with that reference shows the same line above its own text, visible to whoever receives it too.

**`/grp-health`**
Shows the local server's status: `{"status":"ok","users":N}`.

**`/grp-msg-acks`**
Inside a room, opens a picker over your own last 20 sent messages that still have an ID (`#N`), pick one to see which room members have confirmed receiving it.

**`/pgm-debug <on|off>`**
Turns additional diagnostic output in the Console tab on or off (which is always present from startup, see "Console Tab" above).

**`/pgm-compact <on|off>`**
Turns compaction of repeated lines in the Console tab on or off, when active, a line identical to the one immediately before it isn't repeated but increments a counter next to the existing line (`× N`), useful for not scrolling away important messages during a noisy probe cycle. Affects only the Console tab, never chat rooms.

**`/grp-reconnect`**
Manually reconnects the current tab after a disconnection (EOF, timeout) and also forces a rotation of the message encryption key. Normally not needed: every tab (Tor/I2P or the room where you're the host, connected locally) reconnects automatically on its own. Use it if a tab stays stuck longer than expected, or if messages stop decrypting correctly. While the room reconnects, the member list stays empty until the connection is back, and a message you write is kept and sent, in order, once the room is reconnected (the Console says so); the same holds on Android. A message written while 5 of yours still wait for confirmation is kept the same way and leaves as soon as the earlier ones are confirmed.

**`/cnt-show-qr`**
Shares your own identity without leaving the TUI. A list offers four forms, ↑/↓ to choose, Enter to confirm:

- **Animated QR**: a fountain QR sequence in a popup, on screen only, with only your name and address above it; the larger the terminal, the more each frame carries and the faster the transfer (see "Optical transfer via animated QR"); any key closes it, or it closes on its own after `qr_fountain_display_timeout` (default 5 minutes, see "Settings" below)
- **PNG images**: one numbered image per QR part (`-part1.png`, `-part2.png`...)
- **PDF**: a first page with the full identity text, then one page per QR part, handy for a paper copy
- **Text file**: a `.txt` with the `nu://` identity on a single line

For the three files, Neutrino proposes a base name (editable), then opens a folder browser starting from your home directory, never from the keystore's directory, with a warning that the file reveals this identity and its address. Nothing is ever saved anywhere else, and never automatically.

**`/cfg-settings`**
Opens the advanced settings: every parameter of "Settings" below except the network and the bridges, grouped by area, the language first, each with its current value, its default and a one-line description. ↑/↓ move, Enter edits the selected value (prefilled; Enter saves, Esc cancels), Enter on an on/off parameter switches it, `d` restores the selected parameter's default, `?` shows its full explanation (what it does, when to change it, its default; any key closes it), Esc closes. An invalid value is not saved: the error goes to the Console and the field stays open. Changes are saved encrypted at once and take effect at the next start, except `interface_lock_timeout`, `time_nuke_timeout`, `usb_nuke_enabled`, `revoke_retry_limit`, `sibling_heartbeat_interval`, `sibling_detach_after`, `sibling_update_expiry` and `sibling_update_envelopes`, which apply immediately; the popup lists them above its keys. The language, one of the 7 codes, is saved in `config.json` and applies at the next start. The decoy identity shows and changes the same settings: they belong to the file, not to an identity.

**`/cfg-reset`**
Resets every setting to its default value, the language included, after confirmation (y/n). Like `/cfg-settings`, the change takes effect at the next start, except the parameters listed there that apply immediately.

**`/info`**
Shows the application version in a popup, followed by the network components embedded in this build (Tor, i2pd) with their versions; a component marked `*` is a trial version. A quick way to check whether you're running the latest compiled build.

**`/sec-passwd`**
Changes one of your passwords: a popup asks which one (↑/↓, Enter, Esc cancels).
- **Identity password**: your identity's own password, never the file password, shared with every other identity in the file and untouched by this command. Asks for the current identity password, then the new one twice.
- **Decoy identity password**: the decoy always exists, structurally (see "First launch" above), and can never be removed, only its password changed. Asks for the new one twice, never the old one. Unlocking with the file password and this password instead of your real one opens the decoy identity instead (see "Your devices" below).
- **Device network password**: see "The device network password" below. Asks for the current one, then the new one twice.

As you type a new password, a strength estimate appears alongside (very weak/weak/acceptable/strong/very strong), purely informational: it does not block weak passwords, the real defense against offline brute-force remains Argon2id (see box below). In the Android app the same choice is behind the "Change password" button (Settings → Identity).

**`/sec-backup`**
After the identity password, shows a popup with the 24 BIP-39 words of the identity, numbered `01`-`24`; any key closes it. The words should be written down on paper in a safe place. Then it offers the full backup, as `neutrino backup` does (see "Identity backup and restore"): `1` encrypted file (`.bin`), named after the identity name asked (see "Backup file name") and saved in a folder chosen in the browser, `2` animated QR, any other key skips it. Both ask the device network password, for the invitation a device restored from the backup uses to join your other devices.

**`/sec-lock`**
Locks the interface immediately, the screen shows only an unlock prompt, no room content is readable until you unlock. Tor/I2P, open rooms and every background cycle (probing, retries, key rotations) keep running unaffected; nothing is torn down. Always available: your identity password (see `/sec-passwd` above) always unlocks the lock again, whether or not a PIN has also been set up. The interface also locks by itself as soon as the operating system locks the session (Linux desktop); in the Android app, as soon as the screen turns off. The Android app works the same way: its lock screen has a password field for the identity password and a keypad, with the digits in a random order, for the optional PIN (Settings → Lock and privacy).

**`/sec-lock-pin`**
Manages an *additional*, optional numeric PIN (minimum 4 digits) that also unlocks the interface lock, your identity password always unlocks it regardless, so a PIN is never required for the lock to be usable. Without a PIN it asks for the new PIN, a confirmation, then its **native duress variant**: one extra character at a position you choose within the PIN. The PIN and its duress variant always exist together: they are set together and removed together. If a PIN already exists, a popup asks whether to replace it (the same steps as above) or remove it; after removal the lock stays, unlocked by the identity password. Typing the PIN *plus* that character in that exact position at the unlock prompt is recognized as duress, same outcome, and the same self-destruction sequence described under "Self-destruction" below, as typing the decoy identity's password at this same prompt (see `/sec-passwd` above). The decoy identity's own password, if you know it, also still works at this same prompt regardless of whether a PIN is configured. In the Android app the same choice is behind the "Lock PIN" button (Settings → Lock and privacy).

**`/sec-lock-timeout <duration|0>`**
Sets the inactivity threshold (no keypress, no command) after which the interface locks itself automatically, e.g. `30s`, `1m`, `2m`; `0` disables automatic locking (default). The manual `/sec-lock` command stays available regardless of this setting.

**`/sec-nuke-timeout <duration|0>`**
Sets how long the interface may stay **locked** before an automatic secure erasure triggers, distinct from `/sec-lock-timeout` above, which only measures inactivity *before* the lock engages. Same syntax (`30s`, `1m`, `2m`; `0` disables it, the default). Works whether or not a PIN is configured.

**`/sec-nukex`**
**NUKE EXPRESS**: wipes every real contact in place, destroys the real identity's slot and silently swaps your session to the decoy identity, with no confirmation. See "Self-destruction" below for the full sequence.

**`/sec-rotate-key ROTATE`** *(rare, wide-reaching)*
Replaces your identity key, when it may be in someone else's hands (a device lost or seized, your 24 words found). Shows 24 new words and asks some of them back, then asks the state of each of your devices: the new key certifies only those you mark "in use", and goes to each of them encrypted to that device's own key, never to whoever holds the old one. Your other devices confirm it with `/dev-cosign` and the code shown here. Then it is announced to your contacts: with enough of your devices confirming it they apply it on their own, otherwise each of them chooses after comparing the safety number with you out of band. Your devices' addresses don't change. Make a new backup afterwards: the old words restore the old key. Type exactly `ROTATE` as the argument to confirm.

---

## Android app (graphical interface)

A separate native app (APK, Fyne interface) with the same networking and cryptography as the TUI described so far, but with touch screens and buttons instead of `/slash` commands, no physical keyboard needed, no commands to memorize. Different from running Neutrino under Termux (which is the exact same TUI as this manual, inside an Android terminal, see `termux-manual.md`): this section is about the actual graphical app.

### Installing and verifying the APK

Two APKs ship with every release, both for Android 8.0 or later: `neutrino-android-arm64-v<version>-b<build>.apk` for practically every phone, `neutrino-android-amd64-v<version>-b<build>.apk` for x86-64 devices and emulators.

1. **Check the file**, on a computer, with the release manifest, as in "Verifying the authenticity of the downloaded binary" above (`gpg --verify` on the manifest, then `sha256sum -c`).
2. **Check its Android signature.** Every official Neutrino APK is signed with the same Android key:
   ```bash
   apksigner verify --print-certs neutrino-android-arm64-v<version>-b<build>.apk
   # Signer #1 certificate SHA-256 digest: f5caa4d8354f3c3e0942f9e0c51787c6010d06a4290b3f839b53d273ea842ab1
   ```
   Exactly one signer, with that digest; anything else, do not install it. `apksigner` is part of the Android SDK build-tools (Debian/Ubuntu: package `apksigner`).
3. **Install it**: copy it to the phone and open it; Android asks once to allow installing apps from that source (the browser or the file manager).

**Updates**: install the newer APK over the installed one, your data stay. Android accepts an update only when it is signed with the same key as the installed app, so an APK signed by anyone else cannot replace Neutrino. This also applies to an APK you build yourself from source: it is signed with a key generated on your machine, so it cannot update the official app, nor the other way round; switching between the two requires uninstalling.

**Uninstalling deletes the app's private storage, keystore included**: your identities, contacts and groups go with it. Make a backup first (see "Identity backup and restore").

### "⋮" menu

Two distinct "⋮" menus, not one shared. The header one, before the "Neutrino - <username>" label at the top, contains application commands: **Settings** (see below), **Info** (shows the app version and the embedded network components, touch equivalent of `/info`), **Add contact**, **Share** (your own identity, as QR or text), **Send file via QR**, **Receive file via QR** and **Quit**. None of them needs the network, so the menu works before connecting too. The "⋮" menu at the top of every page (Console, network, Contacts, Groups, File, settings pages) and in the title of every open room is instead the page one: it always contains **Page help** (shows the help text for whichever screen you're looking at), plus, inside a room, that room's specific items (see "Inside a room" below). A received invite is never a menu item: it immediately opens an Accept/Reject popup (see below).

### Settings

Reached from the header "⋮" menu, one page with every setting in one place, by section:

- **Appearance**: **Theme**, a manual choice between the Standard theme and the Dark theme, applied immediately and **independent** of the phone's own light/dark setting; **Language**, effective on the app's next launch.
- **Lock and privacy**: **Lock PIN**, **Lock now**, `interface_lock_timeout` and `secure_window` (see "Security" below).
- **Passwords**: **Change password**, the same choice as `/sec-passwd`: the identity password, the decoy identity password, the device network password.
- **Nuke**: `usb_nuke_enabled`, `time_nuke_timeout`, `revoke_retry_limit` and **Secure wipe**.
- **Identity**: **Add identity** (see "Multiple identities" below), **Backup** and **Replace the identity key** (`/sec-rotate-key`, explicit confirmation).
- **Your devices**: a page of its own (see "Your devices" below).
- **Advanced settings**: the technical parameters of `/cfg-settings` (network, messages, files, QR, decoy identity, devices), grouped and described the same way, saved encrypted in the keystore with the **Save** button at the bottom. They take effect at once, except `ping_interval`, `cleanup_interval`, `active_interval`, `active_initial_delay`, `tor_probe_interval`, `tor_probe_initial_delay`, `self_probe_interval`, `warmup_interval` and `warmup_initial_delay`, which apply at the next launch; the note above **Save** lists them.
- **Reset to default settings**: brings every setting back to its default (Italian, Tor, Standard theme and every parameter), after a confirmation.

Every parameter, on this page and in Advanced settings, has a round **?** button next to its description: a tap shows its full explanation, what it does, when to change it and its default. The parameters of the first sections apply at once: a check box as soon as it changes, a duration with its **Apply** button; each change is written in the Console, as with `/cfg-settings`. Network and Tor bridges are chosen on the "Connection" page, which the network button opens while not connected: **Tor**/**I2P**, then with Tor **Use bridges** with the main and fallback type, **Download bridges**, **Add bridges from a QR** (image file or camera) and **Remove saved bridges**, the same choices as the connection popup on desktop.

### Fixed buttons and incoming invites

Just like on the TUI, five fixed buttons stay visible at all times in the navigation row, in order: **Console** (the page open at startup), **Tor**/**I2P** (your node's status, the same `out`/`in`/hidden-service dots as the TUI), **Contacts**, **Groups**, **File**. Every room you open is added after these five, as a permanent button. While received files wait to be saved, a red dot marks the **File** button (see "Inside a room" below). Pages opened from a button (a contact's detail, Advanced settings...) close with "<".

Dragging a page up or down scrolls it even when the finger starts on a text field: a field becomes active, and opens the keyboard, only when tapped. Inside a field that is already active, a drag still scrolls the page, except in a field of several lines, where it moves that field's own text.

The **Console** tab includes, at the bottom, a tappable list of every general command (not tied to an open room), the touch equivalent of the TUI's `/slash` commands, `/help` always at the top: a tap runs the command immediately, nothing to type; if it needs a parameter (a contact, a group...) it opens the same screen or picker already used for that function elsewhere in the app, never a free-text field to fill in by hand. `/cfg-settings` opens Advanced settings, `/cfg-reset` opens Settings with its reset button, `/sec-clear-all` opens Secure wipe. Commands that only make sense inside a room (`/grp-msg`, `/grp-exit`...) are in the room's "⋮" menu instead, and `/pgm-console-export` has no Android equivalent: the Console's **Copy** button copies it whole.

A received invite (knock) immediately opens a popup in the foreground with the host's name and the room ID, with two choices: **Accept** to join the room, **Reject** to discard it. If more than one arrives, they're shown one at a time, queued. When no valid device of the host is known yet, **Accept** is not lost: the Console says so, a probe round starts at once and the app joins on its own as soon as the host is reachable, or the wait expires after `invite_queue_timeout` with a Console error, as on desktop. **Reject** also notifies whoever sent the invite (the member's name turns grey in the room's member grid, on the host's side); if after 2 minutes no one has joined yet, or if every invitee has declined sooner, the host sees a popup asking whether to close the room.

### Contacts

The address book shows, for each contact, two tappable dots in place of the TUI's `●●`/`●◌`/`●✗`/... pairs:

| Dot | Meaning |
|---|---|
| First ("I see them") grey | Never probed |
| First ("I see them") green | Reachable right now |
| First ("I see them") red | Probed, not reachable |
| Second ("they see me") grey | No confirmation has arrived yet |
| Second ("they see me") green | The contact confirmed seeing you (stays green until more recent information arrives, even if you stop reaching them in the meantime) |
| Second ("they see me") red | No confirmation despite reaching them continuously for a while, never points to a specific cause (can be a network issue on either side, or a relationship that's no longer mutual) |

The second dot doesn't depend on the first: it can be green even when the first is grey or red, all it takes is the contact having reached you even once. Tapping a dot opens a popup with the status in words plus a legend, doubles as a mini-help. A checkbox per contact plus the **Invite selected** button create a group room with every chosen contact in one step, the touch equivalent of `/grp-invite`.

The **Read QR code** button (touch equivalent of `/cnt-read-qrcode`) first asks for the source, image file or the phone's native camera, then shows the same summary (username, key) with confirmation before asking for the local name, exactly as on the TUI. If the identity spans several numbered QR images (see note above), it re-asks for the source after each one until all parts are in, same as on the TUI.

Tapping a contact's name opens their detail page, the touch equivalent of `/cnt-info <contact>`: a trust badge, **the full `nu://` URI (between a "Go to the end" and a "Go to the start" button, since it fills several screens), network address, their devices known to you, last connection, and the last "seen by them" confirmation**, an **Invite** button to open a room with them right away, the Safety Number always shown with a **Mark verified** button (touch equivalent of `/sec-verify`) or, on a verified contact, a **Remove verification** button (touch equivalent of `/sec-unverify`), a local name field with a **Rename** button (also clears it if the field is emptied, touch equivalent of `/cnt-edit`), and finally **Delete** (touch equivalent of `/cnt-del`).

If the contact is **IN DANGER** (red badge, shown first in the address book, same meaning as on the TUI), the page shows **Choose the identity key** when they announced a new key waiting for your choice, and **Confirm a device** when a new device of theirs waits to be confirmed: the same steps as `/sec-verify` on the TUI (see "Verifying identity" above).

### Inside a room

Besides the title and messages, a grid shows **every** known member of the room (not just who's connected right now): a green dot for anyone connected, red for anyone who isn't, an invite that was never accepted still shows, it doesn't disappear. Each message takes two rows, as on the TUI: the first with time, name, tags, the confirmation mark, `#N` and the ↩ icon (moving to a new row by whole pieces when the screen is too narrow), the second with the text. Next to each of your own messages: "○" until no one has confirmed receiving it yet, "✓N" once N members have confirmed it, updates itself. Every message also carries a tappable ↩ icon: tap it to set that message as the explicit reply reference ("reply to") for your next send, an indicator with a preview appears above the text field, with a dedicated button to cancel it before writing, and it clears itself after sending (one-shot, touch equivalent of `/grp-msg N`). The bottom field is for messages only: every room command (no `/slash` text to type) lives in the room's "⋮" menu, which gathers **Room info** (touch equivalent of `/grp-info`, a single popup with the status, device, safety code and trust of every member; a member's `nu://` URI is copied from Contacts once you add them, see **Promote to contact**), **Send file**, **Send contact card**, **Re-invite offline member** (touch equivalent of `/grp-reinvite`), **Add member** (touch equivalent of `/grp-add-member`), **Ping** (touch equivalent of `/grp-ping`), **Reconnect** (touch equivalent of `/grp-reconnect`, forces the room to reconnect), **Remove member** (touch equivalent of `/grp-ban`, opens a list to pick who to remove, host only), **Save as group**, and **Leave room**.

**Send file** opens Android's native file picker, full screen, then a recipient-picker popup among the room members whose device is recognized (all preselected, deselect anyone you want to exclude), then the choice between Slow and Fast speed (the touch equivalent of the `slow`/`warp` presets). Whoever receives it sees a confirmation request (accept/reject) and, once the transfer completes, Android's "save file" page, full screen. Before that page, as on the TUI, a question asks **Save** or **Cancel**, with no other way to close it: **Cancel** discards the file, **Save** opens the save page, and leaving the save page without saving brings the question back. While a file waits for its answer a red dot marks the File button and new file offers are held, shown once every received file has its answer. An offer left unanswered closes at the sender's deadline, with a line in the Console. Sending starts once whoever has already accepted is collected, no need to wait for everyone (see "Sending starts once whoever has already accepted is collected" above, same behavior as the TUI).

**Send contact card** (the touch equivalent of `/grp-contact-send`) lets you pick which saved contact to introduce, asks for a mandatory off-band hint, then sends the card to the same eligible recipients as "Send file", with the same start once whoever has already accepted is collected. Whoever receives it sees a popup with an editable local name and accept/reject.

### Security

The **Tor**/**I2P** page also shows your current address and, once connected, **Probe contacts now**, which forces a reachability/confirmation cycle at once instead of waiting for the automatic one and reports in the Console as `/cnt-active` does: "no contacts configured" without contacts, a notice when a cycle is already running, otherwise its start and then the contacts online and offline. **Change password** (Settings → Identity) asks which password to change, as `/sec-passwd`: the identity password (the current one + the new one twice; the file password stays the same), the decoy identity password (the same decoy as on desktop, see "Multiple identities" below: always present, it can't be removed) or the device network password (the current one + the new one twice).

By default the app's window allows no screenshot or screen recording, and the recent-apps view shows it black: `secure_window` in Settings → Lock and privacy turns this off (and on again) at once.

> **Emergency, immediate wipe, no confirmation.** "Secure wipe" (Settings → Nuke) always asks you to type "NUKE" before proceeding, to guard against an accidental tap. `/sec-nukex` in the Console command list (touch equivalent of the TUI's NUKE EXPRESS command) is instead **immediate: no confirmation, nothing to type**: one tap and the real identities are already being destroyed, the app going on with the decoy identity, as on desktop (see "`/sec-nukex`, NUKE EXPRESS" further down). Meant for a real emergency (e.g. the device is about to be seized), where speed matters more than protection against a mistaken tap. In the Console command list this entry is colored red to set it apart from every other one, which always asks for confirmation before acting.

> **On Android, "Secure wipe" overwrites and deletes every file in the app's own private storage, keystore, `tor_bridges` and any leftover, same scope as `/sec-clear-all` on desktop, but never anything outside that space; `/sec-nukex` deletes no file.** Any file you saved **outside** the app's private storage through the phone's "Save as" dialog, exported identity/backup QR codes, files received from a contact and saved to Downloads or elsewhere, **stays intact on the device**, after a secure wipe. If you exported something from the app and want it to actually disappear along with everything else, you need to delete it yourself from the phone's file manager (or the Downloads folder), before or after the secure wipe. Neither wipe ever uninstalls the app itself or touches other apps' data, on Android there's no separate "binary" to delete the way there is on desktop.

### Your devices

Settings → Your devices has the device name with **Save name** (touch equivalent of `/dev-label`) and **Sync devices (LAN)** (touch equivalent of `/net-indoor-sync`, local-network discovery; it asks for the device network password, then shows the confirmation code of a device to confirm or asks the one shown on the other device, as on desktop; the outcome goes to the Console too). The same sync is on the "Connection" page, and works without Tor or I2P. **Show the network card**, **Add a device to the network** and **Leave the network** are the touch equivalents of `/net-show-card`, `/net-add-device` (the card is pasted as text or scanned as a QR) and `/net-leave`. The device channel runs in the background as on desktop (signs of life, device data, alerts, identity updates). The same section has **Known devices** (`/dev-list`), **Confirm a device** (`/dev-confirm`), **Remove a device** (`/dev-remove`), **Confirm a request** (`/dev-cosign`), **Detach a device** (`/dev-detach`), **Remotely wipe a device** (`/sec-remote-nuke`), and **Mark an alert as done** (`/sec-alert-done`); the Console commands open the same steps. The alert popup and the question to detach a silent device appear as on desktop, after the interface lock is released.

---

## Tor bridges

In countries with network censorship, bridges let Tor connect while getting around blocks. Neutrino runs two types, both inside the binary, no external program:

- **obfs4**: makes Tor traffic unrecognizable (random noise). More widespread and mature.
- **webtunnel**: disguises traffic as HTTPS to a real website. More resistant to sophisticated censorship.

Bridges are managed in the connection popup (see "Connection" above), since they matter only for the next connection:

1. **Get bridges**: `g` downloads both types from `bridges.torproject.org` without a CAPTCHA and saves them to `~/.config/neutrino/tor_bridges`, showing how many were found; `a` adds the lines read from a QR code instead, from an image file or the webcam, useful when the desktop has no direct internet access but a connected phone shows the `bridges.torproject.org` page, which includes a QR with the bridge lines. Lines read from a QR are added to those already saved (duplicates discarded), so bridges from several scans accumulate.
2. **Turn them on**: `b` turns the bridges on, `t` swaps the main and the fallback type. Neutrino tries the main type first (default `obfs4`); if that bootstrap doesn't complete in time, it retries automatically with the fallback type (default `webtunnel`), with a notice in Console. `b` again turns them off.
3. **Remove them**: `x` deletes `tor_bridges` after confirmation and turns the bridges off.

With the bridges off, Neutrino connects to Tor directly even if `tor_bridges` exists. The choice stays saved, encrypted, for the following launches.

**If `bridges.torproject.org` is also blocked:** `g` makes a direct request (not routed through Tor: to download bridges you need to already have bridges), so if the site is blocked by your network it won't work. In that case you need out-of-band channels:

- **Email**: write to `bridges@torproject.org` from a Gmail or Riseup address; you receive the bridges by automatic reply.
- **Telegram**: the Tor Project's `@GetBridgesBot` distributes bridges, it's a different piece of infrastructure from the website, so it often stays reachable even when the site is blocked.
- **A contact outside the censored network**: anyone can send you the bridge lines via Signal, encrypted email, etc.

In all these cases `~/.config/neutrino/tor_bridges` is a plain text file, one line per bridge (blank lines or lines starting with `#` are ignored): paste in the lines you received with any editor, or read them from a QR with `a`, then turn them on with `b`.

---

## Other CLI commands

### `neutrino lang [it|en|fr|de|es|ro|ru]`

With no argument, shows the currently set language. With an argument, changes and saves it in `config.json`, the only setting kept in plaintext, because it's needed before the login, to translate the password prompts. The effect applies **only on the next restart**. This command doesn't ask for a login; from inside Neutrino, the same change is the first row of `/cfg-settings`.

### `neutrino add-identity`

Adds an identity to the **same** keystore file: a new one (new username, new `.onion` address, its own contacts and groups, its own identity password) or an existing one restored from its 24 words and, if you have it, its backup. Only the file password is shared with every other identity already there, never the identity password. Does not create a separate file. See "Multiple identities" below.

---

## Multiple identities

A keystore can contain several independent identities, each with its own username, `.onion` address, contact address book, groups, and its own identity password, only the file password is shared across all of them. Useful for keeping, say, a personal profile and one for a project separate, without having to manage multiple files.

> **The separation only holds if it stays clean.** Each identity has its own `.onion`, address book and groups precisely to keep one from leading to the other. If you **deliberately** add the same contact (or a shared contact) across multiple identities, that person, or anyone able to piece that information together, gains a correlation point between the two: a pattern that allows at least a rough identification of who's behind both, even without reaching full deanonymization. Example: if you use one identity for the catechism group and another for the nightclub group, a single contact present in both address books is enough for that contact (or whoever reads their phone) to infer that the two identities are the same person. If compartmentalization genuinely matters to you (identities that must not be traceable to each other), keep the address books completely disjoint.

> **Seizing the device still proves common ownership, even with zero shared contacts.** Multiple identities in the same keystore file stay physically together if the device is seized: whoever seizes it finds proof that both belong to the same person, regardless of how disjoint their address books are. Using separate operating-system accounts or profiles for each identity (instead of `add-identity`) only reduces the address-book correlation risk described above, not this one, the seized device can still reveal, at the system level, that more than one account/profile exists on it. If compartmentalization genuinely matters to you, the only separation that survives a seizure is **physically distinct hardware** for each identity that must never be traced back to the others, not a different account on the same device.

**Adding an identity:**
```
neutrino add-identity
```
Asks for your file and identity password (to unlock an existing identity in the file), then a username and a new identity password for the identity being added, must differ from every other identity password already in the file (checked automatically), and finally the device network password: the new identity joins this device's network (siblings, backups, indoor sync), so the password must open this device's network key. Existing identities are not touched. From the decoy identity, which exists only once every other slot of the file has been overwritten, the old device network can no longer be read: the password typed becomes the network password of a new device network, with no siblings, as on a new installation; to bring the device back into a network, use a backup or an indoor sync.

**Restoring an existing identity into the file:** after the file and identity password, `neutrino add-identity` asks whether to create a new identity or restore an existing one. The restore asks the 24 words, the backup (file, animated QR, or none: identity only, no contacts), whether another device of the identity is left, a new identity password for it and this device's network password: the device already belongs to its network, so the backup's origin password is not asked. The identity takes a noise slot like a new one, its contacts come back with it, each with a made-up contact in the decoy. If another device of the identity is left, this device is still to confirm in that identity: next to it, on the same local network, `/net-indoor-sync` on both, then type on the valid one the code shown here. On Android: settings, "Add identity", "Restore of an existing identity".

**Identity slots are never removed**: no identity can touch another's slot without that identity's own password, by design, "deleting someone else's identity" has no safe meaning. The one exception is the decoy: opening it at startup overwrites every other slot in the file (see "First launch" above). To destroy your own current identity in an emergency, use `/sec-nukex` (see "Self-destruction" below), it overwrites its contacts and its slot with random bytes and swaps your session to the decoy identity; the slot stays in the file, unreadable. To remove the identity you are using from this device only, use `/sec-del-local-identity` (below): its slot is overwritten and the next identity you add takes its place.

**Choosing which identity to start with:** purely a matter of which identity password you type at the next launch (see "Subsequent launches" above), there is no selection menu. To switch, close Neutrino and restart it, typing a different identity's password.

**What's shared and what isn't:**

| | Shared across identities | Specific to each identity |
|---|---|---|
| File password | ✅ one for all | |
| Identity password | | ✅ each has its own, including the decoy |
| Contacts, groups | | ✅ each has its own |
| `.onion` address | | ✅ each has its own |
| Language (`config.json`), settings (encrypted section of the keystore), Tor bridges (`tor_bridges`) | ✅ installation-level, not identity-level | |

The 24-word BIP-39 backup (`neutrino backup`) and address book sync remain **per identity**: each has its own seed and must be saved/restored separately, there is not (yet) a single backup that covers all identities at once.

**On Android (graphical app):** the same model. The first launch asks the username, the file and identity passwords, the decoy identity (username and password) and the device network password and name; every unlock asks the file password and the identity password, and the password chooses the identity. Settings → **Add identity** asks a username, the new identity's password and the device network password, then shows the new identity's QR to share right away; to use it, quit (menu "⋮" → **Quit**) and unlock again with its password.

---

## Message signing

Every message, file and contact card you send in a room is signed by your device, with both an Ed25519 and an ML-DSA-65 signature, the second resisting a future quantum computer. Every member checks it against the device the host showed for you. Incoming messages show a tag after the sender's name:

- `DEV:XXXXXXXX`, signature verified: last 8 characters of the sender's device; yellow when it's a device of the contact other than the one they last wrote from (not an error: they have more than one device)
- `DEV:........`, the sender's device isn't recognized yet: the message is checked as soon as it is
- `signature invalid`, the signature doesn't match the sender's device
- `no signature`, the message carries none

On your own messages `your message` is shown. Next to it, `[PQC]` is green when both halves of the signature hold.

**A valid signature proves which device wrote the message, not that you can trust its owner.** For room members not saved as contacts, `/grp-info` shows `[UNKNOWN]`: "not in the address book, I know nothing about them." This differs from `[UNVERIFIED]` (see "Verifying identity" above), a contact **already saved** whose identity you haven't yet confirmed with the safety code. No keyserver is ever involved: devices are checked against what your Neutrino already knows of the contact.

---

## Optical transfer via animated QR (no network)

A continuous stream of animated QR codes (~3 per second) lets you transfer a file, an identity backup, or the contact address book between two devices using only the sender's screen and the recipient's camera. The channel is purely optical: it never goes through Tor, I2P, or any local network, useful when the two devices have no network connectivity to each other, or when you'd rather not have them communicate over any network at all (a true air gap). The stream tolerates lost, blurry, or out-of-order frames: reception completes on its own once enough frames have been gathered to reconstruct the content, with no need to capture every single one or in any particular order.

### `neutrino qr send` / `neutrino qr receive`

Transfers any file:

```
neutrino qr send
neutrino qr receive
```

No file name is ever typed on the command line, where it would stay in the shell history: `qr send` opens the file browser (the same one as `/cnt-read-qrcode`, starting from your home directory) to pick one file, and `qr receive`, once the transfer is complete, proposes the sender's file name, editable, then a folder browser starting from your home directory, the same two steps the TUI uses to save a received file. The file name travels inside the encrypted content. Esc in either browser cancels without writing anything.

The sender sets a password (to be shared with the recipient out of band, e.g. by voice): the file is encrypted with that password before being transmitted, so anyone who happens to be watching the screen during transmission, the optical channel is by definition visible to anyone in the room, can't read the content without knowing the password. Before encrypting it, the sender chooses whether to compress it with LZMA2/XZ (on by default, same as `/grp-file-send`), it pays off more here than anywhere else: fewer frames to show/scan, so a shorter transfer. Each frame carries as much as the sender's screen can show: the phone app up to 800 bytes (an identity in about 30 frames, some ten seconds), the terminal as much as the window allows, so a full-screen terminal is much faster than a small one; an 80×24 window is too small for a readable QR. `qr_max_block_size` (see "Settings") lowers the cap if a camera struggles with dense codes. The recipient enters the same password, points the camera at the sender's screen, and follows two counters: the frames read (each distinct frame counted once) and the blocks reconstructed out of the total. The blocks count often grows slowly and then jumps to the end: a fountain code rebuilds many blocks at once when the last missing frames arrive. As soon as the file is fully reconstructed it's saved where you choose, decompression (if the sender enabled it) happens on its own, nothing to choose on the receiving end. The sender stops the transmission with Enter once the recipient confirms out of band that they have everything, or it stops on its own after 5 minutes; reception stops on its own after 10 minutes if it doesn't complete. Neither command asks for a login, so both always use these default durations (`qr_fountain_display_timeout`, `qr_scan_timeout`, see "Settings" below).

**On Android**: the same two operations are the **Send file via QR** and **Receive file via QR** buttons, reachable without network too (the application "⋮" menu), same compression checkbox already seen in "Send file" inside a room.

### Backup and address book via animated QR

Identity backup (`neutrino backup`, alongside the `.bin` file) offers the same mechanism, see the respective sections below, and the **Backup** button on Android. In this case there's no password to set: the content is already encrypted with the identity's 24 BIP-39 words, exactly as for the file export, the benefit of the animated QR here is purely practical (nothing to copy, the recipient just points the camera and waits), not a different level of encryption.

---

## Identity backup and restore

### The 24 BIP-39 words

Your identity key is born from 24 BIP-39 mnemonic words. Write them down on paper and keep them in a safe place: with them you rebuild your identity on a new device. Each device then has its own key and its own address, certified by the identity key (see "Your devices" below).

> **IMPORTANT, the keystore passwords and the 24 words are two different things.**
>
> **Changing a password (`/sec-passwd`) does NOT invalidate existing backups.** The passwords only protect the `keystore` file on local disk; the 24 words, and the backups made with them, come from the identity key, a separate secret.
>
> The 24 words change only when you replace your identity key (`/sec-rotate-key`): write the new ones down, the old ones restore the old key. An additional identity (`neutrino add-identity`) has its own words. They're visible at any time with `/sec-backup` from the TUI or with `neutrino backup` from the terminal.

> **The 24 words alone are not enough to take your place.** A device restored from them has only the identity key's signature: your contacts see it "to confirm", and you in danger, until one of your devices confirms it or they compare its fingerprint with you out of band. It cannot remove your devices, replace your key or enter your rooms. The exception is a new contact, who knows none of your devices yet: with your 24 words an attacker can hand them the card of a device of their own, and the safety number matches yours. The contact can tell only by comparing with you the fingerprint of your device (`/sec-verify` on their side, `/dev-list` on yours); someone who does not know you has nothing to compare. If your words may be in someone else's hands, replace your identity key (`/sec-rotate-key`): your contacts follow the new key, but a new contact who took the attacker's card stays with the attacker.

### `neutrino backup`

Shows the 24 words, then asks whether to also save a full backup (identity, contacts, groups, your devices):

```
neutrino backup
```

Save options:
- **1, Encrypted file (`.bin`)**: suited for USB, cloud or backup on a desktop PC. The file is useless without the 24 words: AES-256-GCM, key derived from them.
- **2, Animated QR (camera)**: shows a continuous stream of animated QR codes, the same mechanism as "Optical transfer via animated QR" above, to pass the backup to a phone without a file. The recipient receives it with `neutrino restore`, option 2 (see below).

**Backup file name**: `neutrino-backup-YYYYMMDD-<name>.bin`, saved in the current directory (in the TUI and on Android, in the folder you choose). `<name>` is the name you give the identity for its backups, asked every time and proposed from the last backup of that identity (the decoy has its own): letters, digits, `-` and `_`, any other character becomes `_`. With the date and name you know which backup it is, with no number that would show how many identities the file holds. The animated QR has no file name.

Then it asks your **device network password**: the backup carries an invitation of this device, protected also by that password, with which a device restored from it joins your other devices (see "Your devices" below). A stolen backup with the 24 words recovers your identity and address book, but without that password the device it makes stays out of your network.

### `neutrino restore`

Restores the identity from 24 BIP-39 words into a new keystore file, replacing any file already on the device. To add it to a file that already holds other identities, use `neutrino add-identity` instead (see "Restoring an existing identity into the file"):

```
neutrino restore
```

The wizard asks:
1. The 24 words
2. The data source:
   - **1, `.bin` file** (full restore), chosen in the filesystem browser
   - **2, Animated QR (camera)**: point the camera at the sender's animated QR stream (`neutrino backup`, option 2)
   - **Just Enter**: restores only the identity (contacts lost)
3. "Do you still have a device with this identity?"
   - **Yes**: with a backup it asks whether the device that made it still exists. If it does, it asks that device's network password, and the new device joins your other devices; they confirm it (see "Your devices" below). If it no longer exists, no password is asked. At the end the restore says how to confirm the new device. Without the backup, with the device that made it gone, or without its network password, see point 4.
   - **No, they are all lost, broken or seized**: once your contacts answer, Neutrino gathers from them the devices they know of yours and asks the state of each one; after a restore with the backup, the question on the device that made it says so ("device the backup comes from"). "No longer in use or broken" asks the removal of that device, as from `/dev-list`: alone this device cannot reach the threshold, so the device goes away by itself at its expiry, shown in `/dev-list`. If one may be in someone else's hands it proposes to replace the identity key; otherwise your contacts confirm the new device by comparing its fingerprint with you.
4. When the restore did not bring the device into a network of your devices (words only, the device that made the backup gone, the network password skipped, or "No" above), the device starts a network of its own, with itself as its only member. A device of yours still valid in the identity confirms it in the identity with `/net-indoor-sync`; to bring it into the network of your other devices, see "Entering another network" below. Your contacts confirm it with the out-of-band verification.

A wrong answer never ends the restore: words that are not 24 or not valid are asked again, a cancelled browser, an unreadable file or a failed scan go back to the choice of the source, an empty name is asked again.

If an existing keystore is found, it asks for confirmation before overwriting. Then it asks the new file's passwords, decoy identity, device network password and the name of this device as the initial wizard does. The restored contacts get their decoy counterparts in the new decoy identity.

The restored device is always a **new device** of your identity, with its own key and its own address: it never takes the address of another device.

---

## Your devices

An identity can live on one device or on several: a PC, a phone, a tablet. Each device has its own key for the identity, certified by the identity key and confirmed by your other devices, and its own address. Your contacts reach each of your devices, and accept a device only when enough of your devices confirm it.

### What your devices do for you: `/dev-list`

On a small screen (Termux) a device popup taller than the screen opens at its top: `PgUp`/`PgDn` scroll it, and "▲ more above (PgUp)" or "▼ more below (PgDn)" says there is more that side; the arrows still choose among the options.

```
/dev-list
```

Shows, in this order: first the current situation, the devices of the identity with their state, then the sibling devices of this file, each with its latest sign of life, then the code to leave the network, if any; then the devices to pick to tell their state; then the help: how to confirm a device still to confirm, how a new device enters your network (the steps of "Adding a device" below), what your devices do against loss and theft, computed from how many you have, and, if any, how many are missing. Under this device's line is its fingerprint, the one a contact compares with you out of band (`/sec-verify`). In the Android app the same is under "Known devices" on the "Your devices" page, with a button per device, one under the other: the button carries the name, the text beside it the state, the latest sign of life and the fingerprint. Pick a device to tell its state: **in use**, **no longer in use or broken, but in my possession**, or **lost or seized**. "If you are not sure of the state of the device, choose lost or seized." Neutrino never asks how many devices you have: it knows.

Every other device of the identity shows, after its name and state: "no longer in use or broken" when a removal request says so; its latest sign of life (its latest heartbeat if it is in this device's network, otherwise its latest certificate renewal); for a device no longer in use, the date it goes away by itself; below, its fingerprint. The same text is on the buttons choosing a device on Android.

The number of confirmations needed (the threshold) is chosen by Neutrino: 2 up to 4 devices, 3 with 5 or 6. With at least twice the threshold minus one devices (3 devices with threshold 2, 5 with threshold 3), the theft of fewer devices than the threshold, with their passwords, leaves the attacker unable to add or remove devices or replace your key, while your other devices remove the stolen ones at once. With fewer devices, `/dev-list` says what a loss or a theft would cost and how many devices are missing.

States of a device, at your contacts and in `/dev-list`:
- **valid**;
- **to confirm**: entered without enough confirmations, valid once your devices confirm it, or once a contact compares its fingerprint with you;
- **contested**: one of your devices asked to remove it, with fewer confirmations than the threshold; still valid, but if it speaks your contacts see you in danger;
- **revoked**;
- **expired**: it has not renewed its certificate for 30 days (it renews by itself while it runs); valid again when it renews.

### Adding a device

1. **Restore your identity on it** from the 24 words and the backup of a device of yours (`neutrino restore`, answering "Yes, I still have a device"), with the network password of the device that made the backup.
2. **Confirm it from your other devices**:
   ```
   /dev-confirm
   ```
   Both devices must be connected to the same network (Tor or I2P): the code appears on the new device only after you pick it here. Pick the new device and type the code shown on **its** screen. Only you, holding the new device, can read that code: nobody can make you confirm a device by mistake. "Type only a code you read yourself on your device's screen. Nobody needs you to read it out to them."
3. **Give the device a name** (`/dev-label`), to recognize it later.

Or, on the same local network, run `/net-indoor-sync` on both devices (each asks its device network password): the new device shows its confirmation code, the other asks you to type it, and the new device is confirmed without `/dev-confirm`. Until it is confirmed the new device receives nothing of your identity: contacts and devices reach it with the identity updates once it is valid. Two devices already valid exchange contacts and devices at once. Each confirmation opens a pop-up on both devices: the one that confirms says the device is confirmed; the new device says so too, and once it is valid in your network of devices and in the identity it tells you in a pop-up. A device still to confirm here that all your other valid devices hold valid (for example after two devices were born from the same backup) is shown in a pop-up proposing `/dev-confirm`: type the code shown on that device.

Both devices tell you when a confirmation succeeds, in a popup, on desktop and Android. The device that confirms shows "X confirmed" as soon as the code is accepted (`/dev-confirm` or `/net-indoor-sync`). The confirmed device shows the outcome of `/net-indoor-sync` right away and, once it is valid in your device network and in the identity, "This device was confirmed: it is now valid in the network of your devices and in the identity".

Each device counts the confirmations a new device needs from the devices it knows, so a device can show a sibling as still to confirm while your other devices already hold it valid. In that case, once per session, a popup says so: "The device X is valid on your other devices but not yet on this one: confirm it here too with /dev-confirm, typing the code shown on it." It appears only if there is at least one other valid device here and each of them holds X valid, in a list signed by that device; a list changed by whoever relays it does not count.

`/net-indoor-sync` between two devices of different networks (a device restored without a backup, or without the network password of the device that made it, starts a network of its own) confirms each in the identity only: each device shows its code and asks the other's. The two networks stay apart: contacts, identity news and key replacements do not pass between them, as Neutrino says at the confirmation, at every later sync and in `/dev-list` ("in another network of devices"). To bring the device into your network, see "Entering another network" below.

The two devices find each other on the local network with multicast announcements (group `239.255.42.99`, UDP port 42424), then connect over TCP port 42425. If one of them has a firewall, it must let through from the local network: UDP 42424 toward `239.255.42.99`, new connections to TCP 42425, and IGMP in both directions (without outgoing IGMP many routers never deliver the announcements to that device). A VPN active on the phone can keep the announcements off the Wi-Fi: exclude Neutrino from the VPN, or turn it off for the sync.

### Entering another network

A device alone in its own network (no other device in it) enters the network of your other devices with its network card:

1. On the device that enters:
   ```
   /net-show-card
   ```
   It shows the network card as an animated QR; `c` copies it as text (a `nu-net://` URI), `t` saves it as a TXT file in the home directory. While the card is on screen, one device of another network can connect to this one; `Esc` closes it.
2. On a valid device of the network to enter:
   ```
   /net-add-device [uri|file]
   ```
   With the URI or the TXT file as argument, or without argument to read the QR from an image or the camera. It asks the device network password.
3. Each device shows its own code and asks the code shown on the other: type on each device the code you read on the other one. The card can travel on any channel: only the device whose code you typed takes part in the entry, so a card in someone else's hands brings this device into no other network.
4. The device enters the network last, confirmed by the device where you typed its code; the other devices of the network confirm it with `/dev-confirm` until it has the confirmations it needs.

On a device that has other devices in its network, `/net-show-card` first asks to leave that network: with the confirmation and the device network password the device leaves it (as with `/net-leave`, below), then its card opens. In the Android app the same steps are the **Show the network card** and **Add a device to the network** buttons on the "Your devices" page.

### Leaving the network

```
/net-leave
```

Run on the device that leaves: it asks for a confirmation and the device network password. The device forms a network of its own, with a new address on the device channel; the other devices no longer reach it and no longer exchange with it identity data, alerts or orders. The identities on the device stay as they are: a device of yours that shares an identity with it keeps it valid in that identity, shown "in another network of devices". Each former device writes in Console `X left the network of devices: it stays in the identities it shares with this device`; the leaving device reports how many former devices received its exit (the ones that received it pass it on to the others). After leaving, the device shows its **leave code** (8 characters), shown again at the top of `/dev-list` (on Android, in the list of the "Your devices" page). Each former device that shares an identity with it asks: `X left the network of devices on ‹date›. Was it you?`, with the choices **it was me, it is in my possession**, which asks the leave code read on the screen of X (five wrong codes close this answer), **lost or seized** and **Later** (if you are not sure, choose lost or seized). Whoever holds a stolen device with its network password could take it out of the network: lost or seized opens the procedure for a seized device from the time of the exit, without the remote nuke, which no longer reaches a device out of the network. In the Android app: **Leave the network** on the "Your devices" page.

`/dev-list` on a device still to confirm, and on a device that sees one to confirm, says how to confirm it.

Whenever a device enters your network, every one of your devices writes in Console `new device X entered the network, presented by Y`: if you don't recognize it, tell its state from `/dev-list`.

### Removing a device

```
/dev-remove
```

Pick the device and its state:
- **in use**: nothing to do; if this device had asked to remove it, Neutrino asks the code shown on it and withdraws the request.
- **no longer in use or broken, but in my possession**: your other devices confirm the removal; its earlier confirmations of other devices stay valid. If the device answers right now, Neutrino asks the code shown on its screen, so a device still in use is never removed by mistake. If it was heard from within `sibling_detach_after` but is silent now, Neutrino asks you to type its code, or to choose «It is broken» if it is; if it has been silent for longer, it asks nothing, since a broken device cannot show a code.
- **lost or seized**: Neutrino guides you: first the remote wipe (below); for a device that is not in the network of devices of this one (another network, or out of it) the wipe cannot reach it, and Neutrino says instead to use `/dev-remove` on a device of its network, since the data on it stay until it is destroyed; then "Since when is the device X no longer in your possession?", with below it the devices X added after that time, which will have to be confirmed again; then the removal. In doubt, choose an earlier time: some device of yours may need confirming again, but nothing of the attacker's stays valid.

The removal holds at your contacts when enough of your devices confirm it. When another device A asks to remove C, your other devices ask, when the request arrives and every time you open the identity: "The device A asked to remove C as ‹state›." with:
- **I confirm the removal: code of A**: type the code shown on A; this device asks the removal too. If you did not ask it on A, A is in someone else's hands: tell its state as lost or seized.
- **C is in use: code of C**: type the code shown on C; this device sends C the identity's updates again. It holds only on this device and until another request on C arrives.
- **Later**: nothing changes.

While a device is asked to be removed, your other devices stop sending it the identity's updates.

```
/dev-cosign
```

Lists the other requests of your other devices (remote wipe, detach, a new identity key, a lower threshold): pick one and type the code shown on the device that asked. If you did not ask it, that device is in someone else's hands: tell its state as lost or seized.

With fewer devices than the threshold left, the removal cannot complete: the device stops being valid at your contacts when it expires, or, for a seized device, when you replace your identity key (`/sec-rotate-key`). Neutrino says which. After a removal leaving fewer devices than needed, Neutrino proposes to lower the threshold; your other devices confirm it.

### Remote wipe

```
/sec-remote-nuke
```

Orders another of your devices to destroy its real identities, as `/sec-nukex` (see "Self-destruction" above), useful when it is lost or seized but still on and reachable. Pick the device, confirm (y/n), type your device network password, then answer "Since when is the device X no longer in your possession?" (with below it the devices added after that time, which will have to be confirmed again). The order carries that time; it holds once enough of your other devices confirm it with `/dev-cosign` and the code shown on the device that asked. It waits among your devices until the target becomes reachable, and the target obeys only an order confirmed that way. Together with the order, your devices ask its removal at your contacts as lost or seized from that time: the device that gives the order in the identity you have open, and in the others when you open them (Neutrino asks); a device that confirms the order in the identity it has open and in the others when you open them, with no further question. Even if whoever holds it ignores the wipe (a modified Neutrino), your contacts stop accepting it once enough of your devices have asked.

Limits: the target must be on, running Neutrino and reachable when the order arrives; a device kept offline never receives it, but the removal at your contacts does not need it.

### Detaching a device

```
/dev-detach
```

Removes a device from your network of devices (picker, explicit confirmation, device network password); it holds once your other devices confirm it.

A device that gives no sign of life for longer than `sibling_detach_after` (default 30 days, see `/cfg-settings`) is marked silent: your other devices stop waiting for it, and it comes back by itself at its next sign of life. When it does, Neutrino asks you its state, with its code for "in use". Silence never removes a device: one switched off for a holiday becomes valid again on its own.

### The device network password

Every device has its own device network password, set when the file is created (wizard or `neutrino restore`). It is asked by `/sec-remote-nuke`, `/dev-detach`, `neutrino backup`, `/net-indoor-sync` and when your device confirms another's request; never at login. Without it, neither someone with your Neutrino open nor someone with a copy of your file and an identity password can wipe or detach any of your devices, nor bring a device into your network. Change it with `/sec-passwd`, choosing "Device network password". Several devices may use the same password.

### Self-alert and duress alarm

Every self-destruction (`/sec-nukex`, the automatic one after `/sec-nuke-timeout`, the USB one, the duress password at the interface lock, a remote wipe) stops answering your other devices at once and tells them that it destroyed its real identities (self-alert), with its own revocation for the identity that was open; your other devices deliver it to your contacts, and for every other identity it hosted they ask its removal as soon as you open that identity on them: your contacts remove it once enough of your devices have asked. On them a popup tells you: "The device X destroyed itself on ‹date› (‹reason›) and was removed at the contacts. If you did it under coercion, whoever forced you could have your passwords: consider changing them on the other devices." If for the identity you have open it is not removed yet, because not enough of your devices have asked, the popup says instead that for its contacts it stays contested and expires by ‹date›; for an identity it did not host, it says nothing about the contacts.

If the self-alert never arrives (for example the decoy was opened at login, under coercion), your devices notice anyway: when one of them stops answering, the others check whether its decoy identity is running. Decoy answering and device silent means it was opened under coercion, and your devices remove it at your contacts. Each of your devices does so only after seeing it itself, never on another device's word.

### Security alert popup and closing the alert

Every alert (remote wipe, self-alert, duress alarm) opens a popup: what happened, what Neutrino already did, what you have to do and why. It shows again every time you open an identity on that device, until you close the alert there with:

```
/sec-alert-done
```

Open, on that device, every identity the target hosted, so each one tells its contacts; then run `/sec-alert-done`: it opens a picker over the open alerts, then asks for confirmation (y/n). The alert closes when every one of your devices except the target has marked it done, and the target leaves your network.

### Automatic updates between your devices

When an identity is open on more than one of your devices, they stay aligned on their own over the device channel: a contact added, edited or deleted on one arrives on the others, with no command. A couple of seconds after a change the device sends one encrypted update to all your other devices, at once; a device that was off receives it as soon as it comes back online. Only a device holding that identity can open it, the others keep it, pass it on and try it again every time you open an identity, so an identity closed right now catches up the next time you open it. Console shows `identity data updated from device <name> (update <n> of <date time>)`, never the identity's name.

Each device also sends, at random intervals of 3 to 5 days, updates with no content, of the same size and indistinguishable from the real ones, so how often your identities change their data doesn't show. Every update, real or empty, carries `sibling_update_envelopes` envelopes (default 8), one for each device receiving it and the others random, so your devices that don't use an identity can't see how many devices it has: if an identity has more devices than that, Neutrino warns you before confirming the one too many, and again in the Console, to raise the parameter on all your devices; the moment of a change, instead, is not hidden: getting it to your other devices right away comes first. An update received is kept at most `sibling_update_expiry` (default 15 days, see `/cfg-settings`); a device sends the state of its open identity again before that, so your other devices never keep only an expired copy.

---

## Self-destruction

### `/sec-nukex`, NUKE EXPRESS

No command of this kind ever deletes your keystore file, your `config.json`, or any other file on disk, and none of them ever closes Neutrino or ends the process, not even this one. Android has no equivalent of deleting the file (an app can't delete itself), so every platform behaves the same way:

```
/sec-nukex
```

Typed from the TUI during a chat, with **no confirmation**: no warning to read, no text to type, one single command and it's already underway:

1. Every one of your real contacts is wiped **in place**, immediately, same treatment as deleting one contact by hand, applied to all of them at once. Right after, every real identity in the file is destroyed, the open one and the others alike: their slots are overwritten with random bytes, so they can no longer be opened, not even with the right password. Only the decoy identity remains, and the file itself keeps existing.
2. Behind the scenes, your session silently continues as your **decoy identity** (see "First launch" above), on the same already-open Tor/I2P connection, with no new password prompt and no restart. From this point on, whatever you type goes to the decoy's own chats and contacts, not your real ones.
3. Your contacts are told to stop trusting this device: its own signed revocation reaches them. A helper process (on Android, the app itself) reaches out to every contact of the identity you had open over Tor/I2P right away, and keeps retrying the ones offline until they are reached or `revoke_retry_limit` (default 7 days) ends. On desktop it keeps going after you quit Neutrino or close its terminal; on Android it stops if the app is closed. At the same time this device tells your other devices (self-alert, see "Your devices" below), and those holding the same identities deliver its revocation too. The identities you didn't have open can't be read at that moment and get no revocation from this device: your other devices hosting them ask its removal when you open them there, and your contacts remove it once enough devices have asked.

> **When to use it.** It's designed for a situation of extreme necessity: the risk of being caught with the app open, or with the device about to fall under someone else's control (a search, seizure, someone about to reach you), is so high and immediate that reading any warning is a luxury you can't afford. At that moment it's not only your own identity at stake: your address book also identifies **all your contacts** to anyone who recognizes what they're looking at, the point of this command is to stop trusting them, and have them stop trusting you, as fast as possible. To exit normally instead, `/quit` is enough.

> **What this is not.** Your real identity's own `.onion` address is left running after the swap, untouched, not published-over, not shut down, deliberately: explicitly closing it would itself be a visible, correlatable signal ("this address went dark at this exact moment"), worse than leaving it answering with nothing behind it. `/sec-nukex` never performs an actual, physical secure-wipe of the keystore directory.

An automatic version of the same sequence also fires on its own once the interface has stayed locked past a duration you set with `/sec-nuke-timeout` (see above), same three steps, no manual command needed. On Linux desktop it can also fire when a USB data device (a storage stick, a phone, a USB network adapter) is connected, with the interface unlocked or locked: turn on `usb_nuke_enabled` in `/cfg-settings` (off by default). Keyboards and mice never trigger it. In the Android app the same setting (Settings → Nuke) fires when the phone is connected to a computer with a data mode on (file transfer, photo transfer, USB tethering, USB debugging) and when a data device is attached to the phone through an OTG adapter; a charge-only cable never triggers it.

### `/sec-clear-all`, permanently delete everything

The one deliberate exception to "no command of this kind ever deletes your keystore file": for when you've decided to stop using Neutrino altogether, not just conceal your identity behind the decoy.

```
/sec-clear-all
```

Asks for explicit confirmation (y/n), never immediate like `/sec-nukex`, there's no emergency to react to here. Once confirmed, it securely overwrites and deletes every file in your config directory, keystore, `config.json`, any backup or QR code you saved there, then exits Neutrino. There is no decoy swap, no revocation toward your contacts: this is a local, permanent removal of your own data, not a response to compromise. If you still want your contacts to stop trusting you, run `/sec-nukex` first and `/sec-clear-all` afterward.

### `/sec-del-local-identity`, delete this identity from this device

```
/sec-del-local-identity
```

Deletes the identity you are using from this device only; your other devices that host it keep it. Asks the identity password, then a confirmation (y/n). If this is the identity's only valid device, the confirmation says so: afterward only its 24 words remain.

Once confirmed, this device is revoked for that identity at your contacts and at your other devices, the identity's data on this device is overwritten, and Neutrino exits. The other identities of the file stay as they are, and the next identity you add takes the freed place.

If it is the last identity on this device, a further confirmation: the device also leaves the network of your devices, and every file of Neutrino on this device is deleted except the language setting. At the next start you create a new identity or restore one.

In the Android app: Settings → Identity → "Delete identity from this device", or the same command in the Console.

---

## Sharing your identity

```
neutrino show-qr
```

Asks for the file password and the identity password, shows the identity as an animated QR in the terminal and exits when you press Enter, or on its own after `qr_fountain_display_timeout` (default 5 minutes, see "Settings" below). Nothing is written to disk and no network is used. To save the identity as PNG images, a PDF or a text file, use `/cnt-show-qr` inside the TUI (see "Tools" above), which saves only to a folder you choose.

The QR contains the URI:
```
nu://username/BASE64PUBKEY[/BASE64MLKEMPUB/BASE64MLDSAPUB]
```
With both post-quantum segments the content exceeds the capacity of a single QR: the saved PNG images and the PDF hold several numbered QR codes, to read all together (see `/cnt-read-qrcode` above); the animated QR carries the whole identity in a single sequence.

The recipient adds it with `/cnt-add` or `/cnt-read-qrcode`.

---

## Local files

Every path below is relative to your OS's standard per-user config directory: `~/.config/neutrino/` on Linux, `~/Library/Application Support/neutrino/` on macOS.

| Path (Linux) | Contents |
|---|---|
| `~/.config/neutrino/keystore` | Identities (one or more, see "Multiple identities"), contacts, groups and every setting except the language, encrypted with Argon2id + AES-256-GCM |
| `~/.config/neutrino/config.json` | The interface language only, in plaintext |
| `~/.config/neutrino/tor_bridges` | Tor bridge lines, downloaded or read from a QR in the connection popup (see "Tor bridges" above) |

No identity QR code is ever saved here: `/cnt-show-qr` saves only to the folder you pick. The keystore never contains messages. All messages live in RAM and disappear on restart.

---

## Settings

The language lives in `config.json`, in plaintext, because it's needed before the login; change it with `neutrino lang` (see "Other CLI commands" above) or from `/cfg-settings`. Every other setting is stored inside the keystore, in an encrypted section separate from the identities and readable only after a login: whoever holds the file without your passwords sees neither your thresholds nor your network choices. The section belongs to the file: every identity, the decoy included, reads and changes the same values.

- The network and the bridges are chosen in the connection popup (see "Connection" above).
- Every other parameter, the language included, is changed with `/cfg-settings` and reset with `/cfg-reset` (see "Tools" above). On desktop changes take effect at the next start, except `interface_lock_timeout`, `time_nuke_timeout`, `usb_nuke_enabled`, `revoke_retry_limit`, `sibling_heartbeat_interval`, `sibling_detach_after`, `sibling_update_expiry` and `sibling_update_envelopes`, which apply immediately; in the Android app they take effect at once, except the ones listed under "Settings" in "Android app" above. `?` in `/cfg-settings`, and the **?** button in the app, show the full explanation of each parameter.

Durations use Go's format: `30s`, `5m`, `1m30s`, `2h`; they must be greater than zero, except where `0` is listed as "disabled".

**Chosen in the connection popup**

| Parameter | Default | Meaning |
|---|---|---|
| `net` | `tor` | Transport network, `tor` or `i2p` |
| `bridges_enabled` | off | Use the saved Tor bridges |
| `bridge_default` | `obfs4` | Bridge type tried first |
| `bridge_fallback` | `webtunnel` | Bridge type retried automatically if the bootstrap with `bridge_default` doesn't complete in time |

**Interface**

| Parameter | Default | Meaning |
|---|---|---|
| `room_max_lines` | `1000` | Lines kept in memory for each room; past it the oldest line is dropped |
| `console_max_lines` | `1000` | Lines kept in memory for the Console (on desktop also the Tor/I2P tab); past it the oldest line is dropped |

**Network and probes**

| Parameter | Default | Meaning |
|---|---|---|
| `ping_interval` | `1m` | How often the server sends a WebSocket keepalive ping to connected members; two missed cycles in a row are tolerated before a member is declared gone, because a single late pong is common on Tor under circuit stress |
| `cleanup_interval` | `5m` | How often the server drops the expired entries of its per-IP rate limiter and the stale sessions |
| `active_interval` | `1m` | Interval between two cycles of contact probing: each cycle checks which contacts are reachable and resends whatever key exchange a contact hasn't confirmed yet |
| `active_initial_delay` | `1m` | Delay from startup to the first probing cycle |
| `probe_contacts_timeout` | `90s` | Overall time limit of one probing cycle |
| `probe_retry_count` | `3` | Connection attempts per contact within one probing cycle |
| `probe_retry_delay` | `20s` | Wait between one connection attempt and the next |
| `tor_probe_interval` | `5m` | Interval between two checks of the Tor/I2P circuits, shown in the Tor tab |
| `tor_probe_initial_delay` | `10s` | Delay from startup to the first circuit check |
| `self_probe_interval` | `5m` | How often, while the `in` dot is green, your own address is checked again with a knock to yourself; no knock within `self_knock_timeout` turns `in` red |
| `warmup_interval` | `5m` | Interval between two circuit warm-ups: a short connection to every contact keeps the circuits toward them built, so the first knock or invite doesn't wait for a new one |
| `warmup_initial_delay` | `20s` | Delay from startup to the first warm-up |
| `warmup_timeout` | `1m` | Overall time limit of one warm-up |
| `self_knock_timeout` | `1m` | Time limit of the check that confirms your own inbound reachability (the `in` dot in the Tor tab), long on purpose because Tor circuits to a new `.onion` can take up to 60s |
| `sibling_heartbeat_interval` | `15m` | Interval between two rounds with your other devices over the device channel: each device sends a signed sign of life, then whatever it still has to deliver to that device (new devices, alerts, identity updates) |
| `sibling_update_expiry` | `360h` (15 days) | Maximum time an identity update received from your other devices is kept (see "Automatic updates between your devices") |
| `sibling_update_envelopes` | `8` | Envelopes in every identity update sent to your other devices, one per device receiving it and the others random, so they can't see how many devices an identity has. At least the number of the identity's devices minus one; below 2 counts as 2 |
| `knock_http_timeout` | `15s` | HTTP time limit of the automatic background knocks |
| `knock_retry_delay` | `20s` | First wait between two attempts of an invite, doubled at each attempt up to 30 seconds; attempts go on for `invite_queue_timeout` while the room is open, then the Console names the contact the invite didn't reach |
| `invite_timeout` | `30s` | HTTP time limit of invites, re-invites and declines |
| `invite_queue_timeout` | `10m` | How long an invite waits for a valid device of a just-added contact before it is cancelled, and how long its delivery is retried while the room is open At most 1 hour. |

**Messages and keys**

| Parameter | Default | Meaning |
|---|---|---|
| `sender_key_interval` | `5m` | Maximum time before the room encryption key (sender key) rotates, a backstop for quiet rooms |
| `sender_key_message_budget` | `25` | Messages sent under one sender key before it rotates; whichever of this and `sender_key_interval` comes first |
| `pending_slot_limit` | `5` | Messages that may stay unacknowledged before a new one waits in the room's queue (the Console says so) and leaves, in order, once the earlier ones are confirmed; a limit chosen for the coherence of a conversation, not a technical one |
| `pending_escalation_age` | `90s` | Age of the oldest unacknowledged message beyond which a warning appears in the Console, a first, soft signal: a Tor/I2P circuit rebuild may still be in progress |
| `message_retry_delay` | `20s` | Wait before resending an unacknowledged message, doubled at each attempt; the resend carries the same ciphertext |
| `message_ttl` | `3m` | Time a message may stay unacknowledged by a connected recipient before the sender rotates its sender key, sends the new key at once and re-encrypts every unacknowledged message under it; twice this value also bounds how long a retired ratchet key is kept in two-member rooms |

**Files**

| Parameter | Default | Meaning |
|---|---|---|
| `file_warp_chunk_size_kib` | `64` | Chunk size (KiB) of the "warp" transfer preset, chosen at each `/grp-file-send` |
| `file_warp_max_inflight_chunks` | `8` | Chunks sent and not yet acknowledged at once, "warp" preset |
| `file_slow_chunk_size_kib` | `16` | Chunk size (KiB) of the "slow" preset, the default one |
| `file_slow_max_inflight_chunks` | `2` | Chunks sent and not yet acknowledged at once, "slow" preset |
| `file_slow_delay_ms` | `250` | Pause (milliseconds) between two chunks, "slow" preset |
| `file_transfer_max_size_mib` | `512` | Maximum size (MiB) of a file sent in one transfer. The real limit is the sender's RAM: the encrypted file stays whole in memory for the entire send, and during encryption the plaintext sits next to it, so the peak is close to twice this value. Lower it on devices with little RAM |
| `file_transfer_reconnect_timeout` | `2m` | How long the sender waits for a disconnected recipient before declaring that recipient's transfer failed (only theirs) and freeing its buffer |
| `file_accept_retry_interval` | `30s` | Recipient side: how often to resend the acceptance of a file while its first chunk hasn't arrived, and the confirmation of a file announcement while the offer hasn't arrived. Keep it below a third of `file_transfer_reconnect_timeout` on the sender's side: the two values belong to different devices and are never exchanged |
| `file_transfer_offer_timeout` | `90s` | How long the sender waits for a first acceptance before cancelling the offer; the send itself starts after `file_offer_batch_window`, and a recipient accepting later is still added to it until this deadline |
| `file_offer_batch_window` | `10s` | How long the sender waits after the offer before starting to send to everyone who accepted by then, so recipients accepting a few seconds apart are served in one pass; sending starts at once if everyone answered earlier. Keep it well below `file_transfer_offer_timeout` |
| `strong_compression_enabled` | on | Compresses files and contact cards with LZMA2/XZ before encryption; the compressed form is used only if it's smaller, so turning it off never risks a transfer, it only skips the attempt |

**Lock and privacy**

| Parameter | Default | Meaning |
|---|---|---|
| `interface_lock_timeout` | `0s` (disabled) | Inactivity (no key, no command) after which the interface locks itself; the manual lock `/sec-lock` stays available anyway. Same as `/sec-lock-timeout` |
| `secure_window` | on | Android app only: the window allows no screenshot or screen recording, and shows no image of the app among the recent apps |

**Nuke**

| Parameter | Default | Meaning |
|---|---|---|
| `usb_nuke_enabled` | `false` | USB nuke: connecting a USB data device (storage, phone, network adapter) wipes every real identity as `/sec-nukex` does, interface unlocked or locked; Linux desktop, and the Android app (also the phone connected to a computer in data mode) |
| `time_nuke_timeout` | `0s` (disabled) | Time the interface may stay locked before the automatic nuke triggers, measured from the lock, not from inactivity. Same as `/sec-nuke-timeout` |
| `revoke_retry_limit` | `168h` (7 days) | After a wipe on a device none of your other devices backs up, how long the revocation keeps being retried toward the contacts not reached yet |

**Devices**

| Parameter | Default | Meaning |
|---|---|---|
| `sibling_detach_after` | `720h` (30 days) | Time a device of yours may go without a sign of life before it is marked silent and no longer waited for (see "Detaching a device") |
| `sibling_update_expiry` | `360h` (15 days) | Longest time an identity update received from your other devices is kept |
| `sibling_update_envelopes` | `8` | Envelopes in every identity update, so your other devices can't see how many devices an identity has (see "Automatic updates between your devices") |

**Decoy identity**

These shape the names of the contacts generated for the decoy identity, so that its address book looks like an ordinary one.

| Parameter | Default | Meaning |
|---|---|---|
| `decoy_secondary_langs` | none | Extra languages for generated names, comma-separated codes among `it`, `en`, `fr`, `de`, `es`, `ro`, `ru`; the interface language is always used |
| `decoy_secondary_lang_pct` | `8` | Share (%, 0-100) of generated names taken from the extra languages; ignored when there are none |
| `decoy_intl_pct` | `4` | Share (%, 0-100) of generated names taken from an international list, checked first |
| `decoy_initial_pct` | `20` | Share (%, 0-100) of generated contacts whose local name adds a surname initial; two generated contacts with the same first name always get one |

**Animated QR**

| Parameter | Default | Meaning |
|---|---|---|
| `qr_fountain_display_timeout` | `5m` | How long an animated QR stays on screen before closing on its own, in the TUI, on the command line and in the Android app (where the QR is taken off the page), so it never stays visible unattended |
| `qr_scan_timeout` | `10m` | How long reading an animated QR from the webcam waits for the whole content before giving up |
| `qr_frame_delay` | `350ms` | Interval between two frames of an animated QR |
| `qr_max_block_size` | `800` | Most bytes of content per frame of an animated QR shown: each screen uses the largest frame whose QR fits it, up to this value; lower it if a camera struggles with dense codes |

`neutrino qr send`/`qr receive` don't log in, so they always use the default values of these parameters and of `strong_compression_enabled`.

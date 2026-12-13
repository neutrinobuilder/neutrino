# Neutrino

Neutrino is a peer-to-peer communication tool over Tor or I2P that defends itself. Every message is encrypted and signed, with post-quantum protection, but that is the starting point: Neutrino watches the conditions your communications rely on and acts when they degrade. A device in someone else's hands is cut off, a key that may be compromised is replaced, your contacts are warned instead of being silently fooled, and the level of protection never drops without you seeing it.

No accounts, no phone number, no central server, no message history.

---

## More than a messenger

Neutrino carries messages and files, but it is built as a security tool: part of it acts, part of it hides.

- **It detects intrusion.** A device nobody confirmed, a key that changed without enough devices behind it, a device that speaks while it is being removed: each one marks the identity as in danger on every device that talks to it.
- **It reacts.** A seized device is revoked at your contacts and can be wiped by your other devices. A device that destroys itself sends its own revocation on the way out.
- **It refuses to lower the bar.** A new device enters only with a code typed on a device you already trust. The 24 recovery words give at most a device still to confirm, never trust. Orders that destroy or detach a device count only with enough of your devices behind them. The decoy identity looks and behaves like a real one.
- **It hides what it holds.** Every identity sits in a slot of the same shape as the noise slots around it, and the noise grows by doubling: without the passwords nobody can tell how many identities a file holds, or which slot is real. Contacts sit in placeholders that grow the same way, and every contact added to a real identity adds an invented one to the decoy, so the decoy's address book grows with the real one. A slot never shrinks: deleting contacts or destroying identities leaves the file the same size.
- **It hides what it does.** Your devices keep each other up to date with updates of fixed size. Every device receives them, whether it hosts that identity or not. Empty updates go out at random times, and nobody can tell them apart from real ones they cannot open. Whoever watches the traffic, or holds one of your devices, cannot tell what changed, which identity changed, or how many devices share it.

---

## Who this isn't for

This isn't a tool for planning a night out with friends, booking a table, or sending memes to the family group chat, for that, [other messengers](https://neutrinobuilder.github.io/neutrino/messenger-comparison.html) already exist, with calls, stickers, channels, bots. Neutrino has none of that, and it's not an oversight: every extra feature is one more place where metadata can leak out. If you need an app that does everything, you're not the audience for this project.

It's built for people who have a concrete reason not to trust a middleman company, journalists with sources to protect, people working in contexts where communications are monitored, anyone who simply rejects, as a matter of principle, the idea that a third party should be able to read or store their conversations. Fewer features, smaller attack surface: it's a deliberate tradeoff, not unfinished work.

---

## Why Neutrino

Imagine you want to talk privately, without using third-party services or third-party tools because you don't want anyone to be able to read or store your messages.

With this program, every participant installs the program on their own computer or phone and gets their own identity: a network address, a Tor `.onion` address by default, or an I2P `.b32.i2p` address if you choose that network instead, similar to a web address but one that reveals neither the physical location of the device nor its IP. Two people who want to talk exchange this address once, out of band (in person, via another app, by phone), the same way you'd exchange a phone number. From then on, either of them can invite the other into a private room by name: the app authenticates that specific person behind the scenes, there's no shared password anyone else could reuse to get in.

From that moment on you can write as in a normal chat, but eight important things happen that set it apart from all the others:

1. **Messages are encrypted on your device before they even leave**: the device acting as the meeting point receives only incomprehensible data it cannot read, even if it wanted to. It holds only the users' public keys, never their private ones.
2. **No one knows where you physically are**: the connection goes through Tor, or I2P if you choose that network instead. Participants don't see anyone else's IP, and anyone observing the network cannot tell who is talking to whom.
3. **No intermediary stores anything**: there is no external server. The room lives on the device of whoever opened it: when it's turned off, everything disappears. No archive, no database, no company to ask for your data.
4. **The encryption keys change with every message**: even if someone managed to record today's encrypted traffic, they could not decrypt past messages: every message uses a unique key derived from an HMAC chain that only moves forward, never back. The entire chain is regenerated from scratch every 25 messages or every 5 minutes, whichever comes first (default settings).
5. **You can verify who you're really talking to**: every contact has a security code (40 base62 characters), computed from both identities involved, available on request. Compare it with the other person over a different channel, phone, video, in person: if it matches, you know for certain the keys haven't been swapped by anyone.
6. **The main client is text-based**: no graphical app is required, you use it like a text command; built for people who work on servers or want an essential, controllable tool. It runs on Android too, via Termux (same binary, no differences). A separate native Android app with a graphical interface (APK), speaking the same protocol, ships with the releases too.
7. **Built to resist tomorrow's computers, not just today's**: the connection setup and key exchange already combine classical and post-quantum cryptography (X25519 + ML-KEM-768). Even if someone recorded your encrypted traffic today, a future quantum computer couldn't decrypt it retroactively.
8. **If a device gets seized, you have an out**: your other devices can cut it off, your contacts are told it can no longer be trusted, and a key that may be in the wrong hands can be replaced. Every keystore also has a decoy identity with its own password: typed under coercion, it opens an ordinary-looking identity and silently destroys the real one, whoever is forcing you sees a normal login. See [Built for an active attacker](#built-for-an-active-attacker).

In short: it's like organizing a secret meeting in a windowless room, where everyone enters through a different tunnel, the walls record nothing, and no one on the outside can know who's inside, what's said, or what's shared, payments included, once the wallet in the roadmap ships.

### Addressing Tor skepticism

You'll hear this a lot: "Tor doesn't really protect you," "they can identify anyone who uses it." Here's the accurate picture, not the folklore version.

Tor's own threat model is explicit about what it defends against: a *local* observer, a single ISP, a single relay, a single network operator, who sees only one side of your connection. In a normal circuit, no single party ever sees both who you are and what you're connecting to.

What can genuinely happen, under specific and demanding conditions, is a **traffic correlation attack**: an adversary able to observe or control network traffic at *both* ends of a circuit at the same time can statistically match timing patterns and conclude the two are part of the same conversation. That requires visibility most attackers don't have, relays positioned at both ends, or control of internet infrastructure a connection happens to cross twice. It's realistic for a handful of state-level actors, not for a curious ISP, an employer, or an opportunistic attacker.

Even then, it's a **confirmation, not an identification**: it only works against someone the attacker has already singled out and can watch from both sides, it doesn't hand over a name out of an anonymous connection. The real-world cases where Tor users were unmasked almost always trace back to something else entirely: outdated software with a known, patched bug, a mistake made outside Tor (logging into a real account, an application-level leak), or a compromised device, not a break of the Tor network itself.

Two things specific to Neutrino narrow this further. It only uses Tor/I2P **hidden services**: there's no exit node anywhere in the path, so the entire class of exit-node attacks that affects browsing the ordinary web through Tor doesn't apply here at all. And there's nothing to correlate after the fact: no server stores messages, connections, or metadata anywhere, a successful correlation attack only ever tells an attacker "these two addresses are talking right now," never what was said, and only for as long as they're actively watching.

None of this means "unbreakable", it means the realistic bar is a resourced, targeted adversary who already suspects you specifically, not a dragnet that unmasks random Tor users. Match your operational security to that bar, not to the folklore version.

---

## Built for an active attacker

Most private messengers protect a message while it travels and assume the device at each end stays yours. Neutrino assumes it may not. The question it is designed around is what an attacker gets when they hold one of your devices, your passwords or your 24 recovery words, and how you take your identity back.

**Your devices vouch for each other.** An identity can live on one device or on several. Each device has its own key, certified by the identity and confirmed by the other devices; your contacts accept a device only when enough of your devices confirm it. With one device, Neutrino tells you plainly what a loss or a theft would cost; as you add devices, it tells you what they now protect you from, and how many are still missing to resist the theft of a device together with its passwords. You are never asked how many devices you have: Neutrino knows it.

**A lost or seized device can be cut off.** From any other device you say what happened to it: no longer in use or broken but in your hands, or lost or seized, with the time it left your hands. Once enough of your devices agree, your contacts stop accepting it, and any device it brought in after that time has to be confirmed again. While the removal is incomplete, your contacts see the device as contested, and if it speaks they see you in danger. A device that stops renewing its certificate expires on its own.

**Coercion has an exit.** Every file holds a decoy identity with its own password: typed under coercion, it opens an ordinary-looking identity and destroys the real ones in place, and whoever is watching sees a normal login. A device that destroys itself, by the decoy password, a timer, a USB trigger or a command, sends its own revocation to your contacts and your other devices on the way out. Your other devices can also order a remote wipe, valid only when enough of them sign it.

**Your 24 words are not enough on their own.** A backup restores your identity and your address book, but joining your other devices also takes the network password of the device that made the backup. With the words alone, an attacker gets a device your contacts see as unconfirmed, and you in danger: it cannot remove your devices, replace your key or enter your rooms, which admit only valid devices.

**If the key itself is compromised, you replace it.** A new identity key comes with 24 new words, is handed only to the devices you say are still in use, and is announced to your contacts confirmed by your devices. With enough of them, contacts switch over on their own; otherwise, or when two new keys compete, each contact picks the right one by comparing a security code with you out of band, never through Neutrino.

**Even with every device gone, you start again.** Restoring with no other device left, Neutrino gathers from your contacts the devices they know of yours, asks you the state of each one, and either replaces the key, if one may be in someone else's hands, or has your contacts confirm the new device by comparing its fingerprint with you.

**Your contacts are never silently fooled.** Whenever someone other than you might be speaking as you, your contacts see you in danger: in their address book, and as a fixed notice in every room you share, where the first message they write asks them to verify you first. The conversation is never blocked; the decision stays with them.

---

## Quickstart

**Requirements:** Linux x86-64/arm64, or Android: the native app (APK, Android 8.0 or later) or the Linux binary via Termux (arm64). Tor and I2P are both included, nothing separate to install. macOS builds (Intel and Apple Silicon) are in testing, not distributed yet. Windows has no official build yet.

**Prebuilt binaries:** grab the latest release for your platform from the [Releases page](https://github.com/neutrinobuilder/neutrino/releases), every binary is signed with key `0x6BE2C8ABD7701EB4`, see the [User Manual](docs/user-manual.md#verifying-the-authenticity-of-the-downloaded-binary) for how to verify it before running it. The Android APKs are also signed with the project's Android key, see [Installing and verifying the APK](docs/user-manual.md#installing-and-verifying-the-apk).

**Building from source instead** requires [Go](https://go.dev/dl), the version on the `go` line of `go.mod`. Two ways, depending on what you need:

*Quick build, to run it:*

```
git clone https://github.com/neutrinobuilder/neutrino.git
cd neutrino
go build -o neutrino ./cmd/
./neutrino
```

A working binary for your machine, Tor and i2pd included: the repository carries them already built for Linux amd64 and arm64, nothing else to install. It is not byte-identical to the released binary, because build paths and flags differ.

*Release build, to verify a release:*

```
git clone https://github.com/neutrinobuilder/neutrino.git && cd neutrino
git checkout v<version>
bash build_neutrino.sh ux        # Linux amd64; ux-arm for arm64
bash build_neutrino.sh apk       # Android APKs, needs Docker
```

The same command that builds the releases: a static binary with fixed build flags, saved in `dist/` under the release name. Built from the release tag with the same Go version, it is byte-for-byte identical to the published binary minus its appended signature. This is how you check that a release matches its source; the steps are in the User Manual, "Verifying that the binary matches the source".

An APK built this way is signed with a key generated on your machine, not with the project's Android key: it installs, but it cannot update the official app (Technical Manual, "Android app").

Both ways use the Tor and i2pd binaries in the repository. Rebuilding those from source too (`bash build_neutrino.sh tor` and `i2p`, which need Docker) is covered in the Technical Manual, "Reproducible builds".

The first launch runs a short guided setup (language, username, file and identity passwords, decoy identity, device name). From the second launch on, `./neutrino` asks for the two passwords. Every launch then opens the interface with a connection popup, showing the network and the Tor bridges, and connects when you press Enter; Esc stays without network, and everything that needs none already works. Inside the interface, `/cnt-show-qr` shows your identity as a QR code, the one to share with your contacts.

By default it connects over Tor. To use I2P instead, press `r` in the connection popup: the choice is kept for the next launches. See the User Manual for platform-specific notes.

Everything past this point, adding contacts, creating rooms, file transfer, backup and multi-device sync, the full command reference, is in the **[User Manual](docs/user-manual.md)**.

---

## Languages

The interface is available in English, Italian, French, German, Spanish, Romanian and Russian. The translations other than English were produced with automated tools and have not yet been reviewed by native speakers: expect errors and imprecise nuances, especially where a sentence carries technical meaning.

Some words are intentionally left in English in every language:

- protocol and field names (`session_pub`, `msg_id`, `sender_key`, `graph_news`…)
- product and network names (Tor, I2P, Neutrino, OpenPGP, Termux…)
- cryptographic algorithms (ML-KEM, ML-DSA, AES-256-GCM, X25519, Ed25519, HKDF, Argon2id, BIP-39…)
- URI schemes and prefixes (`nu://`, `DEV:`)
- slash commands (`/cnt-add`, `/grp-invite`…), never translated, not even in labels
- computing terms in common use (keystore, handshake, backup, hidden service, WebSocket, QR code, timeout…)
- file names and command-line options (`config.json`, `tor_bridges`, `--camera`…)

Command names are always in English; only their descriptions are translated.

Corrections are welcome: if you're a native speaker and spot a wrong or awkward translation, open an issue with the language, the text as shown and your suggested wording.

---

## Documentation

|                                                       |                                                                                                      |
| ----------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| **[User Manual](docs/user-manual.md)**                     | Day-to-day usage: contacts, rooms, file transfer, backup & restore, multi-device sync, every command |
| **[Termux Manual](docs/termux-manual.md)**                 | Running the same binary on Android via Termux: install, updates, background/battery, autostart       |
| **[Technical Manual](docs/technical-manual.md)**           | Architecture, protocol, module layout, wire format                                                   |
| **[Cryptography Manual](docs/cryptography-manual.md)**     | Threat model, handshake, ratchets, hybrid post-quantum cryptography, key derivation                  |
| **[Requirements](docs/requirements.md)**                   | The 27 requirements every design choice and every line of code must meet, and how each is met        |
| **[Key Model Gamebook](https://neutrinobuilder.github.io/neutrino/key-model-gamebook.html)** | The key model as a gamebook: lost, broken and seized devices, coercion, stolen words, step by step |
| **[Messenger Comparison](https://neutrinobuilder.github.io/neutrino/messenger-comparison.html)** | How Neutrino compares to Signal, Session, Briar, SimpleX, and others                                 |

---

## Roadmap

- **Linux and Android**: further capabilities in active development:
  - **Message Box**: store-and-forward delivery for contacts who are offline when you write to them.
  - **Auto-update**: built-in signed update mechanism, no manual download needed.
  - **Location sharing**: optional, encrypted, via OpenStreetMap, with explicit expiry.
- **macOS**: same TUI binary as Linux (Intel and Apple Silicon), already built; live testing still to be done.
- **Windows**: native build, currently under evaluation.
- **Cryptocurrency wallet**: native send/receive for Bitcoin (Silent Payment) and Monero, over the same encrypted channel:
  - **Dice-based seed generation**: optional physical-entropy alternative for wallet key material, for anyone who doesn't want to trust a software RNG.
- **Uncharted territory**: further capabilities in active development that, as far as we know, no other project combines with an E2E messenger and a built-in wallet:
  - **Off-grid communication**: Bluetooth mesh for short range, RF for long range, for when there's no internet at all.

---

## iOS

A full Neutrino on iOS isn't possible, for reasons outside the project's control:

- **Every Neutrino device is also a server.** It keeps its own onion (or I2P) address reachable, hosts the rooms it opens and receives invitations and messages directly. iOS suspends apps shortly after they leave the foreground and allows no long-running network service in the background, so an iPhone would be reachable only while the app is open.
- **Tor and I2P run as separate processes.** Neutrino starts its embedded `tor`/`i2pd` as child processes; iOS doesn't let an app start other processes.
- **Distribution requires an identified developer.** iOS apps can only be distributed through Apple's channels, signed with a paid Apple Developer account tied to a verified identity, incompatible with a project developed pseudonymously and distributed outside app stores.

The project will therefore never distribute an iOS app, not even a reduced client. Anyone else can build one from the published source under their own developer identity, though publishing an AGPL-licensed app on Apple's App Store is itself contested, since the FSF considers the App Store terms incompatible with the AGPL. Any such app is made, signed and controlled by its publisher, who can ship a modified update at any time, not by this project, and can't be checked against the published source the way the Linux releases can. The technical limits above would apply to it too.

Only the source code and the releases published in this repository follow the anonymity and security requirements the project sets for itself. Any fork, port or rebuilt app distributed elsewhere, on iOS or any other platform, is not an official release of Neutrino, whatever name it uses.

---

## Support the project

Neutrino is free and will stay free, no ads, no telemetry, no paid tiers for the core project.

### Donations

If it's useful to you, donations fund the roadmap above.

- **Monero (XMR):** `847SCVXhrY9SKo1F1PmHkGCVefaFBJhNx5hffzyyS94CWVyZZC3ucPQTZifzE6Mp9EGXX7swUUDiWRBmUZNL35gDPd3ZCFq`
- **Bitcoin (Silent Payment):** `sp1qqfklyysv0tjykvvtqmygwfqmeegm2n2qz6w6693he22599p9pz9tsqj3hnhedvyt6eqcekd8ngllt0r2cuhkmv50akqa6t3pnusnkvdawys0mgfa`
- **Bitcoin (regular):** `bc1qm8pqrc4xhj2tyxnymn2v4zkfkkpn8egnu2qmv6`

### Sponsors

Neutrino is developed pseudonymously, and its developers will not be identified. Support is therefore accepted only in forms that don't require it: cryptocurrency, to the addresses above. Organizations that cannot fund the project directly for this reason, but are interested in it, can fund an independent security audit instead: the sponsor commissions and pays the auditing firm directly, and the results are published here (see [Security audits](#security-audits)). Organizations that want to fund a specific item of the [Roadmap](#roadmap), the off-grid communication work and the Bitcoin/Monero wallet are natural candidates, can get in touch first to agree on it.

Support never buys influence: no sponsor gets a say in the cryptographic design, telemetry, privileged access, or any change that would weaken users' security. Sponsors are acknowledged by name only, if they wish, no logos, no tracking.

Contact: `neutrino-contact.unaligned609@simplelogin.com`, please encrypt with the project's OpenPGP key: [neutrino-key.asc](neutrino-key.asc) in this repository, also published on [keys.openpgp.org](https://keys.openpgp.org/search?q=D5FBB1399E94EC334D25A0D56BE2C8ABD7701EB4). Before using it, check that both copies show the same fingerprint, `D5FB B139 9E94 EC33 4D25  A0D5 6BE2 C8AB D770 1EB4`, the one in this file alone isn't proof.

### Security audits

Independent audits and code review are welcome, everything here is meant to be checked, not taken on faith. Audits can also be sponsored (see [Sponsors](#sponsors)). The most valuable scope is the protocol and its implementation: handshake, SenderKey and DH ratchets, hybrid post-quantum key exchange, keystore encryption and the self-destruct paths. Start from the [Cryptography Manual](docs/cryptography-manual.md) and the [Technical Manual](docs/technical-manual.md).

Report vulnerabilities privately through GitHub's **Report a vulnerability** button (Security tab), never in a public issue, see [SECURITY.md](SECURITY.md).

**Audits:** none yet.

---

## License

Neutrino is free software, licensed under the [GNU Affero General Public License v3.0](LICENSE) or (at your option) any later version (AGPL-3.0-or-later). If you run a modified version of Neutrino as a network service, the AGPL requires you to make your modified source available to the people using that service.

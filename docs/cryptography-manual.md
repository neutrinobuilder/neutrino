# Cryptography Manual, Neutrino

Reference document on **all** cryptographic primitives and protocols used in Neutrino: what they do, why they were chosen, where they are implemented, which attacks they mitigate. For the application flow (commands, TUI, wizard) see `user-manual.md`; for the non-cryptographic internal architecture see `technical-manual.md`; for the requirements every mechanism below must meet see `requirements.md`.

Reference convention: references name the source file and the function or type involved.

---

## 1. Threat model

**What Neutrino protects:**
- The content of messages and files in transit: only the members of a room read them (the host is one of them), never the network.
- Traffic metadata against external network observers (via Tor or I2P: no one sees who is talking to whom, or from where).
- Data at rest on disk (encrypted keystore, §11).
- The identity against the loss, theft or seizure of a device, even with its passwords: the devices of an identity certify each other, and a contact accepts a change (a new device, a removal, a new identity key) only with the signatures of enough devices it already knows (§7, §8).
- Coercion: a decoy identity opened under duress destroys the real ones (§11.1).

**What it does NOT protect (known limits, not bugs):**
- **The initial identity exchange (QR or URI).** A falsified first card is the structural limit of every TOFU system (Signal, WhatsApp and every direct-exchange web of trust share it). The defense is a human comparison of the safety number over a channel independent of the card (`/sec-verify`, §9).
- **A compromised endpoint while it is in the attacker's hands and unknown to the user.** A device seized with its passwords behaves like a device of the user until the user removes it (§8); no transport cryptography helps before that.
- **More seized devices than the threshold allows.** The model withstands S−1 devices seized with their passwords, where S is the threshold (§7.3); with S or more, the attacker can do what the user can, and contacts see the conflict as danger.
- **Timing correlation by an observer who controls both ends of a Tor or I2P path**, a known limit of the anonymity networks, not solvable at the application layer.

**RAM-only principle:** messages never touch disk (neither client side nor relay side) and disappear when the room is closed. The only persistent state is the keystore (identities, contacts, groups, device graphs), encrypted at rest (§11).

---

## 2. Identity: the root, the devices, the addresses

An identity is a **root** plus one **device key** on each device hosting it. There is no certificate authority and no directory: the root *is* the identity, and each device proves it belongs to it with a certificate signed by the root.

**Every signature is hybrid, both halves mandatory.** A signing key is an Ed25519 key plus an ML-DSA-65 key (FIPS 204, `github.com/cloudflare/circl/sign/mldsa/mldsa65`). A signature (`keymodel.HybridSig`) carries both, and is refused if either half fails (`internal/keymodel/sig.go`). Whoever breaks only one of the two algorithms forges nothing. Every signed message is built by a constructor of `internal/keymodel` with its own label and length-prefixed fields (`newEncoder`, domain `"neutrino-keymodel-v1"`), so a signature for one purpose is never valid for another.

**Key IDs.** A public key is identified by `KeyID = SHA-256` over all its public parts (`HybridPub.ID`, `DevicePub.ID`, `RootPub.ID`).

### 2.1 Root

```
seed      = 32 bytes, encoded as the 24 BIP-39 words
material  = HKDF-SHA256(seed, info = "neutrino-root-v1") → ML-DSA-65 seed ‖ 32 bytes
root sign = Ed25519(seed) + ML-DSA-65(ML-DSA-65 seed)
root knock = X25519(32 bytes)
```
(`keymodel.RootFromSeed`, `internal/keymodel/root.go`.) The whole root comes from the 24 words: a restore rebuilds it exactly. Its Ed25519 public key is the identity key contacts know (card, URI, QR) and the input of the safety number (§9). The root signs device certificates, the identity's threshold and the substitution of the root itself (§8.4); its X25519 half (`KnockX25519`) produces the tag of a knock sent by a device contacts do not know yet (§6.2).

**BIP-39 encoding.** The 32-byte seed is encoded as 24 BIP-39 mnemonic words (`internal/keystore/backup.go`, `Mnemonic()`/`SeedFromMnemonic()`), the same wordlist used by hardware wallets. Whoever holds the words rebuilds the root, but not the devices: see §8.3 for what a device restored from the words alone can and cannot do.

### 2.2 Device key, one per identity on each device

```
signing    = Ed25519 + ML-DSA-65            (random)
encryption = X25519 + ML-KEM-768            (random, FIPS 203)
```
(`keymodel.GenerateDeviceKey`, `internal/keymodel/devicekey.go`.) Generated at random on each device for each identity it hosts, never derived from the root or from another identity's key: two identities on the same device share no key and no address (requirement 2). It signs everything the device sends for the identity (handshakes, messages, file announces, knocks, renewals, removal requests) and decrypts what is sealed to it:

```
DevicePub.Seal(m) = HybridECIES(X25519 pub, ML-KEM-768 pub, m)      (§5.1)
```

**Addresses.** Each device publishes its own hidden service for the identity, at the address of its device key (`transport.AddressOf`):
- **Tor v3**: `.onion` from the device's Ed25519 public key, the standard Tor v3 formula (`checksum = SHA3-256(".onion checksum" ‖ pubkey ‖ 0x03)[:2]`, `address = base32(pubkey ‖ checksum ‖ 0x03)`, `shared.OnionAddressFromPub`).
- **I2P**: `.b32.i2p` from a destination built of the device's Ed25519 signing key and its own X25519 encryption key (`shared.I2PAddressFromKeys`), `base32(SHA-256(destination))`. The padding bytes of the destination's fixed binary format are derived deterministically from the keys, so the address never changes on reconstruction.

Anyone who knows a device's public key computes its address, with no DNS and no directory.

### 2.3 Device certificate and card

```
DeviceCert = { root ID, device public key, issued,
               root signature of CertMsg,
               endorsements: signatures of other devices of the identity on the same CertMsg }
```
(`keymodel.IssueCert`, `DeviceCert.Endorse`, `internal/keymodel/cert.go`.) A **card** (`keymodel.Card`) is the root, the certificates of the identity's devices and which one shows it; the URI and the QR code carry the root and the certificate of the device showing them only (requirement 27), and the full list reaches a contact once the contact is mutual.

---

## 3. Transport: Tor or I2P + WebSocket, never TLS

Every device publishes a hidden service (Tor v3) or a destination (I2P) and communicates over WebSocket (`/ws/chat`). Tor and I2P already provide channel encryption and authentication at the transport layer, so **all** connections use plain `ws://`, not `wss://`: TLS on top would add attack surface (certificates to manage) and no real security. The server never configures a TLS listener (`internal/server/server.go`).

Two modes, both over `ws://` (`internal/client/client.go`, `Connect()`):
- **Toward a contact's device**: through Tor or I2P (`SetDialer`), at that device's address.
- **Toward one's own room**: a local loopback connection on the address Tor or I2P forwards the hidden service to; never a LAN fallback toward a remote peer.

---

## 4. Room handshake (`ClientHello` / `ServerHello`)

**What.** The first two JSON messages on every WebSocket connection, before any application message. They carry the whole admission and key exchange: there is no separate HTTP authentication endpoint.

**Where:** `internal/shared/handshake.go` (structs, `HandshakeVersion` 6), `internal/client/handshake.go` (`DoClientHandshake`), `internal/server/handshake.go` (`DoServerHandshake`), messages in `internal/keymodel/room.go`.

### 4.1 Admission by device, signed both ways

```
ClientHello = { room_id, nonce_client, session_pub (X25519), mlkem_pub (ML-KEM-768),
                username, ecies_pub, device, chain, sig }
sig         = device signature of ClientHelloMsg(room_id, nonce_client, session_pub, mlkem_pub, ecies_pub, username)

ServerHello = { nonce_server, session_pub, mlkem_ciphertext, device, sig }
sig         = host device signature of ServerHelloMsg(room_id, nonce_client, nonce_server,
                                                      session_pub_client, session_pub_server, mlkem_ciphertext)
```

**Host side.** The host checks the client's hybrid signature against the device it presents, then authorizes the device (`Keystore.AuthorizeDevice`): it must be a **valid** device, in the host's own graph of that identity (the host's own identity, or one of its contacts), after adding the certificates the client brought in `chain`. A device to confirm, contested and speaking, revoked or expired does not enter. Then the identity must be a member the host invited to `room_id`; the member's label is the one the host chose at invite time, never the self-declared `username`. A member is identified by its root identity key, never by name.

**Client side.** The client checks the host's signature against the device in `ServerHello` and enters only if that device is a valid device of the identity it meant to reach (`DeviceAuth.VerifyHost`).

**Members shown to each other.** In a group, the host passes the other members, for each member, only its root and the certificate of the device it is connected with (`keymodel.Member`); a member that is a contact checks that device against its own graph of that identity (`Keystore.VerifyMember`), a member that is not accepts the host's check. This data stays in RAM, bound to the room (requirement 27).

**While the room is open.** The host expels a device that stops being valid (removed, revoked, root substituted without it) and rotates its sender key (§5); a member whose host device stops being valid leaves the room (`Client.HostStillValid`), after warning the other members (§6.4).

### 4.2 Ephemeral key exchange, hybrid X25519 + ML-KEM-768

Every connection generates an ephemeral X25519 key pair on both sides, and the client an ephemeral ML-KEM-768 key pair; the server encapsulates against `ClientHello.mlkem_pub`:
```
mlkem_ss    = ML-KEM-768(ClientHello.mlkem_pub)          // Encapsulate on the server, Decapsulate on the client
combined_ss = mlkem_ss ‖ ECDH(session_priv, remote_session_pub)
session_key = HKDF-SHA256(combined_ss,
                          salt = nonce_client ‖ nonce_server ‖ session_pub_client ‖ session_pub_server,
                          info = "neutrino-session-x25519-mlkem768-v1")
```
(`shared.DeriveSessionKey`.)

**Why the transcript is in the salt.** Including both session public keys binds the key to that pair of endpoints, against relay and key-confusion attacks. **Forward secrecy:** the ephemeral keys are discarded when the connection closes; a later theft of device keys does not decrypt recorded sessions.

**Why hybrid, and why `mlkem_ss` first.** Against "harvest now, decrypt later": the session key stays secret as long as **at least one** of the two problems remains hard. The `mlkem_ss ‖ dh_secret` order follows TLS 1.3's `X25519MLKEM768` (`draft-ietf-tls-ecdhe-mlkem`), which puts the FIPS-approved algorithm's secret first (NIST SP 800-56Cr2). Sizes: encapsulation key 1184 bytes, ciphertext 1088 bytes, shared secret 32 bytes.

**Mandatory, no fallback.** A peer that omits the ML-KEM fields, or speaks another `HandshakeVersion`, is refused.

---

## 5. Messages in a room, "Sender Key" pattern

**What.** Each client generates a random 32-byte `senderKey` on connection, delivered to each other member individually with hybrid ECIES (§5.1), never in the clear, never to the server. From it a one-way symmetric HMAC ratchet:

```
chain_key₀   = HKDF-SHA256(senderKey, info="neutrino-chain-v1")     // InitChainKey
key_id       = HMAC-SHA256(senderKey, "neutrino-key-id-v1")[:4]     // DeriveKeyID

// on every message (DeriveChainStep):
msg_key       = HMAC-SHA256(chain_keyₙ, 0x01)   // encrypts exactly one message
chain_keyₙ₊₁ = HMAC-SHA256(chain_keyₙ, 0x02)   // one-way step
```

**Content inside the ciphertext.** Display name, text and the optional reply reference `rt` (§5.4) are packed inside the ciphertext (`sealedMsg`); the frame carries in the clear only `{text: <ciphertext>, idx, kid, mseq, msg_id, sig}`. The host is a member of the room: it relays every frame with the sender's session ID, and decrypts the messages like every other member.

**One hybrid signature by the sender's device.** Every message carries, outside the ciphertext, the sender device's signature (`sig`, Ed25519 + ML-DSA-65) of:
```
RoomMsgMsg(room_id, kid, idx, mseq, msg_id, ciphertext)
```
(`keymodel.RoomMsgMsg`, `Client.sealOut`.) Every member checks it against the device the host showed for the sender (§4.1, `Client.VerifyMsg`): one signature, verifiable by every member, bound to the room and to the ratchet position, so it cannot be moved to another room or another step. A message whose signature arrives before the sender's device is known is shown as pending and verified as soon as it is.

**AES-256-GCM with AAD.** Each message is encrypted under `msg_key` with the index `idx` (8 bytes big-endian) as additional authenticated data: a message cannot be accepted under another `idx`, which blocks replay and silent reordering.

**Forward secrecy and rotation.** Whoever obtains the current `chain_key` cannot recompute earlier `msg_key`s. `RotateSenderKey` regenerates everything and zeroes the old state; it fires on the first of: a message budget (default 25, `sender_key_message_budget`), a time backstop (default 5 minutes, `sender_key_interval`), the user's `/grp-reconnect`, the expulsion of a device. The new key goes to each peer over the reliable channel (§5.3); while a peer still has unconfirmed messages of the previous generation, its delivery waits for that queue to drain, otherwise the peer would discard the old chain it still needs. The rotation triggered by the message TTL (§5.3) sends the new key to every peer at once, because every unconfirmed message is re-encrypted under it.

**Strict ordering, never a fast-forward.** `DecryptMsg` advances by **exactly one step** and refuses any other `idx`: a lower one is a duplicate (acknowledged again, never re-applied), a higher one waits in a buffer until its turn. Skipping ahead is never possible: in two-member rooms each step depends on the DH mix of the previous message (§5.2).

### 5.1 Hybrid ECIES, sender_key and sealed items

```
eph_priv, eph_pub  = X25519.GenerateKey()
dh_secret          = ECDH(eph_priv, recipient_x25519_pub)
mlkem_ss, mlkem_ct = ML-KEM-768.Encapsulate(recipient_mlkem_pub)
channel_key        = HKDF-SHA256(mlkem_ss ‖ dh_secret, info = "neutrino-ecies-x25519-mlkem768-v1:" ‖ eph_pub ‖ recipient_pub)
wire               = eph_pub[32] ‖ mlkem_ct[1088] ‖ AES-256-GCM(channel_key, plaintext)
```
(`shared.HybridECIESEncrypt`/`HybridECIESDecrypt`.) Used for:
- **the `senderKey`**, toward the recipient's ephemeral session keys of the handshake (`session_pub`, `mlkem_pub`, relayed by the host in `init`/`user_joined`): no third key pair, an ML-KEM encapsulation key safely receives encapsulations from several parties;
- **anything sealed to a device** (`DevicePub.Seal`): knocks (§6), a file's name, size and key (§5.5), the new root sent to sibling devices (§8.4).

### 5.2 DH ratchet for two-member rooms, post-compromise security

**Why.** The ratchet of §5 gives forward secrecy but not post-compromise security: whoever obtains `chain_key` reads every later message until a rotation. In a room with **exactly two members** a DH ratchet is incorporated into the same state, rebuilding the two components of the Double Ratchet on top of SenderKey, with no new frame on the wire.

**When.** `Client.ratchetDH`, decided once when the room is created from its member count (`cmdInvite`, `cmdJoin`, `cmdRecall` with two members). For N>2 it stays pure SenderKey.

**What.** `sealedMsg` carries two more fields, inside the ciphertext:
```
dh   = base64(my_eph.pub)              // current ephemeral X25519, renewed on every send
dhr  = EphID(known_peer_eph.pub)       // which of the peer's ephemerals was mixed in
```
At step n, once a peer ephemeral is known:
```
dh_shared     = ECDH(my_eph.priv, known_peer_eph.pub)
msg_key       = HMAC-SHA256(chain_keyₙ, 0x01)
chain_keyₙ₊₁ = HMAC-SHA256(chain_keyₙ, dh_shared ‖ 0x02)    // DeriveChainStepDH
```
Each retired ephemeral stays in `outEphRing` until the peer references a newer one (`pruneOutEphBefore`), and never beyond twice the message TTL (`expireOutEph`); a sender key rotation does not empty it. A message whose `dhr` references an ephemeral no longer held is refused without advancing the chain and without an ack: the sender re-encrypts it past the TTL (§5.3).

**Guarantee and limits.** An attacker who steals `chain_keyₙ` reads one more message, then loses the chain: the next step needs an ephemeral private key generated after the theft. The guarantee is about an instantaneous theft of state, not persistent access to the device, a limit of every ratchet including Signal's. `dh`/`dhr` are authenticated by AES-256-GCM under `msg_key`.

### 5.3 Reliable delivery and numbering

Not a cryptographic mechanism, but the reason the ratchet can afford strict ordering. Every message carries, in the clear:
- `mseq`, the sender's own counter, never reset by a rotation;
- `gseq`, the room's counter, assigned by the server on arrival, deduplicated by `msg_id`, shown as `#N`.

A message not confirmed in time (default 20 s, doubling) is repeated **byte for byte**, never re-encrypted as a new step. Past the message TTL (`message_ttl`, default 3 minutes) without a confirmation from a connected recipient, the sender rotates its sender key, sends it to every peer at once, and re-encrypts **every** unconfirmed message under the new generation, in order, with the same `msg_id` and `mseq`; the server keeps the `gseq` already assigned and replaces the queued copy; a recipient shows each `msg_id` once. A message that fails to decrypt is neither shown nor acknowledged: the missing ack triggers the re-encryption.

The server keeps one FIFO queue per known member of the room (by root identity key, offline members included), with the same retry scheme, and kicks (never bans) a connected member that saturates it. The sender is a member like any other: it receives its own message back (self-echo), recognizes it by `msg_id` from the plaintext it kept (`sentTexts`), never running it through the reception ratchet, and confirms it to the server (`self_relay_ack`).

### 5.4 Explicit reply reference

`sealedMsg.rt` references the `gseq` of a message already shown (`/grp-msg N`), chosen by the user, never inferred from arrival times, and travels inside the ciphertext.

### 5.5 Files and contact cards, targeted multicast

`/grp-file-send` and `/grp-contact-send` route a payload to chosen members only (`Hub.MulticastBytes`): the frame carries `to_user_ids` in the clear, because the relay must route it, a deliberate trade-off against sending everything to the whole room.

- **Content**: packed (§5.6), then encrypted once with a random `fileKey` (AES-256-GCM).
- **Name, size and `fileKey`**: sealed **separately to each recipient's device** (`Client.SealForMember`, `DevicePub.Seal`, hybrid, §5.1), one envelope per recipient (`FileOfferEnvelope.MetaBlob`); the server never learns them, and the size limit is applied by the sender only.
- **Authenticity before the transfer**: a light `file_announce` frame carries `hash = SHA-256(ciphertext)` and the sender device's hybrid signature of `FileAnnounceMsg(room_id, transfer_id, hash, ts)`, checked by each recipient against the sender's device before any byte of the file moves. On completion only `SHA-256(received ciphertext) == hash` is checked: a mismatch is corruption or tampering in transit.

A contact card is a file of a special kind: same encryption, routing and checks.

### 5.6 Pre-compression (XZ/LZMA2)

Before encryption, `shared.PackData` tries LZMA2/XZ and keeps the smaller of compressed and raw, with a one-byte marker that `UnpackData` reverses. The file is entirely secret, not mixed with attacker-controlled data, so compression oracles (CRIME/BREACH) do not apply. Can be disabled (`strong_compression_enabled`).

---

## 6. Knocks, device to device

**What.** A knock is a single message posted to `POST /knock` of a device: invitations, probes and their answers, renewals, removals, root substitution, sibling synchronization, the notice of a member in danger. It can reach a device whose owner is offline in a room sense, because it is sealed to that device's long-lived key, not to a session.

### 6.1 Envelope

```
inner    = { from: sender DevicePub, chain, renewal, news, forward, substitution,
             to: recipient KeyID, ts, body,
             sig: sender device signature of KnockMsg(to, ts, body) }
payload  = DevicePub(recipient).Seal(json(inner))                   // hybrid, §5.1
envelope = { tag, payload }
```
(`keymodel.SealKnock`, `TagIndex.Open`, `internal/keymodel/knock.go`; keystore side `Keystore.SealKnockTo`/`OpenKnock`, `internal/keystore/model_knock.go`.) The recipient checks that the knock is addressed to it, the sender device's hybrid signature, and that the sender is a valid device of the identity the tag names, after adding the certificates and the renewal it carries. The identity and device fields of the payload are always set from the checked sender, never taken as declared.

### 6.2 Tag, filtering before decryption

```
device tag = HMAC-SHA256(X25519(sender device enc key, recipient device enc key), "neutrino-knock-device-v1")
root tag   = HMAC-SHA256(X25519(sender root knock key, recipient device enc key), "neutrino-knock-root-v1")
```
Symmetric by construction (`ECDH(a, B) = ECDH(b, A)`): the recipient precomputes, once, the tag of every device it knows of itself and of its contacts, and of their roots (`TagIndex`). A knock whose tag matches nothing is dropped **before** any decryption. The root tag lets a device that the recipient does not know yet speak for its identity (a new device, a restored device): such a knock must carry a chain whose certificates put the sender in the identity's graph. The tag is the only X25519-only part of the protocol: it is a filter, not an encryption, and a forged tag still has to pass the hybrid decryption and signature.

**Only mutual contacts (requirement 11).** The index holds the devices and roots of the identity itself and of its contacts. The one exception: while a group is open, the devices of its members that are not contacts, registered from what the host showed (`Keystore.NoteRoomMember`), only for the notice of a member in danger (§6.4); any other knock from them is dropped, and the registration is dropped when the room closes.

**Same answer for everything.** An unknown tag, a knock from a device that is not valid, and a knock processed normally all get the same HTTP 202: the filter cannot be used to enumerate the address book.

### 6.3 Limit accepted

A knock is sealed to the recipient device's fixed key, so whoever steals that private key decrypts past knocks (never room messages, which use session keys). Knocks travel inside Tor or I2P, encrypted with ephemeral keys: recording them requires breaking that layer first.

### 6.4 Notice of a member in danger

A device that sees a member of an open room in danger (a contact in danger, or a contact whose device in that room is no longer valid, the host's included) sends a `member_danger` knock (`KnockPayload.Danger = {identity_pub, host}`) **directly** to the device each other member is connected with, sealed device to device (`Keystore.SealMemberDanger`), never through the host, which may be the device in danger and drop it. The receiver hears it only if both the sender and the member reported are members of that open room. A member that is not that identity's contact cannot tell a real removal from one forged with the root of a seized device, so it does not touch any device: it shows the member in danger in that room and asks whether to leave.

---

## 7. The device graph

**What.** Each holder (a sibling device, or a contact) keeps, for every identity it knows, a graph of that identity's devices (`keymodel.Graph`, `internal/keymodel/graph.go`): nodes are devices, an edge goes from each device that endorsed a certificate to the device it endorsed; the root signs every certificate and is not a node. The holder records with its **own** clock when it learned each device.

### 7.1 States

| State | Meaning |
|---|---|
| Valid | The holder accepts it. |
| To confirm | Entered with fewer valid endorsements than the threshold requires. Becomes valid with the missing endorsements, or with the out-of-band verification of its fingerprint (`ConfirmOutOfBand`). |
| Contested | A valid device asked to remove it, with fewer than S signatures. Still valid; if it speaks, the identity is shown in danger. |
| Revoked | Removed with S signatures, or by its own revocation. |
| Expired | Its last renewal ran out. Still known, still counted for the threshold; valid again when it renews. |

Validity is computed in topological order: a device is valid if its endorsers still valid are enough for the quorum. Recomputed at every entry, removal and declaration.

### 7.2 Renewal

```
Renewal = { root, device, written, until, device signature of RenewalMsg(root, device, written, until) }
```
Every device renews its own certificate, inside the probes it sends to its contacts. `until − written` is at most 30 days (`MaxRenewal`), fixed in the protocol, so a seized device cannot declare itself valid for years; a holder accepts a renewal only if `written` is within one hour of its own UTC clock (`ClockWindow`). A silent device expires at every holder by the holder's clock, with no revocation and no password; a live device cannot be made to expire.

### 7.3 Threshold

```
S = max(2, ⌈n / 2⌉)    for n devices not revoked, expired included       (keymodel.Threshold)
```
2 up to 4 devices, 3 with 5 or 6. With at least 2S−1 devices the identity withstands S−1 devices seized with their passwords: the attacker has fewer than S signatures, the user at least S. Broken or lost devices never sign, so they only delay their own removal. The threshold travels signed by the root and S devices (`ThresholdChangeMsg`); it rises when devices are added, and never lowers by itself when they are removed (an attacker would lower it by removing devices): lowering it takes the threshold in force, and Neutrino proposes it only after the removal of a device no longer in use, or broken, but in the user's hands. The single exception is the second device: with only one device known, the root plus that device are enough.

### 7.4 Entry of a device

A new device generates its key, the root signs its certificate (`IssueCert`), and valid devices of the identity endorse it (`Endorse`) after the user types, on each of them, the **confirmation code** the new device shows on its own screen (8 characters, derived from the device's key, shown only while Neutrino is unlocked). A device entering with fewer than S endorsements is "to confirm" at the contacts. The confirmation code makes a confirmation by distraction impossible: the code exists only on the new device's screen.

---

## 8. Removing a device, seizure, substitution of the root

### 8.1 Removal

```
RemovalRequest = { root, target, kind, signer, issued, signer device signature of RemovalMsg(root, target, issued) }
```
(`internal/keymodel/removal.go`.) A sibling signs a removal request on the user's indication (`/sec-device-remove`): "no longer in use or broken, but in my possession", or "lost or seized". A holder applies it when the requests of **S different valid devices**, other than the target, are there; with fewer, the target is contested. The kind is not signed, so requests of either kind add up. A request can be withdrawn (`WithdrawalMsg`), and refused by the device it targets (`RefusalMsg`): the refusal does not cancel the request, otherwise a stolen device would block its own removal, but it reaches the other siblings as a warning. No sibling ever keeps another device's signed revocation: removing a device takes the live signatures of S siblings.

**Confirmation code for another device's request.** A sibling signs a request made on another sibling only after the user types the confirmation code shown on the device that made it: whoever holds a seized device cannot obtain the others' signatures this way.

### 8.2 Self-revocation

```
SelfRevocation = { root, device, device signature of SelfRevocationMsg(root, device) }
```
Each device signs its own revocation and delivers it itself, or through its rescue pod (§12.2), when it is destroyed. It needs no other signature: a forged one could only remove the device that signed it.

### 8.3 Seizure declaration and lineage

A seized device holds the root and can certify the attacker's devices. On a "lost or seized" removal, the user also states since when the device left their hands, guided by the list of devices the seized one endorsed after that time:
```
Declaration = { root, target, since, legit: devices the siblings saw enter before `since`, signed by S siblings }
```
(`DeclarationMsg`.) The holder drops the target's endorsements on every device not in `legit`, then recomputes: the legitimate children of the seized device, and their descendants, stay valid; only what depended on the attacker's endorsements falls. The holder's own clock is not used for this, because a contact that stayed offline would learn legitimate devices late too.

A device restored from the 24 words alone has only the root's signature: it is "to confirm" for every contact, and the identity is shown in danger until a valid device endorses it or the contact verifies its fingerprint out of band (§9).

### 8.4 Substitution of the root

```
RootSubstitution = { old root, new root, identity card, threshold, devices,
                     issued, old root signature, new root signature,
                     endorsements: signatures of known devices }
```
(`keymodel.RootSubstitutionMsg`, `internal/keymodel/rootsub.go`.) `/sec-rotate-key ROTATE` makes new 24 words and a new root, certifying only the devices the user marks "in use". The new root goes to each of those devices **sealed to its device key** (`DevicePub.Seal`, label `"neutrino-root-rotation-v1"`), so whoever holds only the old root cannot open it. The other devices endorse the substitution after the confirmation code of the device that asked for it.

A contact applies a substitution carrying the old root's signature plus **S endorsements of devices it already knows**: then it keeps the "verified out of band" level, because the known devices certify continuity; the safety number changes and Neutrino says so. With fewer endorsements, or two different substitutions with the same number of known endorsements (a seized device announcing its own), the contact applies neither, shows the identity in danger and chooses after the out-of-band verification. The substitution travels in the knocks to every device of the contact until confirmed. Until the confirmation (`root_rotate_ack`) arrives, the identity keeps tagging and signing its knocks toward that contact with the old root and the old graph; so the contact, once it has applied the substitution, keeps the old root and graph beside the new ones and still accepts knocks under the old root, checked against the old graph only, and answers each of them with a new confirmation. It drops the old root at the first knock that reaches it under the new one: the identity has the confirmation. Without this, a knock sent in that window (an invitation, a revocation) would be discarded, and a lost confirmation would cut the two identities off for good. Devices addresses do not change: they come from the device keys, not from the root.

### 8.5 Forwarding by contacts

Contacts forward to the identity's devices what they know of the identity (`Graph.ForwardTo`, `Forward`): the latest renewal of each other device, new roots, devices to confirm, removal requests they do not apply for lack of signatures. A device silent towards its siblings but talking to contacts is found out this way. A device shows a forwarded item only if it is new to it, so an old real announcement replayed by a dishonest contact is dropped silently.

---

## 9. Safety number and out-of-band verification

```
seed = SHA-256(min(pubA, pubB) ‖ max(pubA, pubB))        // the two roots' Ed25519 keys, ordered
code = HKDF-SHA256(seed, info = "neutrino-safety-b62-v1") → 40 base62 characters, 5 groups of 8
```
(`shared.SafetyCode`.)

**Why no automatic verification.** A confirmation computed inside the connection it would verify proves nothing: an attacker in control of that connection answers like the real contact. The only verification is the explicit one, over a channel independent of Neutrino: in person, otherwise by video call or phone (`/sec-verify`).

**Device fingerprint.** A device to confirm is verified with its own fingerprint (`"neutrino-device-fingerprint-v1"`), not with the safety number: whoever has only the 24 words has the same root, hence the same safety number.

**Trust levels and danger.** Each contact shows: not verified out of band, introduced by another contact (it came from a group), verified out of band. Danger prevails over every level: a contested device that speaks, a device to confirm, a substitution of the root waiting, a tie. Communication is never blocked: in a room with a member in danger a fixed notice is shown, and the first message asks to confirm.

---

## 10. Sibling devices

The devices of the same owner form a sibling network, independent of the identities: a device may host several identities, and siblings never learn from each other which ones (requirement 4).

### 10.1 File-level device key and the channel

The keystore file has its own device identity, generated once with the file: `DeviceID` (16 random bytes) and an Ed25519 + ML-KEM-768 + ML-DSA-65 key set, in the devices section, encrypted under `K_devices`. `K_devices` is wrapped in every real identity's slot and never in the decoy's: the decoy does not see the sibling network.

The device channel (`internal/devchan`) runs over each device's own hidden service:
```
client → server  hello:  device_id_c, x25519_c, mlkem_ek_c, nonce_c
server → client  reply:  device_id_s, x25519_s, mlkem_ct, nonce_s, Sig_s(T1)
client → server  finish: Sig_c(T2)

T1 = SHA-256("neutrino-devchan-v1" ‖ hello ‖ reply without signatures)
T2 = SHA-256("neutrino-devchan-v1" ‖ T1 ‖ "client")
k_c→s ‖ k_s→c = HKDF-SHA256(X25519 ‖ ML-KEM-768 shared secrets, salt = nonce_c ‖ nonce_s,
                            info = "neutrino-devchan-session-v1")
```
Both signatures are hybrid and checked against the file-level keys in the sibling list; a device not in the list closes the connection without a reply. Every frame is AES-256-GCM under the direction's key with a counter nonce. A heartbeat carries the sibling's last sign of life, signed by its file-level key (`"neutrino-heartbeat-v2"`) and forwarded among all siblings, so they all see the same silence.

### 10.2 Network key and destructive orders

Each device has a **network key** (hybrid), sealed in the devices section under Argon2id of the device's **network password**; it opens only to sign. It signs the entry of a sibling, the backup invitation and every destructive order:
```
member     = MemberMsg(member device, network key, issued)
invitation = InviteMsg(issuer, invitation key)
nuke       = NukeMsg(target, issued)            remote nuke
exit proof = "neutrino-net-action-v2" ‖ kind ‖ emitter ‖ target ‖ ts      kind ∈ {detach, remote_nuke}
```
A device enters the network, and an order counts, only with the network signatures of **as many siblings as the network threshold asks** (the same formula as S, over the siblings), other than the target. The keystore, the file password and the identity password are not enough (requirement 5). A sibling signs an order made on another only after typing the confirmation code shown on the device that made it.

**Backup invitation.** The private half of the invitation key travels inside the backup, encrypted also with the network password of the device that made the backup: restoring from the 24 words and the file recovers the identity, but entering the sibling network also takes that password.

### 10.3 Identity updates, one sealed blob for every sibling

```
k_update = HKDF-SHA256(root seed, info = "neutrino-identity-update-v1")
content  = nonce ‖ AES-256-GCM(k_update, nonce, pad(state), AAD = EmitterID ‖ counter)
blob_sig = Sign(file device key, SHA-256("neutrino-sibling-blob-v2" ‖ EmitterID ‖ counter ‖ ts ‖ content))
ack_sig  = Sign(acker file device key, SHA-256("neutrino-sibling-ack-v2" ‖ EmitterID ‖ counter ‖ AckerID))
```
Only a device holding the identity's root opens it; every sibling stores, relays and acknowledges every update. `pad` brings the state to the smallest power of two from 256 bytes. Each identity that tries a stored update leaves an opaque mark `HMAC-SHA256(K_i, "neutrino-blob-mark-v1" ‖ EmitterID ‖ counter)`. Updates are not sent to a device whose removal a sibling has signed, until the user answers on that device, with its code, that it is in use.

### 10.4 Obfuscation of the network's activity

- **One update for every sibling, no envelope**: the number and identity of the devices hosting an identity do not show.
- **Identical acknowledgement, sent before trying.**
- **Empty updates** with random content and the size of the last real one, at random instants (3 days to W, W from 3.5 to 5 days, adjusted in small steps): nobody tells an empty update from a real one they cannot open.
- **Fixed size buckets**, powers of two from 256 bytes.
- **Opaque marks**, also on opened updates; the slot count behind noise.
- **Every message type in its own connection**: no recurring bundle whose size follows the content.

**Limits accepted.** A change leaves at once (2 seconds after the write); an update less than 3 days after the previous one from the same device is necessarily real (which identity and what stay hidden). A root substitution blob is not padded to the buckets. A sibling sees the traffic pattern of the channel.

### 10.5 Indoor sync on the local network

Two devices of the same identity on the same LAN find each other (`/sec-indoor-sync`, `internal/indoor`) and merge address books:
```
announce (UDP multicast): SHA-256(identity key)[:16], instance, port         // never the identity in the clear

A → B: nonce_A ‖ X25519_A (ephemeral) ‖ ML-KEM-768 encapsulation key_A (ephemeral)
B → A: nonce_B ‖ X25519_B (ephemeral) ‖ ML-KEM ciphertext to key_A ‖ proof_B
A → B: proof_A

transcript  = first message ‖ second message without proof_B
proof       = root hybrid signature of IndoorProofMsg(role, transcript)
session_key = HKDF-SHA256(X25519 ‖ ML-KEM shared secrets, salt = nonce_A ‖ nonce_B,
                          info = "neutrino-indoor-v2" ‖ SHA-256(transcript))
```
Each side proves it holds the identity's root by signing the whole exchange; the role in the proof prevents replaying the other side's. The payload is AES-256-GCM under `session_key` (AAD `"neutrino-indoor-payload-v1"`). The root is proved, not a device, because the sync aligns a device the siblings may not know yet.

---

## 11. Encryption at rest of the keystore

**What.** The `keystore` file (`~/.config/neutrino/keystore`) is encrypted with **Argon2id + AES-256-GCM**, in N slots.

```
K_i      = 32 random bytes, one per slot (a real identity, the decoy, or noise of the same shape)
wrap     = AES-256-GCM(Argon2id(password_file ‖ 0x00 ‖ password_identity, salt), wrapNonce, K_i)
content  = AES-256-GCM(K_i, contentNonce, len32 ‖ json(identity) ‖ random padding)
```
(`internal/keystore/slots.go`, `deriveSlotWrapKey`, `sealSlotContent`.) A slot never shrinks: emptied contacts or a nuke leave no size difference between two copies of the file. Without both passwords a full slot cannot be told from a noise slot, so the number of real identities does not show.

**Settings section.** Every setting except the language sits in one section of fixed size (16 KiB, padded) under a random `K_settings`, wrapped in every real slot and in the decoy's (`internal/keystore/settings_section.go`): the decoy shows the same settings. The language alone stays in plaintext in `config.json`, needed before login.

**Devices section.** The sibling list, the file-level device key and the network key (sealed under the network password) sit under `K_devices`, wrapped in every real slot and never in the decoy's.

Argon2id: time=3, memory=64 MiB, parallelism=4, keyLen=32. Same container on Android.

**Why Argon2id.** Memory-hard against offline brute force; the decisive factor is the password's entropy, hence the default 7-word BIP-39 passphrase (~77 bits, `shared.GeneratePassphrase`).

**What is in RAM while an identity is open.** In the clear, because used at every frame or save: messages, address book, session/ratchet/ephemeral keys, the device key for the identity, the file-level device key, `K_i`, `K_settings`, `K_devices`. Encrypted in a RAM vault (`memguard`, `internal/keystore/vault.go`): the root and the two passwords, needed only to wrap `K_i` again. Only at the moment of use: the network key, and the invitation key while a backup is made or used. `RLIMIT_CORE` is zeroed at start.

**Atomic write:** temporary file, `fsync`, `rename`.

**Not post-quantum, deliberately.** The at-rest layer is symmetric and password-derived, with no asymmetric trapdoor for Shor's algorithm; AES-256 keeps a 128-bit margin against Grover.

**Password change vs key substitution:** changing a password re-wraps only `K_i`; it never touches the root, the device keys or a backup.

### 11.1 Decoy identity (duress)

The decoy is a full slot in the same container, opened by its own password combination like any other: there is no separate check before decryption. Each real slot carries `DuressAccess`, the decoy's `K_i` sealed under the real slot's key, so `/sec-passwd` can re-wrap the decoy without its old password; the decoy's own copy of that field is random bytes.

**Opening the decoy destroys the real identities.** Typing the decoy password at login overwrites every other slot with random bytes before the session starts. Every trigger that reaches an open real session (`/sec-nukex`, the time trigger, the USB trigger, a remote nuke, the duress PIN at the lock) runs the same sequence without deleting the file or ending the process: contacts overwritten in place, every slot but the decoy's overwritten (`ObliterateAllButDuressAndWrite`), the session promoted to the decoy (`PromoteDuress`) on the same network circuits. Every real identity in the file is destroyed, the closed ones too. An attacker who suspects the mechanism can still try a known password and judge whether the session looks empty: the decoy's mirrored contacts reduce, not remove, this risk.

---

## 12. Backup, restore, and self-destruction

### 12.1 Backup and restore

| Format | Magic | Content | HKDF info |
|---|---|---|---|
| Backup file | `NTRINO01` | identity, address book, saved groups, sibling list, invitation | `"neutrino-backup-v1"` |
| Animated QR backup | `NTRINO02` | same, gzip | `"neutrino-backup-v1"` |

```
key  = HKDF-SHA256(seed of the 24 words, info = "neutrino-backup-v1")
file = magic ‖ nonce[12] ‖ AES-256-GCM(key, nonce, data)
```
(`internal/keystore/backup.go`.) Keyed by the 24 words, never by the keystore password: a restore works on a device that never knew the old password, and password changes never invalidate backups. The invitation's private half inside is also encrypted with the network password of the device that made the backup (§10.2).

**Restore.** The device rebuilds the root from the words and generates its own device key (never copied): it is a new device of the identity, with its own address. It enters the sibling network with the network password of the device that made the backup, gets endorsed by valid siblings, and a sibling sends the updated graph to the contacts. With no other device left, it gathers the graph from the contacts, asks the state of each device, and either has contacts confirm it out of band or substitutes the root, when a device may be in someone else's hands (§8).

After a substitution of the root, the 24 words and backups made before restore the **old** root: Neutrino asks for a new backup.

**Animated QR** (`internal/qroptical`, fountain coding) carries the same encrypted blob, bit for bit. `neutrino qr send`/`receive` for a generic file instead uses AES-256-GCM under an Argon2id key from a password shared out of band, since no identity seed is shared.

### 12.2 Self-destruction and the rescue pod

**What runs.** No trigger deletes the keystore file or ends the process: all run the overwrite-and-swap of §11.1. `/sec-clear-all` alone physically wipes the configuration directory (multi-pass overwrite, `fsync`, remove); on SSDs, wear leveling weakens any overwrite guarantee.

**Self-notice.** Before the overwrite, the device signs a self-notice with its file-level key, carrying its own self-revocations (§8.2) for every identity it hosts, each sealed to the device keys of the siblings hosting that identity, and with the reason. Its device channel then answers no sibling. Siblings relay the self-notice and deliver to contacts the revocations they can open; those of identities they do not host they forward unread. A forged self-notice could only remove the device that signed it, so no network password is needed.

**Rescue pod.** At every trigger a self-exec'd child process (`__pod`; on Android a goroutine) receives over stdin a snapshot of `graph_news` knocks **already sealed** to each contact device with the device's self-revocation, plus addresses (`PodSnapshot`, `internal/keystore/pod_snapshot.go`): data only, never a private key, never argv or environment. It posts them through Tor or I2P, retrying until each contact's node answers or `revoke_retry_limit` (default 7 days) ends, even after the switch to the decoy; on desktop it runs in a session of its own. Both paths, siblings and pod, always run: a duplicate revocation is harmless.

**Duress alarm.** When a sibling stops answering on the device channel, each device probes that sibling's decoy service (at the address of the decoy's key in the sibling entry) and its device service: a decoy answering while the device service is silent means the sibling runs its decoy identity, and the device issues the notice itself, and signs the removal at the contacts.

**Limits.** A contact unreachable for the whole of `revoke_retry_limit` learns of the destruction only from the siblings' removal, or from the device's expiry. The pod's snapshot lives only in its memory: killing it ends its retries.

### 12.3 Remote nuke

A remote nuke travels only between siblings and executes only with the network signatures of as many siblings as the network threshold asks, other than the target (§10.2). It waits among the siblings, held in the devices section, until the target becomes reachable or is detached. Together with the order, the siblings sign the target's removal at the contacts, which applies with S signatures: a target whose attacker ignores the nuke (a modified Neutrino) is still removed at the contacts.

---

## 13. Rate limiting

`RateLimiter` (`internal/server/ratelimit.go`): a sliding window per IP for connections and knocks, loopback always allowed (Tor and I2P connect through it). The per-member delivery queue (§5.3) bounds a member that never confirms: up to 256 messages, then a kick, never a ban.

---

## 14. Summary table, HKDF/HMAC and signature domains

| Info / label | Where | Use |
|---|---|---|
| `"neutrino-root-v1"` | `keymodel.RootFromSeed` | root material from the 24 words |
| `"neutrino-keymodel-v1"` + per-message label | `keymodel` encoders | domain of every signed message of the key model (`device-cert`, `renewal`, `removal`, `removal-withdrawal`, `refusal`, `self-revocation`, `seizure-declaration`, `root-substitution`, `threshold-change`, `network-member`, `network-invite`, `remote-nuke`, `knock`, `room-client-hello`, `room-server-hello`, `room-msg`, `room-file-announce`, `room-promote`, `indoor-proof`, `confirmation-code`) |
| `"neutrino-session-x25519-mlkem768-v1"` | `shared.DeriveSessionKey` | room session key (§4.2) |
| `"neutrino-ecies-x25519-mlkem768-v1:"` ‖ eph ‖ dest | `shared.HybridECIESEncrypt` | hybrid sealing (§5.1) |
| `"neutrino-chain-v1"` | `InitChainKey` | sender key ratchet |
| `"neutrino-key-id-v1"` (HMAC) | `DeriveKeyID` | public ID of a sender key |
| `"neutrino-knock-device-v1"`, `"neutrino-knock-root-v1"` (HMAC) | `keymodel` knock tags | filter before decryption (§6.2) |
| `"neutrino-safety-b62-v1"` | `shared.SafetyCode` | safety number |
| `"neutrino-device-fingerprint-v1"` | `keymodel` | device fingerprint for out-of-band confirmation |
| `"neutrino-root-rotation-v1"` | `internal/keystore` | new root sealed to siblings (§8.4) |
| `"neutrino-backup-v1"` | `internal/keystore/backup.go` | backup |
| `"neutrino-indoor-v2"` | `indoor.DeriveSessionKey` | indoor session key (§10.5) |
| `"neutrino-indoor-payload-v1"` | `internal/indoor` | indoor payload AAD |
| `"neutrino-devchan-v1"`, `"neutrino-devchan-session-v1"` | `internal/devchan` | device channel transcript and session keys (§10.1) |
| `"neutrino-heartbeat-v2"` | `internal/keystore` | signed sign of life |
| `"neutrino-net-action-v2"` | `internal/keystore` | exit proof of a destructive order |
| `"neutrino-identity-update-v1"` | `internal/devchan` | identity update key (§10.3) |
| `"neutrino-sibling-blob-v2"`, `"neutrino-sibling-ack-v2"` | `internal/devchan` | update and acknowledgement signatures |
| `"neutrino-blob-mark-v1"` (HMAC) | `internal/devchan` | opaque mark |
| `"neutrino-alert-v1"`, `"neutrino-alert-done-v1"`, `"neutrino-self-destroyed-v1"`, `"neutrino-sibling-duress-v1"` | `internal/devicenet` | notices among siblings |

The room identifier (`groupID`, 4 random bytes) is derived from no key material.

---

## 15. Cryptographic primitives, by library

| Primitive | Library | Use |
|---|---|---|
| Ed25519 | `crypto/ed25519` (stdlib) | classical half of every signature; Tor v3 address |
| ML-DSA-65 | `github.com/cloudflare/circl/sign/mldsa/mldsa65` | post-quantum half of every signature |
| X25519 | `crypto/ecdh` (stdlib) | classical half of every key exchange; knock tags |
| ML-KEM-768 | `crypto/mlkem` (stdlib) | post-quantum half of every key exchange |
| AES-256-GCM | `crypto/aes`, `crypto/cipher` (stdlib) | all symmetric encryption |
| HKDF-SHA256 | `golang.org/x/crypto/hkdf` | key derivation |
| HMAC-SHA256 | `crypto/hmac` (stdlib) | ratchet, key IDs, knock tags, marks |
| SHA-256 | `crypto/sha256` (stdlib) | key IDs, transcripts, safety number |
| SHA3-256 | `golang.org/x/crypto/sha3` | `.onion` v3 checksum |
| Argon2id | `golang.org/x/crypto/argon2` | keystore at rest, network key |
| BIP-39 | `github.com/tyler-smith/go-bip39` | 24 words, 7-word passphrase |
| LZMA2/XZ | `github.com/ulikunitz/xz` | pre-encryption pack |

**Nonces.** Every AES-256-GCM encryption uses a random 96-bit nonce, except the device channel, which uses a per-direction counter under keys fresh for each session. AAD binds external data where needed: the ratchet index (§5), the update header (§10.3), the indoor payload (§10.5).

---

## Cross-references

- Requirements and how each is met: `requirements.md`
- The key model told as a gamebook: `key-model-gamebook.html`
- TOFU limit of the initial exchange: `technical-manual.md`, "Explicit contact verification"
- Practical use of backup, devices and verification: `user-manual.md`
- WebSocket frames: `technical-manual.md`, "WebSocket Frames"

# Neutrino requirements

These are the requirements every design choice and every line of Neutrino's code must meet. A change that breaks one of them is not made.

## Purpose

Neutrino lets two or more people talk encrypted, peer to peer over Tor or I2P, with no servers and no external services. Each identity can live on several devices. Neutrino protects its user when a device is lost, or when the user is forced to open it.

## Requirements

1. **Several devices per identity.** Each identity can live on several devices, and contacts reach each of them.

   *How it is met.* Each device has its own address, given by its key for that identity. A contact learns the first device from the URI and the others from the list signed by the root, which it receives once the contact is mutual. A new device enters with the root's signature and those of the devices already known; then any sibling sends the updated list.

2. **Unlinkable identities.**
   - Whoever sees an identity cannot tell that the same keystore or the same device holds others, the decoy included.
   - Two contacts comparing what they receive cannot find out that two different identities belong to the same person.

   *How it is met.* Each identity has its own root. On each device it also has its own random key, hence its own address: no key and no address is shared by two identities. The file's device key is seen only by the siblings, never by contacts.

3. **End-to-end encryption and signatures.** Messages, files and contact cards are encrypted and signed: neither the server nor the network can read or forge them.

   *How it is met.* Messages, files and contact cards are encrypted with the session keys (hybrid handshake and ratchet) or, for a single message, with the public encryption key of the recipient's device for that identity. The sender's device for the identity signs everything with its key, and the recipient checks that signature against the root's certificate.

4. **Devices of the same owner.** Devices of the same person recognize each other and exchange updates, without revealing which identities they host.

   *How it is met.* Siblings recognize each other by the file's device key, which never appears towards contacts. Identity updates are encrypted to the public encryption key of the device for that identity of each sibling hosting it, except the devices whose removal request a sibling has signed, even before the removal is complete. If the request was signed by another sibling, Neutrino asks the user to confirm the removal with the code of the device that asked, or to state that the device is in use with that device's own code: the second answer counts only on the device where it is given and only until another request on that device arrives, and it never gets the device removed or destroyed. A device that becomes valid again receives the full state of the identity from its siblings in a single blob. The channel carries the blobs to every sibling, together with empty blobs, and a sibling that does not host the identity cannot open them, so it does not learn whom they are for. Every update, real or empty, carries the same number of envelopes (`sibling_update_envelopes`), so its size does not show how many devices receive it; with more devices than that, Neutrino warns before confirming one more device and again in the Console.

   *Accepted limit.* A seized device, until it is removed, can request the removal of the other devices and so stop the updates towards them: one valid device is enough to cut a seized device off at once, and the same power stays with the attacker. The block ends when S siblings remove the seized device, because only the requests of active devices count.

5. **Destructive orders.** Remote nuke and detaching a sibling device require the device's network password. The keystore, the file password and the identity password are not enough.

   *How it is met.* A remote nuke and the detaching of a sibling must carry the signature of the network key of the device ordering them, and that key opens only with the network password. An ordered detach, like a nuke, counts only with the network signatures of as many siblings as the network threshold asks, other than the target. A sibling signs another sibling's request only with the confirmation code of the device that asked for it, read on that device's screen: whoever holds a seized device cannot obtain the other devices' signatures this way. Without that signature the siblings refuse the order, even if the sender has the keystore, the file password and the identity password. For the same reason the invitation key inside the backup is also encrypted with the network password of the device that made the backup: entering the sibling network gives the power to issue destructive orders. For the same reason a device enters the sibling network only with the network signatures the network threshold asks for; until it has them it signs no orders and does not count. A sibling confirms a device, and the user states they hold a device, only by typing the confirmation code shown on that device's screen: a wrong confirmation cannot happen even by distraction. No sibling keeps the signed revocation of another device: removing a device at the contacts takes the signatures of S different siblings, where S is the threshold (requirement 9), and a remote nuke counts only with the network signatures of siblings other than the target, as many as the network threshold asks (requirement 25). So whoever holds fewer than S devices, even with all their passwords, can neither remove nor destroy the real devices.

   *The last device left.* When every other member has left the sibling network by the user's decision, the confirmation of the only valid member left is enough for a new device to enter. An attacker cannot bring this about, because making a member leave already takes the network threshold.

6. **Keystore at rest.** Whoever has the keystore without the passwords reads nothing. They cannot even tell how many real identities it holds: unused slots are noise, indistinguishable from full ones.

   *How it is met.* Each slot opens only with its K_i, protected by Argon2id over the file password plus the identity password, and without both passwords a full slot cannot be told from a noise slot. K_settings and K_devices live only inside the slots, so without passwords neither the settings nor the list of siblings can be read.

7. **Recovery.** The 24 words recreate the identity on a new device; the 24 words plus the backup file also bring back the address book.

   *How it is met.* The 24 words recreate the root; the new device generates its key for the identity and the root certifies it. With the backup file, encrypted with the key derived from the 24 words, the address book comes back too. Entering the sibling network also takes the network password of the device that made the backup, and the confirmation code of the new device typed on a valid sibling; without the password the identity is recovered but the device stays out of the sibling network. The backup's invitation counts for the device that made it only while that device is a member of the sibling network: once it has left, the backup alone counts for nothing, and the new device enters only with the confirmation codes typed on the siblings still valid.

   *Accepted limit.* Whoever steals both the 24 words and the backup file gets the address book, with no device and no confirmation.

   *Accepted limit.* If no other device already known to the contacts is left, nobody can add their signature to the root's, so the contacts see the new device as "danger" until the out-of-band verification.

8. **Root replacement.** The root is the identity's key: it comes from the 24 words, and contacts know it from the URI or the QR code. If it is compromised, it is replaced with a new one without losing contacts, and whoever holds the old root cannot obtain the new one.

   *How it is met.* The new root reaches the siblings encrypted to the public encryption key of each one's device for the identity, so whoever has only the old root cannot open it. Contacts accept the new root only with a quorum, that is the signatures of the devices they already know: whoever holds the old root cannot make a fake replacement. After the replacement the 24 words and the backup are made again.

   *Accepted limit.* If the fake replacement comes from a seized device, its signature counts like those of the real devices, and with fewer than 2S−1 valid devices (requirement 9) the contact ends up in "danger". The seized device has the user's same root, hence the same safety number: after a recovery with a seized device the root is replaced, and the out-of-band verification confirms the new one. With 2 devices, if the attacker from the seized one and the user from the other each announce a new root, the contact applies neither and chooses through out-of-band verification. The new root certifies only the devices the user marks "in use", and the threshold is recomputed on that list.

9. **Revoking a device.** A lost or destroyed device is revoked at the contacts even if it can no longer be reached. From then on contacts accept nothing signed by its keys.

   *How it is met.* Each device prepares its own signed revocation at birth and sends it itself, or through its rescue pod, when it is destroyed. If it does not make it, or can no longer be reached, the siblings remove it: each signs the removal with its own key and the root, and the contact applies it once the signatures of different, valid siblings reach the threshold S. With fewer than S siblings the lost device goes away when it expires, because only the device itself renews its certificate. From then on contacts refuse anything signed by the revoked device key.

   *The threshold.* Neutrino chooses it from the number of devices of the identity, at least 2, with at least 2S−1 devices: 2 up to 4 devices, 3 with 5 or 6. It withstands S−1 devices seized with the file and identity passwords, while broken or lost devices never sign and only delay their own removal. It travels in the list signed by the root, rises when devices are added and never lowers by itself when they are removed: lowering it takes the threshold in force, and Neutrino proposes it only after removing a device that is no longer in use, or broken, but in the user's hands. Threshold and quorum count every device not revoked, expired ones included: an expired device does not sign but stays known, otherwise an attacker with a seized device would remove the ones switched off for a holiday. A device facing a removal from fewer than S siblings is "contested": it stays valid, but if it speaks up the identity goes into "danger". Neutrino does not ask how many devices there are: it shows in `/dev-list`, and at the birth of each device, what happens with that number of devices on loss, breakage or theft, and how many devices are missing when there are fewer than 2S−1.

   *Lineage of the revoked device.* The devices of an identity form a graph: each edge goes from whoever signed a device's entry to that device. A seized device holds the root and can certify the attacker's devices. On revocation, the user states from `/dev-list` on a sibling since when the device is compromised, guided by the list of devices the revoked one signed after the given time, and the statement counts with the signatures of S siblings. The contact, which records with its own clock when it learned each device, drops the revoked device's signatures on the devices the siblings, in the statement, did not see enter before that time, not on its lineage; its own clock is not enough, because a contact that stayed offline would learn the legitimate devices late too. Then every device is recomputed: it stays valid if its remaining valid signatures are enough for the quorum. So the legitimate children of the seized device, and their descendants even born after the seizure, stay valid; only what depended on the attacker's signatures falls.

10. **Coercion.** Under coercion the decoy identity is opened with the duress password. The real identities are destroyed and nothing shows they ever existed.

    *How it is met.* The duress password opens the decoy, and the slots of the real identities are overwritten, becoming indistinguishable from noise slots. The decoy has its own K_settings, so the settings look normal; it has no K_devices, so it does not see the sibling network. Revocations still to deliver (requirement 24) are kept by the rescue pod in RAM only, never on disk.

11. **Mutual contacts only.** A device answers only the mutual contacts of the identity it hosts. Everyone else always gets the same answer and does not even learn whether the address is active for them.

    *How it is met.* Each knock carries a tag computed between the X25519 key of the sending device and that of the receiving device, and the receiver checks it before decrypting: only its contacts' devices (or their root, for a recreated device) produce it. The only exception: while a group is open, the filter also accepts the devices of its members that are not contacts, only for the notice of a member in danger (requirement 27); everything else from them is dropped. Every knock, valid or not, gets the same HTTP answer; the ack goes only to a mutual contact, to the device that sent the knock.

12. **Secrecy over time.** A key stolen today does not decrypt past messages. In two-member rooms, after a few exchanges, it does not decrypt future ones either.

    *How it is met.* Messages and files travel with session keys derived from the handshake's ephemeral keys, and the ratchet moves them forward at every step: a key stolen today does not decrypt past ones. In two-member rooms the hybrid DH at every step restores secrecy for future ones too.

    *Accepted limit.* Knocks (invitations, notices) are encrypted to the public encryption key of the recipient's device for the identity, which is fixed: whoever steals that private key would decrypt past knocks, never messages. Knocks however travel inside Tor or I2P, which encrypt them with ephemeral keys: recording them would first take breaking that encryption, so the limit stays theoretical.

13. **Mandatory hybrid cryptography.**
    - Every encryption uses X25519 with ML-KEM-768, every signature Ed25519 with ML-DSA-65.
    - Both signatures are mandatory everywhere: a signature without a valid ML-DSA half is refused.
    - Whoever breaks only one of the two algorithms reads and forges nothing.

    *How it is met.* Every signing key of the model has the Ed25519 + ML-DSA-65 pair, and a signature without a valid ML-DSA half is refused. Every public-key encryption (handshake, ratchet at every step, single messages, sync between devices of the same identity on the local network) uses X25519 + ML-KEM-768. On the local network, both devices prove they hold the identity by signing the whole exchange with the root's hybrid key. The only X25519-only part is the knock tag, which is not encryption but a filter.

    *The knock filter.* It drops at once the knocks of whoever is not a contact, without the costly work of decrypting them.
    1. The sender computes a tag: an HMAC with the key born from the X25519 exchange between its private key and the public key of the receiving device. The tag travels in the clear, next to the encrypted knock.
    2. The receiver repeats the same computation with its private key and the public key of each device of its contacts.
    3. If the tag matches one of them, it decrypts the knock and checks its signature; otherwise it drops it without decrypting.
    4. In every case it answers with the same HTTP 202, so the sender cannot tell whether it was accepted.

    Only a holder of one of the two private keys produces the right tag: forging it takes breaking X25519, and even then the knock would still have to pass the hybrid decryption and signature.

14. **No external service in the clear.** Everything travels peer to peer over Tor or I2P.

    *How it is met.* The key model adds no service: certificates, revocations, new roots and updates travel only between devices, over Tor or I2P. There is no keyserver, either to publish or to check keys.

15. **Nothing on disk.** Neutrino never writes received messages or files to disk: the history lives in RAM only. The disk holds only the encrypted keystore and the files the user chooses to save.

    *How it is met.* Session and ratchet keys live in RAM only, like the history. Everything the model keeps (root, device keys, update blobs) is inside the encrypted keystore.

    *What is in RAM while an identity is open.*
    - **In the clear**, because it is used at every frame or every save: received messages and files, address book; session, ratchet and ephemeral keys; the device key for the identity; the file's device key; K_i, K_settings, K_devices.
    - **Encrypted in the vault**, because it is rarely used: the root and the two passwords (file and identity), needed to wrap K_i again when an identity is added or a password changes. Passwords in the vault never end up in the clear in swap or a core dump, where they would open the keystore later. The root's private key is opened only for the operations that sign with it or derive from it (the root's knock tag, once per device, the indoor proof, certifications, threshold change and root replacement, the 24 words and the backup file); its public half is computed once. The interface keeps no copy of the identity password: the session checks a typed one in constant time.
    - **Only at the moment of use**: the network key, opened with the network password only to sign a destructive order, and the invitation key, which exists only while a backup is made or used.

16. **Invitation-only rooms.** Only those invited by the host enter a room. Each member is recognized by their identity, never by the name they declare.

    *How it is met.* The host sends the invitation with a knock, and on entry the member signs the handshake with its device key for the identity: the host accepts only devices certified by the root of a contact it invited and valid in its graph, not to be confirmed, revoked or expired, and the member enters only rooms hosted by a valid device. When a device is removed, the host expels it and rotates the sender key; if the removed device is the host, the members leave the room. Each member is recognized by its root, and in groups the host passes the other members only the root and the certificate of the connected device. The declared name stays a label.

17. **Reliable delivery.** Every message reaches every known member of the room, even after a short disconnection, or the sender knows it did not arrive. No message is lost silently.

    *How it is met.* The key model does not touch the mechanism: per-member queues, acks, retransmission of the same ciphertext and re-encryption when the TTL expires. Queues are bound to the member's root, not to the device: a member reconnecting from another of its devices receives the backlog. If a member replaces the root while the room is open, its queue moves to the new root, otherwise the backlog would be lost.

18. **Out-of-band verification.** Two contacts verify out of band, by comparing the safety number, that each holds the other's real identity key. Out-of-band verification does not block communication: each contact shows its trust level (not verified out of band, introduced by another contact, verified out of band), and a key conflict shows it as danger. Whoever writes to a contact in danger is warned that an attacker might be reading, and chooses whether to write anyway.

    *How it is met.* The safety number is computed from the roots of the two contacts. "Introduced by another contact" is whoever comes from a group, where the host passes the root and the certificate of the connected device. A new device or a new root without the quorum, and a tie, also become "danger". A new root accepted with the quorum keeps the "verified out of band" level, because the devices already known certify continuity; the safety number changes, and Neutrino says so. A new device to confirm is instead verified out of band with the device's fingerprint, in person or otherwise by video or phone call, because whoever has only the 24 words has the same root and hence the same safety number.

    *The tie.* A contact receives two conflicting announcements, for example two different new roots for the same identity, both valid and with the same number of signatures of devices it already knows. Example: the contact knows 2 devices of identity X, A and B. The attacker seizes A, which holds the root, and announces a new root signed by the root and by A; the user, from B, announces theirs signed by the root and by B. The contact sees one known-device signature for each announcement and cannot tell which is real, so it shows "danger" and out-of-band verification is needed. With 3 known devices the user signs with 2 and the attacker with 1, so the user wins, but only if a single device was seized; in general the user wins as long as the seized devices are fewer than the threshold S (requirement 9).

19. **A single binary.** Neutrino is a single binary with Tor, I2P and the bridges built in, and depends on no external program installed on the system.

    *How it is met.* Every algorithm of the model (Ed25519, X25519, ML-KEM-768, ML-DSA-65, Argon2id, AES-256-GCM, HKDF) comes from Go's standard library or from Go libraries built into the binary. The model adds no external program.

20. **Android like Linux.** The Android app does what the Linux desktop does, with the same keystore format, the same protocols and the same protections.

    *How it is met.* There is a single key model: same keys, same keystore format, same protocols on desktop and Android, because the keys live in the shared packages (`internal/keystore`, `internal/devicenet`).

21. **Lock and timed destruction.** The interface locks itself after a period of inactivity chosen by the user. If it stays locked beyond another chosen time, the real identities are destroyed as with the nuke.

    *How it is met.* Locking belongs to the interface, not to the keys. Timed destruction is a nuke: the real slots are overwritten, the decoy takes over, the pod delivers to the contacts the revocation the device signs at the trigger, and the siblings are notified on the sibling channel, authenticated and encrypted with the file's device key.

22. **Destruction on USB connection.** If the user enables it, connecting a data USB device (mass storage, MTP, CDC data, vendor specific) destroys the real identities like `/sec-nukex`, with the interface unlocked or locked.

    *How it is met.* Detecting the USB device does not depend on the keys. The destruction is the same as in requirement 21: real slots overwritten, switch to the decoy, the revocation the device signs at the trigger delivered by the pod, siblings notified.

23. **Silent siblings.** A sibling device that gives no sign of life for a time chosen by the user (`sibling_detach_after`, 30 days by default) is marked silent: nobody waits for it any more, and it comes back by itself at its next sign of life.

    *How it is met.* Silence is not a destructive order: each device decides on its own, looking at the sibling's latest sign of life, signed by that sibling with the file's device key and forwarded among all siblings, so they all see the same silence. That is why the network password is not needed. Nobody can make a live device look silent: a more recent sign of life, signed by the device itself, cancels the silence. A device that comes back after the silence is presented to the user with a question about its state. At the contacts the silent device expires by itself: its certificate has an expiry that only the device renews, and a silent device does not renew it. A renewal lasts at most 30 days, fixed in the protocol, so a seized device cannot declare itself valid for years. A contact accepts a renewal only with a UTC time within one hour of its own. Silence never leads to a removal: a device switched off for long, for example during a holiday, becomes valid again without doing anything once it is switched on and renews. A lost or seized device is removed earlier only on the user's indication, with the signatures of S siblings. Contacts forward to the identity's devices the latest signed renewal received from each other device, so a device that is silent towards its siblings but talks to contacts is found out. In the same way they forward new roots, devices to confirm and removal requests they do not apply for lack of signatures. A sibling leaves the sibling network for good only with the removal decided by the user, or when the notice of a remote nuke is closed.

24. **Revocation after a nuke.** After a nuke only the destroyed device is revoked at the contacts, never the identity. Revocations not yet delivered are retried for a time chosen by the user (`revoke_retry_limit`), even after switching to the decoy identity.

    *How it is met.* Only the device key for the open identity is revoked, with a revocation the device signs itself at the trigger: the root and the identity's other devices stay valid. The pod keeps in RAM only that revocation, the addresses of that identity's contacts and, for the self-notice to the siblings, the file's device key, which it wipes once delivered; it retries up to `revoke_retry_limit` even after switching to the decoy. The identities that were not open have no revocation from the destroyed device, since their keys stay in their closed slots: every sibling hosting one of them asks the destroyed device's removal in it as soon as it opens it (requirement 26), and with S requests the device goes away at that identity's contacts; without S siblings, it goes away when its certificate expires. The notice the siblings show says the device was removed at the contacts only where it was; otherwise it says it stays contested until its expiry date.

25. **Remote destruction.** From one device the destruction of a sibling can be ordered. If the sibling cannot be reached, the order waits until it can, or until it is detached.

    *How it is met.* The order carries the signatures of the network keys of siblings other than the target, as many as the network threshold asks, computed from the number of siblings like the threshold S (requirements 5 and 9), and the target executes it only with those valid signatures from devices it knows. Network keys belong to devices, not identities, so signatures can be gathered even with different identities open on different devices. Together with the order the device creates a signed notice and spreads it to the siblings. If the target is reachable it executes the nuke and sends its own revocation in its self-notice. In any case the siblings signing the order also sign the target's removal at the contacts, which apply it with S signatures. In any case the target expires at the contacts once it stops renewing its certificate. Only the destruction order stays pending, kept in the siblings' section encrypted with K_devices and forwarded until the target becomes reachable. When every sibling has closed the notice, the target is detached and the order leaves the queue. Example: a phone lost in the middle of the ocean is removed at the contacts as soon as S siblings sign the removal, then detached; without S siblings, it expires.

26. **Notice to the siblings.** A device destroyed for any reason (nuke, duress, timer, USB, remote order) notifies its siblings at once, and they revoke that device at the contacts.

    *How it is met.* The destroyed device switches to the decoy and, before closing the sibling channel, sends a self-notice signed with the file's device key. No network password is needed: a fake self-notice could only detach the device itself. In the self-notice the device puts its own revocation for the open identity, signed by itself and encrypted to the public encryption key of the device for that identity of the siblings hosting it. Whoever receives the self-notice spreads it to the other siblings and delivers the revocation at once to the contacts if it hosts that identity; otherwise it forwards it without being able to read it. For every other identity the destroyed device hosted, each sibling hosting it, when it opens it, asks the destroyed device's removal in it, with no code: the self-notice is signed by the destroyed device itself, so a forged one could only remove the device that signed it. A sibling that sees the device's decoy identity running while its device service is silent asks the device's removal in every identity it hosts in the same way. A duress alarm received from another sibling counts only once the receiver sees the same itself, because a seized sibling could forge it. All automatic: no password, no extra key. If the self-notice does not arrive, the siblings notice from the silent channel with the decoy active, and issue the notice themselves.

27. **Strictly necessary information.** Each piece of data reaches only whoever needs it, and only as far as strictly necessary.

    *How it is met.* The URI and the QR code carry only the root and the certificate of the device showing them; the list of the other devices arrives only once the contact is mutual. Updates between siblings are blobs that only those hosting the identity can open, and the decoy does not see the sibling network. Still to be studied: two contacts of the same identity see the same root.

    *Members of a group that are not contacts.* The host passes the other members only the root and the certificate of the connected device, not the full list. This data stays in RAM only, bound to the room, and never enters the address book or the keystore: when the group closes it is dropped, and the member disappears from the contacts page. Two members can become lasting contacts with `/grp-promote`, which takes an explicit action from both and is signed with the devices' keys for the identity; only from then on do they exchange the full list of devices.

    *Notice of a member in danger.* When a member of a room is in danger (for example a device removed, a contested device that speaks up, a root replacement waiting), whoever is that member's contact and sees it sends the notice directly to every other member, with a single knock to the address of their device, without going through the host: a seized host would drop it. A member that is not that identity's contact does not change anything about its devices, because it does not know the list of devices and cannot tell a forged removal made with the root of a seized device: it shows that identity in "danger" in the group and asks whether to leave.

## The user's secrets

| Scope | Secrets |
|---|---|
| Each device | file password; network password; password of the decoy identity, which is also the duress password |
| Each real identity | its password |
| Optional | lock PIN and its duress variant |

## Open questions

- **Groups whose members are anonymous to each other.** In a room of 3 or more members each one knows only the host and sees the others with a key used only in that room. It is a need, not a requirement.
- **Per-contact unlinkable identities.** Two contacts of the same identity cannot find out, by comparing their Neutrino, that they talk to the same person. It requires an address per contact on every device.
- **Coercion during out-of-band verification.** Whoever has the 24 words and holds the user under coercion makes them read to a contact the code of the attacker's own root, and the contact accepts the replacement. For now requirement 10 and in-person out-of-band verification apply.

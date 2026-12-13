package chat

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// handleFileAnnounce checks an announcement BEFORE any meta_blob or real
// chunk: hash and the sender device's signature only, no file name or
// size, as the "file_announce" case in tui.go. Valid: immediate ack
// (SendFileAnnounceAck), hash kept in verifiedFileHashes for the following
// file_offer, the ack resent until the offer arrives (ackFileAnnounce).
// Sender's device not known yet: held in pendingFileAnnounces
// until its credentials arrive (retryPendingFileAnnounces). Invalid:
// dropped.
func (r *RoomState) handleFileAnnounce(raw map[string]any) {
	fromUserID, _ := raw["from_user_id"].(string)
	transferID, _ := raw["transfer_id"].(string)
	hashB64, _ := raw["hash"].(string)
	sig, _ := raw["sig"].(string)
	sigTS, _ := raw["sig_ts"].(string)
	if fromUserID == "" || transferID == "" || hashB64 == "" || r.Cli.LookupMemberKey(fromUserID) == "" {
		return
	}
	hash, _ := base64.StdEncoding.DecodeString(hashB64)
	if len(hash) == 0 {
		return
	}
	switch r.Cli.VerifyFileAnnounce(fromUserID, transferID, hash, sigTS, sig) {
	case client.SigValid:
		r.setVerifiedFileHash(transferID, hash)
		r.ackFileAnnounce(fromUserID, transferID, time.Now().Add(fileCfg().FileTransferOfferTimeoutDuration()))
	case client.SigPending:
		r.setPendingFileAnnounce(transferID, &PendingFileAnnounce{
			FromUserID: fromUserID,
			Hash:       hash,
			Sig:        sig,
			SigTS:      sigTS,
			Deadline:   time.Now().Add(fileCfg().FileTransferOfferTimeoutDuration()),
		})
	default:
		client.Dbg("file_announce: transfer=%s from %s, signature not valid, dropped", transferID, client.ShortUID(fromUserID))
	}
}

// handleFileOffer records an incoming offer and starts decrypting the
// metadata (name, size, fileKey, sealed to this device's key) in the
// background, as the
// "file_offer" case of handleRoomMsg in tui.go. The caller (Dispatch) runs
// on the WS read goroutine and decryption may block, so it always goes in
// its own goroutine (go r.decryptFileOfferMeta(...)), never inline here.
func (r *RoomState) handleFileOffer(fromUserID, transferID, metaBlobB64 string) {
	// The hash was already verified at announcement time (dispatch.go,
	// "file_announce" case). Without an entry here the sender sent an offer
	// without our ack, which cannot happen by construction: dropped as defense
	// in depth.
	hash, hashKnown := r.takeVerifiedFileHash(transferID)
	if !hashKnown {
		return
	}
	fromKey := r.Cli.LookupMemberKey(fromUserID)
	fromUser := r.sessionName(fromUserID)
	progress := &Progress{Outgoing: false, Peer: fromUser}
	it := &IncomingTransfer{
		TransferID: transferID,
		FromUserID: fromUserID,
		FromKey:    fromKey,
		FromUser:   fromUser,
		Hash:       hash,
		Progress:   progress,
	}
	r.setIncomingTransfer(transferID, it)
	if r.Progress == nil {
		r.Progress = NewProgressRegistry()
	}
	r.Progress.Add(transferID, progress)

	go r.decryptFileOfferMeta(it, metaBlobB64)
}

// decryptFileOfferMeta decrypts {file_name, file_size, file_key}, as
// decryptFileOfferMeta in tui.go. On success it fills it and calls
// OnFileOfferReady (the caller must wrap it in fyne.Do: it runs on a
// separate goroutine).
func (r *RoomState) decryptFileOfferMeta(it *IncomingTransfer, metaBlobB64 string) {
	plain, err := r.Cli.OpenSealed(metaBlobB64)
	if err != nil {
		r.failIncoming(it, true)
		return
	}
	var meta struct {
		FileName   string `json:"file_name"`
		FileSize   int64  `json:"file_size"`
		FileKey    []byte `json:"file_key"`
		ChunkCount int64  `json:"chunk_count"`
	}
	if err := json.Unmarshal(plain, &meta); err != nil {
		r.failIncoming(it, true)
		return
	}
	if meta.ChunkCount <= 0 {
		// Offer without chunk_count: there is no reliable way to know when the
		// numbering is complete, so it is an explicit error instead of a guess.
		if r.OnFileError != nil {
			r.OnFileError(fmt.Sprintf(i18n.T("tui.err_recv_file_meta_decrypt"), it.FromUser, i18n.T("tui.err_recv_file_no_chunk_count")))
		}
		r.failIncoming(it, true)
		return
	}
	it.FileName = meta.FileName
	it.FileSize = meta.FileSize
	it.FileKey = meta.FileKey
	it.ChunkCount = uint64(meta.ChunkCount)
	it.Progress.mu.Lock()
	it.Progress.Label = meta.FileName
	it.Progress.total = meta.FileSize
	it.Progress.mu.Unlock()
	if r.OnFileOfferReady != nil {
		r.OnFileOfferReady(it)
	}
}

// handleFileOfferExpired closes an incoming offer its sender expired. Only
// the member who made the offer can close it, and only before any of its
// data arrived.
func (r *RoomState) handleFileOfferExpired(transferID, fromUserID string) {
	it := r.getIncomingTransfer(transferID)
	if it == nil || it.Written > 0 || r.Cli.LookupMemberKey(fromUserID) != it.FromKey {
		return
	}
	r.failIncoming(it, true)
	if r.OnFileOfferExpired != nil {
		r.OnFileOfferExpired(it)
	}
}

// RejectIncomingOffer withdraws an offer the user rejected (local state
// only; sending file_reject to the sender is up to the caller,
// screens/filetransfer.go). Without it the entry would stay in the map and
// in the UI as "in progress" forever.
// AcceptIncoming sends the acceptance of it and resends it every
// file_accept_retry_interval until the first chunk arrives, as
// fileAcceptRetryMsg on desktop: a file_accept can be lost (the server
// keeps no backlog for a recipient not registered at that instant), and
// every acceptance must end either in the file or in an explicit
// timeout, file_transfer_reconnect_timeout from now, never an indefinite
// wait.
func (r *RoomState) AcceptIncoming(it *IncomingTransfer) {
	_ = r.Cli.SendFileAccept(r.Ctx, it.FromUserID, it.TransferID)
	interval := fileCfg().FileAcceptRetryIntervalDuration()
	deadline := time.Now().Add(fileCfg().FileTransferReconnectTimeoutDuration())
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-r.Ctx.Done():
				return
			case <-t.C:
			}
			if it.gotChunk.Load() || r.getIncomingTransfer(it.TransferID) != it || time.Now().After(deadline) {
				return
			}
			_ = r.Cli.SendFileAccept(r.Ctx, it.FromUserID, it.TransferID)
		}
	}()
}

func (r *RoomState) RejectIncomingOffer(it *IncomingTransfer) {
	r.failIncoming(it, true)
}

func (r *RoomState) failIncoming(it *IncomingTransfer, removeFromMap bool) {
	if it.Progress != nil {
		it.Progress.setComplete(true)
	}
	if removeFromMap {
		r.deleteIncomingTransfer(it.TransferID)
	}
	if r.OnFileProgress != nil {
		r.OnFileProgress()
	}
}

// handleFileChunk appends a raw encrypted chunk to a temporary file (never
// in RAM), as the "file_chunk" case of handleRoomMsg in tui.go. When the
// transfer is complete it sends the last ack and starts the finalization
// (decryption and check) in the background.
// seq is the STABLE index of the chunk (byteOffset/chunkSize on the sender
// side, see startSendingChunks), not a send counter: chunks do NOT
// necessarily arrive in order (a recovery catchup may deliver a higher
// index before a lower one). it.NextIndex is the contiguous frontier
// already written to disk; it.Buffered holds the chunks that arrived
// early, keyed by seq, until the frontier reaches them; they are then
// written in a chain, in the original byte order, never with
// os.File.WriteAt: writing stays sequential, only deferred when needed.
func (r *RoomState) handleFileChunk(transferID, payloadB64 string, seq uint64) {
	it := r.getIncomingTransfer(transferID)
	if it == nil || payloadB64 == "" {
		return
	}
	chunk, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		return
	}
	it.gotChunk.Store(true)

	switch {
	case seq < it.NextIndex:
		// Duplicate (resent after an ack lost in the network): already written,
		// dropped. The ack is still sent: it is a pure flow signal ("done with
		// this chunk"), never a proof of correctness.
	case seq > it.NextIndex:
		// Ahead of the contiguous frontier: buffered, not written, until what
		// comes before arrives.
		if it.Buffered == nil {
			it.Buffered = make(map[uint64][]byte)
		}
		it.Buffered[seq] = chunk
		if it.Progress != nil {
			it.Progress.addDone(int64(len(chunk)))
			it.Progress.setChunks(int64(it.NextIndex)+int64(len(it.Buffered)), int64(len(it.Buffered)), int64(it.ChunkCount))
		}
	default:
		if it.TmpFile == nil {
			f, err := os.CreateTemp("", "neutrino-filetransfer-*.part")
			if err != nil {
				r.failIncoming(it, true)
				return
			}
			it.TmpFile = f
			it.TmpPath = f.Name()
		}
		cur := chunk
		for {
			if _, err := it.TmpFile.Write(cur); err != nil {
				it.TmpFile.Close()
				os.Remove(it.TmpPath)
				r.failIncoming(it, true)
				return
			}
			it.Written += int64(len(cur))
			it.NextIndex++
			next, ok := it.Buffered[it.NextIndex]
			if !ok {
				break
			}
			delete(it.Buffered, it.NextIndex)
			cur = next
		}
		if it.Progress != nil {
			it.Progress.addDone(int64(len(chunk)))
			it.Progress.setChunks(int64(it.NextIndex)+int64(len(it.Buffered)), int64(len(it.Buffered)), int64(it.ChunkCount))
		}
	}

	go func() { _ = r.Cli.SendFileChunkAck(r.Ctx, it.FromUserID, transferID, seq) }()
	if r.OnFileProgress != nil {
		r.OnFileProgress()
	}

	if it.NextIndex >= it.ChunkCount {
		it.TmpFile.Close()
		r.deleteIncomingTransfer(transferID)
		go r.finalizeIncomingTransfer(it)
	}
}

// finalizeIncomingTransfer decrypts the assembled ciphertext once (never
// streaming) and calls OnFileReadyToSave only if the hash matches, as
// finalizeIncomingTransfer in tui.go. No signature to check again here:
// authenticity was settled at the announcement, BEFORE any chunk arrived;
// only an integrity check remains (transport corruption or tampering). The
// caller runs it in its own goroutine.
func (r *RoomState) finalizeIncomingTransfer(it *IncomingTransfer) {
	// sendVerifyResult tells the original sender the FINAL result (integrity
	// and decryption), after SendFileChunkAck has proved only transport
	// delivery, so the sender does not see "delivered" for a file that was
	// discarded (as tui.go:finalizeIncomingTransfer). Fire-and-forget,
	// harmless if the sender is no longer reachable.
	sendVerifyResult := func(ok bool) {
		fromUserID, transferID := it.FromUserID, it.TransferID
		go func() { _ = r.Cli.SendFileVerifyResult(r.Ctx, fromUserID, transferID, ok) }()
	}
	defer os.Remove(it.TmpPath)
	ciphertext, err := os.ReadFile(it.TmpPath)
	if err != nil {
		if r.OnFileError != nil {
			r.OnFileError(fmt.Sprintf(i18n.T("tui.err_recv_file_read"), it.FromUser, err))
		}
		sendVerifyResult(false)
		r.failIncoming(it, false)
		return
	}
	actualHash := sha256.Sum256(ciphertext)
	if !bytes.Equal(actualHash[:], it.Hash) {
		if r.OnFileError != nil {
			r.OnFileError(fmt.Sprintf(i18n.T("tui.err_recv_file_hash_mismatch"), it.FromUser, it.FileName))
		}
		sendVerifyResult(false)
		r.failIncoming(it, false)
		return
	}
	encB64 := base64.StdEncoding.EncodeToString(ciphertext)
	tagged, err := shared.Decrypt(it.FileKey, encB64, nil)
	if err != nil {
		if r.OnFileError != nil {
			r.OnFileError(fmt.Sprintf(i18n.T("tui.err_recv_file_decrypt"), it.FromUser, err))
		}
		sendVerifyResult(false)
		r.failIncoming(it, false)
		return
	}
	plaintext, err := shared.UnpackData(tagged)
	if err != nil {
		if r.OnFileError != nil {
			r.OnFileError(fmt.Sprintf(i18n.T("tui.err_recv_file_decrypt"), it.FromUser, err))
		}
		sendVerifyResult(false)
		r.failIncoming(it, false)
		return
	}
	if it.Progress != nil {
		it.Progress.setComplete(false)
	}
	if r.OnFileProgress != nil {
		r.OnFileProgress()
	}
	sendVerifyResult(true)
	// Contact card (/grp-contact-send) instead of a real file: same pipeline,
	// recognized only here by the prefix on the decrypted plaintext (as the
	// fileReadyToSaveMsg case in tui.go). It skips saving to disk and goes to
	// the equivalent of a direct invite.
	if bytes.HasPrefix(plaintext, []byte(ContactCardPrefix)) {
		var card ContactCard
		if err := json.Unmarshal(bytes.TrimPrefix(plaintext, []byte(ContactCardPrefix)), &card); err == nil && card.Username != "" {
			if r.OnContactCardReady != nil {
				r.OnContactCardReady(it.FromKey, &card)
			}
			return
		}
	}
	if r.OnFileReadyToSave != nil {
		r.OnFileReadyToSave(it.FileName, it.FromUser, plaintext)
	}
}

// refreshFileTransferPeer announces again from which byte to resume each
// incoming transfer, as refreshFileTransferPeer in tui.go. Called by
// Dispatch on "init"/"user_joined" frames: it covers both OUR reconnection
// (new user_id for the sender, FromUserID must be updated) and the
// sender's (new user_id on the other side while we stay connected).
func (r *RoomState) refreshFileTransferPeer() {
	for _, it := range r.incomingTransfersSnapshot() {
		newUID := r.Cli.LookupUserID(it.FromKey)
		if newUID == "" {
			continue
		}
		it.FromUserID = newUID
		toUID, transferID, fromByte := newUID, it.TransferID, it.Written
		go func() { _ = r.Cli.SendFileResume(r.Ctx, toUID, transferID, fromByte) }()
	}
}

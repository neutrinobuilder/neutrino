package chat

import (
	"os"
	"sync"
	"sync/atomic"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/shared"
)

// Progress is the headless equivalent of fileTransferProgress in tui.go:
// progress of a transfer, send or receive, read by the UI and written by
// different goroutines (chunk send, frame read), hence the mutex.
type Progress struct {
	mu       sync.Mutex
	Label    string // file name (empty until the offer is decrypted, receive side)
	Outgoing bool   // true = sending ("↑" in the UI), false = receiving ("↓")
	Peer     string // recipients (sending, comma separated) or sender (receiving)
	total    int64
	done     int64
	failed   bool
	complete bool
	// chunksDone/chunksPending/chunksTotal: chunk-level detail, separate from
	// the byte count (done/total), as fileTransferProgress in tui.go. Send
	// side: chunksDone is the position reached by THIS row (sendGroup.index,
	// never the scheduling counter sent, which resets at every topology
	// change), chunksPending stays 0. Receive side: chunksDone is
	// NextIndex+len(Buffered) (every distinct chunk arrived, written or still
	// buffered), chunksPending is len(Buffered) (arrived out of order, waiting
	// for their place). chunksTotal is the chunk count declared by the sender
	// in the meta_blob.
	chunksDone    int64
	chunksPending int64
	chunksTotal   int64
}

func (p *Progress) addDone(n int64) {
	p.mu.Lock()
	p.done += n
	p.mu.Unlock()
}

func (p *Progress) setComplete(failed bool) {
	p.mu.Lock()
	p.complete = true
	p.failed = failed
	p.mu.Unlock()
}

// setPeer updates the recipient list shown for this row, as
// fileTransferProgress.setPeer in tui.go; used on the send side when the
// membership of a group (sendGroup, see startSendingChunks) changes.
func (p *Progress) setPeer(peer string) {
	p.mu.Lock()
	p.Peer = peer
	p.mu.Unlock()
}

// setChunks updates the chunk-level detail: see the comment on
// chunksDone/chunksPending/chunksTotal.
func (p *Progress) setChunks(done, pending, total int64) {
	p.mu.Lock()
	p.chunksDone = done
	p.chunksPending = pending
	p.chunksTotal = total
	p.mu.Unlock()
}

// Snapshot returns a consistent state to show in the UI.
func (p *Progress) Snapshot() (total, done int64, failed, complete bool, chunksDone, chunksPending, chunksTotal int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.total, p.done, p.failed, p.complete, p.chunksDone, p.chunksPending, p.chunksTotal
}

// ProgressRegistry holds the list of a room's transfers in insertion
// order, as fileProgressRegistry in tui.go. Entries stay visible after
// completion (marked complete/failed), no automatic cleanup.
type ProgressRegistry struct {
	mu      sync.Mutex
	order   []string
	entries map[string]*Progress
}

func NewProgressRegistry() *ProgressRegistry {
	return &ProgressRegistry{entries: make(map[string]*Progress)}
}

func (r *ProgressRegistry) Add(id string, p *Progress) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[id]; !exists {
		r.order = append(r.order, id)
	}
	r.entries[id] = p
}

// Snapshot returns the entries in insertion order.
func (r *ProgressRegistry) Snapshot() []*Progress {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Progress, 0, len(r.order))
	for _, id := range r.order {
		if p, ok := r.entries[id]; ok {
			out = append(out, p)
		}
	}
	return out
}

// remove takes a row out of the list, as fileProgressRegistry.remove in
// tui.go; used on the send side when a dedicated group (a sendGroup with
// its own row) merges back into another.
func (r *ProgressRegistry) remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.entries, id)
	for i, existing := range r.order {
		if existing == id {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
}

// OutgoingTransfer holds the sender-side state of a file send in
// progress, as outgoingFileTransfer in tui.go. Chunks start, in sequence,
// only after EVERY selected recipient has answered (accepted or rejected),
// toward the subset that accepted.
type OutgoingTransfer struct {
	TransferID string
	FileName   string
	Ciphertext []byte
	// Envelopes: one meta_blob envelope per recipient (user_id), ready at
	// encryption time but sent (SendFileOffer) ONLY when that recipient's
	// file_announce_ack arrives (see handleFileAnnounceAck, filesend.go).
	Envelopes map[string]shared.FileOfferEnvelope
	Preset    string                 // "slow" or "warp"
	Pending   map[shared.HexKey]bool // member key → true until it answers (announcement and offer, one budget)
	Accepted  []string               // user_ids of those who accepted, in arrival order
	Progress  *Progress
	AckCh     chan FileChunkAckEvent // seqs confirmed by recipients, read by the send goroutine
	ResumeCh  chan FileResumeEvent   // resume announcements, read by the send goroutine
	// PendingDone is closed (once, through pendingDoneOnce) when Pending
	// empties (every invitee answered), as outgoingFileTransfer.pendingDone in
	// tui.go: startSendingChunks ends the post-send grace window early once no
	// late answer can arrive.
	PendingDone     chan struct{}
	pendingDoneOnce sync.Once
	// Expired holds the recipients that had not answered by the offer's
	// deadline (expirePending): their acceptance, if it still arrives,
	// gets file_offer_expired instead of the file.
	Expired map[shared.HexKey]bool
	// pendingMu guards Pending and Expired, written by the room's dispatch
	// goroutine (answers) and by the offer's deadline (watchFileOfferTimeout).
	pendingMu sync.Mutex
}

// answered removes key (a recipient that answered, "" for none) from
// Pending, closes PendingDone once nobody is left to answer and returns
// how many still have to.
func (ft *OutgoingTransfer) answered(key shared.HexKey) int {
	ft.pendingMu.Lock()
	defer ft.pendingMu.Unlock()
	if key != "" {
		delete(ft.Pending, key)
	}
	ft.signalAllRespondedLocked()
	return len(ft.Pending)
}

// awaits reports whether key has not answered yet and its offer has not
// expired.
func (ft *OutgoingTransfer) awaits(key shared.HexKey) bool {
	ft.pendingMu.Lock()
	defer ft.pendingMu.Unlock()
	return ft.Pending[key] && !ft.Expired[key]
}

// pendingKeys returns the recipients that have not answered yet.
func (ft *OutgoingTransfer) pendingKeys() []shared.HexKey {
	ft.pendingMu.Lock()
	defer ft.pendingMu.Unlock()
	keys := make([]shared.HexKey, 0, len(ft.Pending))
	for k := range ft.Pending {
		keys = append(keys, k)
	}
	return keys
}

// expirePending moves every recipient that has not answered yet from
// Pending to Expired and returns them.
func (ft *OutgoingTransfer) expirePending() []shared.HexKey {
	ft.pendingMu.Lock()
	defer ft.pendingMu.Unlock()
	if ft.Expired == nil {
		ft.Expired = make(map[shared.HexKey]bool)
	}
	keys := make([]shared.HexKey, 0, len(ft.Pending))
	for k := range ft.Pending {
		ft.Expired[k] = true
		keys = append(keys, k)
	}
	clear(ft.Pending)
	ft.signalAllRespondedLocked()
	return keys
}

// isExpired reports whether key's chance to accept ended with the deadline.
func (ft *OutgoingTransfer) isExpired(key shared.HexKey) bool {
	ft.pendingMu.Lock()
	defer ft.pendingMu.Unlock()
	return ft.Expired[key]
}

// signalAllRespondedLocked closes PendingDone if Pending is empty;
// pendingMu held. pendingDoneOnce makes a second call harmless.
func (ft *OutgoingTransfer) signalAllRespondedLocked() {
	if ft.PendingDone != nil && len(ft.Pending) == 0 {
		ft.pendingDoneOnce.Do(func() { close(ft.PendingDone) })
	}
}

// FileResumeEvent routes a received file_resume to the send goroutine
// running that transfer's sliding window, as fileResumeEvent in tui.go.
type FileResumeEvent struct {
	MemberKey shared.HexKey // to remove it from the isolated set; stable, unlike the user_id
	ToUserID  string        // CURRENT user_id the recovery chunks are addressed to
	FromByte  int64         // offset the recipient resumes from
	// IsNewAccept is true ONLY from the "readmitted" fallback
	// (handleFileAccept, a real first acceptance arriving after the send had
	// already started toward others), never from a real file_resume on the
	// wire, as fileResumeEvent.isNewAccept in tui.go. A genuine file_resume
	// from a recipient that NEVER accepted is always ignored, otherwise a
	// reconnection before answering the offer would be enough to get the
	// whole file.
	IsNewAccept bool
}

// FileChunkAckEvent routes a received file_chunk_ack to the send
// goroutine, as fileChunkAckEvent in tui.go.
type FileChunkAckEvent struct {
	Seq        uint64
	FromUserID string
}

// IncomingTransfer holds the receiver-side state, as incomingFileTransfer
// in tui.go: raw encrypted chunks are appended to a temporary file (never
// in RAM) as they arrive, decrypted and checked once when the transfer is
// complete.
type IncomingTransfer struct {
	TransferID string
	FromUserID string
	FromKey    shared.HexKey // member key of the sender
	FromUser   string        // display name of the sender
	FileName   string
	FileSize   int64  // size of the encrypted blob (the amount actually to receive)
	FileKey    []byte // symmetric content key, from the decrypted meta_blob
	// Hash: sha256(ciphertext) already verified at announcement time
	// (dispatch.go, "file_announce" case), taken from
	// RoomState.verifiedFileHashes at the real file_offer. At the end,
	// finalizeIncomingTransfer compares it with sha256 of the received
	// ciphertext; no signature to check again, that was done before any chunk
	// arrived.
	Hash     []byte
	TmpFile  *os.File
	TmpPath  string
	Written  int64
	Progress *Progress
	// ChunkCount: total number of chunks declared by the sender in the
	// meta_blob (chunk_count), set by decryptFileOfferMeta before any chunk
	// can arrive (acceptance, and so sending, starts only after).
	// NextIndex/Buffered implement the same reordering as
	// startIncomingChunkWriter in tui.go: chunks do NOT necessarily arrive in
	// order (a recovery catchup may deliver a higher index before a lower
	// one), and writing in arrival order would silently corrupt the file.
	// NextIndex is the contiguous frontier already written to disk; Buffered
	// holds chunks that arrived early, keyed by index, until the frontier
	// reaches them. Writing stays sequential (never WriteAt), only deferred
	// when needed.
	ChunkCount uint64
	NextIndex  uint64
	Buffered   map[uint64][]byte
	// gotChunk is set at the first chunk received: it stops the resend of
	// the acceptance (AcceptIncoming), read by another goroutine.
	gotChunk atomic.Bool
}

// ── accessors for outgoingTransfers/outgoingTransfersSending/
// incomingTransfers, always under transfersMu: filesend.go/filerecv.go
// use them, never the three map fields directly. The returned
// *OutgoingTransfer/*IncomingTransfer values have a single owner once a
// goroutine takes them (handoff to startSendingChunks/
// finalizeIncomingTransfer); only access to the MAP needs mutual
// exclusion, not each transfer's fields.

func (r *RoomState) setOutgoingTransfer(id string, ft *OutgoingTransfer) {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	if r.outgoingTransfers == nil {
		r.outgoingTransfers = make(map[string]*OutgoingTransfer)
	}
	r.outgoingTransfers[id] = ft
}

func (r *RoomState) getOutgoingTransfer(id string) *OutgoingTransfer {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	return r.outgoingTransfers[id]
}

func (r *RoomState) deleteOutgoingTransfer(id string) {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	delete(r.outgoingTransfers, id)
}

func (r *RoomState) getOutgoingTransferSending(id string) *OutgoingTransfer {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	return r.outgoingTransfersSending[id]
}

// deleteOutgoingTransferSending removes id from outgoingTransfersSending,
// as the desktop does (tui.go, localDisplayMsg case) on EVERY final
// outcome of startSendingChunks, success or failure. Without it the whole
// Ciphertext of the sent file stays referenced by the map, and alive in
// RAM, for the whole session.
func (r *RoomState) deleteOutgoingTransferSending(id string) {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	delete(r.outgoingTransfersSending, id)
}

// tryStartSendingChunks atomically moves transferID from outgoingTransfers
// to outgoingTransfersSending ONLY if it is still there AND at least one
// recipient accepted; it returns nil otherwise (already started by
// another caller, or nobody accepted yet). It is the single sync point
// among three triggers racing with no guaranteed order: the last answer
// that empties Pending (handleFileAccept/handleFileReject), the end of the
// collection window (awaitFileOfferBatchWindow) and the general offer
// deadline (watchFileOfferTimeout). Whoever gets here first, holding
// transfersMu, starts the send; the others find the transfer gone from
// outgoingTransfers and do nothing. On desktop the Update() loop
// serializes the same cases ("file_accept"/"file_reject"/
// fileOfferTimeoutMsg/fileOfferBatchWindowMsg); here it must be explicit.
// moveOutgoingTransferToSending atomically moves id from outgoingTransfers
// to outgoingTransfersSending unconditionally (a pure state move), for
// tests that need a transfer already "sending" without the normal
// acceptance path. Production code uses tryStartSendingChunks, which also
// decides whether and when to move.
func (r *RoomState) moveOutgoingTransferToSending(id string, ft *OutgoingTransfer) {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	delete(r.outgoingTransfers, id)
	if r.outgoingTransfersSending == nil {
		r.outgoingTransfersSending = make(map[string]*OutgoingTransfer)
	}
	r.outgoingTransfersSending[id] = ft
}

func (r *RoomState) tryStartSendingChunks(transferID string) *OutgoingTransfer {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	ft, ok := r.outgoingTransfers[transferID]
	if !ok || len(ft.Accepted) == 0 {
		return nil
	}
	delete(r.outgoingTransfers, transferID)
	if r.outgoingTransfersSending == nil {
		r.outgoingTransfersSending = make(map[string]*OutgoingTransfer)
	}
	r.outgoingTransfersSending[transferID] = ft
	return ft
}

func (r *RoomState) setIncomingTransfer(id string, it *IncomingTransfer) {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	if r.incomingTransfers == nil {
		r.incomingTransfers = make(map[string]*IncomingTransfer)
	}
	r.incomingTransfers[id] = it
}

func (r *RoomState) getIncomingTransfer(id string) *IncomingTransfer {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	return r.incomingTransfers[id]
}

func (r *RoomState) deleteIncomingTransfer(id string) {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	delete(r.incomingTransfers, id)
}

// incomingTransfersSnapshot returns a copy (same pointers, new slice) of
// the known incoming transfers, used by refreshFileTransferPeer to iterate
// without holding transfersMu for the whole round (which includes a
// network send per item).
func (r *RoomState) incomingTransfersSnapshot() []*IncomingTransfer {
	r.transfersMu.Lock()
	defer r.transfersMu.Unlock()
	out := make([]*IncomingTransfer, 0, len(r.incomingTransfers))
	for _, it := range r.incomingTransfers {
		out = append(out, it)
	}
	return out
}

// ── announcement phase, always under fileAnnounceMu, never a direct field
// access outside here and dispatch.go.

// PendingFileAnnounce is a file_announce from a member whose device is not
// known yet, held until its credentials arrive, as pendingFileAnnounce in
// tui.go.
type PendingFileAnnounce struct {
	FromUserID string
	Hash       []byte
	Sig        string
	SigTS      string
	Deadline   time.Time
}

func (r *RoomState) setVerifiedFileHash(transferID string, hash []byte) {
	r.fileAnnounceMu.Lock()
	defer r.fileAnnounceMu.Unlock()
	if r.verifiedFileHashes == nil {
		r.verifiedFileHashes = make(map[string][]byte)
	}
	r.verifiedFileHashes[transferID] = hash
}

// takeVerifiedFileHash takes (removes) the hash already verified for
// transferID; called by the real incoming file_offer (dispatch.go), which
// must never create a transfer unless the matching announcement was
// verified.
func (r *RoomState) takeVerifiedFileHash(transferID string) ([]byte, bool) {
	r.fileAnnounceMu.Lock()
	defer r.fileAnnounceMu.Unlock()
	hash, ok := r.verifiedFileHashes[transferID]
	if ok {
		delete(r.verifiedFileHashes, transferID)
	}
	return hash, ok
}

func (r *RoomState) setPendingFileAnnounce(transferID string, pa *PendingFileAnnounce) {
	r.fileAnnounceMu.Lock()
	defer r.fileAnnounceMu.Unlock()
	if r.pendingFileAnnounces == nil {
		r.pendingFileAnnounces = make(map[string]*PendingFileAnnounce)
	}
	r.pendingFileAnnounces[transferID] = pa
}

// retryPendingFileAnnounces checks again every file_announce held pending
// from the member behind fromUserID, once its credentials have arrived, as
// retryPendingFileAnnounces in tui.go: acknowledged if its signature holds,
// dropped if not or past its deadline.
func (r *RoomState) retryPendingFileAnnounces(fromUserID string) {
	now := time.Now()
	var toAck []string
	deadlines := map[string]time.Time{}
	r.fileAnnounceMu.Lock()
	for transferID, pa := range r.pendingFileAnnounces {
		if pa.FromUserID != fromUserID {
			continue
		}
		if now.After(pa.Deadline) {
			delete(r.pendingFileAnnounces, transferID)
			continue
		}
		switch r.Cli.VerifyFileAnnounce(pa.FromUserID, transferID, pa.Hash, pa.SigTS, pa.Sig) {
		case client.SigPending:
			continue
		case client.SigValid:
			if r.verifiedFileHashes == nil {
				r.verifiedFileHashes = make(map[string][]byte)
			}
			r.verifiedFileHashes[transferID] = pa.Hash
			toAck = append(toAck, transferID)
			deadlines[transferID] = pa.Deadline
		}
		delete(r.pendingFileAnnounces, transferID)
	}
	r.fileAnnounceMu.Unlock()
	for _, tid := range toAck {
		r.ackFileAnnounce(fromUserID, tid, deadlines[tid])
	}
}

// hasVerifiedFileHash reports whether the file_offer for transferID is
// still awaited (its announcement verified, the offer not arrived).
func (r *RoomState) hasVerifiedFileHash(transferID string) bool {
	r.fileAnnounceMu.Lock()
	defer r.fileAnnounceMu.Unlock()
	_, ok := r.verifiedFileHashes[transferID]
	return ok
}

// ackFileAnnounce acknowledges the announcement transferID and resends
// the acknowledgement every file_accept_retry_interval, to the sender's
// current session, while its file_offer has not arrived and until
// deadline, as fileAnnounceAckRetryMsg on desktop: the ack or the offer
// may be lost (the server keeps no backlog for a session not connected),
// and the sender answers every ack of a recipient that has not
// responded with the offer again. Past deadline the verified hash is
// dropped.
func (r *RoomState) ackFileAnnounce(fromUserID, transferID string, deadline time.Time) {
	_ = r.Cli.SendFileAnnounceAck(r.Ctx, fromUserID, transferID)
	key := r.Cli.LookupMemberKey(fromUserID)
	if key == "" {
		return
	}
	interval := fileCfg().FileAcceptRetryIntervalDuration()
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-r.Ctx.Done():
				return
			case <-t.C:
			}
			if !r.hasVerifiedFileHash(transferID) {
				return
			}
			if time.Now().After(deadline) {
				r.takeVerifiedFileHash(transferID)
				return
			}
			if uid := r.Cli.LookupUserID(key); uid != "" {
				_ = r.Cli.SendFileAnnounceAck(r.Ctx, uid, transferID)
			}
		}
	}()
}

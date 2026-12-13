package chat

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"neutrino/internal/i18n"
	"neutrino/internal/shared"
)

// SendFile starts sending a file already read into memory (the native
// Android picker has opened it), as onFilePresetChosen in tui.go: it
// generates a random symmetric key (fileKey), encrypts the content once
// (shared.Encrypt), then seals {name, size, fileKey} separately to EACH
// recipient's device (Client.SealForMember); the hash of the shared
// ciphertext is signed once by this device (Client.SendFileAnnounce).
// strongCompression enables the strong LZMA2/XZ pack (shared.PackData)
// before encryption.
func (r *RoomState) SendFile(ctx context.Context, data []byte, fileName string, recipients []shared.HexKey, preset string, strongCompression bool) (string, error) {
	type fileRecipient struct {
		key    shared.HexKey
		userID string
	}
	resolved := make([]fileRecipient, 0, len(recipients))
	for _, key := range recipients {
		uid := r.Cli.LookupUserID(key)
		if uid == "" {
			continue // disconnected between the selection and now
		}
		if _, ok := r.Cli.MemberDevice(uid); !ok {
			continue
		}
		resolved = append(resolved, fileRecipient{key: key, userID: uid})
	}
	if len(resolved) == 0 {
		return "", fmt.Errorf("%s", i18n.T("tui.err_send_file_no_device_recipients"))
	}

	tagged, err := shared.PackData(data, strongCompression)
	if err != nil {
		return "", err
	}
	fileKey, err := shared.RandomBytes(32)
	if err != nil {
		return "", err
	}
	encB64, err := shared.Encrypt(fileKey, tagged, nil)
	if err != nil {
		return "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		return "", err
	}

	// chunkSize/chunkCount are decided here, not in startSendingChunks: they
	// are needed AT ONCE to declare chunk_count in the meta_blob. The
	// recipient must know it BEFORE any chunk arrives (see
	// IncomingTransfer.ChunkCount): the preset and chunk size are the SENDER's
	// choice and the recipient cannot compute them (as onFilePresetChosen in
	// tui.go).
	chunkSizeKiB := fileCfg().FileWarpChunkSizeKiBOrDefault()
	if preset == "slow" {
		chunkSizeKiB = fileCfg().FileSlowChunkSizeKiBOrDefault()
	}
	chunkSize := chunkSizeKiB * 1024
	chunkCount := int64((len(ciphertext) + chunkSize - 1) / chunkSize)

	sigTS := shared.NowTS()

	// We sign the HASH of the ciphertext, not the whole ciphertext: the
	// recipient can verify it BEFORE any byte of the file is transferred
	// (announcement phase, SendFileAnnounce below).
	hashSum := sha256.Sum256(ciphertext)
	hash := hashSum[:]

	// The REAL offer (meta_blob) is ready here but NOT sent now: only after
	// each recipient's file_announce_ack (handleFileAnnounceAck, dispatch.go
	// "file_announce_ack" case).
	metaPlain, _ := json.Marshal(struct {
		FileName   string `json:"file_name"`
		FileSize   int64  `json:"file_size"`
		FileKey    []byte `json:"file_key"`
		ChunkCount int64  `json:"chunk_count"`
	}{fileName, int64(len(ciphertext)), fileKey, chunkCount})

	envelopes := make(map[string]shared.FileOfferEnvelope, len(resolved))
	toUserIDs := make([]string, 0, len(resolved))
	pending := make(map[shared.HexKey]bool, len(resolved))
	for _, rc := range resolved {
		metaBlob, err := r.Cli.SealForMember(rc.userID, metaPlain)
		if err != nil {
			continue // a recipient with corrupt data must not block the others
		}
		envelopes[rc.userID] = shared.FileOfferEnvelope{MetaBlob: metaBlob}
		toUserIDs = append(toUserIDs, rc.userID)
		pending[rc.key] = true
	}
	if len(envelopes) == 0 {
		return "", fmt.Errorf("%s", i18n.T("tui.err_send_file_no_device_recipients"))
	}

	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])
	transferID := hex.EncodeToString(idBytes[:])

	progress := &Progress{Label: fileName, Outgoing: true, Peer: joinNames(r.memberNames(recipients)), total: int64(len(ciphertext))}
	ft := &OutgoingTransfer{
		TransferID:  transferID,
		FileName:    fileName,
		Ciphertext:  ciphertext,
		Envelopes:   envelopes,
		Preset:      preset,
		Pending:     pending,
		Progress:    progress,
		PendingDone: make(chan struct{}),
	}
	r.setOutgoingTransfer(transferID, ft)
	if r.Progress == nil {
		r.Progress = NewProgressRegistry()
	}
	r.Progress.Add(transferID, progress)

	// Announcement phase: hash and signature only, never the real offer here.
	if err := r.Cli.SendFileAnnounce(ctx, toUserIDs, transferID, hash, sigTS); err != nil {
		return "", err
	}
	if r.OnFileInfo != nil {
		r.OnFileInfo(fmt.Sprintf(i18n.T("tui.send_file_offer_sent_console"), fileName, joinNames(r.memberNames(recipients))))
	}
	go r.watchFileOfferTimeout(transferID)
	// fileOfferBatchWindow starts HERE (at the offer), not at the first
	// accept: a fixed collection window tied to the invite itself, not one
	// that reopens every time someone answers late; otherwise a group slow to
	// answer (nobody within the first 10s) would never gather into a single
	// multicast front, forcing an individual send to each. If nobody has
	// accepted when it ends, tryStartSendingChunks (called by
	// awaitFileOfferBatchWindow) returns nil and does nothing; waiting goes on
	// until FileTransferOfferTimeout (90s, watchFileOfferTimeout above), the
	// only fallback deadline for "nobody ever answered". If EVERYONE answers
	// before the 90s, handleFileAccept (len(ft.Pending)==0 branch) starts the
	// send at once, whatever second the last one answers. Same design as the
	// desktop (tui.go).
	go r.awaitFileOfferBatchWindow(transferID)
	return transferID, nil
}

// handleFileAnnounceAck receives the confirmation that a recipient has
// verified the announcement's signature (at once, or after a self-heal):
// only NOW do we send it the real offer (meta_blob), never before. Mirror
// of handleFileAccept below: it looks for the transfer both in
// outgoingTransfers and in outgoingTransfersSending (an announcement may
// settle after another recipient has already started the send).
func (r *RoomState) handleFileAnnounceAck(ctx context.Context, transferID, fromUserID string) {
	ft := r.getOutgoingTransfer(transferID)
	if ft == nil {
		ft = r.getOutgoingTransferSending(transferID)
	}
	if ft == nil {
		return // transfer already finished or cancelled meanwhile
	}
	// Every ack of a recipient that has not answered yet gets the offer
	// again: the recipient resends its ack until the offer arrives
	// (ackFileAnnounce), whichever of the two was lost.
	if !ft.awaits(r.Cli.LookupMemberKey(fromUserID)) {
		return
	}
	env, ok := ft.Envelopes[fromUserID]
	if !ok {
		return
	}
	_ = r.Cli.SendFileOffer(ctx, []string{fromUserID}, transferID, map[string]shared.FileOfferEnvelope{fromUserID: env})
}

// watchFileOfferTimeout withdraws offer transferID if nobody has answered
// within FileTransferOfferTimeout (Advanced settings, 90s by default), as
// the fileOfferTimeoutMsg case in tui.go.
func (r *RoomState) watchFileOfferTimeout(transferID string) {
	select {
	case <-time.After(fileCfg().FileTransferOfferTimeoutDuration()):
	case <-r.Ctx.Done():
		return
	}
	// If someone HAS accepted (even just one) but not everyone answered by the
	// offer's general deadline, go on with those who accepted: a forgotten or
	// disconnected recipient must not block the send for everyone else.
	// tryStartSendingChunks is the single sync point with
	// awaitFileOfferBatchWindow/handleFileAccept: if one of them already
	// started the send, nothing is left to do here.
	if started := r.tryStartSendingChunks(transferID); started != nil {
		go r.startSendingChunks(started)
		r.expirePendingOffers(started)
		return
	}
	ft := r.getOutgoingTransfer(transferID)
	if ft == nil {
		// Already started toward whoever accepted in time: whoever has not
		// answered yet is told the offer expired. Already cancelled (all
		// declined): nobody is left to tell.
		if sending := r.getOutgoingTransferSending(transferID); sending != nil {
			r.expirePendingOffers(sending)
		}
		return
	}
	r.deleteOutgoingTransfer(transferID)
	keys := ft.pendingKeys()
	timedOut := make([]string, 0, len(keys))
	for _, k := range keys {
		timedOut = append(timedOut, r.MemberName(k))
	}
	sort.Strings(timedOut)
	r.expirePendingOffers(ft)
	if ft.Progress != nil {
		ft.Progress.setComplete(true)
	}
	if len(timedOut) > 0 && r.OnFileInfo != nil {
		r.OnFileInfo(fmt.Sprintf(i18n.T("tui.send_file_offer_timeout"), strings.Join(timedOut, ", "), ft.FileName))
	}
	if r.OnFileError != nil {
		r.OnFileError(fmt.Sprintf(i18n.T("tui.send_file_none_accepted_timeout"), ft.FileName))
	}
	if r.OnFileProgress != nil {
		r.OnFileProgress()
	}
}

// expirePendingOffers tells every recipient of ft that has not answered yet
// that the offer expired (file_offer_expired); an acceptance still arriving
// from them gets the same answer (handleFileAccept).
func (r *RoomState) expirePendingOffers(ft *OutgoingTransfer) {
	for _, k := range ft.expirePending() {
		if uid := r.Cli.LookupUserID(k); uid != "" {
			_ = r.Cli.SendFileOfferExpired(r.Ctx, uid, ft.TransferID)
		}
	}
}

// replyOfferExpired answers an acceptance of an offer of ours that is no
// longer open.
func (r *RoomState) replyOfferExpired(toUserID, transferID string) {
	go func() { _ = r.Cli.SendFileOfferExpired(r.Ctx, toUserID, transferID) }()
}

func joinNames(names []string) string {
	return strings.Join(names, ", ")
}

// memberNames returns the display name of each member key in keys.
func (r *RoomState) memberNames(keys []shared.HexKey) []string {
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = r.MemberName(k)
	}
	return names
}

// handleFileAccept/handleFileReject process the answers to our offer, as
// the "file_accept"/"file_reject" cases of handleRoomMsg in tui.go:
// transferID ALWAYS comes from the frame (never a lookup by username, two
// transfers to the same peer would be indistinguishable). The real send
// starts toward those who accepted at the first of two moments: when
// fileOfferBatchWindow ends after the offer (awaitFileOfferBatchWindow),
// or at once if ALL recipients have answered earlier (len(ft.Pending)==0
// branch below). Whoever accepts after the send has started is readmitted
// into the running window through the same ResumeCh used for
// reconnections (FromByte: 0, everything sent to the others so far is
// resent).
func (r *RoomState) handleFileAccept(transferID, fromUserID string) {
	fromKey := r.Cli.LookupMemberKey(fromUserID)
	fromUser := r.sessionName(fromUserID)

	if sending := r.getOutgoingTransferSending(transferID); sending != nil {
		if sending.isExpired(fromKey) {
			r.replyOfferExpired(fromUserID, transferID)
			return
		}
		sending.answered(fromKey)
		if r.OnFileInfo != nil {
			r.OnFileInfo(fmt.Sprintf(i18n.T("tui.send_file_accepted_by"), fromUser, sending.FileName))
		}
		if sending.ResumeCh != nil {
			select {
			case sending.ResumeCh <- FileResumeEvent{MemberKey: fromKey, ToUserID: fromUserID, FromByte: 0, IsNewAccept: true}:
			default:
			}
		}
		if r.OnFileProgress != nil {
			r.OnFileProgress()
		}
		return
	}

	ft := r.getOutgoingTransfer(transferID)
	if ft == nil {
		// An offer of ours no longer open (expired, completed or
		// cancelled): the recipient must not keep waiting for it.
		if fromUserID != "" && transferID != "" {
			r.replyOfferExpired(fromUserID, transferID)
		}
		return
	}
	ft.Accepted = append(ft.Accepted, fromUserID)
	remaining := ft.answered(fromKey)
	if r.OnFileInfo != nil {
		r.OnFileInfo(fmt.Sprintf(i18n.T("tui.send_file_accepted_by"), fromUser, ft.FileName))
	}

	if remaining == 0 {
		// Everyone has answered (this accept was the last missing answer): no
		// reason to wait for the collection window, start at once.
		if started := r.tryStartSendingChunks(transferID); started != nil {
			go r.startSendingChunks(started)
		}
	}
	// Nothing else here: the collection window (fileOfferBatchWindow) is
	// armed by the offer (SendFile), not by this accept. This acceptor only
	// joins ft.Accepted above, waiting for the timer to end
	// (awaitFileOfferBatchWindow) or for everyone to answer earlier
	// (len(ft.Pending)==0 branch just above).

	if r.OnFileProgress != nil {
		r.OnFileProgress()
	}
}

// awaitFileOfferBatchWindow waits fileOfferBatchWindow from the offer
// (called by SendFile, not by handleFileAccept, see the comment there),
// then starts the send toward whoever has accepted so far, if anyone
// (tryStartSendingChunks is a no-op otherwise). See tryStartSendingChunks
// (filetransfer.go) for how it syncs with the other two triggers (last
// answer, general deadline).
func (r *RoomState) awaitFileOfferBatchWindow(transferID string) {
	select {
	case <-time.After(fileCfg().FileOfferBatchWindowDuration()):
	case <-r.Ctx.Done():
		return
	}
	if started := r.tryStartSendingChunks(transferID); started != nil {
		go r.startSendingChunks(started)
	}
}

func (r *RoomState) handleFileReject(transferID, fromUserID string) {
	fromKey := r.Cli.LookupMemberKey(fromUserID)
	fromUser := r.sessionName(fromUserID)

	// Twin branch of handleFileAccept above: a rejection arriving after the
	// send has started toward someone else touches nothing, it is only
	// announced.
	if sending := r.getOutgoingTransferSending(transferID); sending != nil {
		sending.answered(fromKey)
		if r.OnFileInfo != nil {
			r.OnFileInfo(fmt.Sprintf(i18n.T("tui.send_file_rejected_by"), fromUser, sending.FileName))
		}
		if r.OnFileProgress != nil {
			r.OnFileProgress()
		}
		return
	}

	ft := r.getOutgoingTransfer(transferID)
	if ft == nil {
		return
	}
	remaining := ft.answered(fromKey)
	if r.OnFileInfo != nil {
		r.OnFileInfo(fmt.Sprintf(i18n.T("tui.send_file_rejected_by"), fromUser, ft.FileName))
	}
	if remaining != 0 {
		if r.OnFileProgress != nil {
			r.OnFileProgress()
		}
		return
	}
	// With the collection window (fileOfferBatchWindow) ft.Accepted is NOT
	// guaranteed empty here: this rejection may be the last missing answer
	// while someone else accepted shortly before, in the same window. Only if
	// ft.Accepted is also empty is it really "everyone rejected explicitly";
	// otherwise go on with those who accepted, as the natural end of the
	// collection window would.
	if started := r.tryStartSendingChunks(transferID); started != nil {
		go r.startSendingChunks(started)
		if r.OnFileProgress != nil {
			r.OnFileProgress()
		}
		return
	}
	r.deleteOutgoingTransfer(transferID)
	if ft.Progress != nil {
		ft.Progress.setComplete(true)
	}
	if r.OnFileError != nil {
		r.OnFileError(fmt.Sprintf(i18n.T("tui.send_file_all_rejected"), ft.FileName))
	}
	if r.OnFileProgress != nil {
		r.OnFileProgress()
	}
}

// handleFileChunkAck/handleFileResume route the matching frames to the
// transfer's send goroutine, through the channels opened by
// startSendingChunks.
func (r *RoomState) handleFileChunkAck(transferID, fromUserID string, seq uint64) {
	ft := r.getOutgoingTransferSending(transferID)
	if ft == nil || ft.AckCh == nil {
		return
	}
	select {
	case ft.AckCh <- FileChunkAckEvent{Seq: seq, FromUserID: fromUserID}:
	default:
	}
}

// handleFileVerifyResult receives the final result (signature check and
// decryption) from the recipient, after its file_chunk_acks proved only
// transport delivery, as the "file_verify_result" case in tui.go: without
// it the sender cannot learn that the recipient discarded the file.
func (r *RoomState) handleFileVerifyResult(fromUserID string, ok bool) {
	fromUser := r.sessionName(fromUserID)
	if ok {
		if r.OnFileInfo != nil {
			r.OnFileInfo(fmt.Sprintf(i18n.T("tui.send_file_verify_ok"), fromUser))
		}
		return
	}
	if r.OnFileError != nil {
		r.OnFileError(fmt.Sprintf(i18n.T("tui.send_file_verify_failed"), fromUser))
	}
}

func (r *RoomState) handleFileResume(transferID, fromUserID string, fromByte int64) {
	ft := r.getOutgoingTransferSending(transferID)
	if ft == nil || ft.ResumeCh == nil {
		return
	}
	select {
	case ft.ResumeCh <- FileResumeEvent{MemberKey: r.Cli.LookupMemberKey(fromUserID), ToUserID: fromUserID, FromByte: fromByte}:
	default:
	}
}

// startSendingChunks splits the ciphertext into chunks by the chosen
// preset and sends them with a sliding window (up to a limit of unacked
// chunks at once, instead of chunk-ack-chunk lockstep), as
// startSendingChunks in tui.go. A recipient that confirms no chunk within
// the timeout is isolated (dropped from later sends); the others go on
// independently. The caller runs it in its own goroutine
// (go r.startSendingChunks(ft)). It works only on
// OutgoingTransfer.Ciphertext, the shared symmetric ciphertext.
func (r *RoomState) startSendingChunks(ft *OutgoingTransfer) {
	defer r.deleteOutgoingTransferSending(ft.TransferID)
	chunkSizeKiB, windowSize, delay := fileCfg().FileWarpChunkSizeKiBOrDefault(), fileCfg().FileWarpMaxInFlightChunksOrDefault(), time.Duration(0)
	if ft.Preset == "slow" {
		chunkSizeKiB, windowSize, delay = fileCfg().FileSlowChunkSizeKiBOrDefault(), fileCfg().FileSlowMaxInFlightChunksOrDefault(), fileCfg().FileSlowDelayDuration()
	}
	chunkSize := chunkSizeKiB * 1024
	if windowSize <= 0 {
		windowSize = 1
	}
	offerTimeout := fileCfg().FileTransferOfferTimeoutDuration()

	ackCh := make(chan FileChunkAckEvent, 64)
	ft.AckCh = ackCh
	resumeCh := make(chan FileResumeEvent, 16)
	ft.ResumeCh = resumeCh
	pendingDone := ft.PendingDone
	ciphertext := ft.Ciphertext
	progress := ft.Progress
	// chunkCountTotal: the same computation as the meta_blob declared at the
	// offer (see SendFile), used here only for the "chunks sent / total"
	// detail of each progress row, never for the sending itself.
	chunkCountTotal := uint64((len(ciphertext) + chunkSize - 1) / chunkSize)

	// sendGroup: recipients grouped by shared position (same next expected
	// chunk index), sorted by INCREASING index: groups[len-1] is always the
	// front (the most advanced, generating new data from the ciphertext),
	// groups[0] the furthest behind. A group behind ALWAYS chases the one
	// right ahead of it in the order (never the front directly); when it
	// catches up they merge (mergeAdjacent) and the chase cascades to the
	// next, until all are merged into the front and sends become a single
	// multicast again (same design as startSendingChunks in tui.go). A
	// latecomer with a large backlog never stops the front from advancing.
	// Scheduling weight: the group furthest behind (groups[0], only if there
	// is more than one) gets weight 7, every other group (front included)
	// weight 3, see pickGroup.
	type sendGroup struct {
		index   uint64
		members map[string]bool
		sent    uint64 // chunks sent so far by this group, for weighted scheduling (see pickGroup)
		// progress/progressID: dedicated row in the transfer list for THIS group.
		// The front always reuses ft.Progress (progressID == ft.TransferID, the
		// row shown since the offer); a group behind born from a missed merge gets
		// its own (see addMemberAtIndex).
		progress   *Progress
		progressID string
	}
	type inFlightChunk struct {
		size    int
		waiting map[string]bool
		group   *sendGroup
	}
	// groupPeerNames resolves and sorts the names of a group's current
	// members, for the Peer field of its progress row.
	groupPeerNames := func(g *sendGroup) string {
		names := make([]string, 0, len(g.members))
		for uid := range g.members {
			names = append(names, r.sessionName(uid))
		}
		sort.Strings(names)
		return strings.Join(names, ", ")
	}
	nextGroupSeq := 1
	// groups starts EMPTY if nobody has accepted yet (never a placeholder
	// front group without members): len(groups)==0 is the single "no active
	// recipient" signal, used below to exit at once instead of waiting for the
	// grace window.
	var groups []*sendGroup
	// everAccepted: those who REALLY accepted the offer at least once (never
	// those who only sent a file_resume): a genuine file_resume arriving
	// BEFORE a real file_accept is ignored, see FileResumeEvent.IsNewAccept.
	everAccepted := make(map[string]bool, len(ft.Accepted))
	if len(ft.Accepted) > 0 {
		front := &sendGroup{index: 0, members: make(map[string]bool, len(ft.Accepted)), progress: progress, progressID: ft.TransferID}
		for _, u := range ft.Accepted {
			front.members[u] = true
			everAccepted[u] = true
		}
		if progress != nil {
			progress.setPeer(groupPeerNames(front))
			progress.setChunks(int64(front.index), 0, int64(chunkCountTotal))
		}
		groups = append(groups, front)
	}
	isolated := make(map[shared.HexKey]string) // member key → display name
	inFlight := make(map[uint64]*inFlightChunk)
	deadline := time.Now().Add(offerTimeout)

	// fail closes ALL progress rows still active as failed, not only the
	// front's: the goroutine exits entirely in each of its three callers
	// (front transport error, no recipient left, ctx cancelled), so every
	// group still separate stops receiving at the same moment.
	fail := func() {
		for _, gr := range groups {
			if gr.progress != nil {
				gr.progress.setComplete(true)
			}
		}
		if progress != nil {
			progress.setComplete(true)
		}
		if r.OnFileProgress != nil {
			r.OnFileProgress()
		}
	}
	// resetSent clears every group's "sent" counter. It must be called
	// whenever the SET of groups changes (new arrival, merge, isolation):
	// pickGroup chooses by the sent/weight ratio, which only makes sense
	// relative to the CURRENT groups. Without the reset a group just recreated
	// (e.g. a latecomer readmitted after being isolated) restarts from sent=0
	// while a front with hundreds of sends keeps a very low ratio, and the
	// front would starve for minutes while the scheduler "catches up" a stale
	// ratio instead of applying 7:3 from that moment on.
	resetSent := func() {
		for _, g := range groups {
			g.sent = 0
		}
	}
	// removeMember takes userID out of whatever group holds it; a group left
	// empty is removed from the list. Its dedicated progress row goes with
	// it, EXCEPT when it was the last group left: then the whole transfer has
	// failed and the row stays visible, marked failed.
	removeMember := func(userID string) {
		for i, g := range groups {
			if g.members[userID] {
				delete(g.members, userID)
				if len(g.members) == 0 {
					groups = append(groups[:i], groups[i+1:]...)
					if g.progress == nil {
						return
					}
					if len(groups) == 0 {
						g.progress.setComplete(true)
					} else if g.progressID != ft.TransferID {
						r.Progress.remove(g.progressID)
					}
				} else if g.progress != nil {
					g.progress.setPeer(groupPeerNames(g))
				}
				return
			}
		}
	}
	addMemberAtIndex := func(idx uint64, userID string) {
		for _, g := range groups {
			if g.index == idx {
				g.members[userID] = true
				if g.progress != nil {
					g.progress.setPeer(groupPeerNames(g))
				}
				return
			}
		}
		ng := &sendGroup{index: idx, members: map[string]bool{userID: true}}
		// Dedicated progress row: without it a group just split from the front
		// would stay invisible until it rejoins.
		if r.Progress != nil {
			ng.progressID = fmt.Sprintf("%s#out#%d", ft.TransferID, nextGroupSeq)
			nextGroupSeq++
			ng.progress = &Progress{Label: ft.FileName, Outgoing: true, Peer: groupPeerNames(ng), total: int64(len(ciphertext))}
			ng.progress.setChunks(int64(ng.index), 0, int64(chunkCountTotal))
			r.Progress.Add(ng.progressID, ng.progress)
		}
		i := 0
		for i < len(groups) && groups[i].index < idx {
			i++
		}
		groups = append(groups, nil)
		copy(groups[i+1:], groups[i:])
		groups[i] = ng
	}
	mergeAdjacent := func() {
		anyMerge := false
		for {
			merged := false
			for i := 0; i < len(groups)-1; i++ {
				if groups[i].index != groups[i+1].index {
					continue
				}
				src, dst := groups[i], groups[i+1]
				for u := range src.members {
					dst.members[u] = true
				}
				for _, info := range inFlight {
					if info.group == src {
						info.group = dst
					}
				}
				if src.progress != nil && src.progressID != ft.TransferID && r.Progress != nil {
					r.Progress.remove(src.progressID)
				}
				if dst.progress != nil {
					dst.progress.setPeer(groupPeerNames(dst))
				}
				groups = append(groups[:i], groups[i+1:]...)
				merged, anyMerge = true, true
				break
			}
			if !merged {
				break
			}
		}
		if anyMerge {
			resetSent()
		}
	}
	pickGroup := func() *sendGroup {
		var best *sendGroup
		var bestWeight uint64
		for i, g := range groups {
			var eligible bool
			weight := uint64(3)
			if i == len(groups)-1 {
				eligible = len(g.members) > 0 && g.index*uint64(chunkSize) < uint64(len(ciphertext))
			} else {
				eligible = len(g.members) > 0 && g.index < groups[i+1].index
				if i == 0 {
					weight = 7
				}
			}
			if !eligible {
				continue
			}
			if best == nil || g.sent*bestWeight < best.sent*weight {
				best, bestWeight = g, weight
			}
		}
		return best
	}
	hasWork := func() bool { return pickGroup() != nil }

sendLoop:
	for {
		for len(inFlight) < windowSize && hasWork() {
			g := pickGroup()
			isFront := g == groups[len(groups)-1]
			idx := g.index
			start := int(idx) * chunkSize
			end := min(start+chunkSize, len(ciphertext))
			targets := make([]string, 0, len(g.members))
			waiting := make(map[string]bool, len(g.members))
			for u := range g.members {
				targets = append(targets, u)
				waiting[u] = true
			}
			if err := r.Cli.SendFileChunk(r.Ctx, targets, ft.TransferID, idx, ciphertext[start:end]); err != nil {
				if isFront {
					fail()
					return
				}
				// Group behind: the connection to these members is down for now; retried
				// at the next round.
				continue
			}
			inFlight[idx] = &inFlightChunk{size: end - start, waiting: waiting, group: g}
			g.sent++
			g.index++
			if g.progress != nil {
				g.progress.setChunks(int64(g.index), 0, int64(chunkCountTotal))
			}
			if !isFront {
				mergeAdjacent()
			}
			if delay > 0 {
				time.Sleep(delay)
			}
		}
		if len(groups) == 0 && len(inFlight) == 0 {
			fail()
			return
		}
		// Timeout of this round: the normal reconnection timeout while work is in
		// flight; otherwise (all the ciphertext sent and confirmed to the known
		// recipients) the grace window left until the SAME shared deadline of the
		// original offer (offerTimeout), instead of exiting at once: a late
		// acceptor (second, third...) still finds this goroutine listening on
		// resumeCh below.
		timeout := fileCfg().FileTransferReconnectTimeoutDuration()
		var pendingDoneCh <-chan struct{}
		if len(inFlight) == 0 {
			timeout = time.Until(deadline)
			if timeout <= 0 {
				break sendLoop
			}
			// pendingDoneCh stays nil (never ready in a select) while work is in
			// flight: only during the post-send wait does it make sense to stop as
			// soon as everyone has answered.
			pendingDoneCh = pendingDone
		}
		select {
		case <-r.Ctx.Done():
			fail()
			return
		case <-pendingDoneCh:
			// Every invitee has answered (accepted or rejected,
			// handleFileAccept/handleFileReject): no late answer can arrive, no need
			// to wait for the rest of the grace window.
			break sendLoop
		case ev := <-ackCh:
			info, ok := inFlight[ev.Seq]
			if !ok || !info.waiting[ev.FromUserID] {
				continue
			}
			delete(info.waiting, ev.FromUserID)
			if len(info.waiting) == 0 {
				if info.group.progress != nil {
					info.group.progress.addDone(int64(info.size))
				}
				delete(inFlight, ev.Seq)
				if r.OnFileProgress != nil {
					r.OnFileProgress()
				}
			}
		case ev := <-resumeCh:
			// IsNewAccept: this recipient's real first acceptance, arriving after the
			// send had started toward others ("readmitted" fallback): it always
			// restarts from 0, it has nothing yet. Otherwise it is a genuine
			// file_resume (reconnection), honored only if the sender already knows it
			// as an acceptor; see FileResumeEvent.IsNewAccept and everAccepted above.
			var idx uint64
			if ev.IsNewAccept {
				everAccepted[ev.ToUserID] = true
				idx = 0
			} else {
				if !everAccepted[ev.ToUserID] {
					continue
				}
				if ev.FromByte < 0 || ev.FromByte > int64(len(ciphertext)) {
					continue
				}
				idx = uint64(ev.FromByte) / uint64(chunkSize)
			}
			delete(isolated, ev.MemberKey)
			if len(groups) > 0 {
				if front := groups[len(groups)-1]; idx > front.index {
					idx = front.index
				}
			}
			removeMember(ev.ToUserID)
			addMemberAtIndex(idx, ev.ToUserID)
			resetSent()
			mergeAdjacent()
		case <-time.After(timeout):
			if len(inFlight) == 0 {
				// Post-send grace window over: no late acceptor showed up before the
				// offer's deadline.
				break sendLoop
			}
			// No progress within the timeout: isolate whoever is still waiting on any
			// chunk in flight; the others go on.
			isolatedAny := false
			for sq, info := range inFlight {
				for u := range info.waiting {
					key := r.Cli.LookupMemberKey(u)
					if key == "" {
						key = shared.HexKey(u)
					}
					isolated[key] = r.sessionName(u)
					removeMember(u)
					isolatedAny = true
					delete(info.waiting, u)
				}
				if len(info.waiting) == 0 {
					if info.group.progress != nil {
						info.group.progress.addDone(int64(info.size))
					}
					delete(inFlight, sq)
				}
			}
			if isolatedAny {
				resetSent()
			}
		}
	}
	for _, g := range groups {
		if g.progress != nil {
			g.progress.setComplete(false)
		}
	}
	activeUIDs := make(map[string]bool)
	for _, g := range groups {
		for u := range g.members {
			activeUIDs[u] = true
		}
	}
	if r.OnFileInfo != nil {
		text := fmt.Sprintf(i18n.T("tui.send_file_complete"), ft.FileName, len(activeUIDs))
		if len(activeUIDs) > 0 {
			names := make([]string, 0, len(activeUIDs))
			for uid := range activeUIDs {
				names = append(names, r.sessionName(uid))
			}
			sort.Strings(names)
			text += "\n" + fmt.Sprintf(i18n.T("tui.send_file_complete_recipients"), strings.Join(names, ", "))
		}
		if len(isolated) > 0 {
			names := make([]string, 0, len(isolated))
			for _, name := range isolated {
				names = append(names, name)
			}
			sort.Strings(names)
			text += "\n" + fmt.Sprintf(i18n.T("tui.send_file_isolated"), strings.Join(names, ", "))
		}
		r.OnFileInfo(text)
	}
	if r.OnFileProgress != nil {
		r.OnFileProgress()
	}
}

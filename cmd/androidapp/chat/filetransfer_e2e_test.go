package chat

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"neutrino/internal/client"
	"neutrino/internal/config"
	"neutrino/internal/keymodel"
	"neutrino/internal/shared"
)

func TestJoinNames(t *testing.T) {
	if got := joinNames([]string{"bob", "carol"}); got != "bob, carol" {
		t.Errorf("joinNames = %q, want \"bob, carol\"", got)
	}
	if got := joinNames(nil); got != "" {
		t.Errorf("joinNames(nil) = %q, want \"\"", got)
	}
}

func TestNotifyInvokesRegisteredCallback(t *testing.T) {
	r := newTestRoomState(t, "alice")
	var got Event
	r.SetOnEvent(func(ev Event) { got = ev })
	r.notify(Event{UsersChanged: true})
	if !got.UsersChanged {
		t.Error("notify must call the callback registered with SetOnEvent")
	}

	r.SetOnEvent(nil)
	r.notify(Event{UsersChanged: true}) // must not panic without a callback
}

// fileTransferFixture is room g1 seen by "alice", whose device opens what
// is sealed to it, with member "bob" (u-bob) whose device the host showed,
// for all the end-to-end file offer and receive tests below.
type fileTransferFixture struct {
	r      *RoomState
	ourDev *keymodel.DeviceKey
}

func newFileTransferFixture(t *testing.T) *fileTransferFixture {
	t.Helper()
	ourDev, _ := keymodel.GenerateDeviceKey()
	cli := client.New("127.0.0.1", 0, "alice", "g1", false, client.DeviceAuth{
		Device:       ourDev.Public(),
		Sign:         func(msg []byte) (keymodel.HybridSig, error) { return ourDev.Sign(msg), nil },
		Open:         ourDev.Open,
		VerifyMember: func([]byte, keymodel.Member) bool { return true },
	})
	cli.Conn = newTestWSConn(t)
	r := &RoomState{Cli: cli, Ctx: context.Background(), MyUsername: "alice", MyKey: testKey("alice")}
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))
	seed := make([]byte, 32)
	seed[0] = 9
	root, err := keymodel.RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	bobDev, _ := keymodel.GenerateDeviceKey()
	member, _ := keymodel.Member{Root: root.Public(), Cert: keymodel.IssueCert(root, bobDev.Public(), 1), Legacy: keymodel.CardLegacy{Identity: testPub("bob")}}.Encode()
	if !r.Cli.RegisterMember("u-bob", member) {
		t.Fatal("bob refused")
	}
	return &fileTransferFixture{r: r, ourDev: ourDev}
}

// buildOffer builds ciphertext and meta_blob exactly as a real sender
// would (SendFile on the sending side), ready for handleFileOffer.
func (f *fileTransferFixture) buildOffer(t *testing.T, fileName string, data []byte) (metaBlobB64 string, ciphertext []byte, fileKey []byte) {
	t.Helper()
	tagged, err := shared.PackData(data, false)
	if err != nil {
		t.Fatalf("PackData: %v", err)
	}
	fileKey, err = shared.RandomBytes(32)
	if err != nil {
		t.Fatalf("RandomBytes: %v", err)
	}
	encB64, err := shared.Encrypt(fileKey, tagged, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ciphertext, err = base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	chunkSize := fileCfg().FileWarpChunkSizeKiBOrDefault() * 1024
	chunkCount := int64((len(ciphertext) + chunkSize - 1) / chunkSize)
	metaPlain, _ := json.Marshal(struct {
		FileName   string `json:"file_name"`
		FileSize   int64  `json:"file_size"`
		FileKey    []byte `json:"file_key"`
		ChunkCount int64  `json:"chunk_count"`
	}{fileName, int64(len(ciphertext)), fileKey, chunkCount})
	metaBlobB64, err = f.ourDev.Public().Seal(metaPlain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return metaBlobB64, ciphertext, fileKey
}

func TestHandleFileOfferAndFinalizeSucceedsEndToEnd(t *testing.T) {
	f := newFileTransferFixture(t)
	r := f.r
	data := []byte("secret content of the test file")
	metaBlobB64, ciphertext, _ := f.buildOffer(t, "secret.txt", data)
	hash := sha256.Sum256(ciphertext)
	r.setVerifiedFileHash("t1", hash[:])

	offerReady := make(chan *IncomingTransfer, 1)
	r.OnFileOfferReady = func(it *IncomingTransfer) { offerReady <- it }

	r.handleFileOffer("u-bob", "t1", metaBlobB64)

	var it *IncomingTransfer
	select {
	case it = <-offerReady:
	case <-time.After(2 * time.Second):
		t.Fatal("OnFileOfferReady was never called")
	}
	if it.FileName != "secret.txt" {
		t.Errorf("FileName = %q, want \"secret.txt\"", it.FileName)
	}
	if it.FileSize != int64(len(ciphertext)) {
		t.Errorf("FileSize = %d, want %d", it.FileSize, len(ciphertext))
	}

	saved := make(chan struct {
		name string
		data []byte
	}, 1)
	r.OnFileReadyToSave = func(fileName, _ string, data []byte) {
		saved <- struct {
			name string
			data []byte
		}{fileName, data}
	}
	errCh := make(chan string, 1)
	r.OnFileError = func(msg string) { errCh <- msg }

	payloadB64 := base64.StdEncoding.EncodeToString(ciphertext)
	r.handleFileChunk("t1", payloadB64, 0)

	select {
	case s := <-saved:
		if s.name != "secret.txt" || string(s.data) != string(data) {
			t.Errorf("saved file = (%q, %q), want (%q, %q)", s.name, s.data, "secret.txt", data)
		}
	case msg := <-errCh:
		t.Fatalf("want the file to be saved, got an error instead: %q", msg)
	case <-time.After(2 * time.Second):
		t.Fatal("neither OnFileReadyToSave nor OnFileError was ever called")
	}
}

func TestFinalizeIncomingTransferRejectsHashMismatch(t *testing.T) {
	f := newFileTransferFixture(t)
	r := f.r
	data := []byte("content")
	metaBlobB64, ciphertext, _ := f.buildOffer(t, "file.bin", data)
	// "Verified" hash DIFFERENT from the ciphertext really received: simulates
	// transport corruption or tampering AFTER the announcement phase. The
	// sender's authenticity is settled by then, only byte integrity is in
	// question.
	wrongHash := sha256.Sum256([]byte("entirely different content"))
	r.setVerifiedFileHash("t2", wrongHash[:])

	offerReady := make(chan *IncomingTransfer, 1)
	r.OnFileOfferReady = func(it *IncomingTransfer) { offerReady <- it }
	r.handleFileOffer("u-bob", "t2", metaBlobB64)

	select {
	case <-offerReady:
	case <-time.After(2 * time.Second):
		t.Fatal("OnFileOfferReady was never called")
	}

	errCh := make(chan string, 1)
	r.OnFileError = func(msg string) { errCh <- msg }
	saved := make(chan struct{}, 1)
	r.OnFileReadyToSave = func(string, string, []byte) { saved <- struct{}{} }

	r.handleFileChunk("t2", base64.StdEncoding.EncodeToString(ciphertext), 0)

	select {
	case <-errCh:
		// expected
	case <-saved:
		t.Fatal("a forged signature must never lead to saving the file")
	case <-time.After(2 * time.Second):
		t.Fatal("want OnFileError for an invalid signature")
	}
}

func TestHandleFileOfferUnreadableMetaIsWithdrawn(t *testing.T) {
	f := newFileTransferFixture(t)
	hash := sha256.Sum256([]byte("anything"))
	f.r.setVerifiedFileHash("t1", hash[:])
	f.r.handleFileOffer("u-bob", "t1", "any-blob")
	deadline := time.Now().Add(2 * time.Second)
	for f.r.getIncomingTransfer("t1") != nil {
		if time.Now().After(deadline) {
			t.Fatal("an offer whose data this device cannot open must be withdrawn (failIncoming)")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHandleFileOfferWithoutVerifiedAnnounceIsIgnored(t *testing.T) {
	f := newFileTransferFixture(t)
	r := f.r
	data := []byte("content")
	metaBlobB64, _, _ := f.buildOffer(t, "file.bin", data)
	// No setVerifiedFileHash call: no file_announce was ever verified for this
	// transferID, so the offer must be ignored (defense in depth).
	r.handleFileOffer("u-bob", "t-no-announce", metaBlobB64)

	if got := r.getIncomingTransfer("t-no-announce"); got != nil {
		t.Error("an offer without a verified announcement must never be accepted")
	}
}

func TestRejectIncomingOfferRemovesTransferAndMarksFailed(t *testing.T) {
	r := newTestRoomState(t, "alice")
	prog := &Progress{}
	it := &IncomingTransfer{TransferID: "t1", Progress: prog}
	r.setIncomingTransfer("t1", it)

	progressed := 0
	r.OnFileProgress = func() { progressed++ }

	r.RejectIncomingOffer(it)

	if r.getIncomingTransfer("t1") != nil {
		t.Error("RejectIncomingOffer must remove the transfer from the map")
	}
	_, _, failed, complete, _, _, _ := prog.Snapshot()
	if !failed || !complete {
		t.Error("RejectIncomingOffer must mark the progress as complete/failed")
	}
	if progressed == 0 {
		t.Error("OnFileProgress must be called")
	}
}

func TestSendFileNoEligibleRecipientsErrors(t *testing.T) {
	r := newTestRoomState(t, "alice")
	// bob's device not known: no eligible recipient.
	if _, err := r.SendFile(t.Context(), []byte("data"), "f.txt", []shared.HexKey{testKey("bob")}, "slow", false); err == nil {
		t.Fatal("want an error when no recipient's device is known")
	}
}

func TestSendFileSucceedsAndRegistersOutgoingTransfer(t *testing.T) {
	f := newFileTransferFixture(t)
	r := f.r
	// SendFile sends TO bob: his device, shown by the host, is in the
	// fixture.
	infos := make(chan string, 8)
	r.OnFileInfo = func(msg string) { infos <- msg }

	transferID, err := r.SendFile(t.Context(), []byte("file data"), "send.txt", []shared.HexKey{testKey("bob")}, "slow", false)
	if err != nil {
		t.Fatalf("SendFile: %v", err)
	}
	if transferID == "" {
		t.Fatal("want a non-empty transferID")
	}
	ft := r.getOutgoingTransfer(transferID)
	if ft == nil {
		t.Fatal("SendFile must record the transfer in outgoingTransfers")
	}
	if !ft.Pending[testKey("bob")] {
		t.Error("bob must be pending, waiting for an answer")
	}
	select {
	case <-infos:
	case <-time.After(time.Second):
		t.Error("want an OnFileInfo event for the sent offer")
	}
}

func TestHandleFileAcceptMovesToSendingAndStartsChunks(t *testing.T) {
	f := newFileTransferFixture(t)
	r := f.r
	ft := &OutgoingTransfer{
		TransferID: "t1",
		FileName:   "f.txt",
		Ciphertext: []byte("tiny"),
		Preset:     "slow",
		Pending:    map[shared.HexKey]bool{testKey("bob"): true},
		Progress:   &Progress{},
	}
	r.setOutgoingTransfer("t1", ft)

	infos := make(chan string, 8)
	r.OnFileInfo = func(msg string) { infos <- msg }

	r.handleFileAccept("t1", "u-bob")

	if r.getOutgoingTransfer("t1") != nil {
		t.Error("after an acceptance, the transfer must no longer be in outgoingTransfers")
	}
	// startSendingChunks runs on its own goroutine and with such a small
	// ciphertext ends quickly (no recipient really connected for the acks, but
	// the function handles the missing target without blocking); its logic is
	// covered by filesend_ctx_test.go.
	select {
	case <-infos:
	case <-time.After(time.Second):
		t.Error("want an OnFileInfo event for the acceptance")
	}
}

func TestHandleFileAcceptAfterSendingAlreadyStartedResumesViaChannel(t *testing.T) {
	r := newTestRoomState(t, "alice")
	resumeCh := make(chan FileResumeEvent, 1)
	ft := &OutgoingTransfer{TransferID: "t1", FileName: "f.txt", ResumeCh: resumeCh}
	r.moveOutgoingTransferToSending("t1", ft)

	r.handleFileAccept("t1", "u-carol")

	select {
	case ev := <-resumeCh:
		if ev.ToUserID != "u-carol" || ev.FromByte != 0 {
			t.Errorf("FileResumeEvent = %+v, want ToUserID=u-carol FromByte=0", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("want a FileResumeEvent for a late acceptance")
	}
}

func TestHandleFileRejectAllRejectedDeletesTransfer(t *testing.T) {
	r := newTestRoomState(t, "alice")
	ft := &OutgoingTransfer{
		TransferID: "t1", FileName: "f.txt",
		Pending:  map[shared.HexKey]bool{testKey("bob"): true},
		Progress: &Progress{},
	}
	r.setOutgoingTransfer("t1", ft)
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))

	errCh := make(chan string, 1)
	r.OnFileError = func(msg string) { errCh <- msg }

	r.handleFileReject("t1", "u-bob")

	if r.getOutgoingTransfer("t1") != nil {
		t.Error("when everyone has rejected, the transfer must be removed")
	}
	select {
	case <-errCh:
	case <-time.After(time.Second):
		t.Error("want OnFileError when every recipient has rejected")
	}
}

func TestHandleFileRejectPartialKeepsTransferPending(t *testing.T) {
	r := newTestRoomState(t, "alice")
	ft := &OutgoingTransfer{
		TransferID: "t1", FileName: "f.txt",
		Pending:  map[shared.HexKey]bool{testKey("bob"): true, testKey("carol"): true},
		Progress: &Progress{},
	}
	r.setOutgoingTransfer("t1", ft)
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))

	r.handleFileReject("t1", "u-bob")

	if got := r.getOutgoingTransfer("t1"); got == nil {
		t.Fatal("with a recipient still pending, the transfer must not be removed")
	} else if got.Pending[testKey("bob")] {
		t.Error("bob must be removed from Pending after his rejection")
	}
}

func TestHandleFileChunkAckRoutesToChannel(t *testing.T) {
	r := newTestRoomState(t, "alice")
	ackCh := make(chan FileChunkAckEvent, 1)
	ft := &OutgoingTransfer{TransferID: "t1", AckCh: ackCh}
	r.moveOutgoingTransferToSending("t1", ft)

	r.handleFileChunkAck("t1", "u-bob", 7)

	select {
	case ev := <-ackCh:
		if ev.Seq != 7 || ev.FromUserID != "u-bob" {
			t.Errorf("FileChunkAckEvent = %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("want an event on the AckCh channel")
	}
}

func TestHandleFileChunkAckUnknownTransferIsNoop(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.handleFileChunkAck("unknown", "u-bob", 1) // must not panic
}

func TestHandleFileResumeRoutesToChannel(t *testing.T) {
	r := newTestRoomState(t, "alice")
	r.Cli.RegisterUser("u-bob", "bob", testPub("bob"))
	resumeCh := make(chan FileResumeEvent, 1)
	ft := &OutgoingTransfer{TransferID: "t1", ResumeCh: resumeCh}
	r.moveOutgoingTransferToSending("t1", ft)

	r.handleFileResume("t1", "u-bob", 128)

	select {
	case ev := <-resumeCh:
		if ev.MemberKey != testKey("bob") || ev.FromByte != 128 {
			t.Errorf("FileResumeEvent = %+v, want Username=bob FromByte=128", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("want an event on the ResumeCh channel")
	}
}

func TestWatchFileOfferTimeoutRetiresUnansweredOffer(t *testing.T) {
	orig := fileCfg()
	defer SetFileTransferConfig(orig)
	SetFileTransferConfig(config.Config{FileTransferOfferTimeout: "50ms"})

	r := newTestRoomState(t, "alice")
	ft := &OutgoingTransfer{
		TransferID: "t1", FileName: "f.txt",
		Pending:  map[shared.HexKey]bool{testKey("bob"): true},
		Progress: &Progress{},
	}
	r.setOutgoingTransfer("t1", ft)

	errCh := make(chan string, 1)
	r.OnFileError = func(msg string) { errCh <- msg }

	r.watchFileOfferTimeout("t1")

	if r.getOutgoingTransfer("t1") != nil {
		t.Error("an expired offer with no answers must be withdrawn")
	}
	select {
	case <-errCh:
	default:
		t.Error("want OnFileError for an expired offer with no acceptance")
	}
}

func TestWatchFileOfferTimeoutNoopIfAlreadyResolved(t *testing.T) {
	orig := fileCfg()
	defer SetFileTransferConfig(orig)
	SetFileTransferConfig(config.Config{FileTransferOfferTimeout: "10ms"})

	r := newTestRoomState(t, "alice")
	// No transfer recorded with this ID: already settled or never existed.
	r.watchFileOfferTimeout("never-existed") // must not panic
}

func TestAnnounceMemberAddedSendsSystemBroadcast(t *testing.T) {
	r := newTestRoomState(t, "alice")
	if err := r.AnnounceMemberAdded(t.Context(), shared.MemberInfo{Username: "dave", IdentityPub: testPub("dave")}); err != nil {
		t.Errorf("AnnounceMemberAdded: %v", err)
	}
}

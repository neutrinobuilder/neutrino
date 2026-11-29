package chat

import "testing"

// TestStartSendingChunksCleansUpOutgoingTransfersSending checks that
// startSendingChunks removes its own entry from outgoingTransfersSending
// on every outcome, so the whole Ciphertext of the sent file is not kept
// alive in RAM for the session. With no active recipient (ft.Accepted
// empty) the first round of the inner loop fails (len(targets)==0, fail(),
// return) without touching r.Cli: the failure exit runs synchronously,
// with no real network connection.
func TestStartSendingChunksCleansUpOutgoingTransfersSending(t *testing.T) {
	const id = "t1"
	ft := &OutgoingTransfer{
		TransferID: id,
		Ciphertext: []byte("test encrypted content"),
		Progress:   &Progress{total: 1},
		// Accepted left empty on purpose: no active recipient.
	}
	r := &RoomState{}
	r.moveOutgoingTransferToSending(id, ft)

	if r.getOutgoingTransferSending(id) == nil {
		t.Fatal("precondition: the transfer must be in outgoingTransfersSending before the call")
	}

	r.startSendingChunks(ft)

	if got := r.getOutgoingTransferSending(id); got != nil {
		t.Fatalf("startSendingChunks: the entry is still in outgoingTransfersSending after completion: %v", got)
	}
}

package chat

import (
	"context"
	"errors"
	"sync"

	"neutrino/internal/client"
)

// queuedText is a message waiting in a room's outbox.
type queuedText struct {
	text    string
	replyTo uint64
}

// roomOutbox holds the messages typed while the room had no connection,
// sent in order once it is back, as the outbox of a room tab in tui.go.
type roomOutbox struct {
	mu    sync.Mutex
	items []queuedText
	// flushing: a flush is running, a second one would send the same
	// messages out of order.
	flushing bool
}

// SendText sends a chat message (as a reply to replyTo if not zero). With
// no connection, with messages still waiting, or with every
// backpressure slot taken by a message still unconfirmed, it is queued in
// the outbox and leaves with FlushOutbox: queued reports a queue for no
// connection, waiting one for backpressure. After a send, the
// count-based rotation criterion (K messages per generation) as sendText
// in tui.go.
func (r *RoomState) SendText(ctx context.Context, text string, replyTo uint64) (queued, waiting bool, err error) {
	item := queuedText{text: text, replyTo: replyTo}
	r.outbox.mu.Lock()
	if !r.Cli.Connected() || len(r.outbox.items) > 0 || r.Cli.Backpressured() {
		r.outbox.items = append(r.outbox.items, item)
		connected := r.Cli.Connected()
		r.outbox.mu.Unlock()
		if connected {
			go r.FlushOutbox()
		}
		return !connected, connected, nil
	}
	r.outbox.mu.Unlock()
	err = r.sendText(ctx, text, replyTo)
	var bp *client.BackpressureError
	if errors.As(err, &bp) {
		// The slots filled up after the check above: queued all the
		// same, ahead of anything typed since.
		r.outbox.mu.Lock()
		r.outbox.items = append([]queuedText{item}, r.outbox.items...)
		r.outbox.mu.Unlock()
		return false, true, nil
	}
	return false, false, err
}

func (r *RoomState) sendText(ctx context.Context, text string, replyTo uint64) error {
	var err error
	if replyTo != 0 {
		_, err = r.Cli.SendReply(ctx, text, replyTo)
	} else {
		_, err = r.Cli.Send(ctx, text)
	}
	if err != nil {
		return err
	}
	// room.ResetSenderKeySent is not cleared here: runSenderKeyRotationLoop
	// clears it within SenderKeyRotationInterval.
	if budget := SenderKeyMessageBudget(); budget > 0 && r.Cli.MessagesSinceRotation() >= uint64(budget) {
		if err := r.Cli.RotateSenderKey(ctx); err != nil {
			client.Dbg("rotate_key: failed (message budget): %v", err)
		}
	}
	return nil
}

// FlushOutbox sends, in order, the messages queued while the room had no
// connection. It stops at the first failure, leaving that message and the
// following ones queued for the next flush (the next "init", or the retry
// loop once a backpressure slot frees); a failure other than backpressure
// goes to OnSendError.
func (r *RoomState) FlushOutbox() {
	if r.Cli == nil {
		return
	}
	r.outbox.mu.Lock()
	if r.outbox.flushing {
		r.outbox.mu.Unlock()
		return
	}
	r.outbox.flushing = true
	r.outbox.mu.Unlock()
	defer func() {
		r.outbox.mu.Lock()
		r.outbox.flushing = false
		r.outbox.mu.Unlock()
	}()
	for {
		r.outbox.mu.Lock()
		if len(r.outbox.items) == 0 || !r.Cli.Connected() {
			r.outbox.mu.Unlock()
			return
		}
		q := r.outbox.items[0]
		r.outbox.mu.Unlock()
		if err := r.sendText(r.Ctx, q.text, q.replyTo); err != nil {
			var bp *client.BackpressureError
			if !errors.As(err, &bp) && r.OnSendError != nil {
				r.OnSendError(err)
			}
			return
		}
		r.outbox.mu.Lock()
		r.outbox.items = r.outbox.items[1:]
		r.outbox.mu.Unlock()
	}
}

// OutboxLen is the number of messages waiting in the outbox.
func (r *RoomState) OutboxLen() int {
	r.outbox.mu.Lock()
	defer r.outbox.mu.Unlock()
	return len(r.outbox.items)
}

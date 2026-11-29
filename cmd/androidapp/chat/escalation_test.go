package chat

import (
	"testing"
	"time"
)

// TestEscalationStep: the pending warning fires once per stretch of
// unconfirmed messages, past the limit, and again only after every
// message was confirmed.
func TestEscalationStep(t *testing.T) {
	limit := 90 * time.Second
	steps := []struct {
		age      time.Duration
		has      bool
		wantFire bool
	}{
		{10 * time.Second, true, false},
		{100 * time.Second, true, true},
		{200 * time.Second, true, false},
		{0, false, false},
		{100 * time.Second, true, true},
	}
	escalated := false
	for i, s := range steps {
		fire, next := escalationStep(s.age, s.has, escalated, limit)
		if fire != s.wantFire {
			t.Fatalf("step %d: fire %v, want %v", i, fire, s.wantFire)
		}
		escalated = next
	}
}

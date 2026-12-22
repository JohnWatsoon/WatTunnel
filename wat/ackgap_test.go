package wat

import (
	"testing"
	"time"
)

func TestAckDueSpacing(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name   string
		pend   int
		since  time.Duration // since the newest ack
		spread bool
		want   bool
	}{
		{"too few packets", 5, time.Second, false, false},
		{"first burst after a pause", 6, time.Second, false, true},
		{"high rate: too soon", 6, 100 * time.Microsecond, false, false},
		{"high rate: gap over", 6, ackGap, false, true},
		{"high rate: many packets", 32, 100 * time.Microsecond, false, true},
		{"rotating carrier", 6, 100 * time.Microsecond, true, true},
	} {
		s := &Session{ackEvery: 6, ackPend: c.pend, ackAt: now.Add(-c.since), cc: cc{spread: c.spread}}
		if got := s.ackDue(now); got != c.want {
			t.Errorf("%s: due=%v, want %v", c.name, got, c.want)
		}
	}
}

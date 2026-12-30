package node

import (
	"testing"
	"time"
)

// TestExecutingRoundsBounded: another round is authorized only while fewer than maxExecuting
// rounds execute (finding 50); a done announcement frees a place, and a round whose
// announcement never comes stops counting after the bound.
func TestExecutingRoundsBounded(t *testing.T) {
	x := &rounds{wake: make(chan struct{}, 1)}
	const bound = time.Hour
	for r := range uint64(maxExecuting) {
		if w := x.busy(bound); w != 0 {
			t.Fatalf("%d rounds executing: wait %v, want none", r, w)
		}
		x.started(r)
	}
	if w := x.busy(bound); w <= 0 || w > bound {
		t.Fatalf("%d rounds executing: wait %v, want (0, %v]", maxExecuting, w, bound)
	}
	x.done(0)
	if w := x.busy(bound); w != 0 {
		t.Fatalf("after a done announcement: wait %v, want none", w)
	}
	x.started(maxExecuting)
	if w := x.busy(0); w != 0 {
		t.Fatalf("rounds past the bound still counted: wait %v", w)
	}
}

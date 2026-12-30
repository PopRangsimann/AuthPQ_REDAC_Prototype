package transport

import (
	"errors"
	"fmt"
	"testing"
)

func TestCodeOfDeterministic(t *testing.T) {
	a := errors.New("transport-test: outer sentinel")
	b := errors.New("transport-test: inner sentinel")
	RegisterErrors(a, b)
	err := fmt.Errorf("call: %w", errors.Join(fmt.Errorf("x: %w", a), b))
	for range 200 { // map order used to change the answer from one call to the next
		if c := codeOf(err); c != a.Error() {
			t.Fatalf("codeOf = %q, want the first sentinel %q", c, a.Error())
		}
	}
	if c := codeOf(errors.New("unregistered")); c != "" {
		t.Fatalf("codeOf(unregistered) = %q", c)
	}
}

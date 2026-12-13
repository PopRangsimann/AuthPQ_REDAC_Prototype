package orchestrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestStartupFailureKeepsOutput covers finding 34: a program that exits during start-up must
// leave what it printed in the run's logs, so the failure can be diagnosed.
func TestStartupFailureKeepsOutput(t *testing.T) {
	const msg = "member: cannot open key file"
	p, err := Start("/bin/sh", "member-5", "-c", "echo '"+msg+"' >&2; exit 1")
	if err != nil {
		t.Fatal(err)
	}
	// A port nothing listens on: the wait ends only because the program exits.
	err = p.WaitListening("127.0.0.1:1", time.Minute)
	if err == nil || !strings.Contains(err.Error(), "exited during start-up") {
		t.Fatalf("got %v, want an exit during start-up", err)
	}
	c := &Cluster{Members: []*Proc{p}}
	dir := filepath.Join(t.TempDir(), "logs")
	if err := SaveOutputs(dir, c.All()...); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "member-5.log"))
	if err != nil || !strings.Contains(string(b), msg) {
		t.Fatalf("log %q, %v: the program's output was not kept", b, err)
	}
}

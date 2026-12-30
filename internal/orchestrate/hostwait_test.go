package orchestrate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readyAfter returns a HostsReady command that fails n times, then succeeds, and the file
// counting its calls.
func readyAfter(t *testing.T, n int) ([]string, string) {
	t.Helper()
	count := filepath.Join(t.TempDir(), "calls")
	script := `c=$(cat "$1" 2>/dev/null || echo 0); c=$((c + 1)); echo $c > "$1"
[ $c -gt "$2" ] || { echo "validator 10.42.1.14 not ready"; exit 1; }`
	return []string{"/bin/sh", "-c", script, "ready", count, strconv.Itoa(n)}, count
}

func calls(t *testing.T, path string) string {
	t.Helper()
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

// TestAfterFailureWaitsForHosts covers finding 52: after a failed run the sweep waits until the
// hosts are ready, then copies the programs to every host again.
func TestAfterFailureWaitsForHosts(t *testing.T) {
	cmd, count := readyAfter(t, 2)
	var log bytes.Buffer
	s := Sweep{HostsReady: cmd, HostWait: time.Minute, hostPoll: time.Millisecond, Log: &log,
		staged: map[string]bool{"10.42.1.14": true, "10.42.1.11": true}}
	if err := s.afterFailure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := calls(t, count); c != "3" {
		t.Fatalf("HostsReady ran %s times, want 3 (two failures, then ready)", c)
	}
	if len(s.staged) != 0 {
		t.Fatalf("staged %v after a failed run; want empty, so the next run copies the programs again", s.staged)
	}
	if l := log.String(); !strings.Contains(l, "waiting for the hosts: validator 10.42.1.14 not ready") ||
		!strings.Contains(l, "hosts ready") || strings.Count(l, "waiting") != 1 {
		t.Fatalf("log %q: want one wait line naming the host, then hosts ready", l)
	}
}

func TestAfterFailureGivesUp(t *testing.T) {
	cmd, _ := readyAfter(t, 9)
	s := Sweep{HostsReady: cmd, HostWait: 20 * time.Millisecond, hostPoll: time.Millisecond}
	err := s.afterFailure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "hosts not ready after") {
		t.Fatalf("got %v, want hosts not ready", err)
	}
}

func TestAfterFailureStopsOnCancel(t *testing.T) {
	cmd, _ := readyAfter(t, 9)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := Sweep{HostsReady: cmd, HostWait: time.Hour, hostPoll: time.Hour}
	if err := s.afterFailure(ctx); err == nil {
		t.Fatal("a cancelled sweep kept waiting for the hosts")
	}
}

// Without a HostsReady command (a local sweep) a failed run only clears the staged hosts.
func TestAfterFailureNoCommand(t *testing.T) {
	s := Sweep{staged: map[string]bool{"10.42.1.14": true}}
	if err := s.afterFailure(context.Background()); err != nil || len(s.staged) != 0 {
		t.Fatalf("err %v, staged %v", err, s.staged)
	}
	if err := (Sweep{}).afterFailure(context.Background()); err != nil { // local: no staged map
		t.Fatal(err)
	}
}

package orchestrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSSH writes an ssh stand-in that ignores its options and host and runs the script here;
// extraction into / is redirected to dest, so staging can be checked without a second host.
func fakeSSH(t *testing.T, dest string) *Remote {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh")
	script := `#!/bin/sh
eval "last=\${$#}"
exec sh -c "$(printf '%s' "$last" | sed "s# -C /\$# -C $DEST/#")"
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEST", dest)
	return &Remote{SSH: []string{path, "-o", "BatchMode=yes"}}
}

func TestRemoteStartStop(t *testing.T) {
	r := fakeSSH(t, t.TempDir())
	// The program traps SIGTERM and exits cleanly, as the nodes do.
	p, err := r.Start("10.0.0.1", "", "/bin/sh", "member-1", "-c",
		"trap 'echo stopping; exit 0' TERM; echo 'it'\\''s up'; while :; do sleep 0.05; done")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(p.Output(), "it's up") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if pid, ok := p.remotePID(); !ok || pid <= 0 {
		t.Fatalf("no process id in %q", p.Output())
	}
	if err := p.Stop(10 * time.Second); err != nil {
		t.Fatalf("stop: %v\n%s", err, p.Output())
	}
	if !strings.Contains(p.Output(), "stopping") {
		t.Fatalf("the program did not get SIGTERM: %q", p.Output())
	}
}

func TestRemoteExitStatus(t *testing.T) {
	r := fakeSSH(t, t.TempDir())
	p, err := r.Start("10.0.0.1", "", "/bin/sh", "member-2", "-c", "exit 3")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.WaitListening("127.0.0.1:1", 10*time.Second); err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("want an exit during start-up, got %v", err)
	}
}

func TestRemoteStage(t *testing.T) {
	dest := t.TempDir()
	r := fakeSSH(t, dest)
	src := t.TempDir()
	key := filepath.Join(src, "keys", "member-1.json")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Stage("10.0.0.1", key); err != nil {
		t.Fatal(err)
	}
	got := filepath.Join(dest, key)
	b, err := os.ReadFile(got)
	if err != nil || string(b) != "secret" {
		t.Fatalf("staged file: %q, %v", b, err)
	}
	if st, err := os.Stat(got); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("staged mode: %v, %v", st.Mode(), err)
	}
	if err := r.Stage("10.0.0.1", "relative/path"); err == nil {
		t.Fatal("a relative path was staged")
	}
}

func TestHostsAndLocal(t *testing.T) {
	if !IsLocal("127.0.0.1") || !IsLocal("localhost") || IsLocal("10.255.255.254") {
		t.Fatal("IsLocal")
	}
	if got := shellQuote([]string{"a b", "it's"}); got != `'a b' 'it'\''s'` {
		t.Fatalf("shellQuote: %s", got)
	}
}

package orchestrate

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"authpq-redac/internal/deploy"
)

// Remote starts the nodes that listen on another host over SSH (decision D3: on EC2 the roles
// run on separate instances). A node runs on the host of its listen address; a node whose
// listen address is one of this host's own runs here, as in the local runs. Files a remote
// node reads are copied to the same absolute paths on its host, so every program gets the same
// arguments wherever it runs.
type Remote struct {
	// SSH is the ssh command and its options, without the host (for example ssh -i key -o
	// BatchMode=yes). Each node gets its own connection: sshd's MaxSessions (10 by default)
	// would refuse a committee's processes on one multiplexed connection.
	SSH []string
}

// pidMarker starts the first line a remote node's shell writes: its process id, which the
// node keeps (exec), so that Stop can signal it.
const pidMarker = "authpq-pid "

// IsLocal reports whether host is this machine: a loopback name or address, or an address of
// one of its interfaces.
func IsLocal(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// HostOf is the host part of a listen address.
func HostOf(listen string) string {
	h, _, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	return h
}

// Hosts lists the distinct remote hosts of a topology's nodes, in order of first appearance.
func (r *Remote) Hosts(t deploy.Topology) []string {
	var out []string
	for _, ep := range append(append(slices.Clone(t.Sidecars), t.Members...), t.VPS) {
		if h := HostOf(ep.Listen); !IsLocal(h) && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

func (r *Remote) cmd(host string, script string) *exec.Cmd {
	args := append(append(slices.Clone(r.SSH[1:]), host), script)
	return exec.Command(r.SSH[0], args...)
}

// Run runs a shell script on host.
func (r *Remote) Run(host, script string) error {
	if out, err := r.cmd(host, script).CombinedOutput(); err != nil {
		return fmt.Errorf("orchestrate: %s: %s: %w\n%s", host, script, err, out)
	}
	return nil
}

// Stage copies files and directories (absolute paths) to the same paths on host, with their
// modes (key files stay readable by their owner only).
func (r *Remote) Stage(host string, paths ...string) error {
	rel := make([]string, len(paths))
	for i, p := range paths {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("orchestrate: stage %s: not an absolute path", p)
		}
		rel[i] = strings.TrimPrefix(p, "/")
	}
	pack := exec.Command("tar", append([]string{"-cf", "-", "-C", "/"}, rel...)...)
	unpack := r.cmd(host, "tar -xpf - -C /")
	var packErr, unpackOut bytes.Buffer
	pack.Stderr = &packErr
	unpack.Stdout, unpack.Stderr = &unpackOut, &unpackOut
	pipe, err := pack.StdoutPipe()
	if err != nil {
		return err
	}
	unpack.Stdin = pipe
	if err := pack.Start(); err != nil {
		return err
	}
	if err := unpack.Run(); err != nil {
		_ = pack.Wait()
		return fmt.Errorf("orchestrate: stage to %s: %w\n%s", host, err, unpackOut.String())
	}
	if err := pack.Wait(); err != nil {
		return fmt.Errorf("orchestrate: stage to %s: %w\n%s", host, err, packErr.String())
	}
	return nil
}

// Start starts bin on host with args, pinned to cpus if set. The program's output comes back
// through the SSH connection; it exits with the program's status.
func (r *Remote) Start(host, cpus, bin, name string, args ...string) (*Proc, error) {
	cmdline := shellQuote(append(pinPrefix(cpus), append([]string{bin}, args...)...))
	p, err := start(r.cmd(host, "echo "+pidMarker+"$$; exec "+cmdline), name)
	if err != nil {
		return nil, err
	}
	signal := func(sig string) error {
		pid, ok := p.remotePID()
		if !ok {
			return p.cmd.Process.Kill() // the shell has not started the program: drop the connection
		}
		return r.Run(host, "kill -"+sig+" "+strconv.Itoa(pid))
	}
	p.term = func() error { return signal("TERM") }
	p.kill = func() error { err := signal("KILL"); _ = p.cmd.Process.Kill(); return err }
	return p, nil
}

// remotePID reads the process id the remote shell wrote first.
func (p *Proc) remotePID() (int, bool) {
	line, _, _ := strings.Cut(p.Output(), "\n")
	pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, pidMarker)))
	return pid, err == nil && strings.HasPrefix(line, pidMarker)
}

// StartPinned starts bin on this host, pinned to cpus if set (Linux only).
func StartPinned(cpus, bin, name string, args ...string) (*Proc, error) {
	if cpus != "" && runtime.GOOS != "linux" {
		return nil, fmt.Errorf("%s: CPU pinning (%s) needs Linux (taskset)", name, cpus)
	}
	argv := append(pinPrefix(cpus), append([]string{bin}, args...)...)
	return Start(argv[0], name, argv[1:]...)
}

func pinPrefix(cpus string) []string {
	if cpus == "" {
		return nil
	}
	return []string{"taskset", "-c", cpus}
}

// shellQuote joins argv into one POSIX shell command line.
func shellQuote(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// stageTimeout bounds the copies before a run. Source: they carry a few MB (the programs once
// per sweep, then configuration and one key file per node) inside one placement group; one
// minute is far above that and only bounds a hung connection.
const stageTimeout = time.Minute

// withTimeout runs f, failing if it takes longer than d.
func withTimeout(d time.Duration, what string, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		return errors.New("orchestrate: " + what + " timed out")
	}
}

// absPaths makes every path absolute (remote hosts receive files at the same paths).
func absPaths(ps ...*string) error {
	for _, p := range ps {
		a, err := filepath.Abs(*p)
		if err != nil {
			return err
		}
		*p = a
	}
	return nil
}

// ensureDirs creates dirs on host.
func (r *Remote) ensureDirs(host string, dirs ...string) error {
	return r.Run(host, "mkdir -p "+shellQuote(dirs))
}

// removeAll deletes paths on every host (a run's keys and payload stores).
func (r *Remote) removeAll(hosts []string, paths ...string) error {
	var errs []error
	for _, h := range hosts {
		errs = append(errs, r.Run(h, "rm -rf "+shellQuote(paths)))
	}
	return errors.Join(errs...)
}

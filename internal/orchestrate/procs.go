// Package orchestrate starts and stops the prototype's programs (M5) for one run, and runs an
// experiment's sweep (M7, plan §5): a fresh chain, the dealer, the sidecars, members and VPS
// as separate processes, the load generator, and the raw files of every run.
package orchestrate

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Binaries the orchestrator builds and starts.
const (
	BinDealer  = "dealer"
	BinSidecar = "sidecar"
	BinMember  = "member"
	BinVPS     = "vps"
)

// Build compiles the node programs into dir from the module at root, without cgo (plan §1.2).
func Build(root, dir string) error {
	args := []string{"build", "-o", dir}
	for _, b := range []string{BinDealer, BinSidecar, BinMember, BinVPS} {
		args = append(args, "./cmd/"+b)
	}
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("orchestrate: build: %w\n%s", err, out)
	}
	return nil
}

// Proc is one started program; its stdout and stderr are kept.
type Proc struct {
	Name string
	cmd  *exec.Cmd
	out  *syncBuf
	done chan error
	err  error // the exit status, once known
	exit bool
	// term asks the program to stop (SIGTERM); kill ends it. Local programs are signalled
	// directly, remote ones through their host (Remote.Start).
	term, kill func() error
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Start starts bin with args.
func Start(bin, name string, args ...string) (*Proc, error) {
	p, err := start(exec.Command(bin, args...), name)
	if err != nil {
		return nil, err
	}
	p.term = func() error { return p.cmd.Process.Signal(syscall.SIGTERM) }
	p.kill = func() error { return p.cmd.Process.Kill() }
	return p, nil
}

// start starts cmd, keeping its output; the caller sets term and kill.
func start(cmd *exec.Cmd, name string) (*Proc, error) {
	p := &Proc{Name: name, cmd: cmd, out: &syncBuf{}, done: make(chan error, 1)}
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	go func() { p.done <- p.cmd.Wait() }()
	return p, nil
}

// Output is everything the program wrote so far.
func (p *Proc) Output() string { return p.out.String() }

// exited reports whether the program has exited, without waiting.
func (p *Proc) exited() (bool, error) {
	if p.exit {
		return true, p.err
	}
	select {
	case err := <-p.done:
		p.exit, p.err = true, err
		return true, err
	default:
		return false, nil
	}
}

// Stop sends SIGTERM and waits up to timeout for the program to exit, then kills it. A
// program exits non-zero on any error it recorded (replica divergence, a store or
// payload-replacement failure), so a non-zero exit is an error of the run.
func (p *Proc) Stop(timeout time.Duration) error {
	if done, err := p.exited(); done {
		if err != nil {
			return fmt.Errorf("%s had exited with %v", p.Name, err)
		}
		return nil
	}
	_ = p.term()
	select {
	case err := <-p.done:
		p.exit, p.err = true, err
		if err != nil {
			return fmt.Errorf("%s exited with %v", p.Name, err)
		}
		return nil
	case <-time.After(timeout):
		_ = p.kill()
		p.exit, p.err = true, <-p.done
		return fmt.Errorf("%s did not stop within %v", p.Name, timeout)
	}
}

// WaitListening waits until addr accepts connections; it fails if p exits first.
func (p *Proc) WaitListening(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if done, err := p.exited(); done {
			return fmt.Errorf("%s exited during start-up (%v)", p.Name, err)
		}
		if c, err := net.DialTimeout("tcp", addr, pollInterval); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(pollInterval)
	}
	return fmt.Errorf("%s: %s not listening after %v", p.Name, addr, timeout)
}

// pollInterval bounds how often start-up is polled. Source: far below the start-up time of a
// node (seconds: it connects to Besu and syncs its replica), so it adds no measurable delay;
// nothing is measured during start-up.
const pollInterval = 100 * time.Millisecond

// StopAll stops groups in order, the programs of one group together.
func StopAll(timeout time.Duration, groups ...[]*Proc) error {
	var errs []error
	var mu sync.Mutex
	for _, g := range groups {
		var wg sync.WaitGroup
		for _, p := range g {
			if p == nil {
				continue
			}
			wg.Go(func() {
				if err := p.Stop(timeout); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			})
		}
		wg.Wait()
	}
	return errors.Join(errs...)
}

// SaveOutputs writes each program's output to dir/<name>.log.
func SaveOutputs(dir string, ps ...*Proc) error {
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	var errs []error
	for _, p := range ps {
		if p != nil {
			errs = append(errs, os.WriteFile(filepath.Join(dir, p.Name+".log"), []byte(p.Output()), filePerm))
		}
	}
	return errors.Join(errs...)
}

// File modes. Source: POSIX permissions; run outputs hold no secrets (key files are written
// by the dealer with its own modes).
const (
	dirPerm  = 0o755
	filePerm = 0o644
)

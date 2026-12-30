package orchestrate

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"time"

	"authpq-redac/internal/deploy"
	"authpq-redac/internal/node"
)

// ClusterSpec is what one run's programs read.
type ClusterSpec struct {
	Bin      string // directory with the built programs (Build)
	Config   string // protocol configuration
	Params   string // PQCH parameters
	Topology string // topology
	Policies string // policy directory
	Keys     string // dealer output directory (created by the dealer)
	Data     string // payload stores
	Startup  time.Duration
	// Remote, if set, starts nodes whose listen host is not this machine on that host; their
	// files are copied there first (Remote.Stage). Nil runs every node here.
	Remote *Remote
	// Staged records the remote hosts that already hold the programs (Bin); a host not in it
	// receives them with its first run's files, and is added.
	Staged map[string]bool
}

// Cluster is one run's running programs.
type Cluster struct {
	Env      node.Env
	Keys     string
	Sidecars []*Proc
	Members  []*Proc
	VPS      *Proc
	Dealer   string // the dealer's output
}

// StartCluster runs the dealer (on a fresh chain) and starts the sidecars, the members and
// the VPS, each as its own process. On error, everything started is stopped; once the dealer
// has succeeded the stopped cluster is returned with the error, so the caller can keep the
// output of a program that exited during start-up (plan §9.1, finding 34).
func StartCluster(s ClusterSpec, stopTimeout time.Duration) (*Cluster, error) {
	bin := func(n string) string { return filepath.Join(s.Bin, n) }
	out, err := exec.Command(bin(BinDealer), "-config", s.Config, "-params", s.Params, "-topology", s.Topology,
		"-policies", s.Policies, "-out", s.Keys).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("orchestrate: dealer: %w\n%s", err, out)
	}
	deployment := filepath.Join(s.Keys, node.DeploymentFile)
	e, err := node.LoadEnv(s.Config, s.Params, s.Topology, deployment)
	if err != nil {
		return nil, err
	}
	c := &Cluster{Env: e, Keys: s.Keys, Dealer: string(out)}
	common := []string{"-config", s.Config, "-params", s.Params, "-topology", s.Topology, "-deployment", deployment}
	args := func(key string, extra ...string) []string {
		return append(append(append([]string{}, common...), "-key", filepath.Join(s.Keys, key)), extra...)
	}
	if s.Remote != nil {
		if err := stageCluster(s, e.Topo, deployment); err != nil {
			return nil, err
		}
	}
	// startAt starts a node on the host of its listen address, pinned to its CPUs if set.
	startAt := func(ep deploy.Endpoint, program, name string, args ...string) (*Proc, error) {
		if h := HostOf(ep.Listen); s.Remote != nil && !IsLocal(h) {
			return s.Remote.Start(h, ep.CPUs, bin(program), name, args...)
		}
		return StartPinned(ep.CPUs, bin(program), name, args...)
	}
	fail := func(err error) (*Cluster, error) {
		_ = c.Stop(stopTimeout)
		return c, err
	}
	for i := range e.Topo.Sidecars {
		p, err := startAt(e.Topo.Sidecars[i], BinSidecar, fmt.Sprintf("sidecar-%d", i+1), args(node.SidecarKeyFile(i+1), "-data", s.Data)...)
		if err != nil {
			return fail(err)
		}
		c.Sidecars = append(c.Sidecars, p)
		if err := p.WaitListening(e.Topo.Sidecars[i].Listen, s.Startup); err != nil {
			return fail(err)
		}
	}
	for k := 1; k <= len(e.Topo.Members); k++ {
		p, err := startAt(e.Topo.Members[k-1], BinMember, fmt.Sprintf("member-%d", k), args(node.MemberKeyFile(k), "-data", s.Data)...)
		if err != nil {
			return fail(err)
		}
		c.Members = append(c.Members, p)
	}
	for k, p := range c.Members {
		if err := p.WaitListening(e.Topo.Members[k].Listen, s.Startup); err != nil {
			return fail(err)
		}
	}
	if c.VPS, err = startAt(e.Topo.VPS, BinVPS, "vps", args(node.VPSKeyFile)...); err != nil {
		return fail(err)
	}
	if err := c.VPS.WaitListening(e.Topo.VPS.Listen, s.Startup); err != nil {
		return fail(err)
	}
	return c, nil
}

// stageCluster copies to each remote host what its nodes read: the configuration files, the
// deployment, and the key file of each node placed there (no other node's key), and creates
// the payload-store directory. The programs are staged once per sweep (Sweep.Run).
func stageCluster(s ClusterSpec, t deploy.Topology, deployment string) error {
	keys := map[string][]string{}
	add := func(ep deploy.Endpoint, key string) {
		if h := HostOf(ep.Listen); !IsLocal(h) {
			keys[h] = append(keys[h], filepath.Join(s.Keys, key))
		}
	}
	for i, ep := range t.Sidecars {
		add(ep, node.SidecarKeyFile(i+1))
	}
	for k, ep := range t.Members {
		add(ep, node.MemberKeyFile(k+1))
	}
	add(t.VPS, node.VPSKeyFile)
	for _, h := range s.Remote.Hosts(t) {
		files := append([]string{s.Config, s.Params, s.Topology, deployment}, keys[h]...)
		if !s.Staged[h] {
			files = append(files, s.Bin)
		}
		err := withTimeout(stageTimeout, "staging to "+h, func() error {
			if err := s.Remote.ensureDirs(h, s.Data); err != nil {
				return err
			}
			return s.Remote.Stage(h, files...)
		})
		if err != nil {
			return err
		}
		if s.Staged != nil {
			s.Staged[h] = true
		}
	}
	return nil
}

// Stop stops the programs: the VPS first (no new requests), then the members together (each
// finishes the round it is in), then the sidecars the members' last writes need.
func (c *Cluster) Stop(timeout time.Duration) error {
	return StopAll(timeout, []*Proc{c.VPS}, c.Members, c.Sidecars)
}

// All is every program, VPS first.
func (c *Cluster) All() []*Proc {
	return append(append([]*Proc{c.VPS}, c.Members...), c.Sidecars...)
}

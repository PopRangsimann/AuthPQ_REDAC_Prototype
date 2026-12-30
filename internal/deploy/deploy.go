// Package deploy describes a multi-process deployment (milestone M5): the topology (where each
// node listens and which Besu node it uses), the dealer's public output (deployment.json) and
// each node's secret key file. The same files drive local runs and EC2 runs; only the topology
// differs.
package deploy

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"

	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/protocol/wire"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Endpoint is one node: the address it listens on (and others reach it at) and the
// websocket endpoint of the Besu node it uses. CPUs, if set, pins the node's process to those
// CPUs (a taskset list such as "3" or "0-1"; Linux only), so that nodes sharing a host do not
// compete for a core (plan §6 E2b, decision D3).
type Endpoint struct {
	Listen string `json:"listen"`
	RPC    string `json:"rpc"`
	CPUs   string `json:"cpus,omitempty"`
}

// Topology places the nodes. Every value needs a source, as in the protocol configuration.
type Topology struct {
	Members      []Endpoint        `json:"members"`  // member k is Members[k-1]
	Sidecars     []Endpoint        `json:"sidecars"` // one per validator
	VPS          Endpoint          `json:"vps"`
	MaxFrame     uint32            `json:"max_frame"`     // largest message accepted, bytes
	CallTimeout  config.Duration   `json:"call_timeout"`  // bound on one call between nodes
	WriteTimeout config.Duration   `json:"write_timeout"` // bound on one ledger write, block included
	StartTimeout config.Duration   `json:"start_timeout"` // bound on a fresh chain's first block, and on a node's start-up
	StopTimeout  config.Duration   `json:"stop_timeout"`  // bound on a node's clean exit after SIGTERM
	ReadyBlocks  int               `json:"ready_blocks"`  // consecutive on-time blocks before a run starts
	Sources      map[string]string `json:"_sources"`
}

var topologyFields = []string{"members", "sidecars", "vps", "max_frame", "call_timeout", "write_timeout",
	"start_timeout", "stop_timeout", "ready_blocks"}

func readStrict(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any, secret bool) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if secret {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, secretPerm)
		if err != nil {
			return err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	return os.WriteFile(path, b, publicPerm)
}

// File modes. Source: POSIX permissions; key files are readable by their owner only.
const (
	secretPerm = 0o600
	publicPerm = 0o644
)

// LoadTopology reads and checks a topology file.
func LoadTopology(path string) (Topology, error) {
	var t Topology
	if err := readStrict(path, &t); err != nil {
		return t, err
	}
	for _, f := range topologyFields {
		if t.Sources[f] == "" {
			return t, fmt.Errorf("%s: no source given for %q", path, f)
		}
	}
	if len(t.Members) == 0 || len(t.Sidecars) == 0 || t.MaxFrame == 0 || t.CallTimeout <= 0 || t.WriteTimeout <= 0 ||
		t.StartTimeout <= 0 || t.StopTimeout <= 0 || t.ReadyBlocks < 1 {
		return t, fmt.Errorf("%s: incomplete topology", path)
	}
	return t, nil
}

// Deployment is the dealer's public output: what every node needs to know about the others.
type Deployment struct {
	ChainID     uint64         `json:"chain_id"`
	Contract    common.Address `json:"contract"`
	DeployBlock uint64         `json:"deploy_block"`
	// SetupBlock is the last block holding the dealer's registrations. A process waits until
	// its node has imported it before it reads the chain or sends: a node a few blocks behind
	// would otherwise answer with the state before the setup, such as a stale account nonce
	// (plan §9.1, finding 44). Zero (a deployment written before it existed) waits for nothing.
	SetupBlock uint64           `json:"setup_block,omitempty"`
	Epoch      uint64           `json:"epoch"`
	T          int              `json:"t"`
	Accounts   []common.Address `json:"accounts"`    // member k's ledger account is Accounts[k-1]
	MemberKeys [][]byte         `json:"member_keys"` // ML-DSA-65 public keys
	PK         []byte           `json:"pk_ch"`       // pqch.EncodePublicKey
	VD         [][]byte         `json:"vd"`          // pqch.EncodeVerifyData, member k at k-1
	VPSKey     []byte           `json:"vps_key"`
	IssuerID   string           `json:"issuer_id"`
	VPSID      string           `json:"vps_id"`
	Policies   []wire.Policy    `json:"policies"` // the policy directory; CP of each is on the chain
}

// Save writes the deployment.
func (d Deployment) Save(path string) error { return writeJSON(path, d, false) }

// LoadDeployment reads a deployment.
func LoadDeployment(path string) (Deployment, error) {
	var d Deployment
	return d, readStrict(path, &d)
}

// MemberPublicKeys parses the members' ML-DSA keys.
func (d Deployment) MemberPublicKeys() ([]sig.PublicKey, error) {
	out := make([]sig.PublicKey, len(d.MemberKeys))
	for i, b := range d.MemberKeys {
		pk, err := sig.ParsePublicKey(b)
		if err != nil {
			return nil, err
		}
		out[i] = pk
	}
	return out, nil
}

// EpochRecord rebuilds the epoch record.
func (d Deployment) EpochRecord(s *pqch.Scheme) (ledger.Epoch, error) {
	ep := ledger.Epoch{E: d.Epoch, N: len(d.Accounts), T: d.T}
	var err error
	if ep.PK, err = s.DecodePublicKey(d.PK); err != nil {
		return ep, err
	}
	if len(d.MemberKeys) != ep.N || len(d.VD) != ep.N {
		return ep, errors.New("deploy: member lists of different lengths")
	}
	for i := range ep.N {
		pk, err := sig.ParsePublicKey(d.MemberKeys[i])
		if err != nil {
			return ep, err
		}
		vd, err := s.DecodeVerifyData(d.VD[i])
		if err != nil {
			return ep, err
		}
		ep.Members = append(ep.Members, pk)
		ep.VD = append(ep.VD, vd)
	}
	return ep, nil
}

// Directory is the epoch's entry for the ledger replicas.
func (d Deployment) Directory(ep ledger.Epoch) besu.StaticDirectory {
	return besu.StaticDirectory{d.Epoch: {Accounts: d.Accounts, PK: ep.PK, VD: ep.VD}}
}

// PolicyLookup returns the policy directory as phase2.Policies.
func (d Deployment) PolicyLookup() func(pid string, pv uint64) (wire.Policy, bool) {
	m := map[string]wire.Policy{}
	for _, p := range d.Policies {
		m[fmt.Sprintf("%s\x00%d", p.PID, p.Version)] = p
	}
	return func(pid string, pv uint64) (wire.Policy, bool) {
		p, ok := m[fmt.Sprintf("%s\x00%d", pid, pv)]
		return p, ok
	}
}

// Key is one node's secret key file. Fields a role does not have stay empty.
type Key struct {
	Role    string `json:"role"`    // member, sidecar, vps, issuer, admin
	Index   int    `json:"index"`   // member k, or sidecar i (1-based); 0 otherwise
	Account []byte `json:"account"` // secp256k1 ledger account
	MLDSA   []byte `json:"mldsa"`   // ML-DSA-65 private key
	Share   []byte `json:"share"`   // PQCH trapdoor share (members)
}

// Save writes the key file; it refuses to overwrite one.
func (k Key) Save(path string) error { return writeJSON(path, k, true) }

// LoadKey reads a key file.
func LoadKey(path string) (Key, error) {
	var k Key
	return k, readStrict(path, &k)
}

// AccountKey parses the ledger account.
func (k Key) AccountKey() (*ecdsa.PrivateKey, error) { return crypto.ToECDSA(k.Account) }

// SigKey parses the ML-DSA key.
func (k Key) SigKey() (sig.PrivateKey, error) { return sig.ParsePrivateKey(k.MLDSA) }

// WithMembers returns the topology for a committee of n members (an E2b sweep point). A file
// that lists at least n members keeps its first n. A file that lists fewer is extended by the
// rule its own first members follow, which the source records: member k listens on the host
// of member 1 at port (port of member 1) + k − 1, and follows validator ((k − 1) mod v) + 1,
// that is the RPC endpoint of sidecar ((k − 1) mod v) + 1, where v is the number of
// validators. An extension that would reuse another node's address is an error.
func (t Topology) WithMembers(n int) (Topology, error) {
	if n < 1 {
		return t, fmt.Errorf("deploy: committee size %d", n)
	}
	out := t
	out.Sources = maps.Clone(t.Sources)
	if n <= len(t.Members) {
		out.Members = slices.Clone(t.Members[:n])
		return out, nil
	}
	host, port0, err := hostPort(t.Members[0].Listen)
	if err != nil {
		return t, err
	}
	used := map[string]bool{t.VPS.Listen: true}
	for _, e := range append(slices.Clone(t.Members), t.Sidecars...) {
		used[e.Listen] = true
	}
	out.Members = slices.Clone(t.Members)
	for k := len(t.Members) + 1; k <= n; k++ {
		addr := net.JoinHostPort(host, strconv.Itoa(port0+k-1))
		if used[addr] {
			return t, fmt.Errorf("deploy: member %d would listen on %s, which another node uses", k, addr)
		}
		used[addr] = true
		out.Members = append(out.Members, Endpoint{Listen: addr, RPC: t.Sidecars[(k-1)%len(t.Sidecars)].RPC})
	}
	out.Sources["members"] += fmt.Sprintf("; extended to %d members by deploy.Topology.WithMembers "+
		"(port of member 1 + k − 1, validator ((k − 1) mod %d) + 1)", n, len(t.Sidecars))
	return out, nil
}

func hostPort(addr string) (string, int, error) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(p)
	return h, port, err
}

// Save writes the topology.
func (t Topology) Save(path string) error { return writeJSON(path, t, false) }

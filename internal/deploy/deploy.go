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
	"os"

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
// websocket endpoint of the Besu node it uses.
type Endpoint struct {
	Listen string `json:"listen"`
	RPC    string `json:"rpc"`
}

// Topology places the nodes. Every value needs a source, as in the protocol configuration.
type Topology struct {
	Members      []Endpoint        `json:"members"`  // member k is Members[k-1]
	Sidecars     []Endpoint        `json:"sidecars"` // one per validator
	VPS          Endpoint          `json:"vps"`
	MaxFrame     uint32            `json:"max_frame"`     // largest message accepted, bytes
	CallTimeout  config.Duration   `json:"call_timeout"`  // bound on one call between nodes
	WriteTimeout config.Duration   `json:"write_timeout"` // bound on one ledger write, block included
	Sources      map[string]string `json:"_sources"`
}

var topologyFields = []string{"members", "sidecars", "vps", "max_frame", "call_timeout", "write_timeout"}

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
	if len(t.Members) == 0 || len(t.Sidecars) == 0 || t.MaxFrame == 0 || t.CallTimeout <= 0 || t.WriteTimeout <= 0 {
		return t, fmt.Errorf("%s: incomplete topology", path)
	}
	return t, nil
}

// Deployment is the dealer's public output: what every node needs to know about the others.
type Deployment struct {
	ChainID     uint64           `json:"chain_id"`
	Contract    common.Address   `json:"contract"`
	DeployBlock uint64           `json:"deploy_block"`
	Epoch       uint64           `json:"epoch"`
	T           int              `json:"t"`
	Accounts    []common.Address `json:"accounts"`    // member k's ledger account is Accounts[k-1]
	MemberKeys  [][]byte         `json:"member_keys"` // ML-DSA-65 public keys
	PK          []byte           `json:"pk_ch"`       // pqch.EncodePublicKey
	VD          [][]byte         `json:"vd"`          // pqch.EncodeVerifyData, member k at k-1
	VPSKey      []byte           `json:"vps_key"`
	IssuerID    string           `json:"issuer_id"`
	VPSID       string           `json:"vps_id"`
	Policies    []wire.Policy    `json:"policies"` // the policy directory; CP of each is on the chain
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

// Phase 1, Step 1 — Global and Committee Setup.
//
// Paper: eq:pp, eq:pqsig-keygen, eq:pqzk-setup (not used, D2), eq:pqch-setup, eq:pqch-reshare, eq:reshare-quorum

package phase1

import (
	"errors"
	"io"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger"
)

// GlobalSetup is eq:pp: it loads the PQCH parameters chosen in M1. H is SHA3-256, PQSIG is
// ML-DSA-65 and Merkle is RFC 6962 (internal/crypto); PQZK is not used (decision D2).
func GlobalSetup(pqchParamsFile string) (*pqch.Scheme, error) {
	p, err := pqch.LoadParams(pqchParamsFile)
	if err != nil {
		return nil, err
	}
	return pqch.New(p)
}

// KeyGen is eq:pqsig-keygen.
func KeyGen(rnd io.Reader) (sig.PublicKey, sig.PrivateKey, error) { return sig.KeyGen(rnd) }

// DistSetup is eq:pqch-setup, run once by the trusted dealer: it returns the epoch record for
// the ledger and one trapdoor share per member (shares[k-1] for member k). The dealer must
// deliver each share only to its member; pqch.DistSetup has already erased the full trapdoor.
func DistSetup(s *pqch.Scheme, members []sig.PublicKey, t int, e uint64, rnd io.Reader) (ledger.Epoch, []pqch.Share, error) {
	pk, shares, vds, err := s.DistSetup(len(members), t, e, rnd)
	if err != nil {
		return ledger.Epoch{}, nil, err
	}
	return ledger.Epoch{E: e, N: len(members), T: t, Members: members, VD: vds, PK: pk}, shares, nil
}

// Reshare is eq:pqch-reshare: a set K_e of at least t current members (eq:reshare-quorum)
// reshares to the committee of epoch e2. pk_CH is unchanged.
func Reshare(s *pqch.Scheme, cur ledger.Epoch, quorum []pqch.Share, members []sig.PublicKey, t2 int, e2 uint64, rnd io.Reader) (ledger.Epoch, []pqch.Share, error) {
	if len(quorum) < cur.T {
		return ledger.Epoch{}, nil, errors.New("phase1: resharing needs at least t current shares")
	}
	if e2 <= cur.E {
		return ledger.Epoch{}, nil, errors.New("phase1: new epoch must follow the current one")
	}
	shares, vds, err := s.Reshare(cur.PK, quorum, len(members), t2, e2, rnd)
	if err != nil {
		return ledger.Epoch{}, nil, err
	}
	return ledger.Epoch{E: e2, N: len(members), T: t2, Members: members, VD: vds, PK: cur.PK}, shares, nil
}

package hash

import (
	"crypto/sha3"
	"encoding/binary"
	"sync/atomic"
)

// Size is the SHA3-256 digest length in bytes.
// Source: FIPS 202, SHA3-256 (d = 256 bits).
const Size = 32

// Digest is a SHA3-256 output.
type Digest [Size]byte

// Domain-separation tags, written exactly as in the paper.
// Source: paper, Phase 1 Step 4 (ST), Phase 2 Step 2 (NO-PQZK), Phase 3 Step 3 (AUTH, BID,
// BATCH-AUTH), Phase 4 Steps 2-3 (CHG, TRANS, SHARE). TX-ST is the prototype's message of a
// per-transaction chameleon hash, used only by the baselines B-Liu and B-Xue (docs/baselines.md).
const (
	TagST        = "ST"
	TagNoPQZK    = "NO-PQZK"
	TagAuth      = "AUTH"
	TagBID       = "BID"
	TagBatchAuth = "BATCH-AUTH"
	TagCHG       = "CHG"
	TagTrans     = "TRANS"
	TagShare     = "SHARE"
	TagTxST      = "TX-ST"
)

var calls atomic.Uint64

// Calls returns the number of SHA3-256 evaluations made by this process (operation counter).
func Calls() uint64 { return calls.Load() }

// H is the paper's hash of a concatenation part_1 ‖ … ‖ part_k.
//
// Each part is prefixed by its length (big-endian uint64), so that different splits of the
// same bytes can never collide. This makes ‖ unambiguous without changing what is bound.
func H(parts ...[]byte) Digest {
	h := sha3.New256()
	for _, p := range parts {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(p))))
		h.Write(p)
	}
	calls.Add(1)
	var d Digest
	h.Sum(d[:0])
	return d
}

// Tagged is H(tag ‖ parts…) for a domain-separation tag.
func Tagged(tag string, parts ...[]byte) Digest {
	return H(append([][]byte{[]byte(tag)}, parts...)...)
}

// Sum256 is plain SHA3-256 of msg, without length prefixes (used by the Merkle tree, whose
// inputs have fixed sizes, and by known-answer tests).
func Sum256(msg []byte) Digest {
	calls.Add(1)
	return sha3.Sum256(msg)
}

// Shake256 returns outLen bytes of SHAKE256(msg) (FIPS 202).
func Shake256(msg []byte, outLen int) []byte {
	return sha3.SumSHAKE256(msg, outLen)
}

// NewShake256 returns a SHAKE256 extendable-output function absorbing msg, for callers that
// read output incrementally (e.g. rejection sampling into Z_q).
func NewShake256(msg []byte) *sha3.SHAKE {
	x := sha3.NewSHAKE256()
	x.Write(msg)
	return x
}

// U64 encodes an integer field (epoch, version, round, position, …) as big-endian bytes.
func U64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// Bytes returns the digest as a byte slice.
func (d Digest) Bytes() []byte { return d[:] }

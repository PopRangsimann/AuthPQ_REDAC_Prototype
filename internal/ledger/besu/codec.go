package besu

import (
	"bytes"
	"encoding/binary"
	"errors"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"
)

// The data carried by Anchored and Finalized events, and the body of a finalize attestation
// request, use one canonical binary format: fixed-size integers and digests are written as is,
// variable-length values with a uvarint length prefix. Decoders re-encode their result and
// require identical bytes, so every value has exactly one encoding (sidecars sign a hash of
// these bytes).

// ErrData reports malformed event data.
var ErrData = errors.New("besu: malformed event data")

type encoder struct{ b []byte }

func (e *encoder) u64(v uint64)         { e.b = binary.BigEndian.AppendUint64(e.b, v) }
func (e *encoder) i64(v int64)          { e.u64(uint64(v)) }
func (e *encoder) digest(d wire.Digest) { e.b = append(e.b, d[:]...) }
func (e *encoder) bytes(v []byte) {
	e.b = binary.AppendUvarint(e.b, uint64(len(v)))
	e.b = append(e.b, v...)
}
func (e *encoder) str(v string) { e.bytes([]byte(v)) }
func (e *encoder) count(n int)  { e.b = binary.AppendUvarint(e.b, uint64(n)) }

type decoder struct {
	b   []byte
	err error
}

func (d *decoder) take(n uint64) []byte {
	if d.err != nil || n > uint64(len(d.b)) {
		d.err = ErrData
		return nil
	}
	out := d.b[:n]
	d.b = d.b[n:]
	return out
}

func (d *decoder) u64() uint64 {
	v := d.take(uint64(binary.Size(uint64(0))))
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}

func (d *decoder) i64() int64 { return int64(d.u64()) }

func (d *decoder) digest() (out wire.Digest) {
	copy(out[:], d.take(uint64(len(out))))
	return out
}

func (d *decoder) uvarint() uint64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Uvarint(d.b)
	if n <= 0 {
		d.err = ErrData
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) bytes() []byte { return bytes.Clone(d.take(d.uvarint())) }
func (d *decoder) str() string   { return string(d.take(d.uvarint())) }

// count reads a list length; each element takes at least minSize bytes, which bounds the
// allocation by the input size.
func (d *decoder) count(minSize int) int {
	n := d.uvarint()
	if d.err == nil && n > uint64(len(d.b)/minSize) {
		d.err = ErrData
	}
	if d.err != nil {
		return 0 // never hand a rejected length to a loop
	}
	return int(n)
}

func (d *decoder) end() error {
	if d.err == nil && len(d.b) != 0 {
		d.err = ErrData
	}
	return d.err
}

// ---------------------------------------------------------------- anchor

// AnchorData is what an Anchored event carries besides its indexed fields: the anchored
// opening (M_b⁰, r_b⁰), CH_b and the batch's transactions with their content commitments.
type AnchorData struct {
	M0  wire.Digest
	CH  pqch.Poly
	R0  pqch.Randomness
	Txs []wire.TxContext
	Ds  []wire.Digest
}

func encodeTx(e *encoder, c wire.TxContext, d wire.Digest) {
	e.str(c.TID)
	e.str(c.Owner)
	e.str(c.DataType)
	e.str(c.PID)
	e.u64(c.PV)
	e.digest(c.CP)
	e.i64(c.TS)
	e.digest(c.Tag)
	e.digest(d)
}

func decodeTx(d *decoder) (wire.TxContext, wire.Digest) {
	c := wire.TxContext{TID: d.str(), Owner: d.str(), DataType: d.str(), PID: d.str(), PV: d.u64(),
		CP: d.digest(), TS: d.i64(), Tag: d.digest()}
	return c, d.digest()
}

// minTxSize is a lower bound on an encoded transaction: four empty strings, pv, CP, ts, Tag, D.
var minTxSize = len(func() []byte { e := encoder{}; encodeTx(&e, wire.TxContext{}, wire.Digest{}); return e.b }())

// EncodeAnchor encodes anchor data. It fails if r_b⁰ is outside the norm bound.
func EncodeAnchor(s *pqch.Scheme, a AnchorData) ([]byte, error) {
	if len(a.Txs) != len(a.Ds) {
		return nil, ErrData
	}
	r0, err := s.EncodeRandomness(a.R0)
	if err != nil {
		return nil, err
	}
	e := encoder{}
	e.digest(a.M0)
	e.bytes(s.EncodePoly(a.CH))
	e.bytes(r0)
	e.count(len(a.Txs))
	for i, c := range a.Txs {
		encodeTx(&e, c, a.Ds[i])
	}
	return e.b, nil
}

// DecodeAnchor decodes EncodeAnchor's output.
func DecodeAnchor(s *pqch.Scheme, b []byte) (AnchorData, error) {
	d := decoder{b: b}
	a := AnchorData{M0: d.digest()}
	ch, r0 := d.bytes(), d.bytes()
	n := d.count(minTxSize)
	for range n {
		c, dg := decodeTx(&d)
		a.Txs = append(a.Txs, c)
		a.Ds = append(a.Ds, dg)
	}
	if err := d.end(); err != nil {
		return AnchorData{}, err
	}
	var err error
	if a.CH, err = s.DecodePoly(ch); err != nil {
		return AnchorData{}, err
	}
	if a.R0, err = s.DecodeRandomness(r0); err != nil {
		return AnchorData{}, err
	}
	if again, err := EncodeAnchor(s, a); err != nil || !bytes.Equal(again, b) {
		return AnchorData{}, ErrData
	}
	return a, nil
}

// ---------------------------------------------------------------- finalize

// EncodeFinalize encodes a finalize request: the transition, the BAC and r_b'. A Finalized
// event carries these bytes, and sidecars attest to their hash.
func EncodeFinalize(s *pqch.Scheme, req ledger.FinalizeRequest) ([]byte, error) {
	r, err := s.EncodeRandomness(req.RNew)
	if err != nil {
		return nil, err
	}
	t, bac := req.T, req.BAC
	e := encoder{}
	e.digest(t.BID)
	e.digest(t.RA)
	e.u64(t.B)
	e.u64(t.V)
	e.digest(t.MR)
	e.digest(t.MRNew)
	e.count(len(t.Tuples))
	for _, c := range t.Tuples {
		e.digest(c.RID)
		e.u64(c.Pos)
		e.digest(c.D)
		e.digest(c.DNew)
	}
	e.digest(t.Delta)
	e.digest(t.CT)
	e.digest(bac.BID)
	e.u64(bac.E)
	e.u64(bac.M)
	e.digest(bac.RA)
	e.count(len(bac.Sigs))
	for _, a := range bac.Sigs {
		e.u64(a.K)
		e.bytes(a.Sig)
	}
	e.bytes(r)
	return e.b, nil
}

// minTupleSize and minApprovalSize bound list lengths when decoding.
var (
	minTupleSize    = len(wire.Digest{})
	minApprovalSize = binary.Size(uint64(0))
)

// DecodeFinalize decodes EncodeFinalize's output.
func DecodeFinalize(s *pqch.Scheme, b []byte) (ledger.FinalizeRequest, error) {
	d := decoder{b: b}
	var req ledger.FinalizeRequest
	t := &req.T
	t.BID, t.RA, t.B, t.V, t.MR, t.MRNew = d.digest(), d.digest(), d.u64(), d.u64(), d.digest(), d.digest()
	n := d.count(minTupleSize)
	for range n {
		t.Tuples = append(t.Tuples, wire.ChangeTuple{RID: d.digest(), Pos: d.u64(), D: d.digest(), DNew: d.digest()})
	}
	t.Delta, t.CT = d.digest(), d.digest()
	bac := &req.BAC
	bac.BID, bac.E, bac.M, bac.RA = d.digest(), d.u64(), d.u64(), d.digest()
	n = d.count(minApprovalSize)
	for range n {
		bac.Sigs = append(bac.Sigs, wire.Approval{K: d.u64(), Sig: d.bytes()})
	}
	r := d.bytes()
	if err := d.end(); err != nil {
		return ledger.FinalizeRequest{}, err
	}
	var err error
	if req.RNew, err = s.DecodeRandomness(r); err != nil {
		return ledger.FinalizeRequest{}, err
	}
	if again, err := EncodeFinalize(s, req); err != nil || !bytes.Equal(again, b) {
		return ledger.FinalizeRequest{}, ErrData
	}
	return req, nil
}

// ---------------------------------------------------------------- baseline update

// EncodeUpdate is the data of an updateBatch or updateTx transaction (docs/baselines.md,
// rule 6): the mode, the change tuple, the initiator's signed request if any (B-Liu) and the
// new randomness.
func EncodeUpdate(s *pqch.Scheme, req ledger.UpdateRequest) ([]byte, error) {
	r, err := s.EncodeRandomness(req.RNew)
	if err != nil {
		return nil, err
	}
	e := encoder{}
	e.u64(uint64(req.Mode))
	e.u64(req.B)
	e.u64(req.V)
	e.digest(req.MRNew)
	c := req.Tuple
	e.digest(c.RID)
	e.u64(c.Pos)
	e.digest(c.D)
	e.digest(c.DNew)
	if sr := req.SR; sr == nil {
		e.count(0)
	} else {
		e.count(1)
		e.str(sr.R.AU)
		e.str(sr.R.TID)
		e.str(sr.R.Op)
		e.digest(sr.R.DNew)
		e.u64(sr.R.E)
		e.i64(sr.R.TS)
		e.bytes(sr.R.Nonce)
		e.bytes(sr.Sig)
	}
	e.bytes(r)
	return e.b, nil
}

// DecodeUpdate is the inverse of EncodeUpdate; it accepts only the canonical encoding.
func DecodeUpdate(s *pqch.Scheme, b []byte) (ledger.UpdateRequest, error) {
	d := decoder{b: b}
	var req ledger.UpdateRequest
	req.Mode = ledger.UpdateMode(d.u64())
	req.B, req.V, req.MRNew = d.u64(), d.u64(), d.digest()
	req.Tuple = wire.ChangeTuple{RID: d.digest(), Pos: d.u64(), D: d.digest(), DNew: d.digest()}
	switch d.uvarint() {
	case 0:
	case 1:
		sr := &wire.SignedRequest{}
		sr.R.AU, sr.R.TID, sr.R.Op, sr.R.DNew = d.str(), d.str(), d.str(), d.digest()
		sr.R.E, sr.R.TS, sr.R.Nonce, sr.Sig = d.u64(), d.i64(), d.bytes(), d.bytes()
		req.SR = sr
	default:
		d.err = ErrData
	}
	r := d.bytes()
	if err := d.end(); err != nil {
		return ledger.UpdateRequest{}, err
	}
	if req.Mode != ledger.UpdateBatch && req.Mode != ledger.UpdateTx {
		return ledger.UpdateRequest{}, ErrData
	}
	var err error
	if req.RNew, err = s.DecodeRandomness(r); err != nil {
		return ledger.UpdateRequest{}, err
	}
	if again, err := EncodeUpdate(s, req); err != nil || !bytes.Equal(again, b) {
		return ledger.UpdateRequest{}, ErrData
	}
	return req, nil
}

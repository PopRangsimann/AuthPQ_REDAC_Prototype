package besu

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"reflect"
	"testing"

	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"
)

const paramsFile = "../../../params/pqch_params.json"

func scheme(t *testing.T) *pqch.Scheme {
	t.Helper()
	p, err := pqch.LoadParams(paramsFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := pqch.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func digest(b byte) (d wire.Digest) {
	for i := range d {
		d[i] = b + byte(i)
	}
	return d
}

func sampleAnchor(t *testing.T, s *pqch.Scheme) AnchorData {
	r0, err := s.SampleRandomness(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, _, _, err := s.DistSetup(1, 1, 1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := s.Hash(pk, []byte("m0"), r0)
	if err != nil {
		t.Fatal(err)
	}
	a := AnchorData{M0: digest(1), CH: ch, R0: r0}
	for i, tid := range []string{"tx-0", "tx-1", "tx-é"} {
		a.Txs = append(a.Txs, wire.TxContext{TID: tid, Owner: "DO", DataType: "record", PID: "P", PV: uint64(i),
			CP: digest(2), TS: -int64(i), Tag: digest(3)})
		a.Ds = append(a.Ds, digest(byte(i)))
	}
	return a
}

func sampleFinalize(t *testing.T, s *pqch.Scheme) ledger.FinalizeRequest {
	r, err := s.SampleRandomness(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ledger.FinalizeRequest{
		T: wire.Transition{BID: digest(1), RA: digest(2), B: 7, V: 3, MR: digest(4), MRNew: digest(5),
			Tuples: []wire.ChangeTuple{{RID: digest(6), Pos: 1, D: digest(7), DNew: digest(8)},
				{RID: digest(9), Pos: 4, D: digest(10), DNew: digest(11)}},
			Delta: digest(12), CT: digest(13)},
		BAC:  wire.BAC{BID: digest(1), E: 1, M: 2, RA: digest(2), Sigs: []wire.Approval{{K: 1, Sig: []byte("σ1")}, {K: 3, Sig: []byte("σ3")}}},
		RNew: r,
	}
}

func TestCodecRoundTrip(t *testing.T) {
	s := scheme(t)
	a := sampleAnchor(t, s)
	b, err := EncodeAnchor(s, a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeAnchor(s, b)
	if err != nil || !reflect.DeepEqual(got, a) {
		t.Fatalf("anchor round trip: %v", err)
	}
	req := sampleFinalize(t, s)
	b, err = EncodeFinalize(s, req)
	if err != nil {
		t.Fatal(err)
	}
	gotReq, err := DecodeFinalize(s, b)
	if err != nil || !reflect.DeepEqual(gotReq, req) {
		t.Fatalf("finalize round trip: %v", err)
	}
}

func TestCodecRejectsMalformed(t *testing.T) {
	s := scheme(t)
	good, err := EncodeFinalize(s, sampleFinalize(t, s))
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"empty":          nil,
		"truncated":      good[:len(good)-1],
		"trailing bytes": append(bytes.Clone(good), 0),
	} {
		if _, err := DecodeFinalize(s, b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A non-minimal uvarint (the tuple count 2 written as 0x82 0x00) decodes to the same value
	// but is not the canonical encoding: rejected, so one request has exactly one digest.
	digests := 6 // BID, RA, MR, MRNew and the two uint64s B, V before the tuple count
	off := (digests-2)*len(wire.Digest{}) + 2*binary.Size(uint64(0))
	if good[off] != 2 {
		t.Fatalf("test layout: tuple count byte is %d", good[off])
	}
	nonMin := append(append(bytes.Clone(good[:off]), 0x82, 0x00), good[off+1:]...)
	if _, err := DecodeFinalize(s, nonMin); err == nil {
		t.Error("non-canonical length accepted")
	}
	// A huge list length is refused before allocating.
	huge := append(bytes.Clone(good[:off]), binary.AppendUvarint(nil, 1<<40)...)
	if _, err := DecodeFinalize(s, huge); err == nil {
		t.Error("oversized list length accepted")
	}

	ga, err := EncodeAnchor(s, sampleAnchor(t, s))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAnchor(s, ga[:len(ga)-1]); err == nil {
		t.Error("truncated anchor accepted")
	}
	if _, err := EncodeAnchor(s, AnchorData{R0: sampleAnchor(t, s).R0, Txs: []wire.TxContext{{}}}); err == nil {
		t.Error("anchor with mismatched transaction and commitment lists encoded")
	}
}

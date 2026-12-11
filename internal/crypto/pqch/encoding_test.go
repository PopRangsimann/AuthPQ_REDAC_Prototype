package pqch

import (
	"bytes"
	"math/bits"
	"reflect"
	"testing"
)

func TestEncodingRoundTrip(t *testing.T) {
	st := newSetup(t, committees[0].n, committees[0].t)
	s := st.s
	wq := bits.Len64(s.P.Q - 1)
	wr := bits.Len64(uint64(2 * s.P.BetaInf))
	size := func(polys, width int) int { return (polys*s.P.N*width + bitsPerByte - 1) / bitsPerByte }

	// Hash value CH_b.
	b := s.EncodePoly(st.ch)
	if len(b) != size(1, wq) {
		t.Fatalf("CH size %d, want %d", len(b), size(1, wq))
	}
	if got, err := s.DecodePoly(b); err != nil || !got.Equal(st.ch) {
		t.Fatalf("CH round trip: %v", err)
	}

	// Partial: τ signs this encoding.
	p := s.PartAdapt(st.shares[0], st.m0, []byte("M_b'"))
	b = s.EncodePartial(p)
	if len(b) != idHeader*u64Size+size(partialPolys, wq) {
		t.Fatalf("partial size %d", len(b))
	}
	if got, err := s.DecodePartial(b); err != nil || !reflect.DeepEqual(got, p) {
		t.Fatalf("partial round trip: %v", err)
	}

	// Randomness r_b'.
	r, err := st.adapt(t, []int{0, 1, 2}, []byte("M_b'"))
	if err != nil {
		t.Fatal(err)
	}
	b, err = s.EncodeRandomness(r)
	if err != nil || len(b) != size(s.P.K+topParts, wr) {
		t.Fatalf("randomness size %d (%v)", len(b), err)
	}
	if got, err := s.DecodeRandomness(b); err != nil || !reflect.DeepEqual(got, r) {
		t.Fatalf("randomness round trip: %v", err)
	}

	// pk_CH and verification data.
	b = s.EncodePublicKey(st.pk)
	if got, err := s.DecodePublicKey(b); err != nil || !reflect.DeepEqual(got, st.pk) {
		t.Fatalf("public key round trip: %v", err)
	}
	b = s.EncodeVerifyData(st.vds[1])
	if got, err := s.DecodeVerifyData(b); err != nil || !reflect.DeepEqual(got, st.vds[1]) {
		t.Fatalf("verify data round trip: %v", err)
	}
	b = s.EncodeShare(st.shares[2])
	if got, err := s.DecodeShare(b); err != nil || !reflect.DeepEqual(got, st.shares[2]) {
		t.Fatalf("trapdoor share round trip: %v", err)
	}
	t.Logf("sizes (bytes): CH %d, partial %d, r %d, pk %d, vd %d", size(1, wq),
		len(s.EncodePartial(p)), size(s.P.K+topParts, wr), len(s.EncodePublicKey(st.pk)), len(s.EncodeVerifyData(st.vds[1])))
}

func TestEncodingRejectsMalformed(t *testing.T) {
	st := newSetup(t, committees[0].n, committees[0].t)
	s := st.s
	good := s.EncodePoly(st.ch)

	if _, err := s.DecodePoly(good[:len(good)-1]); err == nil {
		t.Fatal("short encoding accepted")
	}
	if _, err := s.DecodePoly(append(bytes.Clone(good), 0)); err == nil {
		t.Fatal("long encoding accepted")
	}
	// A coefficient ≥ q: set the first coefficient's bits to all ones.
	bad := bytes.Clone(good)
	w := bits.Len64(s.P.Q - 1)
	if uint64(1)<<w-1 < s.P.Q {
		t.Skip("q fills its bit width; no out-of-range pattern exists")
	}
	bad[0] = 0xff
	bad[1] |= byte(0xff << (2*bitsPerByte - w))
	if _, err := s.DecodePoly(bad); err == nil {
		t.Fatal("coefficient >= q accepted")
	}
	// Non-zero padding bits (only when the packed length is not a whole number of bytes).
	if (s.P.N*w)%bitsPerByte != 0 {
		pad := bytes.Clone(good)
		pad[len(pad)-1] |= 1
		if _, err := s.DecodePoly(pad); err == nil {
			t.Fatal("non-zero padding accepted")
		}
	}

	// Randomness outside the norm bound is neither encoded nor decoded.
	r := append(Randomness(nil), st.r0...)
	r[0] = append(IntPoly(nil), r[0]...)
	r[0][0] = s.P.BetaInf + 1
	if _, err := s.EncodeRandomness(r); err == nil {
		t.Fatal("out-of-bound randomness encoded")
	}
	rb, err := s.EncodeRandomness(st.r0)
	if err != nil {
		t.Fatal(err)
	}
	rb[0] = 0xff // first coefficient becomes ≥ 2β∞ + 1 − β∞ > β∞
	if _, err := s.DecodeRandomness(rb); err == nil {
		t.Fatal("out-of-bound randomness decoded")
	}
	if _, err := s.DecodePartial([]byte{1}); err == nil {
		t.Fatal("truncated partial accepted")
	}
}

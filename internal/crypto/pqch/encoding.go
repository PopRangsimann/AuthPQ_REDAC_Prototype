package pqch

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// Encodings for storage, signing and transport. Every coefficient is packed at the width
// its range needs, so encoded sizes (and on-ledger bytes and gas) reflect the scheme, not
// padding:
//   - a coefficient mod q takes bits.Len(q−1) bits;
//   - a randomness coefficient in [−β∞, β∞] takes bits.Len(2β∞) bits, stored as c + β∞.
//
// Decoding is strict: wrong lengths, out-of-range coefficients and non-zero padding bits
// are rejected, so each value has exactly one encoding.

// ErrEncoding reports a malformed encoding.
var ErrEncoding = errors.New("pqch: malformed encoding")

// u64Size is the encoded size of a uint64 header field. Source: 64 bits / 8.
const u64Size = 8

// idHeader is the number of header fields of a partial or of verification data.
// Source: the fields (epoch, X) of Partial and VerifyData.
const idHeader = 2

// signedRange is the width of [−β∞, β∞] in units of β∞. Source: the interval has
// length 2β∞.
const signedRange = 2

func (s *Scheme) modBits() int  { return bits.Len64(s.P.Q - 1) }
func (s *Scheme) randBits() int { return bits.Len64(uint64(signedRange * s.P.BetaInf)) }

func packedLen(count, width int) int { return (count*width + bitsPerByte - 1) / bitsPerByte }

type bitWriter struct {
	out  []byte
	acc  uint64
	nacc int
}

func (w *bitWriter) put(v uint64, width int) {
	w.acc = w.acc<<width | v
	w.nacc += width
	for w.nacc >= bitsPerByte {
		w.nacc -= bitsPerByte
		w.out = append(w.out, byte(w.acc>>w.nacc))
	}
	w.acc &= 1<<w.nacc - 1
}

func (w *bitWriter) flush() []byte {
	if w.nacc > 0 {
		w.out = append(w.out, byte(w.acc<<(bitsPerByte-w.nacc)))
		w.acc, w.nacc = 0, 0
	}
	return w.out
}

type packReader struct {
	in   []byte
	acc  uint64
	nacc int
}

func (r *packReader) get(width int) (uint64, error) {
	for r.nacc < width {
		if len(r.in) == 0 {
			return 0, ErrEncoding
		}
		r.acc = r.acc<<bitsPerByte | uint64(r.in[0])
		r.in = r.in[1:]
		r.nacc += bitsPerByte
	}
	r.nacc -= width
	v := r.acc >> r.nacc
	r.acc &= 1<<r.nacc - 1
	return v, nil
}

// done reports whether everything was consumed and the padding bits are zero.
func (r *packReader) done() bool { return len(r.in) == 0 && r.acc == 0 }

func (s *Scheme) putPolys(w *bitWriter, ps []Poly) {
	for _, p := range ps {
		for _, c := range p {
			w.put(c, s.modBits())
		}
	}
}

func (s *Scheme) getPolys(r *packReader, count int) ([]Poly, error) {
	out := make([]Poly, count)
	for i := range out {
		out[i] = make(Poly, s.P.N)
		for j := range out[i] {
			c, err := r.get(s.modBits())
			if err != nil || c >= s.P.Q {
				return nil, ErrEncoding
			}
			out[i][j] = c
		}
	}
	return out, nil
}

func header(vals ...uint64) []byte {
	var out []byte
	for _, v := range vals {
		out = binary.BigEndian.AppendUint64(out, v)
	}
	return out
}

func readHeader(b []byte, n int) ([]uint64, []byte, error) {
	if len(b) < n*u64Size {
		return nil, nil, ErrEncoding
	}
	out := make([]uint64, n)
	for i := range out {
		out[i] = binary.BigEndian.Uint64(b[i*u64Size:])
	}
	return out, b[n*u64Size:], nil
}

func (s *Scheme) encodePolys(head []byte, ps []Poly) []byte {
	w := bitWriter{out: head}
	s.putPolys(&w, ps)
	return w.flush()
}

func (s *Scheme) decodePolys(b []byte, count int) ([]Poly, error) {
	if len(b) != packedLen(count*s.P.N, s.modBits()) {
		return nil, ErrEncoding
	}
	r := packReader{in: b}
	ps, err := s.getPolys(&r, count)
	if err != nil || !r.done() {
		return nil, ErrEncoding
	}
	return ps, nil
}

// EncodePoly encodes one polynomial mod q (e.g. a hash value CH_b).
func (s *Scheme) EncodePoly(p Poly) []byte { return s.encodePolys(nil, []Poly{p}) }

// DecodePoly decodes EncodePoly's output.
func (s *Scheme) DecodePoly(b []byte) (Poly, error) {
	ps, err := s.decodePolys(b, 1)
	if err != nil {
		return nil, err
	}
	return ps[0], nil
}

// partialPolys is the number of polynomials in a partial: (R1_X·d, R2_X·d).
const partialPolys = topParts

// EncodePartial encodes δ_X. τ signs this encoding (paper eq:share-sign).
func (s *Scheme) EncodePartial(p Partial) []byte {
	return s.encodePolys(header(p.Epoch, p.X), []Poly{p.D1, p.D2})
}

// DecodePartial decodes EncodePartial's output.
func (s *Scheme) DecodePartial(b []byte) (Partial, error) {
	h, rest, err := readHeader(b, idHeader)
	if err != nil {
		return Partial{}, err
	}
	ps, err := s.decodePolys(rest, partialPolys)
	if err != nil {
		return Partial{}, err
	}
	return Partial{Epoch: h[0], X: h[1], D1: ps[0], D2: ps[1]}, nil
}

// EncodeRandomness encodes r. It fails if r is outside the norm bound.
func (s *Scheme) EncodeRandomness(r Randomness) ([]byte, error) {
	if !s.normOK(r) {
		return nil, errors.New("pqch: randomness outside the norm bound")
	}
	w := bitWriter{}
	for _, p := range r {
		for _, c := range p {
			w.put(uint64(c+s.P.BetaInf), s.randBits())
		}
	}
	return w.flush(), nil
}

// DecodeRandomness decodes EncodeRandomness's output.
func (s *Scheme) DecodeRandomness(b []byte) (Randomness, error) {
	count := s.P.K + topParts
	if len(b) != packedLen(count*s.P.N, s.randBits()) {
		return nil, ErrEncoding
	}
	rd := packReader{in: b}
	r := make(Randomness, count)
	for i := range r {
		r[i] = make(IntPoly, s.P.N)
		for j := range r[i] {
			v, err := rd.get(s.randBits())
			if err != nil {
				return nil, err
			}
			r[i][j] = int64(v) - s.P.BetaInf
		}
	}
	if !rd.done() || !s.normOK(r) {
		return nil, ErrEncoding
	}
	return r, nil
}

// EncodePublicKey encodes pk_CH = (â, b_0 … b_{k−1}).
func (s *Scheme) EncodePublicKey(pk PublicKey) []byte {
	return s.encodePolys(nil, append([]Poly{pk.AHat}, pk.B...))
}

// DecodePublicKey decodes EncodePublicKey's output.
func (s *Scheme) DecodePublicKey(b []byte) (PublicKey, error) {
	ps, err := s.decodePolys(b, 1+s.P.K)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{AHat: ps[0], B: ps[1:]}, nil
}

// EncodeVerifyData encodes member X's share-verification data.
func (s *Scheme) EncodeVerifyData(vd VerifyData) []byte {
	return s.encodePolys(header(vd.Epoch, vd.X), vd.V)
}

// DecodeVerifyData decodes EncodeVerifyData's output.
func (s *Scheme) DecodeVerifyData(b []byte) (VerifyData, error) {
	h, rest, err := readHeader(b, idHeader)
	if err != nil {
		return VerifyData{}, err
	}
	ps, err := s.decodePolys(rest, s.P.K)
	if err != nil {
		return VerifyData{}, err
	}
	return VerifyData{Epoch: h[0], X: h[1], V: ps}, nil
}

// EncodeShare encodes member X's trapdoor share (R1, R2), for the dealer's key files.
func (s *Scheme) EncodeShare(sh Share) []byte {
	return s.encodePolys(header(sh.Epoch, sh.X), append(append([]Poly(nil), sh.R1...), sh.R2...))
}

// DecodeShare decodes EncodeShare's output.
func (s *Scheme) DecodeShare(b []byte) (Share, error) {
	h, rest, err := readHeader(b, idHeader)
	if err != nil {
		return Share{}, err
	}
	ps, err := s.decodePolys(rest, topParts*s.P.K)
	if err != nil {
		return Share{}, err
	}
	return Share{Epoch: h[0], X: h[1], R1: ps[:s.P.K], R2: ps[s.P.K:]}, nil
}

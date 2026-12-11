package pqch

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"

	"authpq-redac/internal/crypto/field"
	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/crypto/shamir"
)

// tagU domain-separates the expansion u(M) of a message into R_q.
const tagU = "PQCH-U"

// bitsPerByte converts byte counts to bit counts. Source: definition of a byte (8 bits).
const bitsPerByte = 8

// topParts is the number of public-key entries before the gadget part, and the number of
// trapdoor polynomials per gadget entry. Source: plan §1.1, A = [1, â | b_0 … b_{k−1}] and
// R = (r1_j, r2_j)_j.
const topParts = 2

// Params are the PQCH parameters chosen in milestone M1 (params/pqch_params.json).
type Params struct {
	N       int    `json:"N"`        // ring degree
	Q       uint64 `json:"q"`        // prime modulus, q ≡ 1 (mod 2N)
	K       int    `json:"k"`        // gadget length, k = ⌈log2 q⌉
	Eta     int    `json:"eta"`      // centered-binomial parameter of trapdoor and randomness
	BetaInf int64  `json:"beta_inf"` // infinity-norm bound accepted by Hash
}

// LoadParams reads the "chosen" parameters from the M1 output file.
func LoadParams(path string) (Params, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Params{}, err
	}
	var f struct {
		Chosen Params `json:"chosen"`
		Full   struct {
			MeetsTarget bool `json:"meets_target"`
		} `json:"full"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return Params{}, err
	}
	if !f.Full.MeetsTarget {
		return Params{}, errors.New("pqch: parameter file does not meet its security target")
	}
	return f.Chosen, nil
}

// Scheme is the distributed ring chameleon hash of plan §1.1 (MP12-style gadget trapdoor over
// R_q = Z_q[x]/(x^N+1)). Public key A = [1, â, b_0 … b_{k−1}] with b_j = 2^j − (r1_j + â·r2_j),
// so that A·[R; I] = g = (1, 2, …, 2^{k−1}) for the trapdoor R = (r1_j, r2_j)_j.
type Scheme struct {
	P Params
	R *Ring
}

// New validates the parameters and precomputes the ring.
func New(p Params) (*Scheme, error) {
	f, err := field.New(p.Q)
	if err != nil {
		return nil, err
	}
	if uint64(1)<<p.K <= p.Q || uint64(1)<<(p.K-1) > p.Q {
		return nil, fmt.Errorf("pqch: k = %d is not ⌈log2 q⌉", p.K)
	}
	if p.Eta < 1 || p.BetaInf < int64(p.Eta)+1 {
		return nil, errors.New("pqch: inconsistent eta / beta_inf")
	}
	// A collision is a nonzero z with ||z||_inf <= 2·beta_inf. If 2·beta_inf >= (q-1)/2 such a z
	// exists trivially, so the scheme would not be collision-resistant (see params/estimate.py).
	if uint64(p.BetaInf)<<1 >= (p.Q-1)>>1 {
		return nil, fmt.Errorf("pqch: 2·beta_inf = %d >= (q-1)/2 = %d: collisions are trivial",
			uint64(p.BetaInf)<<1, (p.Q-1)>>1)
	}
	r, err := NewRing(p.N, f)
	if err != nil {
		return nil, err
	}
	return &Scheme{P: p, R: r}, nil
}

// PublicKey is pk_CH. Polynomials are kept in the NTT domain.
type PublicKey struct {
	AHat Poly   // â
	B    []Poly // b_j, j < k
}

// Share is member X's trapdoor share td_{e,X}: Shamir shares (NTT domain) of r1_j and r2_j.
type Share struct {
	Epoch  uint64
	X      uint64
	R1, R2 []Poly
}

// VerifyData is the public share-verification data of member X: V_j = R1_j + â·R2_j
// (NTT domain). Combining V over any t members gives g_j − b_j.
type VerifyData struct {
	Epoch uint64
	X     uint64
	V     []Poly
}

// Partial is an adaptation share δ_X = (R1_X·d, R2_X·d) (normal domain).
type Partial struct {
	Epoch  uint64
	X      uint64
	D1, D2 Poly
}

// Randomness r ∈ R^{k+topParts} with small coefficients.
type Randomness []IntPoly

var hashes, partAdapts, verifyShares, combines atomic.Uint64

// Counters returns this process's PQCH operation counts.
func Counters() (hashCalls, partAdaptCalls, verifyShareCalls, combineCalls uint64) {
	return hashes.Load(), partAdapts.Load(), verifyShares.Load(), combines.Load()
}

// ---- sampling ----

type bitReader struct {
	r    *bufio.Reader
	cur  byte
	left int
}

func (b *bitReader) bit() (int64, error) {
	if b.left == 0 {
		c, err := b.r.ReadByte()
		if err != nil {
			return 0, err
		}
		b.cur, b.left = c, bitsPerByte
	}
	v := int64(b.cur & 1)
	b.cur >>= 1
	b.left--
	return v, nil
}

// cbd samples a polynomial with centered-binomial(η) coefficients.
func (s *Scheme) cbd(br *bitReader) (IntPoly, error) {
	p := make(IntPoly, s.P.N)
	for i := range p {
		var v int64
		for range s.P.Eta {
			a, err := br.bit()
			if err != nil {
				return nil, err
			}
			b, err := br.bit()
			if err != nil {
				return nil, err
			}
			v += a - b
		}
		p[i] = v
	}
	return p, nil
}

// uniform samples a uniform element of R_q from a byte stream by rejection.
func (s *Scheme) uniform(r io.Reader) (Poly, error) {
	nb := (s.P.K + bitsPerByte - 1) / bitsPerByte
	mask := uint64(1)<<s.P.K - 1
	buf := make([]byte, nb)
	p := s.R.NewPoly()
	for i := 0; i < s.P.N; {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		var v uint64
		for _, c := range buf {
			v = v<<bitsPerByte | uint64(c)
		}
		if v &= mask; v < s.P.Q {
			p[i] = v
			i++
		}
	}
	return p, nil
}

// U is u(M): SHAKE256 expansion of M into a uniform element of R_q.
func (s *Scheme) U(msg []byte) Poly {
	p, err := s.uniform(hash.NewShake256(append([]byte(tagU), msg...)))
	if err != nil {
		panic("pqch: SHAKE256 cannot fail: " + err.Error())
	}
	return p
}

// SampleRandomness draws r ∈ R^{k+2} with centered-binomial(η) coefficients.
func (s *Scheme) SampleRandomness(rnd io.Reader) (Randomness, error) {
	br := &bitReader{r: bufio.NewReader(rnd)}
	r := make(Randomness, s.P.K+topParts)
	for i := range r {
		p, err := s.cbd(br)
		if err != nil {
			return nil, err
		}
		r[i] = p
	}
	return r, nil
}

// ---- setup ----

// DistSetup is PQCH.DistSetup (paper eq:pqch-setup), run once by the trusted dealer: it
// samples the trapdoor, shares it among n members with threshold t, publishes verification
// data, and erases the trapdoor.
func (s *Scheme) DistSetup(n, t int, epoch uint64, rnd io.Reader) (PublicKey, []Share, []VerifyData, error) {
	aHat, err := s.uniform(rnd)
	if err != nil {
		return PublicKey{}, nil, nil, err
	}
	s.R.NTT(aHat)
	br := &bitReader{r: bufio.NewReader(rnd)}
	k := s.P.K
	secret := make([]uint64, 0, topParts*k*s.P.N)
	pk := PublicKey{AHat: aHat, B: make([]Poly, k)}
	r1s, r2s := make([]Poly, k), make([]Poly, k)
	for j := range k {
		a, err := s.cbd(br)
		if err != nil {
			return PublicKey{}, nil, nil, err
		}
		b, err := s.cbd(br)
		if err != nil {
			return PublicKey{}, nil, nil, err
		}
		r1s[j], r2s[j] = s.R.ToNTT(s.R.FromInt(a)), s.R.ToNTT(s.R.FromInt(b))
		// b_j = g_j − (r1_j + â·r2_j), with g_j = 2^j as a constant polynomial.
		g := s.R.NewPoly()
		g[0] = uint64(1) << j
		s.R.NTT(g)
		t1 := append(Poly(nil), r1s[j]...)
		s.R.MulAccNTT(t1, aHat, r2s[j])
		pk.B[j] = s.R.Sub(g, t1)
	}
	for j := range k {
		secret = append(secret, r1s[j]...)
	}
	for j := range k {
		secret = append(secret, r2s[j]...)
	}
	parts, err := shamir.Split(s.R.F, secret, t, n, rnd)
	for j := range k { // erase the trapdoor
		clear(r1s[j])
		clear(r2s[j])
	}
	clear(secret)
	if err != nil {
		return PublicKey{}, nil, nil, err
	}
	shares := make([]Share, n)
	vds := make([]VerifyData, n)
	for i, p := range parts {
		shares[i] = s.unflatten(epoch, p)
		vds[i] = s.verifyData(pk, shares[i])
	}
	return pk, shares, vds, nil
}

func (s *Scheme) unflatten(epoch uint64, p shamir.Share) Share {
	k, n := s.P.K, s.P.N
	sh := Share{Epoch: epoch, X: p.X, R1: make([]Poly, k), R2: make([]Poly, k)}
	for j := range k {
		sh.R1[j] = Poly(p.Values[j*n : (j+1)*n])
		sh.R2[j] = Poly(p.Values[(k+j)*n : (k+j+1)*n])
	}
	return sh
}

func (s *Scheme) flatten(sh Share) []uint64 {
	out := make([]uint64, 0, topParts*s.P.K*s.P.N)
	for _, p := range sh.R1 {
		out = append(out, p...)
	}
	for _, p := range sh.R2 {
		out = append(out, p...)
	}
	return out
}

func (s *Scheme) verifyData(pk PublicKey, sh Share) VerifyData {
	vd := VerifyData{Epoch: sh.Epoch, X: sh.X, V: make([]Poly, s.P.K)}
	for j := range s.P.K {
		v := append(Poly(nil), sh.R1[j]...)
		s.R.MulAccNTT(v, pk.AHat, sh.R2[j])
		vd.V[j] = v
	}
	return vd
}

// ---- hash ----

func (s *Scheme) normOK(r Randomness) bool {
	if len(r) != s.P.K+topParts {
		return false
	}
	for _, p := range r {
		if len(p) != s.P.N {
			return false
		}
		for _, c := range p {
			if c > s.P.BetaInf || -c > s.P.BetaInf {
				return false
			}
		}
	}
	return true
}

// Hash is PQCH.Hash (paper eq:pqch-commit): A·r + u(M), rejecting r with ‖r‖∞ > β.
func (s *Scheme) Hash(pk PublicKey, msg []byte, r Randomness) (Poly, error) {
	if !s.normOK(r) {
		return nil, errors.New("pqch: randomness outside the norm bound")
	}
	hashes.Add(1)
	acc := s.R.NewPoly()
	s.R.MulAccNTT(acc, pk.AHat, s.R.ToNTT(s.R.FromInt(r[1])))
	for j := range s.P.K {
		s.R.MulAccNTT(acc, pk.B[j], s.R.ToNTT(s.R.FromInt(r[topParts+j])))
	}
	s.R.InvNTT(acc)
	s.R.AddTo(acc, s.R.FromInt(r[0]))
	s.R.AddTo(acc, s.U(msg))
	return acc, nil
}

// ---- adaptation ----

// decompose returns d = G^{-1}(u(M0) − u(M1)) as k binary polynomials in the NTT domain.
func (s *Scheme) decompose(m0, m1 []byte) (bin []IntPoly, ntt []Poly) {
	v := s.R.Sub(s.U(m0), s.U(m1))
	bin = make([]IntPoly, s.P.K)
	ntt = make([]Poly, s.P.K)
	for j := range s.P.K {
		d := make(IntPoly, s.P.N)
		for i, c := range v {
			d[i] = int64(c >> j & 1)
		}
		bin[j] = d
		ntt[j] = s.R.ToNTT(s.R.FromInt(d))
	}
	return bin, ntt
}

// PartAdapt is PQCH.PartAdapt (paper eq:partadapt). It adapts from the anchored message m0
// (the opening recorded at anchoring) to the new message m1; see plan §1.1.
func (s *Scheme) PartAdapt(sh Share, m0, m1 []byte) Partial {
	partAdapts.Add(1)
	_, d := s.decompose(m0, m1)
	d1, d2 := s.R.NewPoly(), s.R.NewPoly()
	for j := range s.P.K {
		s.R.MulAccNTT(d1, sh.R1[j], d[j])
		s.R.MulAccNTT(d2, sh.R2[j], d[j])
	}
	s.R.InvNTT(d1)
	s.R.InvNTT(d2)
	return Partial{Epoch: sh.Epoch, X: sh.X, D1: d1, D2: d2}
}

// VerifyShare checks a partial against member X's public verification data (property iv,
// verifiability): D1 + â·D2 = Σ_j V_j·d_j.
func (s *Scheme) VerifyShare(pk PublicKey, vd VerifyData, m0, m1 []byte, p Partial) bool {
	verifyShares.Add(1)
	if p.Epoch != vd.Epoch || p.X != vd.X || len(p.D1) != s.P.N || len(p.D2) != s.P.N {
		return false
	}
	_, d := s.decompose(m0, m1)
	lhs := s.R.ToNTT(p.D1)
	s.R.MulAccNTT(lhs, pk.AHat, s.R.ToNTT(p.D2))
	rhs := s.R.NewPoly()
	for j := range s.P.K {
		s.R.MulAccNTT(rhs, vd.V[j], d[j])
	}
	for i := range lhs {
		if lhs[i] != rhs[i] {
			return false
		}
	}
	return true
}

// Combine is PQCH.Combine (paper eq:combine): from partials of distinct members of one epoch
// it computes r1 = r0 + [R·d ; d] and accepts only if ‖r1‖∞ ≤ β and
// Hash(m1, r1) = Hash(m0, r0) (paper eq:pqch-correct). With fewer than t partials the result
// fails this check.
func (s *Scheme) Combine(pk PublicKey, parts []Partial, m0 []byte, r0 Randomness, m1 []byte) (Randomness, error) {
	combines.Add(1)
	if len(parts) == 0 {
		return nil, errors.New("pqch: no partials")
	}
	if !s.normOK(r0) {
		return nil, errors.New("pqch: anchored randomness outside the norm bound")
	}
	sh := make([]shamir.Share, len(parts))
	for i, p := range parts {
		if p.Epoch != parts[0].Epoch {
			return nil, errors.New("pqch: partials from different epochs")
		}
		sh[i] = shamir.Share{X: p.X, Values: append(append([]uint64(nil), p.D1...), p.D2...)}
	}
	rd, err := shamir.Combine(s.R.F, sh)
	if err != nil {
		return nil, err
	}
	bin, _ := s.decompose(m0, m1)
	r1 := make(Randomness, len(r0))
	for i := range r0 {
		r1[i] = append(IntPoly(nil), r0[i]...)
	}
	for i := range s.P.N {
		r1[0][i] += s.R.F.Centered(rd[i])
		r1[1][i] += s.R.F.Centered(rd[s.P.N+i])
	}
	for j := range s.P.K {
		for i := range s.P.N {
			r1[topParts+j][i] += bin[j][i]
		}
	}
	h1, err := s.Hash(pk, m1, r1)
	if err != nil {
		return nil, err
	}
	h0, err := s.Hash(pk, m0, r0)
	if err != nil {
		return nil, err
	}
	for i := range h0 {
		if h0[i] != h1[i] {
			return nil, errors.New("pqch: combined randomness is not a collision")
		}
	}
	return r1, nil
}

// ---- resharing ----

// Reshare is PQCH.Reshare (paper eq:pqch-reshare, eq:reshare-quorum): at least t shares of
// epoch e are re-shared to n2 members of epoch e2 with threshold t2. pk_CH is unchanged.
// Each old member Shamir-shares λ_X·(its share); a new member's share is the sum of what it
// receives.
func (s *Scheme) Reshare(pk PublicKey, old []Share, n2, t2 int, e2 uint64, rnd io.Reader) ([]Share, []VerifyData, error) {
	if len(old) == 0 {
		return nil, nil, errors.New("pqch: no shares to reshare")
	}
	xs := make([]uint64, len(old))
	for i, sh := range old {
		if sh.Epoch != old[0].Epoch {
			return nil, nil, errors.New("pqch: shares from different epochs")
		}
		xs[i] = sh.X
	}
	lam, err := shamir.Lagrange(s.R.F, xs)
	if err != nil {
		return nil, nil, err
	}
	sum := make([][]uint64, n2)
	for i, sh := range old {
		v := s.flatten(sh)
		for e := range v {
			v[e] = s.R.F.Mul(v[e], lam[i])
		}
		sub, err := shamir.Split(s.R.F, v, t2, n2, rnd)
		if err != nil {
			return nil, nil, err
		}
		for m, p := range sub {
			if sum[m] == nil {
				sum[m] = make([]uint64, len(p.Values))
			}
			for e, x := range p.Values {
				sum[m][e] = s.R.F.Add(sum[m][e], x)
			}
		}
	}
	shares := make([]Share, n2)
	vds := make([]VerifyData, n2)
	for m := range n2 {
		shares[m] = s.unflatten(e2, shamir.Share{X: uint64(m + 1), Values: sum[m]})
		vds[m] = s.verifyData(pk, shares[m])
	}
	return shares, vds, nil
}

// ---- encoding ----

// Bytes encodes a polynomial (each coefficient as a big-endian uint32; q < 2^32).
func (p Poly) Bytes() []byte {
	out := make([]byte, 0, len(p)*binary.Size(uint32(0)))
	for _, c := range p {
		out = binary.BigEndian.AppendUint32(out, uint32(c))
	}
	return out
}

// Bytes encodes a partial for signing (τ, paper eq:share-sign) and for on-ledger storage.
func (p Partial) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, p.Epoch)
	out = binary.BigEndian.AppendUint64(out, p.X)
	return append(append(out, p.D1.Bytes()...), p.D2.Bytes()...)
}

// Bytes encodes randomness (each coefficient as a big-endian int64), e.g. for H(r_b).
func (r Randomness) Bytes() []byte {
	var out []byte
	for _, p := range r {
		for _, c := range p {
			out = binary.BigEndian.AppendUint64(out, uint64(c))
		}
	}
	return out
}

// Equal reports whether two hash values are identical.
func (p Poly) Equal(o Poly) bool {
	if len(p) != len(o) {
		return false
	}
	for i := range p {
		if p[i] != o[i] {
			return false
		}
	}
	return true
}

package sig

import (
	"errors"
	"io"
	"sync/atomic"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Context is the FIPS 204 context string bound into every signature of this system, so that
// its signatures cannot be confused with signatures made by the same keys elsewhere.
const Context = "AuthPQ-REDAC"

// Sizes in bytes, taken from the ML-DSA-65 implementation (FIPS 204, Table 2).
const (
	PublicKeySize = mldsa65.PublicKeySize
	SignatureSize = mldsa65.SignatureSize
	SeedSize      = mldsa65.SeedSize
)

// PublicKey is an ML-DSA-65 verification key.
type PublicKey struct{ k *mldsa65.PublicKey }

// PrivateKey is an ML-DSA-65 signing key.
type PrivateKey struct{ k *mldsa65.PrivateKey }

var signs, verifies atomic.Uint64

// Signs and Verifies return this process's operation counters.
func Signs() uint64    { return signs.Load() }
func Verifies() uint64 { return verifies.Load() }

// KeyGen is PQSIG.KeyGen (paper eq:pqsig-keygen), using randomness from r.
func KeyGen(r io.Reader) (PublicKey, PrivateKey, error) {
	pk, sk, err := mldsa65.GenerateKey(r)
	if err != nil {
		return PublicKey{}, PrivateKey{}, err
	}
	return PublicKey{pk}, PrivateKey{sk}, nil
}

// KeyFromSeed derives a key pair deterministically (FIPS 204 ML-DSA.KeyGen_internal).
func KeyFromSeed(seed [SeedSize]byte) (PublicKey, PrivateKey) {
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	return PublicKey{pk}, PrivateKey{sk}
}

// Sign is PQSIG.Sign: hedged (randomized) ML-DSA-65 over msg with the system context.
func Sign(sk PrivateKey, msg []byte) ([]byte, error) {
	return signCtx(sk, msg, []byte(Context), true)
}

// Verify is PQSIG.Verify with the system context.
func Verify(pk PublicKey, msg, signature []byte) bool {
	return verifyCtx(pk, msg, []byte(Context), signature)
}

func signCtx(sk PrivateKey, msg, ctx []byte, randomized bool) ([]byte, error) {
	if sk.k == nil {
		return nil, errors.New("sig: empty private key")
	}
	out := make([]byte, SignatureSize)
	if err := mldsa65.SignTo(sk.k, msg, ctx, randomized, out); err != nil {
		return nil, err
	}
	signs.Add(1)
	return out, nil
}

func verifyCtx(pk PublicKey, msg, ctx, signature []byte) bool {
	verifies.Add(1)
	if pk.k == nil || len(signature) != SignatureSize {
		return false
	}
	return mldsa65.Verify(pk.k, msg, ctx, signature)
}

// Bytes returns the encoded public key.
func (pk PublicKey) Bytes() []byte { return pk.k.Bytes() }

// Bytes returns the encoded private key.
func (sk PrivateKey) Bytes() []byte { return sk.k.Bytes() }

// ParsePublicKey decodes an encoded public key.
func ParsePublicKey(b []byte) (PublicKey, error) {
	var k mldsa65.PublicKey
	if err := k.UnmarshalBinary(b); err != nil {
		return PublicKey{}, err
	}
	return PublicKey{&k}, nil
}

// ParsePrivateKey decodes an encoded private key.
func ParsePrivateKey(b []byte) (PrivateKey, error) {
	var k mldsa65.PrivateKey
	if err := k.UnmarshalBinary(b); err != nil {
		return PrivateKey{}, err
	}
	return PrivateKey{&k}, nil
}

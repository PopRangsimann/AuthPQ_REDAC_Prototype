package sig

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type acvp struct {
	KeyGen []struct{ Seed, Pk, Sk string } `json:"keyGen"`
	SigVer []struct {
		Pk, Message, Context, Signature string
		TestPassed                      bool `json:"testPassed"`
	} `json:"sigVer"`
	SigGen []struct{ Sk, Message, Context, Signature string } `json:"sigGenDeterministic"`
}

func load(t *testing.T) acvp {
	t.Helper()
	f, err := os.Open("testdata/mldsa65_acvp.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var v acvp
	if err := json.NewDecoder(zr).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.KeyGen) == 0 || len(v.SigVer) == 0 || len(v.SigGen) == 0 {
		t.Fatal("empty vector set")
	}
	return v
}

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestKAT_KeyGen checks deterministic key generation against NIST ACVP ML-DSA-65 keyGen vectors.
func TestKAT_KeyGen(t *testing.T) {
	for i, v := range load(t).KeyGen {
		var seed [SeedSize]byte
		copy(seed[:], h(t, v.Seed))
		pk, sk := KeyFromSeed(seed)
		if !bytes.Equal(pk.Bytes(), h(t, v.Pk)) || !bytes.Equal(sk.Bytes(), h(t, v.Sk)) {
			t.Fatalf("keyGen vector %d: mismatch", i)
		}
	}
}

// TestKAT_SigVer checks verification (external, pure, with context) against ACVP sigVer
// vectors, including the ones that must be rejected.
func TestKAT_SigVer(t *testing.T) {
	pass, fail := 0, 0
	for i, v := range load(t).SigVer {
		pk, err := ParsePublicKey(h(t, v.Pk))
		if err != nil {
			t.Fatal(err)
		}
		got := verifyCtx(pk, h(t, v.Message), h(t, v.Context), h(t, v.Signature))
		if got != v.TestPassed {
			t.Fatalf("sigVer vector %d: got %v, want %v", i, got, v.TestPassed)
		}
		if got {
			pass++
		} else {
			fail++
		}
	}
	t.Logf("sigVer: %d accepted, %d correctly rejected", pass, fail)
}

// TestKAT_SigGen checks deterministic signing (external, pure, with context) against ACVP
// sigGen vectors.
func TestKAT_SigGen(t *testing.T) {
	for i, v := range load(t).SigGen {
		sk, err := ParsePrivateKey(h(t, v.Sk))
		if err != nil {
			t.Fatal(err)
		}
		got, err := signCtx(sk, h(t, v.Message), h(t, v.Context), false)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, h(t, v.Signature)) {
			t.Fatalf("sigGen vector %d: mismatch", i)
		}
	}
}

// TestSignVerify checks the system API: valid signatures verify; a changed message, a changed
// signature, another key, or another context are rejected.
func TestSignVerify(t *testing.T) {
	pk, sk, err := KeyGen(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk2, _, err := KeyGen(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("H(R_i)")
	s, err := Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pk, msg, s) {
		t.Fatal("valid signature rejected")
	}
	if Verify(pk, []byte("H(R_j)"), s) {
		t.Fatal("signature accepted for another message")
	}
	bad := append([]byte(nil), s...)
	bad[len(bad)/2] ^= 1
	if Verify(pk, msg, bad) {
		t.Fatal("modified signature accepted")
	}
	if Verify(pk2, msg, s) {
		t.Fatal("signature accepted under another key")
	}
	if verifyCtx(pk, msg, []byte("other-context"), s) {
		t.Fatal("signature accepted under another context")
	}
	if Verify(pk, msg, s[:len(s)-1]) {
		t.Fatal("truncated signature accepted")
	}
}

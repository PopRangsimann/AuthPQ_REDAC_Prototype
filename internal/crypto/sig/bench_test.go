package sig

import (
	"crypto/rand"
	"testing"
)

func BenchmarkSign(b *testing.B) {
	_, sk, _ := KeyGen(rand.Reader)
	msg := make([]byte, 32)
	for b.Loop() {
		if _, err := Sign(sk, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	pk, sk, _ := KeyGen(rand.Reader)
	msg := make([]byte, 32)
	s, _ := Sign(sk, msg)
	for b.Loop() {
		if !Verify(pk, msg, s) {
			b.Fatal("reject")
		}
	}
}

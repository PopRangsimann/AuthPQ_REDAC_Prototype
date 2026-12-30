package phase2

import (
	"testing"
	"time"

	"authpq-redac/internal/config"
)

func TestNonceCacheExpiry(t *testing.T) {
	var cfg config.Protocol
	cfg.WR = config.Duration(time.Minute)
	c := NewNonceCache(cfg)
	t0 := time.Unix(1000, 0)
	if !c.Add("a", []byte{1}, t0) || c.Add("a", []byte{1}, t0.Add(time.Second)) {
		t.Fatal("a repeated nonce within the TTL must be refused")
	}
	if !c.Add("b", []byte{1}, t0) {
		t.Fatal("same nonce from another requester must pass")
	}
	for i := range 1000 {
		c.Add("c", []byte{byte(i), byte(i >> 8)}, t0.Add(time.Duration(i)*time.Millisecond))
	}
	if !c.Add("a", []byte{1}, t0.Add(2*time.Minute)) {
		t.Fatal("a nonce older than the TTL must be accepted again")
	}
	if n := c.Len(); n != 1 {
		t.Fatalf("remembered %d nonces after every earlier one expired, want 1", n)
	}
}

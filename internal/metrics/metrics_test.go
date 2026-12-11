package metrics

import (
	"testing"

	"authpq-redac/internal/crypto/hash"
)

func TestSnapshotDifference(t *testing.T) {
	a := Take(map[string]Traffic{"m": {1, 10, 20}}, map[string]Chain{"lock": {1, 100, 5}})
	SpotChecks.Add(3)
	hash.H([]byte("x"))
	b := Take(map[string]Traffic{"m": {4, 40, 80}}, map[string]Chain{"lock": {3, 300, 15}})
	d := b.Sub(a)
	if d.Ops[OpSpotCheck] != 3 || d.Ops[OpSHA3] < 1 {
		t.Fatalf("ops %v", d.Ops)
	}
	if d.Served["m"] != (Traffic{3, 30, 60}) || d.Ledger["lock"] != (Chain{2, 200, 10}) {
		t.Fatalf("served %v ledger %v", d.Served, d.Ledger)
	}
	if d.CPUUser < 0 || d.CPUSys < 0 {
		t.Fatal("negative CPU time")
	}
}

package besu

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// These tests run against a live network: start it with deploy/besu/up.sh and set
// AUTHPQ_BESU_RPC (e.g. ws://127.0.0.1:8546). They are skipped otherwise.
func liveRPC(t *testing.T) string {
	url := os.Getenv("AUTHPQ_BESU_RPC")
	if url == "" {
		t.Skip("AUTHPQ_BESU_RPC not set: no live Besu network")
	}
	return url
}

func keys(t *testing.T, n int) []*ecdsa.PrivateKey {
	out := make([]*ecdsa.PrivateKey, n)
	for i := range out {
		k, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		out[i] = k
	}
	return out
}

func addrs(ks []*ecdsa.PrivateKey) []common.Address {
	out := make([]common.Address, len(ks))
	for i, k := range ks {
		out[i] = crypto.PubkeyToAddress(k.PublicKey)
	}
	return out
}

func wantRevert(t *testing.T, err error, name string) {
	t.Helper()
	var re RevertError
	if !errors.As(err, &re) || re.Name != name {
		t.Fatalf("want revert %s, got %v", name, err)
	}
}

func TestRegistryRules(t *testing.T) {
	url := liveRPC(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c, chainID, err := Dial(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	ks := keys(t, 10)
	admin, outsider := ks[0], ks[1]
	attestors, members := ks[2:6], ks[6:10]
	const quorum, timeout = 3, 2 // 3 of 4 sidecars (D6); a short lock timeout for the test
	r, rc, err := Deploy(ctx, c, chainID, admin, addrs(attestors), quorum, timeout)
	if err != nil {
		t.Fatal(err)
	}
	gas := map[string]uint64{"deploy": rc.GasUsed}
	send := func(name string, k *ecdsa.PrivateKey, method string, args ...any) *types.Receipt {
		t.Helper()
		rc, err := r.Send(ctx, k, method, args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		gas[name] = rc.GasUsed
		return rc
	}

	// Registries.
	send("registerKey", admin, "registerKey", "AU-0", make([]byte, 1952))
	_, err = r.Send(ctx, admin, "registerKey", "AU-0", []byte{1})
	wantRevert(t, err, "Exists")
	_, err = r.Send(ctx, outsider, "registerKey", "AU-1", []byte{1})
	wantRevert(t, err, "NotAdmin")
	send("registerPolicy", admin, "registerPolicy", "P", uint64(1), [32]byte{1})
	_, err = r.Send(ctx, admin, "registerPolicy", "P", uint64(1), [32]byte{2})
	wantRevert(t, err, "Exists")
	send("revoke", admin, "revoke", "AU-0")

	// Epoch and anchoring.
	_, err = r.Send(ctx, admin, "anchor", uint64(0), [32]byte{1}, [32]byte{2}, [32]byte{3}, []byte{})
	wantRevert(t, err, "BadEpoch")
	pk := [32]byte{9}
	mk := make([][]byte, len(members))
	vd := make([][32]byte, len(members))
	for i := range mk {
		mk[i] = make([]byte, 1952)
	}
	send("registerEpoch", admin, "registerEpoch", uint64(1), uint32(3), addrs(members), mk, vd, pk)
	mr0 := [32]byte{0xa}
	send("anchor", admin, "anchor", uint64(0), mr0, [32]byte{0xc}, [32]byte{0xd}, make([]byte, 4096))
	_, err = r.Send(ctx, admin, "anchor", uint64(0), mr0, [32]byte{}, [32]byte{}, []byte{})
	wantRevert(t, err, "Exists")

	// Locks.
	ct, mrNew := [32]byte{0xc7}, [32]byte{0xbb}
	_, err = r.Send(ctx, outsider, "lock", uint64(0), uint64(0), ct, mrNew)
	wantRevert(t, err, "NotMember")
	_, err = r.Send(ctx, members[0], "lock", uint64(0), uint64(1), ct, mrNew)
	wantRevert(t, err, "VersionMismatch")
	send("lock", members[0], "lock", uint64(0), uint64(0), ct, mrNew)
	_, err = r.Send(ctx, members[1], "lock", uint64(0), uint64(0), [32]byte{1}, mrNew)
	wantRevert(t, err, "LockActive")

	// Shares (D7: on the ledger). Size of a real share: 16,400-byte partial + 3,309-byte τ.
	_, err = r.Send(ctx, outsider, "submitShare", uint64(0), ct, []byte{1}, []byte{1})
	wantRevert(t, err, "NotMember")
	_, err = r.Send(ctx, members[0], "submitShare", uint64(0), [32]byte{1}, []byte{1}, []byte{1})
	wantRevert(t, err, "NoLock")
	send("submitShare", members[0], "submitShare", uint64(0), ct, make([]byte, 16400), make([]byte, 3309))
	_, err = r.Send(ctx, members[0], "submitShare", uint64(0), ct, []byte{1}, []byte{1})
	wantRevert(t, err, "Duplicate")

	// Finalize needs a quorum of distinct attestors over exactly this transition.
	rHash := [32]byte{0x77}
	data := make([]byte, 70000) // change tuples + r_b' (int16-packed, 2048·16 coefficients)
	dg, err := FinalizeDigest(chainID, r.Addr, 0, 0, ct, mrNew, rHash, data)
	if err != nil {
		t.Fatal(err)
	}
	sigs := make([][]byte, len(attestors))
	for i, a := range attestors {
		sigs[i], _ = Attest(a, dg)
	}
	_, err = r.Send(ctx, outsider, "finalize", uint64(0), uint64(0), ct, mrNew, rHash, data, sigs[:quorum-1])
	wantRevert(t, err, "Quorum")
	_, err = r.Send(ctx, outsider, "finalize", uint64(0), uint64(0), ct, mrNew, rHash, data, [][]byte{sigs[0], sigs[0], sigs[0]})
	wantRevert(t, err, "Quorum")
	other := [32]byte{0x78} // attestations for another r_b'
	_, err = r.Send(ctx, outsider, "finalize", uint64(0), uint64(0), ct, mrNew, other, data, sigs[:quorum])
	wantRevert(t, err, "Quorum")
	fake := keys(t, quorum)
	fsigs := make([][]byte, quorum)
	for i, k := range fake {
		fsigs[i], _ = Attest(k, dg)
	}
	_, err = r.Send(ctx, outsider, "finalize", uint64(0), uint64(0), ct, mrNew, rHash, data, fsigs)
	wantRevert(t, err, "Quorum")
	send("finalize", outsider, "finalize", uint64(0), uint64(0), ct, mrNew, rHash, data, sigs[:quorum])
	out, err := r.Call(ctx, "batches", uint64(0))
	if err != nil {
		t.Fatal(err)
	}
	if out[0].([32]byte) != mrNew || out[2].([32]byte) != rHash || out[3].(uint64) != 1 {
		t.Fatalf("batch state after finalize: %v", out)
	}
	_, err = r.Send(ctx, outsider, "finalize", uint64(0), uint64(0), ct, mrNew, rHash, data, sigs[:quorum])
	wantRevert(t, err, "NoLock")

	// Expiry: only after the timeout, and only with a quorum.
	ct2 := [32]byte{0xc8}
	send("lock (v=1)", members[1], "lock", uint64(0), uint64(1), ct2, mrNew)
	send("share before expiry", members[1], "submitShare", uint64(0), ct2, []byte{1}, []byte{1})
	edg, _ := ExpireDigest(chainID, r.Addr, 0, 1, ct2)
	esigs := make([][]byte, quorum)
	for i := range esigs {
		esigs[i], _ = Attest(attestors[i], edg)
	}
	_, err = r.Send(ctx, outsider, "expire", uint64(0), esigs)
	wantRevert(t, err, "NotExpired")
	lk, _ := r.Call(ctx, "locks", uint64(0))
	for {
		h, err := c.HeaderByNumber(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if h.Time >= lk[4].(uint64) {
			break
		}
		time.Sleep(time.Second / 4)
	}
	_, err = r.Send(ctx, outsider, "expire", uint64(0), esigs[:quorum-1])
	wantRevert(t, err, "Quorum")
	send("expire", outsider, "expire", uint64(0), esigs)
	send("lock after expiry", members[2], "lock", uint64(0), uint64(1), ct2, mrNew)
	// The same (v, C^T) locked again starts with no shares: a member that shared under the
	// expired lock shares again (it used to be refused as a duplicate, so the retry could
	// never reach t shares).
	send("share after re-lock", members[1], "submitShare", uint64(0), ct2, []byte{1}, []byte{1})
	_, err = r.Send(ctx, members[1], "submitShare", uint64(0), ct2, []byte{1}, []byte{1})
	wantRevert(t, err, "Duplicate")

	// Epoch change: pk_CH must stay; the old committee loses its rights.
	newMembers := keys(t, len(members))
	_, err = r.Send(ctx, admin, "registerEpoch", uint64(2), uint32(3), addrs(newMembers), mk, vd, [32]byte{8})
	wantRevert(t, err, "BadEpoch")
	send("registerEpoch (2)", admin, "registerEpoch", uint64(2), uint32(3), addrs(newMembers), mk, vd, pk)
	_, err = r.Send(ctx, members[0], "submitShare", uint64(0), ct2, []byte{1}, []byte{1})
	wantRevert(t, err, "NotMember")

	for k, v := range gas {
		t.Logf("gas %-20s %9d", k, v)
	}
}

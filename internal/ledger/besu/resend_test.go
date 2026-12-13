package besu

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/crypto"
)

// TestResendFillsDroppedNonce reproduces finding 33: a node drops a transaction from its pool
// (here: it is signed and recorded as sent, but never reaches the node), so the sender's next
// transaction waits behind the nonce gap. The sender must send the dropped one again once the
// receipt is late, and both must be mined.
func TestResendFillsDroppedNonce(t *testing.T) {
	url := liveRPC(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c, chainID, err := Dial(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	ks := keys(t, 5)
	admin := ks[0]
	r, _, err := Deploy(ctx, c, chainID, admin, addrs(ks[1:]), 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(admin.PublicKey)

	// The "dropped" transaction: signed with the next nonce and recorded in flight, not sent.
	n, err := c.PendingNonceAt(ctx, from)
	if err != nil {
		t.Fatal(err)
	}
	input, err := r.ABI.Pack("registerKey", "AU-dropped", []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	gas, err := c.EstimateGasAtBlock(ctx, ethereum.CallMsg{From: from, To: &r.Addr, Data: input}, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := opts(ctx, admin, chainID)
	o.Nonce, o.GasLimit, o.NoSend = new(big.Int).SetUint64(n), gas, true
	dropped, err := r.C.RawTransact(o, input)
	if err != nil {
		t.Fatal(err)
	}
	s := r.sender(from)
	s.mu.Lock()
	s.inflight[n], s.next, s.known = dropped, n+1, true
	s.mu.Unlock()

	start := time.Now()
	if _, err := r.Send(ctx, admin, "registerKey", "AU-after", []byte{1}); err != nil {
		t.Fatalf("transaction behind the gap: %v", err)
	}
	period, err := r.blockPeriod(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el < resendBlocks*period {
		t.Fatalf("mined after %v, before any resend (%d periods): the gap was not reproduced", el, resendBlocks)
	}
	if rc, err := c.TransactionReceipt(ctx, dropped.Hash()); err != nil || rc.Status != 1 {
		t.Fatalf("dropped transaction not mined after resend: %v", err)
	}
	s.mu.Lock()
	left := len(s.inflight)
	s.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d transactions still in flight after both were mined", left)
	}
}

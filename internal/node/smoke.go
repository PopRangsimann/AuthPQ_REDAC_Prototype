package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
)

// Pick names a transaction by its batch (in anchoring order) and position.
type Pick struct{ B, Pos int }

// SmokeInput is a functional check of a running deployment: Batches batches of Tx
// transactions, then one redaction of each transaction in Picks.
type SmokeInput struct {
	Batches, Tx int
	Picks       []Pick
	Poll        time.Duration // how often to re-read the payload stores
}

// SmokeResult reports what the check saw. It is a functional check, not a measurement.
type SmokeResult struct {
	Finalized int
	Wait      time.Duration // from the last submission until every redaction was finalized
}

// Smoke anchors batches, submits redactions through the VPS, and checks that each is finalized
// on the chain, that every node's store holds the new payload, and that every touched batch's
// new opening hashes to its chameleon hash.
func Smoke(ctx context.Context, e Env, keyDir string, in SmokeInput) (SmokeResult, error) {
	var res SmokeResult
	c, err := OpenClient(ctx, e, keyDir)
	if err != nil {
		return res, err
	}
	if len(e.D.Policies) == 0 {
		return res, errors.New("smoke: the deployment has no policy")
	}
	pol := e.D.Policies[0]
	rq := fmt.Sprintf("SMOKE-%d", time.Now().UnixNano()) // a fresh requester per run
	sk, cred, err := c.AddRequester(rq, pol.Require)
	if err != nil {
		return res, err
	}
	var tids [][]string
	var bs []uint64
	for bi := range in.Batches {
		var txs []phase1.Committed
		var ids []string
		for i := range in.Tx {
			tid := fmt.Sprintf("%s-%d-%d", rq, bi, i)
			tx, err := phase1.CommitTransaction(tid, "DO-1", "record", pol, time.Now().UnixNano(),
				[]byte("original content of "+tid), rand.Reader)
			if err != nil {
				return res, err
			}
			txs, ids = append(txs, tx), append(ids, tid)
		}
		b, err := c.AddBatch(txs)
		if err != nil {
			return res, err
		}
		tids, bs = append(tids, ids), append(bs, b)
	}

	type sent struct {
		tid string
		c   payload.Content
	}
	var all []sent
	touched := map[uint64]bool{}
	for _, p := range in.Picks {
		if p.B < 0 || p.B >= in.Batches || p.Pos < 0 || p.Pos >= in.Tx {
			return res, fmt.Errorf("smoke: pick %v outside %d×%d", p, in.Batches, in.Tx)
		}
		tid := tids[p.B][p.Pos]
		content, err := phase2.NewContent([]byte("redacted "+tid), rand.Reader)
		if err != nil {
			return res, err
		}
		sr, err := phase2.BuildRequest(rq, sk, tid, pol.Ops[0], content, c.L.Epoch().E, time.Now(), rand.Reader)
		if err != nil {
			return res, err
		}
		if _, err := c.VPS.Submit(sr, content, cred); err != nil {
			return res, fmt.Errorf("submit %s: %w", tid, err)
		}
		all = append(all, sent{tid, content})
		touched[bs[p.B]] = true
	}
	t0 := time.Now()
	for _, s := range all {
		if err := c.WaitApplied(ctx, s.tid, s.c.Commit()); err != nil {
			return res, fmt.Errorf("%s not finalized: %w", s.tid, err)
		}
		res.Finalized++
	}
	res.Wait = time.Since(t0)

	// Replacement follows each node's own replica, so wait for each store.
	for _, s := range all {
		for i, st := range c.Stores {
			for {
				got, ok := st.Get(s.tid)
				if ok && bytes.Equal(got.M, s.c.M) {
					break
				}
				if ctx.Err() != nil {
					return res, fmt.Errorf("store %d: %s not replaced", i, s.tid)
				}
				time.Sleep(in.Poll)
			}
		}
	}
	for b := range touched {
		st, _, err := c.L.Batch(b)
		if err != nil || st.V < 1 {
			return res, fmt.Errorf("batch %d: version %d, %v; want at least one adaptation", b, st.V, err)
		}
		m := wire.StateMessage(b, st.MR, st.V)
		if ch, err := e.Scheme.Hash(e.Ep.PK, m[:], st.R); err != nil || !ch.Equal(st.CH) {
			return res, fmt.Errorf("batch %d: new opening does not hash to CH_b: %v", b, err)
		}
	}
	return res, c.Close()
}

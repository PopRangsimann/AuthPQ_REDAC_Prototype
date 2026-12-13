package attacks

import (
	"errors"
	"sync"
	"testing"
	"time"

	"authpq-redac/internal/baseline"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/phase4"
	"authpq-redac/internal/protocol/wire"
)

// baselineCfg is the functional configuration for a baseline: B-Xue's redactor holds the
// whole key (t = 1).
func baselineCfg(scheme string) config.Protocol {
	c := testCfg(4, 3, 1)
	c.Scheme = scheme
	if scheme == config.SchemeBXue {
		c.T = 1
	}
	return c
}

// baselineNodes runs the fixture's committee as the nodes of the fixture's baseline scheme,
// in this process. Every report goes to reports.
func (f *fixture) baselineNodes(reports chan<- baseline.Report) []*baseline.Node {
	cfg := f.c.O.Cfg
	var nodes []*baseline.Node
	for k, m := range f.c.Members {
		l, ok := f.c.B.Members[k].(baseline.Ledger)
		if !ok {
			f.t.Fatalf("member %d's ledger %T does not take baseline updates", k+1, f.c.B.Members[k])
		}
		nodes = append(nodes, &baseline.Node{Scheme: cfg.Scheme, K: uint64(k + 1), N: cfg.N, T: cfg.T,
			S: f.c.O.Scheme, Share: m.Share, L: l, Stores: f.c.Stores, Pols: f.c.Policy,
			Timeout: besuWriteTimeout, RetryFor: cfg.LockTimeout.D(), Report: func(r baseline.Report) { reports <- r }})
	}
	for _, n := range nodes {
		for _, m := range nodes {
			n.Peers = append(n.Peers, baseline.LocalPeer{N: m})
		}
	}
	return nodes
}

// finalized collects the RIDs of finalized changes on the fixture's ledger.
type finalized struct {
	mu   sync.Mutex
	rids map[wire.Digest]uint64 // RID → VNew
}

func (f *fixture) watch() *finalized {
	w := &finalized{rids: map[wire.Digest]uint64{}}
	f.c.L.Subscribe(func(ev ledger.Finalized) {
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, c := range ev.Tuples {
			w.rids[c.RID] = ev.VNew
		}
	})
	return w
}

func (w *finalized) has(rid wire.Digest) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.rids[rid]
	return ok
}

// TestBaselinesRedact runs each baseline end to end: requests on two transactions of one batch
// and one of another reach their entry nodes, are written to the ledger, and every node's
// store holds the new content. The chameleon-hash work per request is the model's
// (docs/baselines.md, summary table): B-Li t + 1 partials and t + 1 combinations, B-Liu t
// partials and one combination, B-Xue one of each.
func TestBaselinesRedact(t *testing.T) {
	for _, scheme := range []string{config.SchemeBLi, config.SchemeBLiu, config.SchemeBXue} {
		t.Run(scheme, func(t *testing.T) {
			cfg := baselineCfg(scheme)
			f := newFixture(t, cfg, 2, 4)
			if f.lb != nil {
				t.Skip("baseline nodes call each other directly here; the process test covers the transport")
			}
			reports := make(chan baseline.Report, 8)
			nodes := f.baselineNodes(reports)
			w := f.watch()
			targets := []struct{ b, pos int }{{0, 1}, {0, 2}, {1, 0}}
			_, pa0, _, co0 := pqch.Counters()
			st0, _, _ := f.c.L.Batch(0)
			var rids []wire.Digest
			for i, x := range targets {
				tid := f.tids[x.b][x.pos]
				sr, content := f.request(i%len(f.rq), tid, "baseline redaction of "+tid)
				entry := nodes[(i+x.b)%len(nodes)]
				if scheme == config.SchemeBLi {
					entry = nodes[x.b%len(nodes)] // one P per block
				}
				if _, err := entry.Submit(sr, content, f.rq[i%len(f.rq)].cred); err != nil {
					t.Fatalf("submit %s: %v", tid, err)
				}
				rids = append(rids, sr.R.RID())
			}
			for range targets {
				select {
				case r := <-reports:
					if r.Err != "" {
						t.Fatalf("request %x: %s", r.RID[:4], r.Err)
					}
				case <-time.After(besuWriteTimeout):
					t.Fatal("no report before the timeout")
				}
			}
			f.sync()
			for i, rid := range rids {
				if !w.has(rid) {
					t.Fatalf("request %d not finalized", i)
				}
			}
			_, pa1, _, co1 := pqch.Counters()
			tt, m := uint64(cfg.T), uint64(len(targets))
			per := map[string][2]uint64{ // PartAdapt, Combine per request
				config.SchemeBLi: {tt + 1, tt + 1}, config.SchemeBLiu: {tt, 1}, config.SchemeBXue: {1, 1},
			}[scheme]
			if pa1-pa0 != per[0]*m || co1-co0 != per[1]*m {
				t.Fatalf("PartAdapt %d, Combine %d; the model has %d and %d", pa1-pa0, co1-co0, per[0]*m, per[1]*m)
			}
			// Every node's store holds the new content of each target.
			for i, x := range targets {
				tid := f.tids[x.b][x.pos]
				rec, err := f.c.L.Tx(tid)
				if err != nil {
					t.Fatal(err)
				}
				for j, s := range f.localStores() {
					c, ok := s.Get(tid)
					if !ok || c.Commit() != rec.D {
						t.Fatalf("store %d: request %d's content not replaced", j, i)
					}
				}
			}
			st1, _, _ := f.c.L.Batch(0)
			if st1.V != st0.V+2 {
				t.Fatalf("batch 0 at version %d, want %d", st1.V, st0.V+2)
			}
			ep := f.c.L.Epoch()
			if scheme == config.SchemeBLi { // block-level: a new root, and r_b' opens CH_b at it
				m1 := wire.StateMessage(0, st1.MR, st1.V)
				ch, err := f.c.O.Scheme.Hash(ep.PK, m1[:], st1.R)
				if err != nil || st1.MR == st0.MR || !ch.Equal(st1.CH) {
					t.Fatalf("B-Li batch state does not open: %v", err)
				}
			} else if st1.MR != st0.MR { // per-transaction: the leaf is the hash, which is kept
				t.Fatal("a per-transaction scheme changed the Merkle root")
			}
		})
	}
}

// TestBaselineUpdateChecks makes the validators refuse forged baseline updates: a new
// randomness that does not open the chameleon hash, a request whose initiator signature is
// wrong (B-Liu), a payload that was never staged, and (B-Li) a stale version.
func TestBaselineUpdateChecks(t *testing.T) {
	for _, scheme := range []string{config.SchemeBLi, config.SchemeBLiu} {
		t.Run(scheme, func(t *testing.T) {
			f := newFixture(t, baselineCfg(scheme), 1, 4)
			l, ok := f.c.L.(ledger.Updater)
			if !ok {
				t.Fatalf("%T takes no baseline updates", f.c.L)
			}
			tid := f.tids[0][1]
			sr, content := f.request(0, tid, "forged")
			rec, _ := f.c.L.Tx(tid)
			c := wire.ChangeTuple{RID: sr.R.RID(), Pos: rec.Pos, D: rec.D, DNew: sr.R.DNew}
			st, anc, _ := f.c.L.Batch(0)
			mode := ledger.UpdateTx
			req := ledger.UpdateRequest{Mode: mode, B: 0, Tuple: c, RNew: anc.R0, SR: &sr}
			if scheme == config.SchemeBLi {
				p, leaves, _ := f.c.L.Prove(0, []int{int(rec.Pos)}, f.c.L.Height())
				mr, err := merkle.Update(st.MR, p, leaves, []wire.Digest{wire.Leaf(rec.Ctx.I(), c.DNew)})
				if err != nil {
					t.Fatal(err)
				}
				req = ledger.UpdateRequest{Mode: ledger.UpdateBatch, B: 0, V: st.V, MRNew: mr, Tuple: c, RNew: anc.R0}
			}
			// Nothing staged yet, and r⁰ does not open the new message: refused.
			if err := l.Update(req); !errors.Is(err, baseline.ErrUpdate) && !errors.Is(err, phase4.ErrStaged) {
				t.Fatalf("forged randomness accepted: %v", err)
			}
			if err := phase2.StagePayload(sr, content, f.c.Stores); err != nil {
				t.Fatal(err)
			}
			if err := l.Update(req); !errors.Is(err, baseline.ErrUpdate) {
				t.Fatalf("randomness that does not open the hash: %v", err)
			}
			if scheme == config.SchemeBLiu { // a valid opening, but a signature that is not the initiator's
				forged := sr
				forged.Sig = append([]byte(nil), sr.Sig...)
				forged.Sig[0] ^= 1
				good := f.liuRandomness(t, c)
				if err := l.Update(ledger.UpdateRequest{Mode: mode, B: 0, Tuple: c, RNew: good, SR: &forged}); !errors.Is(err, baseline.ErrUpdate) {
					t.Fatalf("forged initiator signature: %v", err)
				}
				if err := l.Update(ledger.UpdateRequest{Mode: mode, B: 0, Tuple: c, RNew: good, SR: &sr}); err != nil {
					t.Fatalf("valid update refused: %v", err)
				}
				return
			}
			// B-Li: an update built on an old version is refused by the version check.
			req.V = st.V + 1
			if err := l.Update(req); !errors.Is(err, ledger.ErrVersion) {
				t.Fatalf("stale version: %v", err)
			}
		})
	}
}

// liuRandomness computes a valid per-transaction opening for change c with t members' shares.
func (f *fixture) liuRandomness(t *testing.T, c wire.ChangeTuple) pqch.Randomness {
	t.Helper()
	l := f.c.B.Members[0].(baseline.Ledger)
	us, err := l.UpdateState(ledger.UpdateRequest{Mode: ledger.UpdateTx, B: 0, Tuple: c})
	if err != nil {
		t.Fatal(err)
	}
	m0, m1 := baseline.TxMessage0(us.Tx.Ctx.I(), us.D0), baseline.TxMessage(us.Tx.Ctx.I(), c)
	var parts []pqch.Partial
	for _, m := range f.c.Members[:us.Ep.T] {
		parts = append(parts, f.c.O.Scheme.PartAdapt(m.Share, m0[:], m1[:]))
	}
	r, err := f.c.O.Scheme.Combine(us.Ep.PK, parts, m0[:], us.Anc.R0, m1[:])
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestBaselineEntryChecks: B-Li and B-Liu refuse a request whose signature is wrong; B-Xue
// refuses a requester whose credential does not satisfy the policy.
func TestBaselineEntryChecks(t *testing.T) {
	for _, scheme := range []string{config.SchemeBLi, config.SchemeBLiu, config.SchemeBXue} {
		t.Run(scheme, func(t *testing.T) {
			f := newFixture(t, baselineCfg(scheme), 1, 2)
			nodes := f.baselineNodes(make(chan baseline.Report, 1))
			sr, content := f.request(0, f.tids[0][0], "refused")
			cred := f.rq[0].cred
			want := phase2.ErrSignature
			if scheme == config.SchemeBXue {
				cred.Attrs = []wire.Attr{{Key: "role", Value: "visitor"}}
				want = phase2.ErrCredential // the attributes no longer match the issuer's signature
			} else {
				sr.Sig = append([]byte(nil), sr.Sig...)
				sr.Sig[0] ^= 1
			}
			if _, err := nodes[0].Submit(sr, content, cred); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		})
	}
}

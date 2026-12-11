// Command pilot runs the M3 local pilot of E2a and E3(a) on the in-memory ledger.
//
//	go run ./cmd/pilot -config config/experiments/pilot_m3.json -out results/pilot/raw
//
// Every value comes from the configuration file. Results are raw CSV rows; nothing is
// summarized or plotted here. Pilot results are not reported in the paper (ground rule 7).
package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"authpq-redac/internal/clock"
	"authpq-redac/internal/cluster"
	"authpq-redac/internal/config"
	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
	"authpq-redac/internal/ledger/memory"
	"authpq-redac/internal/protocol/phase1"
	"authpq-redac/internal/protocol/phase2"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/workload"
)

type pilotCfg struct {
	Purpose      string          `json:"purpose"`
	Seed         uint64          `json:"seed"`
	Repeats      int             `json:"repeats"`
	Warmup       int             `json:"warmup"`
	PayloadBytes int             `json:"payload_bytes"`
	NRequesters  int             `json:"n_requesters"`
	Protocol     config.Protocol `json:"protocol"`
	E2a          struct {
		M       []int             `json:"m"`
		P       []float64         `json:"p"`
		Sources map[string]string `json:"sources"`
	} `json:"e2a"`
	E3 struct {
		S           []float64         `json:"s"`
		M           int               `json:"m"`
		NBatches    []int             `json:"n_batches"`
		NTxPerBatch int               `json:"n_tx_per_batch"`
		Redactions  int               `json:"redactions"`
		Sources     map[string]string `json:"sources"`
	} `json:"e3"`
}

// perThousand scales adaptation counts.
// Source: plan §6 E3 reports adaptations per 1,000 finalized redactions.
const perThousand = 1000

type requester struct {
	id   string
	sk   sig.PrivateKey
	cred wire.Credential
}

type env struct {
	c    *cluster.Cluster
	clk  *clock.Manual
	rnd  *rand.ChaCha8
	rq   []requester
	tids [][]string
	pay  int
	next int
	// submitted counts every request sent to the VPS; dupes those whose TID was already pending.
	submitted, dupes int
	dropped          int // sent back for revalidation (stale) at a proposal, all rounds
}

func seedOf(base uint64, parts ...int) hash.Digest {
	var b bytes.Buffer
	b.Write(hash.U64(base))
	for _, p := range parts {
		b.Write(hash.U64(uint64(p)))
	}
	return hash.Sum256(b.Bytes())
}

func newEnv(pc pilotCfg, cfg config.Protocol, s *pqch.Scheme, nBatches, nTx int, seed hash.Digest) (*env, error) {
	rnd := rand.NewChaCha8(seed)
	clk := clock.NewManual(time.Unix(0, 0).UTC())
	c, err := cluster.New(cluster.Options{Cfg: cfg, Scheme: s, Clk: clk, Wait: clk.Advance, Rnd: rnd, Epoch: 1})
	if err != nil {
		return nil, err
	}
	e := &env{c: c, clk: clk, rnd: rnd, pay: pc.PayloadBytes}
	pol := wire.Policy{PID: "pilot-policy", Version: 1, Ops: []string{"redact"}, Require: []wire.Attr{{Key: "role", Value: "auditor"}}}
	if err := c.AddPolicy(pol); err != nil {
		return nil, err
	}
	for i := range pc.NRequesters {
		id := fmt.Sprint("AU-", i)
		sk, cred, err := c.AddRequester(id, pol.Require)
		if err != nil {
			return nil, err
		}
		e.rq = append(e.rq, requester{id, sk, cred})
	}
	for b := range nBatches {
		txs := make([]phase1.Committed, nTx)
		ids := make([]string, nTx)
		for i := range nTx {
			ids[i] = fmt.Sprint("tx-", b, "-", i)
			if txs[i], err = phase1.CommitTransaction(ids[i], "DO", "record", pol, clk.Now().UnixNano(), e.content(), rnd); err != nil {
				return nil, err
			}
		}
		if _, err := c.AddBatch(txs); err != nil {
			return nil, err
		}
		e.tids = append(e.tids, ids)
	}
	return e, nil
}

func (e *env) content() []byte {
	b := make([]byte, e.pay)
	_, _ = e.rnd.Read(b)
	return b
}

// submit has the next requester (round robin) ask to redact tid.
func (e *env) submit(tid string) (wire.Validated, error) {
	for _, v := range e.c.Members[0].Pending() {
		if v.VE.SR.R.TID == tid {
			e.dupes++
			break
		}
	}
	e.submitted++
	r := e.rq[e.next%len(e.rq)]
	e.next++
	c, err := phase2.NewContent(e.content(), e.rnd)
	if err != nil {
		return wire.Validated{}, err
	}
	sr, err := phase2.BuildRequest(r.id, r.sk, tid, "redact", c, e.c.L.Epoch().E, e.clk.Now(), e.rnd)
	if err != nil {
		return wire.Validated{}, err
	}
	v, _, err := e.c.Submit(sr, c, r.cred)
	return v, err
}

type sink struct {
	w *csv.Writer
	f *os.File
}

func newSink(dir, name string, header ...string) (*sink, error) {
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	w := csv.NewWriter(f)
	return &sink{w, f}, w.Write(header)
}

func (s *sink) row(v ...any) error {
	rec := make([]string, len(v))
	for i, x := range v {
		rec[i] = fmt.Sprint(x)
	}
	return s.w.Write(rec)
}

func (s *sink) close() error { s.w.Flush(); return errors.Join(s.w.Error(), s.f.Close()) }

func bacBytes(b wire.BAC) int {
	n := len(b.BID) + len(b.RA) + len(hash.U64(b.E)) + len(hash.U64(b.M))
	for _, a := range b.Sigs {
		n += len(hash.U64(a.K)) + len(a.Sig)
	}
	return n
}

func runE2a(pc pilotCfg, s *pqch.Scheme, out string) error {
	sk, err := newSink(out, "m3_e2a.csv", "p", "m", "repeat", "n", "t", "propose_ns", "review_ns", "bac_ns",
		"auth_ns", "auth_per_request_ns", "delta_s_ns_not_waited", "signs", "verifies", "bac_bytes")
	if err != nil {
		return err
	}
	defer sk.close()
	for pi, p := range pc.E2a.P {
		for mi, m := range pc.E2a.M {
			cfg := pc.Protocol
			cfg.SpotCheckRate, cfg.BMin, cfg.BMax = p, m, m
			nb := (m + pc.E3.NTxPerBatch - 1) / pc.E3.NTxPerBatch
			e, err := newEnv(pc, cfg, s, nb, pc.E3.NTxPerBatch, seedOf(pc.Seed, pi, mi))
			if err != nil {
				return err
			}
			for rep := -pc.Warmup; rep < pc.Repeats; rep++ {
				var rids []wire.Digest
				for i := range m {
					v, err := e.submit(e.tids[i/pc.E3.NTxPerBatch][i%pc.E3.NTxPerBatch])
					if err != nil {
						return err
					}
					rids = append(rids, v.VR.RID)
				}
				s0, v0 := sig.Signs(), sig.Verifies()
				res, err := e.c.Authorize()
				if err != nil {
					return fmt.Errorf("e2a p=%v m=%d: %w", p, m, err)
				}
				s1, v1 := sig.Signs(), sig.Verifies()
				for _, mb := range e.c.Members { // authorization only: release the requests
					mb.Forget(rids)
				}
				if rep < 0 {
					continue
				}
				auth := res.T.Review + res.T.BAC
				if err := sk.row(p, m, rep, cfg.N, cfg.T, res.T.Propose.Nanoseconds(), res.T.Review.Nanoseconds(),
					res.T.BAC.Nanoseconds(), auth.Nanoseconds(), auth.Nanoseconds()/int64(m), cfg.DeltaS.D().Nanoseconds(),
					s1-s0, v1-v0, bacBytes(res.Out.BAC)); err != nil {
					return err
				}
			}
			log.Printf("e2a p=%v m=%d done", p, m)
		}
	}
	return nil
}

func runE3(pc pilotCfg, s *pqch.Scheme, out string) error {
	rounds, err := newSink(out, "m3_e3_rounds.csv", "n_batches", "s", "round", "submitted_total", "duplicate_tid_total", "dropped_total", "pending_after", "executed",
		"omega", "adaptations", "rejected", "dropped", "deferred", "execute_ns")
	if err != nil {
		return err
	}
	defer rounds.close()
	sum, err := newSink(out, "m3_e3_summary.csv", "n_batches", "s", "m", "finalized", "adaptations",
		"adaptations_per_1000", "analytic_expected_per_1000", "rounds", "submitted", "duplicate_tid", "dropped_stale", "merkle_node_hashes", "sha3_calls",
		"pqch_hash", "pqch_partadapt", "pqch_verifyshare", "pqch_combine", "ledger_txs", "share_bytes", "execute_ns")
	if err != nil {
		return err
	}
	defer sum.close()
	for ni, nb := range pc.E3.NBatches {
		for si, skew := range pc.E3.S {
			cfg := pc.Protocol
			cfg.BMin, cfg.BMax = pc.E3.M, pc.E3.M
			e, err := newEnv(pc, cfg, s, nb, pc.E3.NTxPerBatch, seedOf(pc.Seed, len(pc.E2a.P)+ni, si))
			if err != nil {
				return err
			}
			z, err := workload.NewZipf(nb, skew, rand.New(rand.NewChaCha8(seedOf(pc.Seed, ni, si, len(pc.E3.S)))))
			if err != nil {
				return err
			}
			pos := rand.New(rand.NewChaCha8(seedOf(pc.Seed, si, ni, len(pc.E3.NBatches))))
			mh0, sh0 := merkle.NodeHashes(), hash.Calls()
			h0, pa0, vs0, c0 := pqch.Counters()
			st0 := e.c.L.(*memory.Ledger).Stats()
			finalized, adapt, nRounds := 0, 0, 0
			var execTotal time.Duration
			for finalized < pc.E3.Redactions {
				for len(e.c.Members[0].Pending()) < pc.E3.M {
					if _, err := e.submit(e.tids[z.Next()][pos.IntN(pc.E3.NTxPerBatch)]); err != nil {
						return err
					}
				}
				res, err := e.c.Round()
				e.dropped += len(res.Dropped)
				if errors.Is(err, cluster.ErrNotReady) { // one request per TID left fewer than m eligible
					if _, err := e.submit(e.tids[z.Next()][pos.IntN(pc.E3.NTxPerBatch)]); err != nil {
						return err
					}
					continue
				}
				if err != nil {
					return err
				}
				if res.Adaptations != res.Batches || len(res.Deferred) > 0 {
					return fmt.Errorf("e3: round %d: %d adaptations for |Ω_r| = %d (eq:pqch-reduction)", res.Round, res.Adaptations, res.Batches)
				}
				nRounds++
				finalized += len(res.Executed)
				adapt += res.Adaptations
				execTotal += res.T.Execute
				if err := rounds.row(nb, skew, res.Round, e.submitted, e.dupes, e.dropped, len(e.c.Members[0].Pending()), len(res.Executed), res.Batches, res.Adaptations,
					len(res.Rejected), len(res.Dropped), len(res.Deferred), res.T.Execute.Nanoseconds()); err != nil {
					return err
				}
			}
			h1, pa1, vs1, c1 := pqch.Counters()
			st1 := e.c.L.(*memory.Ledger).Stats()
			expected := z.ExpectedDistinct(pc.E3.M) / float64(pc.E3.M) * perThousand
			if err := sum.row(nb, skew, pc.E3.M, finalized, adapt, float64(adapt)/float64(finalized)*perThousand, expected,
				nRounds, e.submitted, e.dupes, e.dropped, merkle.NodeHashes()-mh0, hash.Calls()-sh0, h1-h0, pa1-pa0, vs1-vs0, c1-c0,
				st1.Txs-st0.Txs, st1.ShareBytes-st0.ShareBytes, execTotal.Nanoseconds()); err != nil {
				return err
			}
			log.Printf("e3 n_batches=%d s=%v: %d finalized, %d adaptations (%.0f per 1000; analytic %.0f)",
				nb, skew, finalized, adapt, float64(adapt)/float64(finalized)*perThousand, expected)
		}
	}
	return nil
}

func main() {
	cfgPath := flag.String("config", "", "pilot configuration file")
	params := flag.String("params", "params/pqch_params.json", "PQCH parameter file (M1)")
	out := flag.String("out", "", "output directory for raw CSV")
	only := flag.String("only", "", "run only e2a or e3")
	flag.Parse()
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	var pc pilotCfg
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pc); err != nil {
		log.Fatal(err)
	}
	if err := pc.Protocol.Validate(); err != nil {
		log.Fatal(err)
	}
	s, err := phase1.GlobalSetup(*params)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*out, os.ModePerm); err != nil {
		log.Fatal(err)
	}
	meta := map[string]any{"config": pc, "go": runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH,
		"num_cpu": runtime.NumCPU(), "started": time.Now().UTC(), "pqch": s.P}
	mb, _ := json.MarshalIndent(meta, "", " ")
	mf, err := os.Create(filepath.Join(*out, "m3_meta.json"))
	if err != nil {
		log.Fatal(err)
	}
	if _, err := mf.Write(mb); err != nil {
		log.Fatal(err)
	}
	if err := mf.Close(); err != nil {
		log.Fatal(err)
	}
	if *only != "e3" {
		if err := runE2a(pc, s, *out); err != nil {
			log.Fatal(err)
		}
	}
	if *only != "e2a" {
		if err := runE3(pc, s, *out); err != nil {
			log.Fatal(err)
		}
	}
}

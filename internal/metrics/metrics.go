// Package metrics records what each process did during a measurement window (plan §5): its
// operation counters, CPU time, the traffic of the methods it served and the ledger
// transactions it sent. A process exposes a Snapshot; the harness takes one at the start and
// one at the end of the window, and their difference is the window's work.
package metrics

import (
	"sync/atomic"
	"syscall"
	"time"

	"authpq-redac/internal/crypto/hash"
	"authpq-redac/internal/crypto/merkle"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/crypto/sig"
)

// Counter is a process-wide event counter.
type Counter struct{ v atomic.Uint64 }

// Add counts n events.
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Load returns the count so far.
func (c *Counter) Load() uint64 { return c.v.Load() }

// Protocol events not visible in the round reports.
var (
	SpotChecks Counter // requests a member re-checked (Phase 2 spot checks)
	Rebases    Counter // transitions rebuilt on a newer batch version (Phase 4 Step 4)
	Expiries   Counter // expired locks with fewer than t shares released (Phase 4 Step 4)
	StuckLocks Counter // expired locks that could not be released: t shares, never finalized
	LockWaits  Counter // waits for an overlapping round's transition on the same batch to end
	// Recoveries from a node that was briefly behind (plan §9.1, findings 33 and 36); nonzero
	// counts mark the runs where it happened.
	FinalizeRetries Counter // finalizations submitted again after a failure not due to the ledger's state
	CatchUpRetries  Counter // replica catch-ups asked again after a node answered "not found"
	TxResends       Counter // transactions accepted again after the node had dropped them
	UpdateRetries   Counter // baseline updates submitted again after a failure not due to the ledger's state
	Resubscribes    Counter // block subscriptions re-established after the node connection dropped
	ApplyRetries    Counter // replica catch-ups asked again after a query was cut off or failed
	SendReconnects  Counter // transaction sends cut off by a reconnection, kept as sent
	// How a replica keeps up with the chain (plan §9.1, finding 42): its catch-ups, the blocks
	// they covered, the time spent fetching (queries) and applying, and the summed lag of the
	// head block behind the wall clock when each catch-up ended (mean lag = lag / catch-ups).
	ReplicaCatchUps Counter
	ReplicaBlocks   Counter
	ReplicaFetchNs  Counter
	ReplicaApplyNs  Counter
	ReplicaLagNs    Counter
)

// Names of the operation counters in a Snapshot.
const (
	OpSHA3        = "sha3"
	OpSign        = "mldsa_sign"
	OpVerify      = "mldsa_verify"
	OpMerkleNode  = "merkle_node_hash"
	OpPQCHHash    = "pqch_hash"
	OpPartAdapt   = "pqch_partadapt"
	OpVerifyShare = "pqch_verifyshare"
	OpCombine     = "pqch_combine"
	OpSpotCheck   = "spot_check"
	OpRebase      = "rebase"
	OpExpire      = "lock_expire"
	OpStuckLock   = "lock_stuck"
	OpLockWait    = "lock_wait"
	OpFinRetry    = "finalize_retry"
	OpCatchUp     = "catchup_retry"
	OpTxResend    = "tx_resend"
	OpUpdRetry    = "update_retry"
	OpResubscribe = "resubscribe"
	OpApplyRetry  = "apply_retry"
	OpSendReconn  = "send_reconnect"
	OpRepCatchUps = "replica_catchups"
	OpRepBlocks   = "replica_blocks"
	OpRepFetchNs  = "replica_fetch_ns"
	OpRepApplyNs  = "replica_apply_ns"
	OpRepLagNs    = "replica_lag_ns"
)

// Traffic is one served method's messages.
type Traffic struct{ Calls, BytesSent, BytesRecv uint64 }

// Chain is one contract method's transactions sent by this process.
type Chain struct{ Txs, Gas, Calldata uint64 }

// Snapshot is a process's cumulative counts at one moment.
type Snapshot struct {
	At      time.Time
	CPUUser time.Duration
	CPUSys  time.Duration
	Ops     map[string]uint64
	Served  map[string]Traffic // methods this process served, by name
	Ledger  map[string]Chain   // contract methods this process called, by name
}

// Take reads this process's counters now. served and ledger are the process's own traffic
// and ledger statistics (nil when it has none).
func Take(served map[string]Traffic, ledger map[string]Chain) Snapshot {
	h, pa, vs, c := pqch.Counters()
	s := Snapshot{At: time.Now(), Served: served, Ledger: ledger, Ops: map[string]uint64{
		OpSHA3: hash.Calls(), OpSign: sig.Signs(), OpVerify: sig.Verifies(),
		OpMerkleNode: merkle.NodeHashes(), OpPQCHHash: h, OpPartAdapt: pa, OpVerifyShare: vs,
		OpCombine: c, OpSpotCheck: SpotChecks.Load(), OpRebase: Rebases.Load(),
		OpExpire: Expiries.Load(), OpStuckLock: StuckLocks.Load(), OpLockWait: LockWaits.Load(),
		OpFinRetry: FinalizeRetries.Load(), OpCatchUp: CatchUpRetries.Load(), OpTxResend: TxResends.Load(),
		OpUpdRetry: UpdateRetries.Load(), OpResubscribe: Resubscribes.Load(),
		OpApplyRetry: ApplyRetries.Load(), OpSendReconn: SendReconnects.Load(),
		OpRepCatchUps: ReplicaCatchUps.Load(), OpRepBlocks: ReplicaBlocks.Load(),
		OpRepFetchNs: ReplicaFetchNs.Load(), OpRepApplyNs: ReplicaApplyNs.Load(), OpRepLagNs: ReplicaLagNs.Load(),
	}}
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) == nil {
		s.CPUUser = time.Duration(ru.Utime.Nano())
		s.CPUSys = time.Duration(ru.Stime.Nano())
	}
	return s
}

// Sub returns the work done between a (earlier) and s.
func (s Snapshot) Sub(a Snapshot) Snapshot {
	d := Snapshot{At: s.At, CPUUser: s.CPUUser - a.CPUUser, CPUSys: s.CPUSys - a.CPUSys,
		Ops: map[string]uint64{}, Served: map[string]Traffic{}, Ledger: map[string]Chain{}}
	for k, v := range s.Ops {
		d.Ops[k] = v - a.Ops[k]
	}
	for k, v := range s.Served {
		p := a.Served[k]
		d.Served[k] = Traffic{v.Calls - p.Calls, v.BytesSent - p.BytesSent, v.BytesRecv - p.BytesRecv}
	}
	for k, v := range s.Ledger {
		p := a.Ledger[k]
		d.Ledger[k] = Chain{v.Txs - p.Txs, v.Gas - p.Gas, v.Calldata - p.Calldata}
	}
	return d
}

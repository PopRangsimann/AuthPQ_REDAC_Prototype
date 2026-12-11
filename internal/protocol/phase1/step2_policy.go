// Phase 1, Step 2 — Redaction-Policy Registration.
//
// Paper: eq:policy-commit

package phase1

import (
	"authpq-redac/internal/ledger"
	"authpq-redac/internal/protocol/wire"
)

// RegisterPolicy records (PID_j, pv_j, CP_j) on the ledger, with CP_j from eq:policy-commit.
func RegisterPolicy(l ledger.Ledger, p wire.Policy) error {
	return l.RegisterPolicy(p.PID, p.Version, p.Commit())
}

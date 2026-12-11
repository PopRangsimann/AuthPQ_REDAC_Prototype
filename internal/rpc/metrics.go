package rpc

import (
	"context"
	"time"

	"authpq-redac/internal/metrics"
	"authpq-redac/internal/transport"
)

// MethodMetrics returns the serving process's metrics.Snapshot.
const MethodMetrics = "node.metrics"

// ServeMetrics registers MethodMetrics on s. ledger, if not nil, returns the process's ledger
// statistics.
func ServeMetrics(s *transport.Server, ledger func() map[string]metrics.Chain) {
	transport.Handle(s, MethodMetrics, func(_ context.Context, _ struct{}) (metrics.Snapshot, error) {
		served := map[string]metrics.Traffic{}
		for k, v := range s.Stats() {
			served[k] = metrics.Traffic{Calls: v.Calls, BytesSent: v.BytesSent, BytesRecv: v.BytesRecv}
		}
		var l map[string]metrics.Chain
		if ledger != nil {
			l = ledger()
		}
		return metrics.Take(served, l), nil
	})
}

// Metrics reads the snapshot of the process served at c.
func Metrics(c *transport.Client, timeout time.Duration) (metrics.Snapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out metrics.Snapshot
	err := c.Call(ctx, MethodMetrics, struct{}{}, &out)
	return out, err
}

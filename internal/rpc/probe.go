package rpc

import (
	"context"
	"math"
	"time"

	"authpq-redac/internal/transport"
)

// MethodPing is an empty call: its round trip is the transport's message delay (plus the
// serving process's scheduling), with nothing else in it.
const MethodPing = "node.ping"

// MethodProbe asks a member to time MethodPing round trips to every other member (plan §8:
// δ_net is the measured p99.9 message delay among committee members).
const MethodProbe = "member.probe"

// ProbeSamples is the number of round trips a probe of the whole committee takes. Source: an
// empirical p99.9 needs a sample with at least 10 values beyond it, so 10 / (1 − 0.999).
const ProbeSamples = 10_000

// ServePing registers MethodPing on s.
func ServePing(s *transport.Server) {
	transport.Handle(s, MethodPing, func(_ context.Context, _ struct{}) (struct{}, error) { return struct{}{}, nil })
}

// ServeProbe registers MethodProbe on member k's server s; peers are the listen addresses of
// all n members, member k's own at k − 1. Each member times ⌈ProbeSamples / (n(n − 1))⌉
// round trips to each other member, one at a time, so that the whole committee together
// times at least ProbeSamples.
func ServeProbe(s *transport.Server, k int, peers []string, maxFrame uint32, timeout time.Duration) {
	transport.Handle(s, MethodProbe, func(ctx context.Context, _ struct{}) ([]int64, error) {
		n := len(peers)
		if n <= 1 { // no other member to time
			return nil, nil
		}
		each := int(math.Ceil(float64(ProbeSamples) / float64(n*(n-1))))
		var rtts []int64
		for j, addr := range peers {
			if j == k-1 {
				continue
			}
			c := transport.NewClient(addr, maxFrame)
			// One untimed call first: members' messages travel over open connections, so the
			// dial is not part of the delay being measured.
			wctx, wcancel := context.WithTimeout(ctx, timeout)
			err := c.Call(wctx, MethodPing, struct{}{}, nil)
			wcancel()
			if err != nil {
				c.Close()
				return rtts, err
			}
			for range each {
				cctx, cancel := context.WithTimeout(ctx, timeout)
				t := time.Now()
				err := c.Call(cctx, MethodPing, struct{}{}, nil)
				d := time.Since(t)
				cancel()
				if err != nil {
					c.Close()
					return rtts, err
				}
				rtts = append(rtts, int64(d))
			}
			c.Close()
		}
		return rtts, nil
	})
}

// Probe asks a member for its round-trip samples (ns).
func Probe(c *transport.Client, timeout time.Duration) ([]int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out []int64
	err := c.Call(ctx, MethodProbe, struct{}{}, &out)
	return out, err
}

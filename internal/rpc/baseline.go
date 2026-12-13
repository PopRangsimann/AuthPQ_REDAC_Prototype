package rpc

import (
	"context"
	"time"

	"authpq-redac/internal/baseline"
	"authpq-redac/internal/crypto/pqch"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/transport"
)

func init() { transport.RegisterErrors(baseline.ErrUpdate, baseline.ErrApprovals, baseline.ErrScheme) }

// Methods of a baseline node (docs/baselines.md).
const (
	bSubmit  = "baseline.submit"
	bApprove = "baseline.approve"
	bCollide = "baseline.collide"
	bPartial = "baseline.partial"
	bAdapt   = "baseline.adapt"
)

// ServeBaseline registers baseline node n's methods on s.
func ServeBaseline(s *transport.Server, n *baseline.Node) {
	transport.Handle(s, bSubmit, func(_ context.Context, r SubmitReq) (SubmitResp, error) {
		d, err := n.Submit(r.SR, r.Content, r.Cred)
		return SubmitResp{Validate: d}, err
	})
	transport.Handle(s, bApprove, func(_ context.Context, sr wire.SignedRequest) (none, error) {
		return none{}, n.Approve(sr)
	})
	transport.Handle(s, bCollide, func(_ context.Context, c baseline.Collision) (none, error) {
		_, err := n.Collide(c)
		return none{}, err
	})
	transport.Handle(s, bPartial, func(_ context.Context, m baseline.PartialMsg) (none, error) {
		n.Partial(m)
		return none{}, nil
	})
	transport.Handle(s, bAdapt, func(_ context.Context, a baseline.Adaptation) (pqch.Partial, error) {
		return n.Adapt(a)
	})
}

// RemoteBaseline reaches a baseline node served by ServeBaseline.
type RemoteBaseline struct{ C *transport.Client }

func (p RemoteBaseline) Approve(ctx context.Context, sr wire.SignedRequest) error {
	return p.C.Call(ctx, bApprove, sr, nil)
}

func (p RemoteBaseline) Collide(ctx context.Context, c baseline.Collision) error {
	return p.C.Call(ctx, bCollide, c, nil)
}

func (p RemoteBaseline) Partial(ctx context.Context, m baseline.PartialMsg) error {
	return p.C.Call(ctx, bPartial, m, nil)
}

func (p RemoteBaseline) Adapt(ctx context.Context, a baseline.Adaptation) (pqch.Partial, error) {
	var out pqch.Partial
	err := p.C.Call(ctx, bAdapt, a, &out)
	return out, err
}

var _ baseline.Peer = RemoteBaseline{}

// RemoteEntry submits requests to a baseline node, as RemoteVPS does to the VPS.
type RemoteEntry struct {
	C       *transport.Client
	Timeout time.Duration
}

// Submit sends a request to its entry node and returns once the node accepted it.
func (r RemoteEntry) Submit(sr wire.SignedRequest, c payload.Content, cred wire.Credential) (SubmitResp, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	var out SubmitResp
	err := r.C.Call(ctx, bSubmit, SubmitReq{sr, c, cred}, &out)
	return out, err
}

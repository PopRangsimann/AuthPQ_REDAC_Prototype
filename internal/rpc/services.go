package rpc

import (
	"context"
	"sync"
	"time"

	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/payload"
	"authpq-redac/internal/protocol/wire"
	"authpq-redac/internal/roles"
	"authpq-redac/internal/sidecar"
	"authpq-redac/internal/transport"
)

const (
	aFinalize = "sidecar.attest_finalize"
	aExpire   = "sidecar.attest_expire"
	aUpdate   = "sidecar.attest_update"
	aPrepare  = "sidecar.prepare"
	vSubmit   = "vps.submit"
)

// ---------------------------------------------------------------- sidecars

// ServeSidecar registers a sidecar's attestation methods and its payload store on s.
func ServeSidecar(s *transport.Server, sc *sidecar.Service) {
	transport.Handle(s, aFinalize, func(ctx context.Context, data []byte) ([]byte, error) {
		return sc.AttestFinalize(ctx, data)
	})
	transport.Handle(s, aExpire, func(ctx context.Context, b uint64) ([]byte, error) { return sc.AttestExpire(ctx, b) })
	transport.Handle(s, aUpdate, func(ctx context.Context, data []byte) ([]byte, error) {
		return sc.AttestUpdate(ctx, data)
	})
	transport.Handle(s, aPrepare, func(ctx context.Context, _ struct{}) (struct{}, error) {
		return struct{}{}, sc.Prepare(ctx)
	})
	ServeStore(s, sc.V.Staged)
}

// RemoteAttestor reaches a sidecar served by ServeSidecar; the caller's context bounds each call.
type RemoteAttestor struct{ C *transport.Client }

func (a RemoteAttestor) AttestFinalize(ctx context.Context, data []byte) ([]byte, error) {
	var sig []byte
	err := a.C.Call(ctx, aFinalize, data, &sig)
	return sig, err
}

func (a RemoteAttestor) AttestExpire(ctx context.Context, b uint64) ([]byte, error) {
	var sig []byte
	err := a.C.Call(ctx, aExpire, b, &sig)
	return sig, err
}

func (a RemoteAttestor) AttestUpdate(ctx context.Context, data []byte) ([]byte, error) {
	var sig []byte
	err := a.C.Call(ctx, aUpdate, data, &sig)
	return sig, err
}

// Prepare asks the sidecar to compute the per-transaction chameleon hashes (baselines).
func (a RemoteAttestor) Prepare(ctx context.Context) error {
	return a.C.Call(ctx, aPrepare, struct{}{}, nil)
}

var _ besu.Attestor = RemoteAttestor{}

// ---------------------------------------------------------------- VPS

// SubmitReq is a requester's submission to the VPS (Phase 2 Step 1).
type SubmitReq struct {
	SR      wire.SignedRequest
	Content payload.Content
	Cred    wire.Credential
}

// SubmitResp is the VPS's answer: the validated request and the time validation took at the VPS.
type SubmitResp struct {
	V        wire.Validated
	Validate time.Duration
}

// ServeVPS registers the VPS on s: it validates a request (staging the payload at every node
// through vps.Stores) and delivers (VR_i, VE_i) to every member (Phase 2 Step 4).
func ServeVPS(s *transport.Server, vps *roles.VPS, members []roles.Peer) {
	transport.Handle(s, vSubmit, func(_ context.Context, r SubmitReq) (SubmitResp, error) {
		v, d, err := vps.Handle(r.SR, r.Content, r.Cred)
		if err != nil {
			return SubmitResp{}, err
		}
		var wg sync.WaitGroup
		errs := make([]error, len(members))
		for i, p := range members {
			wg.Go(func() { errs[i] = p.Receive(v) })
		}
		wg.Wait()
		for _, err := range errs { // a member that missed the request cannot approve it
			if err != nil {
				return SubmitResp{}, err
			}
		}
		return SubmitResp{V: v, Validate: d}, nil
	})
}

// RemoteVPS reaches a VPS served by ServeVPS.
type RemoteVPS struct {
	C       *transport.Client
	Timeout time.Duration
}

// Submit sends a request and returns the validated request.
func (r RemoteVPS) Submit(sr wire.SignedRequest, c payload.Content, cred wire.Credential) (SubmitResp, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	var out SubmitResp
	err := r.C.Call(ctx, vSubmit, SubmitReq{sr, c, cred}, &out)
	return out, err
}

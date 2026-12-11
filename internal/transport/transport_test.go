package transport

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"authpq-redac/internal/protocol/wire"
)

// testMaxFrame is a functional test value, large enough for every test message.
const testMaxFrame = 1 << 20

var errSentinel = errors.New("test: refused on purpose")

func init() { RegisterErrors(errSentinel) }

type echoReq struct {
	VR   wire.VR
	Fail bool
}

func newServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := NewServer(testMaxFrame)
	Handle(s, "echo", func(_ context.Context, r echoReq) (wire.VR, error) {
		if r.Fail {
			return wire.VR{}, fmt.Errorf("handler: %w", errSentinel)
		}
		return r.VR, nil
	})
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, addr
}

func sampleVR(i int) wire.VR {
	var d wire.Digest
	d[0] = byte(i)
	return wire.VR{RID: d, AVC: d, B: uint64(i), Pos: 3, MR: d, V: 1, Ei: 1, E: 1, Alpha: []byte("α")}
}

func TestRoundTripAndConcurrency(t *testing.T) {
	s, addr := newServer(t)
	c := NewClient(addr, testMaxFrame)
	defer c.Close()
	ctx := context.Background()
	const calls = 64 // functional test value: enough concurrent calls to interleave frames
	var wg sync.WaitGroup
	errs := make([]error, calls)
	for i := range calls {
		wg.Go(func() {
			var got wire.VR
			if err := c.Call(ctx, "echo", echoReq{VR: sampleVR(i)}, &got); err != nil {
				errs[i] = err
				return
			}
			if got.B != uint64(i) || got.RID != sampleVR(i).RID || string(got.Alpha) != "α" {
				errs[i] = fmt.Errorf("call %d: wrong response %+v", i, got)
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	cs, ss := c.Stats()["echo"], s.Stats()["echo"]
	if cs.Calls != calls || ss.Calls != calls || cs.BytesSent != ss.BytesRecv || cs.BytesRecv != ss.BytesSent {
		t.Fatalf("byte counts disagree: client %+v server %+v", cs, ss)
	}
	// Digests travel as byte strings: one VR stays far below its size as an integer array.
	b, _ := Marshal(sampleVR(1))
	if digests := 3; len(b) > digests*(len(wire.Digest{})+2)+64 {
		t.Fatalf("VR encodes to %d bytes: digests are not byte strings", len(b))
	}
}

func TestErrors(t *testing.T) {
	_, addr := newServer(t)
	c := NewClient(addr, testMaxFrame)
	defer c.Close()
	ctx := context.Background()
	err := c.Call(ctx, "echo", echoReq{Fail: true}, nil)
	if !errors.Is(err, errSentinel) {
		t.Fatalf("sentinel lost across the wire: %v", err)
	}
	var re *RemoteError
	if !errors.As(err, &re) || re.Method != "echo" {
		t.Fatalf("not a RemoteError: %v", err)
	}
	if err := c.Call(ctx, "nope", echoReq{}, nil); err == nil {
		t.Fatal("unknown method accepted")
	}
	// The connection survives a failed call.
	if err := c.Call(ctx, "echo", echoReq{VR: sampleVR(2)}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestFrameLimit(t *testing.T) {
	s := NewServer(testMaxFrame)
	Handle(s, "echo", func(_ context.Context, r []byte) (int, error) { return len(r), nil })
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := NewClient(addr, testMaxFrame)
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Call(ctx, "echo", make([]byte, testMaxFrame), nil); err == nil {
		t.Fatal("oversized frame accepted")
	}
	var n int // the client reconnects after the server dropped the connection
	if err := c.Call(ctx, "echo", make([]byte, 10), &n); err != nil || n != 10 {
		t.Fatalf("after an oversized frame: %v (%d)", err, n)
	}
}

func TestReconnect(t *testing.T) {
	s, addr := newServer(t)
	c := NewClient(addr, testMaxFrame)
	defer c.Close()
	ctx := context.Background()
	if err := c.Call(ctx, "echo", echoReq{}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := c.Call(ctx, "echo", echoReq{}, nil); err == nil {
		t.Fatal("call to a closed server succeeded")
	}
	s2 := NewServer(testMaxFrame)
	Handle(s2, "echo", func(_ context.Context, r echoReq) (wire.VR, error) { return r.VR, nil })
	if _, err := s2.Listen(addr); err != nil {
		t.Skipf("port %s not reusable at once: %v", addr, err)
	}
	defer s2.Close()
	if err := c.Call(ctx, "echo", echoReq{}, nil); err != nil {
		t.Fatalf("no reconnect: %v", err)
	}
}

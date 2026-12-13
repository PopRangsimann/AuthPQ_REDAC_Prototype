package attacks

import (
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"authpq-redac/internal/ledger/besu"
	"authpq-redac/internal/metrics"
)

// cutProxy forwards TCP connections to a node's RPC endpoint and can cut every open one at
// once, as a saturated node or network does to a websocket (plan §9.1, findings 39 and 40).
type cutProxy struct {
	ln    net.Listener
	to    string
	mu    sync.Mutex
	conns []net.Conn
}

func newCutProxy(t *testing.T, to string) *cutProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cutProxy{ln: ln, to: to}
	go p.serve()
	t.Cleanup(func() { ln.Close(); p.cut() })
	return p
}

func (p *cutProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		u, err := net.Dial("tcp", p.to)
		if err != nil {
			c.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, c, u)
		p.mu.Unlock()
		go func() { _, _ = io.Copy(u, c); u.Close() }()
		go func() { _, _ = io.Copy(c, u); c.Close() }()
	}
}

// cut closes every connection open now; clients reconnect through the proxy.
func (p *cutProxy) cut() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	n := len(p.conns) / 2
	p.conns = nil
	return n
}

// TestRoundSurvivesDroppedConnection reproduces finding 40: when a node's websocket dropped
// under load, a member's replica treated the failed catch-up query as fatal and the member
// exited. With every member's connection cut before and during a round, the round must still
// execute, every replica must stay live, and the members must have caught up.
func TestRoundSurvivesDroppedConnection(t *testing.T) {
	url := os.Getenv(besuEnv)
	if !strings.HasPrefix(url, "ws://") {
		t.Skip("needs AUTHPQ_BESU_RPC=ws://…: the replicas follow blocks over a websocket")
	}
	p := newCutProxy(t, strings.TrimPrefix(url, "ws://"))
	t.Setenv(besuEnv, "ws://"+p.ln.Addr().String())
	f := newFixture(t, testCfg(4, 3, 0), 2, 4)
	before := metrics.ApplyRetries.Load() + metrics.Resubscribes.Load()

	if n := p.cut(); n == 0 {
		t.Fatal("no connection went through the proxy: the cut reproduces nothing")
	}
	f.submit(0, f.tids[0][0], "x")
	f.submit(1, f.tids[1][0], "y")
	done := make(chan struct{})
	go func() { // cut again while the round writes to the chain
		defer close(done)
		time.Sleep(2 * time.Second)
		p.cut()
	}()
	res, err := f.c.Round()
	<-done
	if err != nil || len(res.Executed) != 2 {
		t.Fatalf("round with dropped connections: %v, executed %v", err, res.Executed)
	}
	for i, m := range f.c.Members {
		l, ok := m.L.(*besu.Ledger)
		if !ok {
			t.Fatalf("member %d: ledger %T, want *besu.Ledger", i, m.L)
		}
		if err := l.Rep.Err(); err != nil {
			t.Fatalf("member %d: replica failed after a dropped connection: %v", i, err)
		}
	}
	if metrics.ApplyRetries.Load()+metrics.Resubscribes.Load() == before {
		t.Fatal("no replica noticed a cut: the drop was not reproduced")
	}
}

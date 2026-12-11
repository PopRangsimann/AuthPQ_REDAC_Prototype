package orchestrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
)

// BlockPeriod reads the QBFT block period from the network file (deploy/besu/qbft-config.json).
func BlockPeriod(path string) (time.Duration, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var f struct {
		Genesis struct {
			Config struct {
				QBFT struct {
					Period int `json:"blockperiodseconds"`
				} `json:"qbft"`
			} `json:"config"`
		} `json:"genesis"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if f.Genesis.Config.QBFT.Period <= 0 {
		return 0, fmt.Errorf("%s: no QBFT block period", path)
	}
	return time.Duration(f.Genesis.Config.QBFT.Period) * time.Second, nil
}

// ChainHealth describes the blocks produced during a measurement window. A block that comes
// later than one block period after its parent means the validators needed a round change (a
// proposer was missing or late); such a stall delays every request waiting for a block, so it
// is recorded with the run.
type ChainHealth struct {
	Blocks      int           `json:"blocks"`          // blocks with a timestamp in the window
	Late        int           `json:"late_blocks"`     // of those, later than one block period after the parent
	MaxInterval time.Duration `json:"max_interval_ns"` // longest interval between consecutive blocks
}

// MeasureChain reads the headers whose timestamps fall in [from, to) from url.
func MeasureChain(ctx context.Context, url string, period time.Duration, from, to time.Time) (ChainHealth, error) {
	var h ChainHealth
	c, err := ethclient.DialContext(ctx, url)
	if err != nil {
		return h, err
	}
	defer c.Close()
	head, err := c.HeaderByNumber(ctx, nil)
	if err != nil {
		return h, err
	}
	at := func(n uint64) (*types.Header, error) { return c.HeaderByNumber(ctx, new(big.Int).SetUint64(n)) }
	// The first block at or after from: timestamps never decrease, so search.
	lo, hi := uint64(0), head.Number.Uint64()+1
	for lo < hi {
		mid := lo + (hi-lo)>>1 // midpoint
		hd, err := at(mid)
		if err != nil {
			return h, err
		}
		if time.Unix(int64(hd.Time), 0).Before(from) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return h, errors.New("orchestrate: the window starts before the chain's first block")
	}
	prev, err := at(lo - 1)
	if err != nil {
		return h, err
	}
	for n := lo; n <= head.Number.Uint64(); n++ {
		hd, err := at(n)
		if err != nil {
			return h, err
		}
		if !time.Unix(int64(hd.Time), 0).Before(to) {
			break
		}
		d := time.Duration(hd.Time-prev.Time) * time.Second
		h.Blocks++
		if d > period {
			h.Late++
		}
		h.MaxInterval = max(h.MaxInterval, d)
		prev = hd
	}
	return h, nil
}

// waitStable waits until every validator has produced the last k blocks each exactly one block
// period after its parent and all validators agree on the head within one block: the network
// has passed its start-up transient (plan §9.1 M7: round changes after a fresh start).
func waitStable(ctx context.Context, rpcs []string, period time.Duration, k int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, why := stableNow(ctx, rpcs, period, k)
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("orchestrate: chain not stable within %v of the reset: %s", timeout, why)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(period):
		}
	}
}

func stableNow(ctx context.Context, rpcs []string, period time.Duration, k int) (bool, string) {
	var heads []uint64
	for _, url := range rpcs {
		c, err := ethclient.DialContext(ctx, url)
		if err != nil {
			return false, err.Error()
		}
		head, err := c.HeaderByNumber(ctx, nil)
		if err != nil {
			c.Close()
			return false, err.Error()
		}
		n := head.Number.Uint64()
		if n < uint64(k) {
			c.Close()
			return false, fmt.Sprintf("%s at block %d", url, n)
		}
		prev := head
		for i := 1; i <= k; i++ {
			p, err := c.HeaderByNumber(ctx, new(big.Int).SetUint64(n-uint64(i)))
			if err != nil {
				c.Close()
				return false, err.Error()
			}
			if d := time.Duration(prev.Time-p.Time) * time.Second; d != period {
				c.Close()
				return false, fmt.Sprintf("%s: block %d came %v after its parent", url, prev.Number, d)
			}
			prev = p
		}
		c.Close()
		heads = append(heads, n)
	}
	lo, hi := heads[0], heads[0]
	for _, n := range heads {
		lo, hi = min(lo, n), max(hi, n)
	}
	if hi-lo > 1 {
		return false, fmt.Sprintf("validators' heads differ: %v", heads)
	}
	return true, ""
}

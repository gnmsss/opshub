package sysinfo

import (
	"context"
	gnet "github.com/shirou/gopsutil/v4/net"
	"math"
	a "opshub/gen/opshub/agent/v1"
	"strings"
	"time"
	"unicode/utf8"
)

// Conservative product bounds, not OS sampling guarantees.
const networkMaxInterfaces = 128
const networkMaxRead = time.Second
const networkMinInterval = time.Second
const networkMaxInterval = 15 * time.Second

type networkCounter struct{ rx, tx uint64 }

func networkSnapshot(rows []gnet.IOCountersStat) (map[string]networkCounter, uint64, uint64, bool) {
	if len(rows) == 0 || len(rows) > networkMaxInterfaces {
		return nil, 0, 0, false
	}
	out := make(map[string]networkCounter, len(rows))
	var rx, tx uint64
	for _, r := range rows {
		if r.Name == "" || len(r.Name) > 128 || !utf8.ValidString(r.Name) || strings.IndexFunc(r.Name, func(c rune) bool { return c < 32 || c == 127 }) >= 0 {
			return nil, 0, 0, false
		}
		if _, ok := out[r.Name]; ok {
			return nil, 0, 0, false
		}
		if math.MaxUint64-rx < r.BytesRecv || math.MaxUint64-tx < r.BytesSent {
			return nil, 0, 0, false
		}
		out[r.Name] = networkCounter{r.BytesRecv, r.BytesSent}
		rx += r.BytesRecv
		tx += r.BytesSent
	}
	return out, rx, tx, true
}
func (c *Collector) collectNetwork(ctx context.Context, m *a.Metrics) {
	m.NetworkStatus = "unavailable"
	if c.source.network == nil || c.source.now == nil {
		c.networkPrevious = nil
		return
	}
	start := c.source.now()
	rows, err := c.source.network(ctx)
	end := c.source.now()
	current, rx, tx, ok := networkSnapshot(rows)
	duration := end.Sub(start)
	if err != nil || ctx.Err() != nil || !ok || start.IsZero() || end.IsZero() || duration < 0 || duration > networkMaxRead {
		c.networkPrevious = nil
		return
	}
	m.NetRxBytes = rx
	m.NetTxBytes = tx
	previous, previousAt := c.networkPrevious, c.networkAt
	// Every legal current snapshot can establish a new baseline; it cannot
	// retroactively validate a reset, roster change, or timing gap.
	c.networkPrevious = current
	c.networkAt = end
	dt := end.Sub(previousAt)
	if previous == nil || len(previous) != len(current) || dt < networkMinInterval || dt > networkMaxInterval {
		return
	}
	var drx, dtx uint64
	for name, n := range current {
		old, exists := previous[name]
		if !exists || n.rx < old.rx || n.tx < old.tx {
			return
		}
		rxDelta, txDelta := n.rx-old.rx, n.tx-old.tx
		if math.MaxUint64-drx < rxDelta || math.MaxUint64-dtx < txDelta {
			return
		}
		drx += rxDelta
		dtx += txDelta
	}
	m.NetRxRate = float64(drx) / dt.Seconds()
	m.NetTxRate = float64(dtx) / dt.Seconds()
	if math.IsNaN(m.NetRxRate) || math.IsInf(m.NetRxRate, 0) || math.IsNaN(m.NetTxRate) || math.IsInf(m.NetTxRate, 0) {
		m.NetRxRate = 0
		m.NetTxRate = 0
		return
	}
	m.NetworkStatus = "valid"
}

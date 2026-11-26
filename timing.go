package wireproxy

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// connSeq numbers proxied connections, so the dial and close lines of one
// connection can be matched up when several run at once.
var connSeq atomic.Uint64

type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// timedDial wraps dial so each connection logs how long the dial took, and
// later how long it stayed open, the time to the first upstream byte and the
// bytes moved. proto names the proxy ("HTTP", "SOCKS5", "SNI") and route the
// path ("tunnel" or "direct"). For a hostname the dial time includes the DNS
// lookup, because netstack resolves inside Dial.
func timedDial(proto, route string, dial dialContextFunc) dialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		id := connSeq.Add(1)
		label := fmt.Sprintf("#%d %s %s %s via %s", id, proto, network, address, route)
		start := time.Now()
		conn, err := dial(ctx, network, address)
		if err != nil {
			log.Printf("%s: dial failed after %s: %s", label, formatDuration(time.Since(start)), err)
			return nil, err
		}
		log.Printf("%s: connected in %s", label, formatDuration(time.Since(start)))
		return &timedConn{Conn: conn, label: label, start: start}, nil
	}
}

// timedConn counts the bytes through an upstream connection and logs its
// lifetime once, on the first Close.
type timedConn struct {
	net.Conn
	label     string
	start     time.Time
	sent      atomic.Int64
	received  atomic.Int64
	firstByte atomic.Int64 // nanoseconds from start to the first byte read, 0 until then
	closeOnce sync.Once
}

func (c *timedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.received.Add(int64(n))
		c.firstByte.CompareAndSwap(0, int64(time.Since(c.start)))
	}
	return n, err
}

func (c *timedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sent.Add(int64(n))
	return n, err
}

// CloseWrite passes a half-close through, because go-socks5 and the HTTP proxy
// rely on it to signal EOF to the upstream side.
func (c *timedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *timedConn) Close() error {
	c.closeOnce.Do(func() {
		first := "no data from upstream"
		if ns := c.firstByte.Load(); ns > 0 {
			first = "first byte after " + formatDuration(time.Duration(ns))
		}
		log.Printf("%s: closed after %s, %s, sent %s, received %s",
			c.label, formatDuration(time.Since(c.start)), first,
			formatBytes(c.sent.Load()), formatBytes(c.received.Load()))
	})
	return c.Conn.Close()
}

// formatDuration rounds to the millisecond, or the microsecond under 1ms.
func formatDuration(d time.Duration) string {
	if d < time.Millisecond {
		return d.Round(time.Microsecond).String()
	}
	return d.Round(time.Millisecond).String()
}

func formatBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
	}
}

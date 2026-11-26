package wireproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"testing"
)

// captureLog sends the standard logger to a buffer for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prev)
		log.SetFlags(prevFlags)
	})
	return &buf
}

func TestTimedDialLogsLifetime(t *testing.T) {
	buf := captureLog(t)
	client, upstream := net.Pipe()
	dial := timedDial("HTTP", "tunnel", func(ctx context.Context, network, address string) (net.Conn, error) {
		return client, nil
	})

	conn, err := dial(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = io.ReadFull(upstream, make([]byte, 5))
		_, _ = upstream.Write([]byte("abc"))
	}()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	_ = conn.Close() // the lifetime line is logged once

	out := buf.String()
	for _, want := range []string{
		"HTTP tcp example.com:443 via tunnel: connected in ",
		"via tunnel: closed after ",
		"first byte after ",
		"sent 5 B, received 3 B",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "closed after"); n != 1 {
		t.Errorf("closed line logged %d times, want 1:\n%s", n, out)
	}
}

func TestTimedDialLogsFailure(t *testing.T) {
	buf := captureLog(t)
	dial := timedDial("SOCKS5", "tunnel", func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	})

	if _, err := dial(context.Background(), "tcp", "10.0.0.1:80"); err == nil {
		t.Fatal("want an error")
	}
	if out := buf.String(); !strings.Contains(out, "SOCKS5 tcp 10.0.0.1:80 via tunnel: dial failed after ") ||
		!strings.Contains(out, "connection refused") {
		t.Errorf("unexpected log:\n%s", out)
	}
}

func TestTimedConnNoDataFromUpstream(t *testing.T) {
	buf := captureLog(t)
	client, _ := net.Pipe()
	conn, _ := timedDial("SNI", "direct", func(ctx context.Context, network, address string) (net.Conn, error) {
		return client, nil
	})(context.Background(), "tcp", "example.com:443")
	_ = conn.Close()

	if out := buf.String(); !strings.Contains(out, "no data from upstream, sent 0 B, received 0 B") {
		t.Errorf("unexpected log:\n%s", out)
	}
}

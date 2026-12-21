package dnsproxyd

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPSFallback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "example.com" || !strings.HasPrefix(r.Host, "example.com:") {
			t.Errorf("wrong TLS or Host: %q %q", r.TLS.ServerName, r.Host)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	client := srv.Client()
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, n, a string) (net.Conn, error) {
		return dial(ctx, n, a, func(_ context.Context, h string, f int) ([]string, error) {
			if h != "example.com" || f != 0 {
				t.Errorf("lookup %s %d", h, f)
			}
			return []string{"::1", "127.0.0.1"}, nil
		})
	}
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	resp, err := client.Get("https://example.com:" + port)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatal(resp.Status)
	}
}

func TestIPAndFallback(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	for _, host := range []string{"127.0.0.1", "localhost"} {
		called := false
		c, err := dial(context.Background(), "tcp4", net.JoinHostPort(host, port), func(_ context.Context, h string, f int) ([]string, error) {
			called = true
			if f != 2 {
				t.Fatal(f)
			}
			return nil, errors.New("socket unavailable")
		})
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if called != (host == "localhost") {
			t.Fatalf("unexpected lookup for %s", host)
		}
	}
}

func TestNegativeReply(t *testing.T) {
	_, err := dial(context.Background(), "tcp", "localhost:443", func(context.Context, string, int) ([]string, error) { return nil, lookupError(7) })
	var dns *net.DNSError
	if !errors.As(err, &dns) || !dns.IsNotFound || dns.Server != "dnsproxyd" {
		t.Fatal(err)
	}
}

func TestQueryCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := query(ctx, "example.com", 0, path); done <- err }()
	l.(*net.UnixListener).SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	want := "getaddrinfo example.com ^ 0 0 1 0 0\x00"
	b := make([]byte, len(want))
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != want {
		t.Fatalf("%q %v", b, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("query did not cancel")
	}
}

package dnsproxyd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"time"
)

var validHost = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$")

// lookupSystem uses the calling UID's default network. Family is Android AF_UNSPEC, AF_INET or AF_INET6.
func lookupSystem(ctx context.Context, host string, family int) ([]string, error) {
	return query(ctx, host, family, "/dev/socket/dnsproxyd")
}

func query(ctx context.Context, host string, family int, path string) ([]string, error) {
	// The daemon reads a space-separated, NUL-terminated command.
	if len(host) > 254 || !validHost.MatchString(host) {
		return nil, &net.DNSError{Err: "invalid host", IsNotFound: true}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err = fmt.Fprintf(conn, "getaddrinfo %s ^ 0 %d 1 0 0\x00", host, family); err != nil {
		return nil, err
	}
	ips, err := decode(conn)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return ips, err
}

type lookupFunc func(context.Context, string, int) ([]string, error)

// DialContext changes only the connection target. net/http retains the original Host and TLS name.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dial(ctx, network, address, lookupSystem)
}

func dial(ctx context.Context, network, address string, lookup lookupFunc) (net.Conn, error) {
	d := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.DialContext(ctx, network, address)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	family := 0
	switch network {
	case "tcp4":
		family = 2
	case "tcp6":
		family = 10
	}
	ips, err := lookup(ctx, host, family)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		var result lookupError
		var dns *net.DNSError
		switch {
		case errors.As(err, &result):
			// Respect a negative answer from Android; never retry it through another DNS server.
			return nil, &net.DNSError{Err: result.Error(), Server: "dnsproxyd", IsNotFound: result == 7, IsTimeout: result == 255, IsTemporary: result == 2}
		case errors.As(err, &dns):
			return nil, err
		default:
			// Socket absent, access denied, or unsupported protocol. Try the original Go dialer.
			conn, fallbackErr := d.DialContext(ctx, network, address)
			if fallbackErr != nil {
				return nil, fmt.Errorf("dnsproxyd unavailable: %w; fallback: %w", err, fallbackErr)
			}
			return conn, nil
		}
	}
	// Bound each attempt so an unreachable first address cannot consume the entire request.
	deadline, _ := ctx.Deadline()
	var first error
	for i, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		budget := time.Until(deadline) / time.Duration(len(ips)-i)
		if i+1 < len(ips) {
			budget = min(budget, 3*time.Second)
		}
		attempt, done := context.WithTimeout(ctx, budget)
		conn, err := d.DialContext(attempt, network, net.JoinHostPort(ip, port))
		done()
		if err == nil {
			return conn, nil
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		first = &net.DNSError{Err: "no addresses", IsNotFound: true}
	}
	return nil, first
}

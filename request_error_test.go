package main

import (
	"net"
	"net/url"
	"strings"
	"testing"
)

func TestDNSDiagnostics(t *testing.T) {
	for _, server := range []string{"[::1]:53", "dnsproxyd"} {
		err := &url.Error{Op: "Get", URL: "https://private-host/path?token=private-token", Err: &net.DNSError{Name: "private-host", Err: "private-token", Server: server, IsTimeout: true}}
		result := subscriptionRequestError(err).Error()
		if strings.Contains(result, "private") || !strings.Contains(result, "DNS") || !strings.Contains(result, server) || !strings.Contains(result, "超时") {
			t.Fatal(result)
		}
	}
}

//go:build !android || cgo

package main

import "net/http"

// nil preserves http.Client's default transport.
func subscriptionTransport() http.RoundTripper { return nil }

//go:build android && !cgo

package main

import (
	"net/http"

	"sub-tool/internal/dnsproxyd"
)

func subscriptionTransport() http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = dnsproxyd.DialContext
	return tr
}

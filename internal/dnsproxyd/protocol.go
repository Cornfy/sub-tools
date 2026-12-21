// Package dnsproxyd implements the Android private getaddrinfo socket protocol.
package dnsproxyd

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

type lookupError int32

func (e lookupError) Error() string { return fmt.Sprintf("status=401 getaddrinfo=%d", int32(e)) }

// AOSP DnsProxyListener::GetAddrInfoHandler: big-endian metadata, native sockaddr.
func decode(r io.Reader) ([]string, error) {
	var code [4]byte
	if _, err := io.ReadFull(r, code[:]); err != nil {
		return nil, fmt.Errorf("status: %w", err)
	}
	if string(code[:]) != "222\x00" {
		if string(code[:]) == "401\x00" {
			// SocketClient::sendBinaryMsg prefixes the native Android error with a network-order length.
			var size uint32
			if err := binary.Read(r, binary.BigEndian, &size); err != nil {
				return nil, fmt.Errorf("401 length: %w", err)
			}
			if size != 4 {
				return nil, fmt.Errorf("401 unexpected payload length %d", size)
			}
			var rv int32
			if err := binary.Read(r, binary.LittleEndian, &rv); err != nil {
				return nil, fmt.Errorf("401 getaddrinfo: %w", err)
			}
			return nil, lookupError(rv)
		}
		return nil, fmt.Errorf("unexpected status %q", code)
	}
	var ips []string
	for i := 0; i < 128; i++ {
		var more uint32
		if err := binary.Read(r, binary.BigEndian, &more); err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		if more == 0 && len(ips) > 0 {
			return ips, nil
		}
		if more != 1 {
			return nil, fmt.Errorf("unexpected record marker %d, count=%d", more, i)
		}
		var h [5]uint32
		if err := binary.Read(r, binary.BigEndian, &h); err != nil {
			return nil, err
		}
		var addr [28]byte
		if h[4] > 28 {
			return nil, fmt.Errorf("invalid sockaddr size %d", h[4])
		}
		if _, err := io.ReadFull(r, addr[:h[4]]); err != nil {
			return nil, err
		}
		switch {
		case h[1] == 2 && h[4] == 16:
			ips = append(ips, net.IP(addr[4:8]).String())
		case h[1] == 10 && h[4] == 28:
			ips = append(ips, net.IP(addr[8:24]).String())
		default:
			return nil, fmt.Errorf("family=%d size=%d", h[1], h[4])
		}
		var n uint32
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return nil, err
		}
		if n > 4096 {
			return nil, fmt.Errorf("invalid canonical name size %d", n)
		}
		if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("too many addresses")
}

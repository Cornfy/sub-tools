package dnsproxyd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDecode(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("222\x00")
	for _, family := range []uint32{2, 10} {
		addr := make([]byte, 16)
		if family == 2 {
			copy(addr[4:], []byte{192, 0, 2, 1})
		} else {
			addr = make([]byte, 28)
			addr[23] = 1
		}
		addr[0] = byte(family)
		binary.Write(&b, binary.BigEndian, []uint32{1, 0, family, 1, 6, uint32(len(addr))})
		b.Write(addr)
		binary.Write(&b, binary.BigEndian, uint32(0))
	}
	binary.Write(&b, binary.BigEndian, uint32(0))
	raw := b.Bytes()
	for i := range raw {
		if _, err := decode(bytes.NewReader(raw[:i])); err == nil {
			t.Fatalf("accepted truncated reply at %d", i)
		}
	}
	ips, err := decode(&b)
	if err != nil || len(ips) != 2 || ips[0] != "192.0.2.1" || ips[1] != "::1" {
		t.Fatalf("%v %v", ips, err)
	}
}

func TestFailureFrame(t *testing.T) {
	raw := []byte{'4', '0', '1', 0, 0, 0, 0, 4, 7, 0, 0, 0}
	_, err := decode(bytes.NewReader(raw))
	if err == nil || err.Error() != "status=401 getaddrinfo=7" {
		t.Fatal(err)
	}
	for i := range raw {
		if _, err := decode(bytes.NewReader(raw[:i])); err == nil {
			t.Fatal(i)
		}
	}
}

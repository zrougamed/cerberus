package policy

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// tcpFrame builds an Ethernet/IP/TCP frame with 12 bytes of TCP options,
// padded to the 60 byte Ethernet minimum.
func tcpFrame(v6 bool, seq uint32, payload []byte) []byte {
	tcp := binary.BigEndian.AppendUint16(nil, 50000)
	tcp = binary.BigEndian.AppendUint16(tcp, 502)
	tcp = binary.BigEndian.AppendUint32(tcp, seq)
	tcp = append(tcp, 0, 0, 0, 0, 8<<4, 0x18, 0xff, 0xff, 0, 0, 0, 0)
	tcp = append(tcp, make([]byte, 12)...)
	tcp = append(tcp, payload...)

	b := []byte{0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2}
	if v6 {
		b = append(b, 0x86, 0xDD, 0x60, 0, 0, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(tcp)))
		b = append(b, 6, 64)
		b = append(b, make([]byte, 32)...)
	} else {
		b = append(b, 0x08, 0x00, 0x45, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(20+len(tcp)))
		b = append(b, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 9, 10, 0, 0, 5)
	}
	b = append(b, tcp...)
	for len(b) < 60 {
		b = append(b, 0xEE)
	}
	return b
}

// TestBPF_TCPEventSequenceAndLength checks the fields Modbus reassembly
// relies on, including that padding and TCP options are not counted.
func TestBPF_TCPEventSequenceAndLength(t *testing.T) {
	coll, prog := loadClassifier(t)
	events, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()

	const seq = 0xFFFFFFF0
	for _, v6 := range []bool{false, true} {
		for _, size := range []int{0, 1, 12, 300} {
			if _, err := prog.Run(&ebpf.RunOptions{Data: tcpFrame(v6, seq, make([]byte, size))}); err != nil {
				t.Fatalf("run: %v", err)
			}
			got := drainEvents(t, events)
			if len(got) != 1 {
				t.Fatalf("v6=%v size=%d: emitted %d events, want 1", v6, size, len(got))
			}
			tail := got[0][evTCPSeqOff:]
			if s, n := binary.NativeEndian.Uint32(tail), binary.NativeEndian.Uint32(tail[4:]); s != seq || n != uint32(size) {
				t.Errorf("v6=%v: seq %#x len %d, want %#x and %d", v6, s, n, uint32(seq), size)
			}
		}
	}
}

package policy

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// TestBPF_PayloadCopy checks the bytes and label of the copied payload when
// the headers claim more than the packet holds, and for a short TLS-like one.
func TestBPF_PayloadCopy(t *testing.T) {
	coll, prog := loadClassifier(t)
	events, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()

	run := func(frame []byte) []byte {
		t.Helper()
		if _, err := prog.Run(&ebpf.RunOptions{Data: frame}); err != nil {
			t.Fatalf("run: %v", err)
		}
		got := drainEvents(t, events)
		if len(got) != 1 {
			t.Fatalf("emitted %d events, want 1", len(got))
		}
		return got[0]
	}
	payload := bytes.Repeat([]byte{0x5A}, 40)

	// A first IP fragment: the UDP length covers more than this frame.
	udp := []byte{0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00, 0x45, 0}
	udp = binary.BigEndian.AppendUint16(udp, uint16(28+len(payload)))
	udp = append(udp, 0, 1, 0x20, 0, 64, 17, 0, 0, 10, 0, 0, 9, 10, 0, 0, 5)
	udp = binary.BigEndian.AppendUint16(udp, 50000)
	udp = binary.BigEndian.AppendUint16(udp, 47808)
	udp = binary.BigEndian.AppendUint16(udp, 2000)
	udp = append(udp, 0, 0)
	udp = append(udp, payload...)
	l7 := evTCPSeqOff - 128
	if got := run(udp)[l7 : l7+len(payload)]; !bytes.Equal(got, payload) {
		t.Errorf("udp fragment payload = %x, want %x", got, payload)
	}

	// Three bytes starting 16 03 01 on port 443 are too short to call TLS.
	short := tcpFrame(false, 1, []byte{0x16, 0x03, 0x01})
	tcp := tcpFrame(false, 1, make([]byte, 3))
	binary.BigEndian.PutUint16(short[36:], 443)
	binary.BigEndian.PutUint16(tcp[36:], 443)
	if a, b := run(short)[0], run(tcp)[0]; a != b {
		t.Errorf("short payload event type = %d, want %d", a, b)
	}
}

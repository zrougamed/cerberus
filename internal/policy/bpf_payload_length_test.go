package policy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/zrougamed/cerberus/internal/industrial"
)

const (
	evCopied = evTCPSeqOff - evPayloadOff // bytes of payload in an event

	eventTCP  = 2
	eventUDP  = 3
	eventHTTP = 6
	eventTLS  = 7
)

var (
	modbusWrite = []byte{0, 1, 0, 0, 0, 6, 1, 6, 0, 10, 0, 99}
	bacnetWrite = []byte{0x81, 0x0a, 0x00, 0x17, 0x01, 0x04, 0x00, 0x05, 0x01, 0x0f, 0x0c, 0x00,
		0x40, 0x00, 0x01, 0x19, 0x55, 0x3e, 0x91, 0x01, 0x3f, 0x49, 0x08}
)

// l4Offset is where the TCP or UDP header starts in the frames built here.
func l4Offset(v6 bool) int {
	if v6 {
		return 14 + 40
	}
	return 14 + 20
}

// tcpFrameTo is tcpFrame to another port. It carries 12 bytes of options.
func tcpFrameTo(v6 bool, dport uint16, payload []byte) []byte {
	b := tcpFrame(v6, 1, payload)
	binary.BigEndian.PutUint16(b[l4Offset(v6)+2:], dport)
	return b
}

// setIPLen overwrites the IPv4 total length or the IPv6 payload length.
func setIPLen(b []byte, v6 bool, n uint16) {
	off := 14 + 2
	if v6 {
		off = 14 + 4
	}
	binary.BigEndian.PutUint16(b[off:], n)
}

// udpFrameLen builds an Ethernet/IP/UDP frame to the BACnet port whose UDP
// header claims udpLen bytes, whatever the payload really holds.
func udpFrameLen(v6 bool, udpLen uint16, payload []byte) []byte {
	b := []byte{0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2}
	if v6 {
		b = append(b, 0x86, 0xDD, 0x60, 0, 0, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(8+len(payload)))
		b = append(b, 17, 64)
		b = append(b, make([]byte, 32)...)
	} else {
		b = append(b, 0x08, 0x00, 0x45, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(28+len(payload)))
		b = append(b, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 9, 10, 0, 0, 5)
	}
	b = binary.BigEndian.AppendUint16(b, 50000)
	b = binary.BigEndian.AppendUint16(b, 47808)
	b = binary.BigEndian.AppendUint16(b, udpLen)
	b = append(b, 0, 0)
	return append(b, payload...)
}

// payloadRunner returns a function that runs one frame and returns its event.
func payloadRunner(t *testing.T) func(testing.TB, *ebpf.RunOptions) []byte {
	t.Helper()
	coll, prog := loadClassifier(t)
	events, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	return func(t testing.TB, opts *ebpf.RunOptions) []byte {
		t.Helper()
		if _, err := prog.Run(opts); err != nil {
			if opts.Context != nil && errors.Is(err, unix.EINVAL) {
				t.Skip("this kernel cannot build a non-linear skb in a test run")
			}
			t.Fatalf("run: %v", err)
		}
		events.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := events.Read()
		if err != nil {
			t.Fatalf("no event: %v", err)
		}
		return rec.RawSample
	}
}

// checkPayload wants the event to hold exactly want, then zeros.
func checkPayload(t testing.TB, ev, want []byte) {
	t.Helper()
	full := make([]byte, evCopied)
	copy(full, want)
	if got := ev[evPayloadOff:evTCPSeqOff]; !bytes.Equal(got, full) {
		t.Errorf("payload = %x\nwant      %x", got, full)
	}
}

func family(v6 bool) string {
	if v6 {
		return "ipv6"
	}
	return "ipv4"
}

// TestBPF_PayloadNonLinear covers payload outside the linear part of the
// skb, as a sender with default offloads produces. data/data_end cannot
// reach it, so industrial writes, HTTP and TLS went unseen.
func TestBPF_PayloadNonLinear(t *testing.T) {
	run := payloadRunner(t)
	http := []byte("GET /x HTTP/1.1\r\nHost: a\r\n\r\n")
	tls := []byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0}

	for _, v6 := range []bool{false, true} {
		for _, tt := range []struct {
			name      string
			frame     []byte
			payload   []byte
			eventType byte
		}{
			{"modbus", tcpFrameTo(v6, 502, modbusWrite), modbusWrite, eventTCP},
			{"http", tcpFrameTo(v6, 80, http), http, eventHTTP},
			{"tls", tcpFrameTo(v6, 443, tls), tls, eventTLS},
			{"bacnet", udpFrameLen(v6, uint16(8+len(bacnetWrite)), bacnetWrite), bacnetWrite, eventUDP},
		} {
			hdr := l4Offset(v6) + 32
			if tt.eventType == eventUDP {
				hdr = l4Offset(v6) + 8
			}
			for _, linear := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/linear=%v", tt.name, family(v6), linear), func(t *testing.T) {
					opts := &ebpf.RunOptions{Data: tt.frame}
					if !linear {
						// struct __sk_buff with only data_end set: the
						// kernel keeps that many bytes linear.
						ctx := make([]byte, 192)
						binary.NativeEndian.PutUint32(ctx[80:], uint32(hdr))
						opts.Context = ctx
					}
					ev := run(t, opts)
					if ev[evTypeOff] != tt.eventType {
						t.Errorf("event type = %d, want %d", ev[evTypeOff], tt.eventType)
					}
					checkPayload(t, ev, tt.payload)
				})
			}
		}
	}
}

// TestBPF_PayloadUDPLength checks the copy against the UDP length field,
// which the sender controls. Linux delivers an IPv6 datagram with length 0
// (jumbogram rule), so that must not hide the payload.
func TestBPF_PayloadUDPLength(t *testing.T) {
	run := payloadRunner(t)
	long := bytes.Repeat([]byte{0x41}, 200)
	for _, v6 := range []bool{false, true} {
		for _, tt := range []struct {
			name    string
			udpLen  uint16
			payload []byte
			want    []byte
		}{
			{"exact", uint16(8 + len(bacnetWrite)), bacnetWrite, bacnetWrite},
			{"zero", 0, bacnetWrite, bacnetWrite},
			{"below header", 7, bacnetWrite, bacnetWrite},
			{"header only", 8, bacnetWrite, nil},
			{"one byte", 9, bacnetWrite, bacnetWrite[:1]},
			{"beyond packet", 65535, bacnetWrite, bacnetWrite},
			{"no payload", 0, nil, nil},
			{"capped", 208, long, long[:evCopied]},
			{"zero capped", 0, long, long[:evCopied]},
		} {
			t.Run(tt.name+"/"+family(v6), func(t *testing.T) {
				ev := run(t, &ebpf.RunOptions{Data: udpFrameLen(v6, tt.udpLen, tt.payload)})
				checkPayload(t, ev, tt.want)
				if len(tt.want) == len(bacnetWrite) {
					m, ok := industrial.Decode(17, 50000, 47808, ev[evPayloadOff:evTCPSeqOff])
					if !ok || m.Class != industrial.ClassWrite {
						t.Errorf("BACnet write not decoded: %+v, %v", m, ok)
					}
				}
			})
		}
	}
}

// TestBPF_PayloadTCPLength checks the copy against the IP length field. It is
// 0 for BIG TCP packets over 64 KB.
func TestBPF_PayloadTCPLength(t *testing.T) {
	run := payloadRunner(t)
	long := bytes.Repeat([]byte{0x41}, 200)
	for _, v6 := range []bool{false, true} {
		hdr := uint16(20 + 32)
		if v6 {
			hdr = 32
		}
		for _, tt := range []struct {
			name    string
			ipLen   uint16
			payload []byte
			want    []byte
		}{
			{"exact", hdr + uint16(len(modbusWrite)), modbusWrite, modbusWrite},
			{"zero", 0, modbusWrite, modbusWrite},
			{"headers only", hdr, modbusWrite, nil},
			{"one byte", hdr + 1, modbusWrite, modbusWrite[:1]},
			{"beyond packet", 65535, modbusWrite, modbusWrite},
			{"capped", hdr + 200, long, long[:evCopied]},
			{"zero capped", 0, long, long[:evCopied]},
		} {
			t.Run(tt.name+"/"+family(v6), func(t *testing.T) {
				f := tcpFrameTo(v6, 502, tt.payload)
				setIPLen(f, v6, tt.ipLen)
				checkPayload(t, run(t, &ebpf.RunOptions{Data: f}), tt.want)
			})
		}
	}
}

// TestBPF_PayloadRandomLengths runs frames with random length fields and
// checks that the copy never exceeds the packet, the header or the event.
func TestBPF_PayloadRandomLengths(t *testing.T) {
	run := payloadRunner(t)
	rng := rand.New(rand.NewSource(76))
	for i := 0; i < 20000 && !t.Failed(); i++ {
		payload := make([]byte, rng.Intn(180))
		for j := range payload {
			payload[j] = byte(1 + rng.Intn(255))
		}
		v6, tcp := rng.Intn(2) == 0, rng.Intn(2) == 0
		length := rng.Intn(400)
		switch rng.Intn(8) {
		case 0:
			length = 0
		case 1:
			length = rng.Intn(65536)
		}

		var f []byte
		var off, size int
		if tcp {
			f = tcpFrameTo(v6, 502, payload)
			doff := rng.Intn(16)
			f[l4Offset(v6)+12] = byte(doff << 4)
			setIPLen(f, v6, uint16(length))
			off = l4Offset(v6) + doff*4
			size = length - doff*4
			if !v6 {
				size -= 20
			}
			if length == 0 {
				size = evCopied
			}
		} else {
			f = udpFrameLen(v6, uint16(length), payload)
			off = l4Offset(v6) + 8
			size = length - 8
			if length < 8 {
				size = evCopied
			}
		}
		var want []byte
		if size > 0 && off < len(f) {
			want = f[off:min(len(f), off+min(size, evCopied))]
		}
		checkPayload(t, run(t, &ebpf.RunOptions{Data: f}), want)
		if t.Failed() {
			t.Logf("frame %d: tcp=%v v6=%v length=%d frame=%x", i, tcp, v6, length, f)
		}
	}
}

package industrial

import (
	"bytes"
	"math/rand"
	"slices"
	"testing"
)

var testKey = StreamKey{Src: "10.0.0.9", Dst: "10.0.0.5", SrcPort: 50000, DstPort: 502}

func adu(pdu ...byte) []byte {
	return append([]byte{0, 1, 0, 0, 0, byte(len(pdu) + 1), 1}, pdu...)
}

func writeReg(addr byte) []byte { return adu(6, 0, addr, 0, 1) }

// longWrite is a write_multiple_registers frame longer than one capture.
func longWrite(addr byte) []byte {
	return adu(append([]byte{16, 0, addr, 0, 120, 240}, bytes.Repeat([]byte{0xAA}, 240)...)...)
}

// segment feeds data the way the TC program delivers it: at most 128 bytes,
// zero padded, with the real length.
func segment(s *ModbusStreams, seq uint32, data []byte) []uint16 {
	var captured [128]byte
	copy(captured[:], data)
	var out []uint16
	for _, m := range s.Decode(testKey, seq, captured[:], len(data), false) {
		out = append(out, m.Address)
	}
	return out
}

func TestModbusStreams_EverySplitPoint(t *testing.T) {
	stream := slices.Concat(writeReg(1), writeReg(2), writeReg(3))
	for a := 1; a < len(stream); a++ {
		for b := a; b < len(stream); b++ {
			s := NewModbusStreams()
			seq := uint32(0xFFFFFFFA) // wraps
			var got []uint16
			for _, part := range [][]byte{stream[:a], stream[a:b], stream[b:]} {
				got = append(got, segment(s, seq, part)...)
				seq += uint32(len(part))
			}
			if !slices.Equal(got, []uint16{1, 2, 3}) {
				t.Fatalf("split at %d,%d: addresses %v", a, b, got)
			}
			if len(s.pending) != 0 {
				t.Fatalf("split at %d,%d: state left behind", a, b)
			}
		}
	}
}

func TestModbusStreams_LongFrame(t *testing.T) {
	long := longWrite(7)
	for cut := 1; cut < len(long); cut++ {
		s := NewModbusStreams()
		got := segment(s, 100, long[:cut])
		got = append(got, segment(s, 100+uint32(cut), long[cut:])...)
		got = append(got, segment(s, 100+uint32(len(long)), writeReg(9))...)
		if !slices.Equal(got, []uint16{7, 9}) {
			t.Fatalf("cut at %d: addresses %v", cut, got)
		}
	}
	// The rest of a long frame may itself take several segments.
	s := NewModbusStreams()
	got := segment(s, 0, long[:20])
	got = append(got, segment(s, 20, long[20:40])...)
	got = append(got, segment(s, 40, append(slices.Clone(long[40:]), writeReg(9)...))...)
	if !slices.Equal(got, []uint16{7}) { // the second frame is past the capture
		t.Fatalf("addresses %v", got)
	}
}

func TestModbusStreams_Overlap(t *testing.T) {
	w := writeReg(5)
	tests := []struct {
		name string
		segs []struct {
			seq  uint32
			data []byte
		}
	}{
		{"retransmitted start", []struct {
			seq  uint32
			data []byte
		}{{10, w[:7]}, {10, w[:7]}, {17, w[7:]}}},
		{"keep-alive probe while pending", []struct {
			seq  uint32
			data []byte
		}{{10, w[:7]}, {16, []byte{0}}, {17, w[7:]}}},
		{"partial overlap", []struct {
			seq  uint32
			data []byte
		}{{10, w[:7]}, {14, w[4:]}}},
		{"junk byte before a request", []struct {
			seq  uint32
			data []byte
		}{{9, []byte{0}}, {10, w}}},
		{"gap after an unfinished frame", []struct {
			seq  uint32
			data []byte
		}{{10, w[:7]}, {5000, w}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewModbusStreams()
			var got []uint16
			for _, g := range tt.segs {
				got = append(got, segment(s, g.seq, g.data)...)
			}
			if !slices.Equal(got, []uint16{5}) {
				t.Fatalf("addresses %v, want one write to 5", got)
			}
		})
	}
}

func TestModbusStreams_NotModbus(t *testing.T) {
	for _, data := range [][]byte{
		{}, []byte("GET / HTTP/1.1"), {0, 1, 1}, {0, 1, 0, 1}, {0, 1, 0, 0, 1}, {0, 1, 0, 0, 0, 1},
		{0, 1, 0, 0, 0, 255}, {0, 1, 0, 0, 0, 6, 1, 0}, {0, 1, 0, 0, 0, 6, 1, 0x80},
	} {
		s := NewModbusStreams()
		if got := segment(s, 1, data); got != nil || len(s.pending) != 0 {
			t.Errorf("% x: addresses %v, %d pending", data, got, len(s.pending))
		}
	}
	// Trailing junk does not hide the frame before it.
	if got := segment(NewModbusStreams(), 1, append(writeReg(4), "junk"...)); !slices.Equal(got, []uint16{4}) {
		t.Errorf("addresses %v", got)
	}
}

func TestModbusStreams_StateIsBoundedAndResets(t *testing.T) {
	s := NewModbusStreams()
	for i := range maxModbusPending + 50 {
		key := testKey
		key.IfIndex = uint32(i)
		s.Decode(key, 1, writeReg(1)[:7], 7, false)
	}
	if len(s.pending) != maxModbusPending {
		t.Fatalf("%d pending, want %d", len(s.pending), maxModbusPending)
	}
	s = NewModbusStreams()
	segment(s, 1, writeReg(1)[:7])
	s.Reset(testKey)
	if len(s.pending) != 0 {
		t.Fatal("Reset kept the connection")
	}
}

func TestModbusStreams_RandomInputDoesNotPanic(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	s := NewModbusStreams()
	seq := uint32(0)
	for range 200000 {
		data := slices.Concat(longWrite(1), writeReg(2))
		data = data[r.Intn(20)*r.Intn(2):]
		data = data[:r.Intn(len(data))]
		for range r.Intn(3) {
			if len(data) > 0 {
				data[r.Intn(len(data))] = byte(r.Intn(256))
			}
		}
		segment(s, seq, data)
		seq += uint32(r.Intn(300) - 20)
	}
}

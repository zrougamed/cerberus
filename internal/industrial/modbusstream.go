package industrial

import (
	"encoding/binary"
	"slices"
)

const (
	// modbusDecodable is how much of a request must be present to read its
	// function and address range: the header, the function code and the 8
	// bytes read/write multiple (23) needs.
	modbusDecodable = mbapHeaderLen + 1 + 8
	// maxModbusPending bounds the connections with an unfinished request.
	maxModbusPending = 1024
)

// StreamKey identifies one direction of a TCP connection on one interface.
type StreamKey struct {
	Src, Dst         string
	SrcPort, DstPort uint16
	IfIndex          uint32
}

// modbusPending is what a connection still owes after its last segment:
// either the start of an unfinished frame, or bytes to skip because their
// frame was already decoded.
type modbusPending struct {
	next uint32 // sequence number of the next expected byte
	buf  []byte
	skip int
}

// ModbusStreams finds every Modbus frame in a segment and joins frames split
// across segments. It keeps state only for connections with an unfinished
// frame. It is not a full TCP reassembler: segments arriving out of order
// are decoded on their own. Not safe for concurrent use.
type ModbusStreams struct {
	pending map[StreamKey]*modbusPending
}

// NewModbusStreams returns an empty tracker.
func NewModbusStreams() *ModbusStreams {
	return &ModbusStreams{pending: make(map[StreamKey]*modbusPending)}
}

// Reset forgets a connection; call it when a new one starts.
func (s *ModbusStreams) Reset(key StreamKey) { delete(s.pending, key) }

// Decode returns the messages that start or complete in a segment. captured
// is the payload as copied by the TC program (zero padded) and size the
// payload's real length, which may be larger.
func (s *ModbusStreams) Decode(key StreamKey, seq uint32, captured []byte, size int, response bool) []Message {
	if size <= 0 {
		return nil
	}
	data := captured[:min(len(captured), size)]
	next := seq + uint32(size) // #nosec G115 -- size is a TCP payload length; sequence numbers wrap

	var frames [][]byte
	var left modbusPending
	valid := false
	if p := s.pending[key]; p != nil {
		// Drop bytes already seen: retransmissions and keep-alive probes.
		if old := int32(p.next - seq); old > 0 && old <= mbapMaxLength+mbapHeaderLen { // #nosec G115 -- wrapping distance
			if int(old) >= size {
				return nil
			}
			data, size, seq = data[min(int(old), len(data)):], size-int(old), p.next
		}
		delete(s.pending, key)
		if p.next == seq {
			if p.skip >= size {
				s.store(key, modbusPending{next: next, skip: p.skip - size})
				return nil
			}
			joined := append(slices.Clone(p.buf), data[min(p.skip, len(data)):]...)
			frames, left, valid = splitModbus(joined, len(p.buf)+size-p.skip)
		}
	}
	// Also the fallback when the joined bytes are not Modbus, so junk sent
	// ahead of a request cannot hide it.
	if !valid {
		frames, left, _ = splitModbus(data, size)
	}
	left.next = next
	s.store(key, left)

	var out []Message
	for _, f := range frames {
		if m, ok := DecodeModbus(f, response); ok {
			out = append(out, m)
		}
	}
	return out
}

func (s *ModbusStreams) store(key StreamKey, p modbusPending) {
	if len(p.buf) == 0 && p.skip == 0 {
		return
	}
	if len(s.pending) >= maxModbusPending {
		for k := range s.pending {
			delete(s.pending, k)
			break
		}
	}
	s.pending[key] = &p
}

// splitModbus cuts data into frames. size is the real length of the data,
// which exceeds len(data) when the capture was cut. valid is false when the
// data does not start like a Modbus frame.
func splitModbus(data []byte, size int) (frames [][]byte, left modbusPending, valid bool) {
	for size > 0 && len(data) > 0 {
		if !modbusPrefix(data) {
			return frames, modbusPending{}, len(frames) > 0
		}
		whole := len(data) == size
		if len(data) <= mbapHeaderLen {
			if whole {
				left.buf = slices.Clone(data)
			}
			return frames, left, true
		}
		adu := int(binary.BigEndian.Uint16(data[4:6])) + mbapHeaderLen - 1
		if size < adu && whole && size < modbusDecodable {
			left.buf = slices.Clone(data)
			return frames, left, true
		}
		frames = append(frames, data[:min(adu, len(data))])
		if size < adu {
			left.skip = adu - size
			return frames, left, true
		}
		size -= adu
		data = data[min(adu, len(data)):]
	}
	return frames, left, true
}

// modbusPrefix reports whether data, possibly cut short, can be the start of
// a Modbus/TCP frame.
func modbusPrefix(data []byte) bool {
	if len(data) >= 3 && data[2] != 0 || len(data) >= 4 && data[3] != 0 || len(data) >= 5 && data[4] != 0 {
		return false
	}
	if len(data) >= 6 && (data[5] < mbapMinLength || data[5] > mbapMaxLength) {
		return false
	}
	return len(data) <= mbapHeaderLen || data[7] != 0 && data[7] != modbusExceptionBit
}

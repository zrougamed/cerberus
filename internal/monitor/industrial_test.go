package monitor

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zrougamed/cerberus/internal/alerts"
	"github.com/zrougamed/cerberus/internal/industrial"
	"github.com/zrougamed/cerberus/internal/models"
)

func newIndustrialMonitor(t *testing.T, mutate func(*alerts.IndustrialConfig)) *NetworkMonitor {
	t.Helper()
	cfg := alerts.DefaultConfig()
	if mutate != nil {
		mutate(&cfg.Industrial)
	}
	nm, err := NewNetworkMonitorWithAlerts(10, filepath.Join(t.TempDir(), "t.db"), cfg)
	if err != nil {
		t.Fatalf("new monitor: %v", err)
	}
	t.Cleanup(func() { _ = nm.Close() })
	return nm
}

// modbusEvent builds a TCP event carrying a Modbus/TCP PDU.
func modbusEvent(srcMAC byte, src, dst string, sport, dport uint16, unit byte, pdu ...byte) *models.NetworkEvent {
	evt := &models.NetworkEvent{
		EventType: models.EVENT_TYPE_TCP,
		Protocol:  6,
		SrcMac:    [6]byte{0x02, 0, 0, 0, 0, srcMAC},
		DstMac:    [6]byte{0x02, 0, 0, 0, 0, 0xFE},
		SrcIP:     ipv4LE(src),
		DstIP:     ipv4LE(dst),
		SrcPort:   sport,
		DstPort:   dport,
		TCPFlags:  0x18,
	}
	frame := []byte{0, 1, 0, 0, 0, byte(len(pdu) + 1), unit}
	copy(evt.L7Payload[:], append(frame, pdu...))
	return evt
}

// ipv4LE matches how the TC program stores addresses (network order read
// as a little-endian uint32).
func ipv4LE(s string) uint32 {
	var b [4]byte
	_, _ = fmt.Sscanf(s, "%d.%d.%d.%d", &b[0], &b[1], &b[2], &b[3])
	return binary.LittleEndian.Uint32(b[:])
}

func industrialAlerts(nm *NetworkMonitor) []models.AlertEvent {
	var out []models.AlertEvent
	for _, a := range nm.GetAlerts() {
		if strings.HasPrefix(a.Rule, "modbus_") {
			out = append(out, a)
		}
	}
	return out
}

func TestTrackEvent_ModbusWriteRaisesAlertAndCounts(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x03, 0, 0, 0, 10))
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x10, 0, 1, 0, 2, 4, 0, 1, 0, 2))

	got := industrialAlerts(nm)
	if len(got) != 1 {
		t.Fatalf("alerts = %+v, want one modbus_write", got)
	}
	a := got[0]
	if a.Rule != alerts.RuleModbusWrite || a.Severity != "high" || a.DeviceMAC != "02:00:00:00:00:01" {
		t.Fatalf("unexpected alert: %+v", a)
	}
	want := "Modbus write_multiple_registers from 10.0.0.9 to 10.0.0.5 unit 1, address 1 count 2"
	if a.Message != want {
		t.Fatalf("message = %q, want %q", a.Message, want)
	}

	s := nm.GetStats()["02:00:00:00:00:01"].Industrial[industrial.ProtocolModbus]
	if s == nil || s.Requests != 2 || s.Operations["read"] != 1 || s.Operations["write"] != 1 {
		t.Fatalf("stats = %+v", s)
	}
	if s.Functions["write_multiple_registers"] != 1 || len(s.Peers) != 1 || s.Peers[0] != "10.0.0.5" {
		t.Fatalf("stats = %+v", s)
	}

	counts := nm.GetIndustrialCounts()
	if counts[IndustrialCountKey{Protocol: "modbus", Class: "write"}] != 1 ||
		counts[IndustrialCountKey{Protocol: "modbus", Class: "read"}] != 1 {
		t.Fatalf("counts = %+v", counts)
	}
}

func TestTrackEvent_ModbusResponseCountsOnServer(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(modbusEvent(5, "10.0.0.5", "10.0.0.9", 502, 50000, 1, 0x10, 0, 1, 0, 2))
	nm.TrackEvent(modbusEvent(5, "10.0.0.5", "10.0.0.9", 502, 50000, 1, 0x90, 0x02))

	if got := industrialAlerts(nm); len(got) != 0 {
		t.Fatalf("responses must not alert: %+v", got)
	}
	s := nm.GetStats()["02:00:00:00:00:05"].Industrial[industrial.ProtocolModbus]
	if s.Responses != 2 || s.Exceptions != 1 || s.Requests != 0 || len(s.Operations) != 0 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestTrackEvent_ModbusDiagnosticAlert(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 3, 0x08, 0x00, 0x04, 0x00, 0x00))
	got := industrialAlerts(nm)
	if len(got) != 1 || got[0].Rule != alerts.RuleModbusDiagnostic {
		t.Fatalf("alerts = %+v", got)
	}
	if want := "Modbus diagnostics from 10.0.0.9 to 10.0.0.5 unit 3"; got[0].Message != want {
		t.Fatalf("message = %q, want %q", got[0].Message, want)
	}
}

func TestTrackEvent_ModbusAllowedSourceIsSilent(t *testing.T) {
	nm := newIndustrialMonitor(t, func(c *alerts.IndustrialConfig) {
		c.ModbusWrite.AllowedSources = []string{"10.0.0.0/28"}
	})
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 3))
	nm.TrackEvent(modbusEvent(2, "10.0.0.20", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 3))

	got := industrialAlerts(nm)
	if len(got) != 1 || got[0].DeviceIP != "10.0.0.20" {
		t.Fatalf("only the source outside the allow-list should alert: %+v", got)
	}
	if s := nm.GetStats()["02:00:00:00:00:01"].Industrial["modbus"]; s.Operations["write"] != 1 {
		t.Fatalf("allowed writes must still be counted: %+v", s)
	}
}

func TestTrackEvent_ModbusDisabledRule(t *testing.T) {
	nm := newIndustrialMonitor(t, func(c *alerts.IndustrialConfig) {
		c.ModbusWrite.Enabled = false
	})
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 3))
	if got := industrialAlerts(nm); len(got) != 0 {
		t.Fatalf("disabled rule fired: %+v", got)
	}
}

func TestTrackEvent_NonModbusOnPort502Ignored(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	evt := modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1)
	evt.L7Payload = [models.L7PayloadSize]byte{} // bare ACK
	nm.TrackEvent(evt)
	if d := nm.GetStats()["02:00:00:00:00:01"]; d.Industrial != nil {
		t.Fatalf("empty payload decoded: %+v", d.Industrial)
	}
}

func TestCheckIndustrialAlert_RealertWindowPerTargetAndUnit(t *testing.T) {
	nm := newIndustrialMonitor(t, func(c *alerts.IndustrialConfig) {
		c.ModbusWrite.RealertSeconds = 600
	})
	device := &models.DeviceInfo{MAC: "02:00:00:00:00:01", IP: "10.0.0.9"}
	write := industrial.Message{Protocol: "modbus", Class: industrial.ClassWrite, FunctionName: "write_single_register", Unit: 1}
	t0 := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)

	nm.mu.Lock()
	nm.checkIndustrialAlert(device, write, "10.0.0.9", "10.0.0.5", t0)
	nm.checkIndustrialAlert(device, write, "10.0.0.9", "10.0.0.5", t0.Add(time.Minute)) // inside window
	nm.checkIndustrialAlert(device, write, "10.0.0.9", "10.0.0.6", t0.Add(time.Minute)) // other target
	other := write
	other.Unit = 2
	nm.checkIndustrialAlert(device, other, "10.0.0.9", "10.0.0.5", t0.Add(time.Minute)) // other unit
	nm.checkIndustrialAlert(device, write, "10.0.0.9", "10.0.0.5", t0.Add(11*time.Minute))
	nm.mu.Unlock()

	if got := industrialAlerts(nm); len(got) != 4 {
		t.Fatalf("alerts = %d, want 4: %+v", len(got), got)
	}
}

func TestPruneIndustrialState_AtCap(t *testing.T) {
	nm := newIndustrialMonitor(t, func(c *alerts.IndustrialConfig) {
		c.ModbusWrite.RealertSeconds = 60
		c.ModbusDiagnostic.RealertSeconds = 60
	})
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	for i := range maxIndustrialAlertKeys {
		nm.industrialLast[fmt.Sprintf("old-%d", i)] = now.Add(-time.Hour)
	}
	nm.pruneIndustrialState(now)
	if len(nm.industrialLast) != 0 {
		t.Fatalf("expired keys kept: %d", len(nm.industrialLast))
	}

	for i := range maxIndustrialAlertKeys {
		nm.industrialLast[fmt.Sprintf("fresh-%d", i)] = now
	}
	nm.pruneIndustrialState(now)
	if len(nm.industrialLast) != 0 {
		t.Fatalf("state not reset at cap: %d", len(nm.industrialLast))
	}
}

func TestRecordIndustrial_PeersBoundedAndMostRecentLast(t *testing.T) {
	device := &models.DeviceInfo{}
	msg := industrial.Message{Protocol: "modbus", Class: industrial.ClassRead, FunctionName: "read_coils"}
	now := time.Now()
	for i := range maxIndustrialPeers + 5 {
		recordIndustrial(device, msg, fmt.Sprintf("10.0.1.%d", i), now)
	}
	recordIndustrial(device, msg, "10.0.1.10", now) // already present, moves to the end
	recordIndustrial(device, msg, "0.0.0.0", now)   // ignored

	peers := device.Industrial["modbus"].Peers
	if len(peers) != maxIndustrialPeers {
		t.Fatalf("peers = %d, want %d", len(peers), maxIndustrialPeers)
	}
	if peers[len(peers)-1] != "10.0.1.10" {
		t.Fatalf("most recent peer = %s, want 10.0.1.10", peers[len(peers)-1])
	}
}

func TestRecordIndustrial_RepairsRecordWithoutMaps(t *testing.T) {
	device := &models.DeviceInfo{Industrial: map[string]*models.IndustrialStats{"modbus": {Requests: 3}}}
	recordIndustrial(device, industrial.Message{Protocol: "modbus", Class: industrial.ClassWrite, FunctionName: "write_single_coil"}, "", time.Now())
	s := device.Industrial["modbus"]
	if s.Requests != 4 || s.Operations["write"] != 1 || s.Functions["write_single_coil"] != 1 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestGetStats_IndustrialIsDeepCopied(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x03, 0, 0, 0, 1))

	snap := nm.GetStats()["02:00:00:00:00:01"].Industrial["modbus"]
	snap.Operations["read"] = 99
	snap.Peers[0] = "mutated"

	again := nm.GetStats()["02:00:00:00:00:01"].Industrial["modbus"]
	if again.Operations["read"] != 1 || again.Peers[0] != "10.0.0.5" {
		t.Fatalf("snapshot shares state with the monitor: %+v", again)
	}
	if cloneIndustrial(nil) != nil {
		t.Fatal("nil map should clone to nil")
	}
}

func TestIndustrialRule_Allows(t *testing.T) {
	t.Parallel()
	r := &industrialRule{allow: alerts.IndustrialRule{AllowedSources: []string{"10.0.0.0/24", "2001:db8::1"}}.SourcePrefixes()}
	for addr, want := range map[string]bool{
		"10.0.0.7":        true,
		"::ffff:10.0.0.7": true,
		"2001:db8::1":     true,
		"10.0.1.7":        false,
		"":                false,
		"not-an-address":  false,
		"2001:db8::2":     false,
	} {
		if got := r.allows(addr); got != want {
			t.Errorf("allows(%q) = %v, want %v", addr, got, want)
		}
	}
}

// s7Event builds a TCP event carrying TPKT + COTP + S7 bytes (cotp is
// everything after the TPKT header).
func s7Event(srcMAC byte, src, dst string, sport, dport uint16, cotp ...byte) *models.NetworkEvent {
	evt := modbusEvent(srcMAC, src, dst, sport, dport, 0)
	evt.L7Payload = [models.L7PayloadSize]byte{}
	n := 4 + len(cotp)
	copy(evt.L7Payload[:], append([]byte{3, 0, byte(n >> 8), byte(n)}, cotp...))
	return evt
}

func s7JobBytes(params ...byte) []byte {
	n := len(params)
	return append([]byte{0x02, 0xF0, 0x80, 0x32, 1, 0, 0, 0, 1, byte(n >> 8), byte(n), 0, 0}, params...)
}

func TestTrackEvent_S7StopAndDownloadAlert(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(s7Event(1, "10.0.0.9", "10.0.0.50", 49152, 102, s7JobBytes(0x04, 1)...))
	nm.TrackEvent(s7Event(1, "10.0.0.9", "10.0.0.50", 49152, 102, s7JobBytes(0x29, 0, 0, 0, 0, 0)...))
	nm.TrackEvent(s7Event(1, "10.0.0.9", "10.0.0.50", 49152, 102, s7JobBytes(0x1A, 0, 0, 0, 0, 0, 0, 0, 0)...))
	nm.TrackEvent(s7Event(1, "10.0.0.9", "10.0.0.50", 49152, 102, s7JobBytes(0x05, 1)...))

	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	if len(got) != 3 {
		t.Fatalf("alerts = %+v, want s7_control, s7_program, s7_write", got)
	}
	if a := got[alerts.RuleS7Control]; a.Severity != "high" || a.Message != "S7comm plc_stop from 10.0.0.9 to 10.0.0.50" {
		t.Fatalf("control alert = %+v", a)
	}
	if a := got[alerts.RuleS7Program]; a.Severity != "high" || a.Message != "S7comm request_download from 10.0.0.9 to 10.0.0.50" {
		t.Fatalf("program alert = %+v", a)
	}
	if a := got[alerts.RuleS7Write]; a.Severity != "medium" {
		t.Fatalf("write alert = %+v", a)
	}
	s := nm.GetStats()["02:00:00:00:00:01"].Industrial[industrial.ProtocolS7]
	if s.Requests != 4 || s.Operations["control"] != 1 || s.Operations["program"] != 1 || s.Operations["read"] != 1 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestTrackEvent_S7ConnectRecordsRackSlot(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	cr := []byte{0x11, 0xE0, 0, 0, 0, 1, 0, 0xC0, 1, 0x0A, 0xC1, 2, 1, 0, 0xC2, 2, 1, 2}
	nm.TrackEvent(s7Event(1, "10.0.0.9", "10.0.0.50", 49152, 102, cr...))
	nm.TrackEvent(s7Event(1, "10.0.0.9", "10.0.0.50", 49153, 102, cr...))
	s := nm.GetStats()["02:00:00:00:00:01"].Industrial[industrial.ProtocolS7]
	if s.Details["rack 0 slot 2"] != 2 || s.Functions["cotp_connect"] != 2 {
		t.Fatalf("stats = %+v", s)
	}
	if len(nm.GetAlerts()) != 0 {
		t.Fatalf("a connect must not alert: %+v", nm.GetAlerts())
	}
}

func TestTrackEvent_S7PlusCountedWithoutAlert(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(s7Event(1, "10.0.0.9", "10.0.0.50", 49152, 102, 0x02, 0xF0, 0x80, 0x72, 0x03, 0x00, 0x1F))
	if s := nm.GetStats()["02:00:00:00:00:01"].Industrial[industrial.ProtocolS7Plus]; s == nil || s.Requests != 1 {
		t.Fatalf("stats = %+v", s)
	}
	if len(nm.GetAlerts()) != 0 {
		t.Fatalf("s7comm-plus must not alert: %+v", nm.GetAlerts())
	}
}

func TestRecordIndustrial_DetailsBounded(t *testing.T) {
	device := &models.DeviceInfo{}
	msg := industrial.Message{Protocol: "s7comm", Class: industrial.ClassOther, FunctionName: "cotp_connect"}
	for i := range maxIndustrialDetails + 4 {
		msg.Detail = fmt.Sprintf("rack 0 slot %d", i)
		recordIndustrial(device, msg, "", time.Now())
	}
	msg.Detail = "rack 0 slot 0" // already known, still counted
	recordIndustrial(device, msg, "", time.Now())
	d := device.Industrial["s7comm"].Details
	if len(d) != maxIndustrialDetails || d["rack 0 slot 0"] != 2 {
		t.Fatalf("details = %v", d)
	}
}

func TestNewIndustrialRules_SkipsDisabled(t *testing.T) {
	cfg := alerts.DefaultConfig().Industrial
	cfg.S7Write.Enabled = false
	rules := newIndustrialRules(cfg)
	if _, ok := rules["s7comm|write"]; ok {
		t.Fatal("disabled rule compiled")
	}
	if r := rules["s7comm|control"]; r == nil || r.id != alerts.RuleS7Control {
		t.Fatalf("control rule = %+v", r)
	}
	if len(rules) != len(industrialRuleTargets)-1 {
		t.Fatalf("rules = %d, want %d", len(rules), len(industrialRuleTargets)-1)
	}
}

func dnp3Event(srcMAC byte, src, dst string, sport, dport uint16, control byte, destAddr, srcAddr uint16, block ...byte) *models.NetworkEvent {
	evt := modbusEvent(srcMAC, src, dst, sport, dport, 0)
	evt.Protocol = 17
	evt.EventType = models.EVENT_TYPE_UDP
	evt.L7Payload = [models.L7PayloadSize]byte{}
	h := []byte{0x05, 0x64, byte(5 + len(block)), control, byte(destAddr), byte(destAddr >> 8), byte(srcAddr), byte(srcAddr >> 8)}
	crc := dnp3TestCRC(h)
	copy(evt.L7Payload[:], append(append(h, byte(crc), byte(crc>>8)), block...))
	return evt
}

// dnp3TestCRC mirrors the decoder's CRC so frames can be built here.
func dnp3TestCRC(b []byte) uint16 {
	var crc uint16
	for _, c := range b {
		crc ^= uint16(c)
		for range 8 {
			if crc&1 != 0 {
				crc = crc>>1 ^ 0xA6BC
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

func TestTrackEvent_DNP3OperateAndRestart(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(dnp3Event(1, "10.0.0.9", "10.0.0.70", 50000, 20000, 0xC4, 10, 1, 0xC0, 0xC1, 1))
	nm.TrackEvent(dnp3Event(1, "10.0.0.9", "10.0.0.70", 50000, 20000, 0xC4, 10, 1, 0xC0, 0xC1, 5))
	nm.TrackEvent(dnp3Event(1, "10.0.0.9", "10.0.0.70", 50000, 20000, 0xC4, 10, 1, 0xC0, 0xC1, 13))
	nm.TrackEvent(dnp3Event(7, "10.0.0.70", "10.0.0.9", 20000, 50000, 0x44, 1, 10, 0xC0, 0xC1, 129, 0, 1))

	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	if len(got) != 2 {
		t.Fatalf("alerts = %+v", got)
	}
	if want := "DNP3 direct_operate from 10.0.0.9 to 10.0.0.70 (outstation 10)"; got[alerts.RuleDNP3Control].Message != want {
		t.Fatalf("control message = %q, want %q", got[alerts.RuleDNP3Control].Message, want)
	}
	if got[alerts.RuleDNP3Diagnostic].Message != "DNP3 cold_restart from 10.0.0.9 to 10.0.0.70 (outstation 10)" {
		t.Fatalf("diagnostic alert = %+v", got[alerts.RuleDNP3Diagnostic])
	}
	master := nm.GetStats()["02:00:00:00:00:01"].Industrial[industrial.ProtocolDNP3]
	if master.Requests != 3 || master.Details["outstation 10"] != 3 {
		t.Fatalf("master stats = %+v", master)
	}
	rtu := nm.GetStats()["02:00:00:00:00:07"].Industrial[industrial.ProtocolDNP3]
	if rtu.Responses != 1 || rtu.Exceptions != 1 {
		t.Fatalf("outstation stats = %+v", rtu)
	}
}

func enipEvent(srcMAC byte, src, dst string, sport, dport uint16, cmd uint16, body ...byte) *models.NetworkEvent {
	evt := modbusEvent(srcMAC, src, dst, sport, dport, 0)
	evt.L7Payload = [models.L7PayloadSize]byte{}
	h := make([]byte, 24)
	binary.LittleEndian.PutUint16(h[0:2], cmd)
	binary.LittleEndian.PutUint16(h[2:4], uint16(len(body)))
	copy(evt.L7Payload[:], append(h, body...))
	return evt
}

func TestTrackEvent_ENIPWriteResetAndIdentity(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	cpf := func(cip ...byte) []byte {
		return append([]byte{0, 0, 0, 0, 0x0A, 0, 2, 0, 0, 0, 0, 0, 0xB2, 0, byte(len(cip)), 0}, cip...)
	}
	nm.TrackEvent(enipEvent(1, "10.0.0.9", "10.0.0.80", 50000, 44818, 0x6F, cpf(0x4D, 0x03, 0x91, 0x04, 'P', 'u', 'm', 'p', 0xC4, 0, 1, 0, 0, 0, 0, 0)...))
	nm.TrackEvent(enipEvent(1, "10.0.0.9", "10.0.0.80", 50000, 44818, 0x6F, cpf(0x05, 0x02, 0x20, 0x01, 0x24, 0x01)...))

	// ListIdentity reply from the PLC.
	d := make([]byte, 33)
	d[18], d[20], d[24], d[25] = 1, 0x0E, 33, 11
	binary.LittleEndian.PutUint32(d[28:], 0x00ABCDEF)
	name := "1769-L33ER"
	d[32] = byte(len(name))
	d = append(d, name...)
	nm.TrackEvent(enipEvent(8, "10.0.0.80", "10.0.0.9", 44818, 50000, 0x63, append([]byte{1, 0, 0x0C, 0, byte(len(d)), 0}, d...)...))

	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	if got[alerts.RuleENIPWrite].Severity != "medium" || got[alerts.RuleENIPWrite].Message != "EtherNet/IP write_tag from 10.0.0.9 to 10.0.0.80" {
		t.Fatalf("write alert = %+v", got[alerts.RuleENIPWrite])
	}
	if got[alerts.RuleENIPControl].Severity != "high" || got[alerts.RuleENIPControl].Message != "EtherNet/IP reset from 10.0.0.9 to 10.0.0.80" {
		t.Fatalf("control alert = %+v", got[alerts.RuleENIPControl])
	}
	plc := nm.GetStats()["02:00:00:00:00:08"]
	want := models.AssetInfo{Vendor: "Rockwell Automation", Model: "1769-L33ER", Firmware: "33.011", Serial: "00abcdef",
		DeviceType: "programmable logic controller", Source: "enip"}
	if plc.Asset == nil {
		t.Fatal("no asset recorded")
	}
	gotAsset := *plc.Asset
	gotAsset.UpdatedAt = time.Time{}
	if gotAsset != want {
		t.Fatalf("asset = %+v, want %+v", gotAsset, want)
	}
	// Snapshot must not alias the monitor's record.
	plc.Asset.Model = "changed"
	if nm.GetStats()["02:00:00:00:00:08"].Asset.Model != "1769-L33ER" {
		t.Fatal("asset snapshot shares state with the monitor")
	}
}

func TestIndustrialRuleTargets_CoverEveryConfiguredRule(t *testing.T) {
	cfg := alerts.DefaultConfig().Industrial
	for _, r := range cfg.Rules() {
		if r.ID == alerts.RuleAssetChanged {
			continue // raised from identity changes, not from a request
		}
		if _, ok := industrialRuleTargets[r.ID]; !ok {
			t.Errorf("rule %q has no target, it would never fire", r.ID)
		}
	}
}

func rawEvent(srcMAC byte, src, dst string, proto uint8, sport, dport uint16, payload []byte) *models.NetworkEvent {
	evt := modbusEvent(srcMAC, src, dst, sport, dport, 0)
	evt.Protocol = proto
	if proto == 17 {
		evt.EventType = models.EVENT_TYPE_UDP
	}
	evt.L7Payload = [models.L7PayloadSize]byte{}
	copy(evt.L7Payload[:], payload)
	return evt
}

func TestTrackEvent_FlagRules(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	uri := "http://opcfoundation.org/UA/SecurityPolicy#None"
	opn := append([]byte("OPNF"), 0, 0, 0, 0)
	body := append([]byte{0, 0, 0, 0, byte(len(uri)), 0, 0, 0}, uri...)
	binary.LittleEndian.PutUint32(opn[4:8], uint32(8+len(body)))
	nm.TrackEvent(rawEvent(1, "10.0.0.9", "10.0.0.90", 6, 50000, 4840, append(opn, body...)))

	connect := []byte{0x10, 0x14, 0x00, 0x04, 'M', 'Q', 'T', 'T', 4, 0x02, 0, 60, 0x00, 0x08, 's', 'e', 'n', 's', 'o', 'r', '-', '1'}
	nm.TrackEvent(rawEvent(2, "10.0.0.31", "10.0.0.95", 6, 50001, 1883, connect))

	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	if want := "OPC UA open_secure_channel from 10.0.0.9 to 10.0.0.90 (security policy None), no message security"; got[alerts.RuleOPCUAInsecure].Message != want {
		t.Fatalf("opcua alert = %q, want %q", got[alerts.RuleOPCUAInsecure].Message, want)
	}
	if want := "MQTT connect from 10.0.0.31 to 10.0.0.95 (client sensor-1), no username"; got[alerts.RuleMQTTAnonymous].Message != want {
		t.Fatalf("mqtt alert = %q, want %q", got[alerts.RuleMQTTAnonymous].Message, want)
	}
	if len(got) != 2 {
		t.Fatalf("alerts = %+v", got)
	}
}

func TestTrackEvent_BACnetIAmAndIEC104Command(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	iam := []byte{0x81, 0x0B, 0x00, 0x14, 0x01, 0x00, 0x10, 0x00, 0xC4, 0x02, 0x00, 0x00, 0x2A, 0x22, 0x05, 0xC4, 0x91, 0x00, 0x21, 0x07}
	nm.TrackEvent(rawEvent(3, "10.0.0.40", "10.0.0.255", 17, 47808, 47808, iam))
	dcc := []byte{0x81, 0x0A, 0x00, 0x0A, 0x01, 0x04, 0x00, 0x05, 0x01, 0x11}
	nm.TrackEvent(rawEvent(1, "10.0.0.9", "10.0.0.40", 17, 47808, 47808, dcc))
	cmd := []byte{0x68, 0x0E, 0x02, 0x00, 0x04, 0x00, 45, 0x01, 0x06, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x81}
	nm.TrackEvent(rawEvent(1, "10.0.0.9", "10.0.0.60", 6, 50000, 2404, cmd))

	ahu := nm.GetStats()["02:00:00:00:00:03"]
	if ahu.Asset == nil || ahu.Asset.Model != "device 42" || ahu.Asset.Vendor != "BACnet vendor 7" || ahu.Asset.Source != "bacnet" {
		t.Fatalf("bacnet asset = %+v", ahu.Asset)
	}
	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	if got[alerts.RuleBACnetControl].Message != "BACnet device_communication_control from 10.0.0.9 to 10.0.0.40" {
		t.Fatalf("bacnet alert = %+v", got[alerts.RuleBACnetControl])
	}
	if got[alerts.RuleIEC104Control].Message != "IEC 104 single_command from 10.0.0.9 to 10.0.0.60 (common address 7)" {
		t.Fatalf("iec104 alert = %+v", got[alerts.RuleIEC104Control])
	}
}

func TestAlerts_CarryATTACKTechniques(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 3))
	nm.RecordAlert(models.AlertEvent{DeviceMAC: "02:00:00:00:00:02", Rule: "policy:r-1", Severity: "low", Message: "hit"})

	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	w := got[alerts.RuleModbusWrite].Techniques
	if len(w) != 2 || w[0] != (models.Technique{ID: "T0855", Name: "Unauthorized Command Message"}) || w[1].ID != "T0836" {
		t.Fatalf("modbus_write techniques = %+v", w)
	}
	if got["policy:r-1"].Techniques != nil {
		t.Fatalf("policy hit techniques = %+v", got["policy:r-1"].Techniques)
	}
	// The mapping table must not be shared with stored alerts.
	w[0].Name = "changed"
	if alerts.TechniquesFor(alerts.RuleModbusWrite)[0].Name != "Unauthorized Command Message" {
		t.Fatal("alert techniques alias the mapping table")
	}
	if techniqueLabels(nil) != nil || techniqueLabels(w)[1] != "T0836 Modify Parameter" {
		t.Fatalf("labels = %v", techniqueLabels(w))
	}
}

func TestAlertHook_SetsCaptureID(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	var seen []string
	nm.SetAlertHook(func(a models.AlertEvent) string {
		seen = append(seen, a.Rule)
		if a.Severity != "high" {
			return ""
		}
		return "0123456789abcdef"
	})
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 3))
	nm.RecordAlert(models.AlertEvent{DeviceMAC: "02:00:00:00:00:02", Rule: "policy:r-1", Severity: "low"})
	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	if got[alerts.RuleModbusWrite].CaptureID != "0123456789abcdef" || got["policy:r-1"].CaptureID != "" || len(seen) != 2 {
		t.Fatalf("alerts = %+v seen = %v", got, seen)
	}
}

func profinetEvent(srcMAC, dstMAC byte, dcp []byte) *models.NetworkEvent {
	evt := &models.NetworkEvent{
		EventType: models.EVENT_TYPE_PROFINET,
		SrcMac:    [6]byte{0x02, 0, 0, 0, 0, srcMAC},
		DstMac:    [6]byte{0x02, 0, 0, 0, 0, dstMAC},
	}
	copy(evt.L7Payload[:], dcp)
	return evt
}

// dcpSet builds a DCP Set request with one block (BlockQualifier first).
func dcpPayload(frameID uint16, service, stype, opt, sub byte, value ...byte) []byte {
	data := append([]byte{0, 0}, value...)
	block := []byte{opt, sub, byte(len(data) >> 8), byte(len(data))}
	block = append(block, data...)
	if len(data)%2 == 1 {
		block = append(block, 0)
	}
	p := []byte{byte(frameID >> 8), byte(frameID), service, stype, 0, 0, 0, 1, 0, 0, byte(len(block) >> 8), byte(len(block))}
	return append(p, block...)
}

func TestTrackEvent_ProfinetDCP(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	// The station already has an IP from other traffic; DCP must not erase it.
	nm.TrackEvent(modbusEvent(9, "10.20.0.50", "10.20.0.10", 502, 50000, 1, 0x03, 2, 0, 7))
	nm.TrackEvent(profinetEvent(9, 0xFF, dcpPayload(0xFEFF, 3, 1, 2, 1, []byte("ET 200SP")...)))
	nm.TrackEvent(profinetEvent(1, 9, dcpPayload(0xFEFD, 2, 0, 2, 2, []byte("rogue")...)))
	nm.TrackEvent(profinetEvent(1, 9, dcpPayload(0xFEFD, 2, 0, 5, 6, 0, 2)))

	station := nm.GetStats()["02:00:00:00:00:09"]
	if station.IP != "10.20.0.50" {
		t.Fatalf("station IP = %q", station.IP)
	}
	if station.Asset == nil || station.Asset.Model != "ET 200SP" || station.Asset.Source != "profinet" {
		t.Fatalf("asset = %+v", station.Asset)
	}
	got := map[string]models.AlertEvent{}
	for _, a := range nm.GetAlerts() {
		got[a.Rule] = a
	}
	if want := "PROFINET DCP set_name from 02:00:00:00:00:01 to 02:00:00:00:00:09 (new name rogue)"; got[alerts.RuleProfinetWrite].Message != want {
		t.Fatalf("write alert = %q, want %q", got[alerts.RuleProfinetWrite].Message, want)
	}
	if got[alerts.RuleProfinetControl].Message != "PROFINET DCP set_factory_reset from 02:00:00:00:00:01 to 02:00:00:00:00:09" {
		t.Fatalf("control alert = %+v", got[alerts.RuleProfinetControl])
	}
	if techs := got[alerts.RuleProfinetControl].Techniques; len(techs) != 2 || techs[1].ID != "T0816" {
		t.Fatalf("techniques = %+v", techs)
	}
	tool := nm.GetStats()["02:00:00:00:00:01"].Industrial["profinet"]
	if tool == nil || tool.Operations["write"] != 1 || tool.Operations["control"] != 1 || tool.Peers[0] != "02:00:00:00:00:09" {
		t.Fatalf("engineering tool stats = %+v", tool)
	}
	// Not decodable as DCP: counted as traffic, nothing industrial.
	nm.TrackEvent(profinetEvent(3, 0xFF, []byte{0x80, 0x00}))
	if d := nm.GetStats()["02:00:00:00:00:03"]; d == nil || d.Industrial != nil || d.TrafficTypeCounts[models.TrafficProfinetDCP] != 1 {
		t.Fatalf("undecodable frame device = %+v", d)
	}
}

func TestTrackEvent_ProfinetAllowedMAC(t *testing.T) {
	nm := newIndustrialMonitor(t, func(c *alerts.IndustrialConfig) {
		c.ProfinetWrite.AllowedSources = []string{"02:00:00:00:00:01", "10.0.0.0/8"}
	})
	nm.TrackEvent(profinetEvent(1, 9, dcpPayload(0xFEFD, 2, 0, 2, 2, []byte("ok")...)))
	nm.TrackEvent(profinetEvent(2, 9, dcpPayload(0xFEFD, 2, 0, 2, 2, []byte("bad")...)))
	var who []string
	for _, a := range nm.GetAlerts() {
		if a.Rule == alerts.RuleProfinetWrite {
			who = append(who, a.DeviceMAC)
		}
	}
	if len(who) != 1 || who[0] != "02:00:00:00:00:02" {
		t.Fatalf("alerts from %v, want only the unlisted station", who)
	}
}

// writeLimitConfig allows 10.0.0.9 and 10.0.0.8 to write, and limits .9 to
// holding registers 100-119 and coils 0-7 on unit 1.
func writeLimitConfig(c *alerts.IndustrialConfig) {
	unit := uint8(1)
	c.ModbusWrite.AllowedSources = []string{"10.0.0.9", "10.0.0.8"}
	c.ModbusWrite.AllowedWrites = []alerts.AllowedWrite{
		{Source: "10.0.0.9", Unit: &unit, HoldingRegisters: []string{"110-119"}, Coils: []string{"0-7"}},
		{Source: "10.0.0.9", Unit: &unit, HoldingRegisters: []string{"100-109"}},
	}
}

func TestTrackEvent_ModbusAllowedWrites(t *testing.T) {
	tests := []struct {
		name  string
		unit  byte
		pdu   []byte
		alert bool
	}{
		{"register first address", 1, []byte{0x06, 0, 100, 0, 1}, false},
		{"register last address", 1, []byte{0x06, 0, 119, 0, 1}, false},
		{"register below", 1, []byte{0x06, 0, 99, 0, 1}, true},
		{"register above", 1, []byte{0x06, 0, 120, 0, 1}, true},
		{"spans adjacent entries", 1, []byte{0x10, 0, 105, 0, 10}, false},
		{"partly outside", 1, []byte{0x10, 0, 118, 0, 3}, true},
		{"zero count", 1, []byte{0x10, 0, 100, 0, 0}, true},
		{"truncated request", 1, []byte{0x10, 0, 100}, true},
		{"coil inside", 1, []byte{0x05, 0, 7, 0xFF, 0}, false},
		{"coil outside", 1, []byte{0x05, 0, 8, 0xFF, 0}, true},
		{"coils inside", 1, []byte{0x0F, 0, 0, 0, 8, 1, 0xFF}, false},
		{"coils outside", 1, []byte{0x0F, 0, 0, 0, 9, 2, 0xFF, 1}, true},
		{"coil at a register address", 1, []byte{0x05, 0, 100, 0xFF, 0}, true},
		{"mask write inside", 1, []byte{0x16, 0, 100, 0, 0, 0, 0}, false},
		{"mask write outside", 1, []byte{0x16, 0, 120, 0, 0, 0, 0}, true},
		{"fc23 reads outside, writes inside", 1, []byte{0x17, 0, 0, 0, 1, 0, 100, 0, 1, 2, 0, 1}, false},
		{"fc23 reads inside, writes outside", 1, []byte{0x17, 0, 100, 0, 1, 0, 0, 0, 1, 2, 0, 1}, true},
		{"write file record", 1, []byte{0x15, 9, 6, 0, 4, 0, 7, 0, 1, 0, 1}, true},
		{"other unit", 2, []byte{0x06, 0, 100, 0, 1}, true},
		{"broadcast unit", 0, []byte{0x06, 0, 100, 0, 1}, true},
		{"read", 1, []byte{0x03, 0, 0, 0, 1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nm := newIndustrialMonitor(t, writeLimitConfig)
			nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, tt.unit, tt.pdu...))
			if got := industrialAlerts(nm); (len(got) == 1) != tt.alert || len(got) > 1 {
				t.Fatalf("alerts = %+v, want alert %v", got, tt.alert)
			}
		})
	}
}

func TestTrackEvent_ModbusAllowedWritesScope(t *testing.T) {
	// An allowed source without an entry keeps today's behaviour.
	nm := newIndustrialMonitor(t, writeLimitConfig)
	nm.TrackEvent(modbusEvent(2, "10.0.0.8", "10.0.0.5", 50000, 502, 9, 0x06, 0xFF, 0xFF, 0, 1))
	if got := industrialAlerts(nm); len(got) != 0 {
		t.Fatalf("source without ranges alerted: %+v", got)
	}

	toOnePLC := func(c *alerts.IndustrialConfig) {
		c.ModbusWrite.AllowedSources = []string{"10.0.0.0/24"}
		c.ModbusWrite.AllowedWrites = []alerts.AllowedWrite{
			{Source: "10.0.0.9", Destination: "10.0.0.5", HoldingRegisters: []string{"65535", "0-10"}},
		}
	}
	nm = newIndustrialMonitor(t, toOnePLC)
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 3, 0x06, 0, 5, 0, 1))
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 3, 0x06, 0xFF, 0xFF, 0, 1))
	if got := industrialAlerts(nm); len(got) != 0 {
		t.Fatalf("in-range writes alerted: %+v", got)
	}
	// Running past the last address is not covered by a range at 0.
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 3, 0x10, 0xFF, 0xFF, 0, 2))
	// No entry covers this target.
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.6", 50000, 502, 3, 0x06, 0, 5, 0, 1))
	if got := industrialAlerts(nm); len(got) != 2 {
		t.Fatalf("alerts = %+v, want 2", got)
	}
}

func TestTrackEvent_ModbusAllowedWritesRealert(t *testing.T) {
	nm := newIndustrialMonitor(t, writeLimitConfig)
	send := func(src string, pdu ...byte) {
		nm.TrackEvent(modbusEvent(1, src, "10.0.0.5", 50000, 502, 1, pdu...))
	}
	send("10.0.0.9", 0x06, 0, 200, 0, 1)
	send("10.0.0.9", 0x06, 0, 200, 0, 2) // same range, new value
	got := industrialAlerts(nm)
	want := "Modbus write_single_register from 10.0.0.9 to 10.0.0.5 unit 1, address 200 count 1, outside allowed_writes"
	if len(got) != 1 || got[0].Message != want {
		t.Fatalf("alerts = %+v, want one %q", got, want)
	}
	send("10.0.0.9", 0x06, 0, 201, 0, 1)    // other range
	send("10.0.0.9", 0x05, 0, 200, 0xFF, 0) // same numbers, other table
	if got := industrialAlerts(nm); len(got) != 3 {
		t.Fatalf("alerts = %+v, want 3", got)
	}
	send("10.0.0.9", 0x10, 0, 200, 0, 2) // same start, longer range
	if got := industrialAlerts(nm); len(got) != 4 {
		t.Fatalf("alerts = %+v, want 4", got)
	}

	// Sources that are not allowed at all keep one alert per target and unit.
	nm = newIndustrialMonitor(t, writeLimitConfig)
	send("10.0.0.7", 0x06, 0, 200, 0, 1)
	send("10.0.0.7", 0x06, 0, 201, 0, 1)
	if got := industrialAlerts(nm); len(got) != 1 || strings.Contains(got[0].Message, "allowed_writes") {
		t.Fatalf("alerts = %+v, want one plain alert", got)
	}
}

func TestTrackEvent_ModbusAllowedWritesRealertPerSource(t *testing.T) {
	// Two hosts behind one router share a MAC.
	nm := newIndustrialMonitor(t, func(c *alerts.IndustrialConfig) {
		c.ModbusWrite.AllowedSources = []string{"10.0.0.0/24"}
		c.ModbusWrite.AllowedWrites = []alerts.AllowedWrite{{Source: "10.0.0.0/24", Coils: []string{"0"}}}
	})
	nm.TrackEvent(modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 1))
	nm.TrackEvent(modbusEvent(1, "10.0.0.8", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 1))
	if got := industrialAlerts(nm); len(got) != 2 {
		t.Fatalf("alerts = %+v, want one per source", got)
	}
}

func TestOutsideAllowedWrites_IPv4Mapped(t *testing.T) {
	cfg := alerts.DefaultConfig().Industrial.ModbusWrite
	cfg.AllowedSources = []string{"10.0.0.9"}
	cfg.AllowedWrites = []alerts.AllowedWrite{{Source: "10.0.0.9", Destination: "10.0.0.5", HoldingRegisters: []string{"100"}}}
	rule := &industrialRule{writes: cfg.WriteLimits()}
	msg := industrial.Message{Function: 6, HasRange: true, Address: 100, Quantity: 1}

	if rule.outsideAllowedWrites(msg, "::ffff:10.0.0.9", "::ffff:10.0.0.5") {
		t.Fatal("listed address reported outside")
	}
	msg.Address = 101
	if !rule.outsideAllowedWrites(msg, "::ffff:10.0.0.9", "::ffff:10.0.0.5") {
		t.Fatal("unlisted address allowed for a mapped source")
	}
}

// modbusSegment is modbusEvent with the TCP fields the TC program fills in.
func modbusSegment(seq uint32, flags uint8, payload []byte) *models.NetworkEvent {
	evt := modbusEvent(1, "10.0.0.9", "10.0.0.5", 50000, 502, 1)
	clear(evt.L7Payload[:])
	copy(evt.L7Payload[:], payload)
	evt.TCPSeq, evt.PayloadLen, evt.TCPFlags = seq, uint32(len(payload)), flags
	return evt
}

// The TC program labels packets from ports 80, 443, 8080 and 8443 by
// content; transaction id 0x1603 looks like a TLS record.
func TestTrackEvent_ModbusWriteAlertsWhateverTheLabel(t *testing.T) {
	for _, label := range []uint8{models.EVENT_TYPE_TCP, models.EVENT_TYPE_TLS, models.EVENT_TYPE_HTTP} {
		nm := newIndustrialMonitor(t, nil)
		evt := modbusEvent(1, "10.0.0.9", "10.0.0.5", 8443, 502, 1, 0x06, 0x01, 0xF4, 0, 1)
		evt.L7Payload[0], evt.L7Payload[1] = 0x16, 0x03
		evt.EventType = label
		nm.TrackEvent(evt)
		if got := industrialAlerts(nm); len(got) != 1 {
			t.Errorf("event type %d: alerts = %+v, want 1", label, got)
		}
	}
}

func TestTrackEvent_ModbusSplitAndPackedWrites(t *testing.T) {
	read := []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}
	write := []byte{0, 2, 0, 0, 0, 6, 1, 6, 0x01, 0xF4, 0, 1}
	const want = "Modbus write_single_register from 10.0.0.9 to 10.0.0.5 unit 1, address 500 count 1"
	tests := map[string][]*models.NetworkEvent{
		"split in the header":    {modbusSegment(10, 0x18, write[:7]), modbusSegment(17, 0x18, write[7:])},
		"split before the range": {modbusSegment(10, 0x18, write[:8]), modbusSegment(18, 0x18, write[8:])},
		"behind a read":          {modbusSegment(10, 0x18, append(read, write...))},
		"after a stale connection": {
			modbusSegment(17, 0x18, write[:7]), modbusSegment(9, 0x02, nil), modbusSegment(10, 0x18, write)},
	}
	for name, evts := range tests {
		t.Run(name, func(t *testing.T) {
			nm := newIndustrialMonitor(t, nil)
			for _, e := range evts {
				nm.TrackEvent(e)
			}
			if got := industrialAlerts(nm); len(got) != 1 || got[0].Message != want {
				t.Fatalf("alerts = %+v, want one %q", got, want)
			}
		})
	}
}

func TestAppendAlert_FloodKeepsOtherAlerts(t *testing.T) {
	nm := newIndustrialMonitor(t, nil)
	nm.TrackEvent(modbusEvent(2, "10.0.0.66", "10.0.0.5", 50000, 502, 1, 0x06, 0, 1, 0, 1))
	for i := range maxAlerts + 100 {
		nm.TrackEvent(modbusEvent(1, "10.0.0.9", fmt.Sprintf("10.0.1.%d", i/256), 50000, 502, byte(i), 0x06, 0, 1, 0, 1))
	}
	got := nm.GetAlerts()
	if len(got) != maxAlerts {
		t.Fatalf("%d alerts held, want %d", len(got), maxAlerts)
	}
	victim, newest := false, false
	last := fmt.Sprintf("to 10.0.1.%d unit %d,", (maxAlerts+99)/256, (maxAlerts+99)%256)
	for _, a := range got {
		victim = victim || a.DeviceMAC == "02:00:00:00:00:02"
		newest = newest || strings.Contains(a.Message, last)
	}
	if !victim || !newest {
		t.Fatalf("other device's alert kept = %v, newest alert kept = %v", victim, newest)
	}
}

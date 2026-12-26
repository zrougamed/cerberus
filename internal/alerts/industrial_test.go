package alerts

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestDefaultConfig_IndustrialRulesOn(t *testing.T) {
	t.Parallel()
	c := DefaultConfig().Industrial
	for name, r := range map[string]IndustrialRule{"write": c.ModbusWrite, "diagnostic": c.ModbusDiagnostic} {
		if !r.Enabled || r.Severity != "high" || r.RealertSeconds != defaultIndustrialRealertSeconds || len(r.AllowedSources) != 0 {
			t.Fatalf("%s default = %+v", name, r)
		}
	}
}

func TestParse_IndustrialOverlay(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]byte(`
industrial:
  modbus_write:
    severity: medium
    allowed_sources: ["10.0.0.10", "10.0.1.0/24"]
    realert_seconds: 120
  modbus_diagnostic:
    enabled: false
`), ".yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	w := cfg.Industrial.ModbusWrite
	if !w.Enabled || w.Severity != "medium" || w.RealertSeconds != 120 || len(w.AllowedSources) != 2 {
		t.Fatalf("modbus_write = %+v", w)
	}
	if cfg.Industrial.ModbusDiagnostic.Enabled {
		t.Fatal("modbus_diagnostic should be disabled")
	}
	if cfg.Industrial.ModbusDiagnostic.Severity != "high" {
		t.Fatal("omitted fields must keep their defaults")
	}
}

func TestParse_IndustrialOmittedKeepsDefaults(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]byte(`{"target_history_size": 30}`), ".json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got, want := cfg.Industrial.ModbusWrite, DefaultConfig().Industrial.ModbusWrite
	if got.Enabled != want.Enabled || got.Severity != want.Severity ||
		got.RealertSeconds != want.RealertSeconds || len(got.AllowedSources) != 0 {
		t.Fatalf("industrial changed: %+v", cfg.Industrial)
	}
}

func TestParse_IndustrialValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, yaml, want string
	}{
		{"bad severity", "industrial:\n  modbus_write:\n    severity: critical\n", "unknown severity"},
		{"negative realert", "industrial:\n  modbus_diagnostic:\n    realert_seconds: -1\n", "realert_seconds"},
		{"bad source", "industrial:\n  modbus_write:\n    allowed_sources: [\"plc-01\"]\n", "allowed_sources"},
		{"bad cidr", "industrial:\n  modbus_write:\n    allowed_sources: [\"10.0.0.0/40\"]\n", "allowed_sources"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tt.yaml), ".yaml")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestParse_DisabledIndustrialRuleSkipsValidation(t *testing.T) {
	t.Parallel()
	_, err := Parse([]byte("industrial:\n  modbus_write:\n    enabled: false\n    severity: nonsense\n"), ".yaml")
	if err != nil {
		t.Fatalf("disabled rule should not be validated: %v", err)
	}
}

func TestIndustrialRule_SourcePrefixes(t *testing.T) {
	t.Parallel()
	r := IndustrialRule{AllowedSources: []string{"10.0.0.10", "10.0.1.0/24", "2001:db8::/32", "junk"}}
	got := r.SourcePrefixes()
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.10/32"),
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if len(got) != len(want) {
		t.Fatalf("prefixes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("prefixes = %v, want %v", got, want)
		}
	}
}

func TestIndustrialRules_CoverEveryField(t *testing.T) {
	t.Parallel()
	c := DefaultConfig().Industrial
	ids := map[string]bool{}
	for _, r := range c.Rules() {
		if r.Rule == nil || ids[r.ID] {
			t.Fatalf("bad or duplicate rule %q", r.ID)
		}
		ids[r.ID] = true
	}
	// Every IndustrialRule field must be reachable through Rules(), or
	// it would be neither validated nor merged from the file.
	if n := reflect.TypeOf(c).NumField(); len(ids) != n {
		t.Fatalf("Rules() lists %d rules, IndustrialConfig has %d fields", len(ids), n)
	}
	if c.S7Write.Severity != "medium" || c.S7Control.Severity != "high" || c.S7Program.Severity != "high" {
		t.Fatalf("S7 defaults = %+v %+v %+v", c.S7Write, c.S7Control, c.S7Program)
	}
}

func TestParse_S7Overlay(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]byte("industrial:\n  s7_write:\n    enabled: false\n  s7_program:\n    allowed_sources: [\"10.0.5.0/28\"]\n"), ".yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.Industrial.S7Write.Enabled || len(cfg.Industrial.S7Program.AllowedSources) != 1 || !cfg.Industrial.S7Control.Enabled {
		t.Fatalf("industrial = %+v", cfg.Industrial)
	}
}

func TestParse_IndustrialUnknownRuleRejected(t *testing.T) {
	t.Parallel()
	_, err := Parse([]byte("industrial:\n  modbus_writes:\n    enabled: false\n"), ".yaml")
	if err == nil || !strings.Contains(err.Error(), `unknown rule "modbus_writes"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestIndustrialRule_MACAllowList(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]byte("industrial:\n  profinet_write:\n    allowed_sources: [\"00:1B:1B:AA:BB:CC\", \"10.0.0.1\"]\n"), ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Industrial.ProfinetWrite
	if macs := r.SourceMACs(); len(macs) != 1 || macs[0] != "00:1b:1b:aa:bb:cc" {
		t.Fatalf("macs = %v", macs)
	}
	if len(r.SourcePrefixes()) != 1 {
		t.Fatalf("prefixes = %v", r.SourcePrefixes())
	}
	if _, err := Parse([]byte("industrial:\n  profinet_write:\n    allowed_sources: [\"plc-01\"]\n"), ".yaml"); err == nil ||
		!strings.Contains(err.Error(), "MAC addresses are also accepted") {
		t.Fatalf("err = %v", err)
	}
}

func TestParse_AllowedWrites(t *testing.T) {
	t.Parallel()
	for ext, doc := range map[string]string{
		".yaml": `
industrial:
  modbus_write:
    allowed_sources: ["10.0.0.0/24"]
    allowed_writes:
      - source: 10.0.0.9
        destination: 10.0.0.5
        unit: 0
        holding_registers: ["100-119", " 7 "]
      - source: 10.0.0.0/16
        coils: ["0-65535"]
`,
		".json": `{"industrial":{"modbus_write":{"allowed_sources":["10.0.0.0/24"],"allowed_writes":[
			{"source":"10.0.0.9","destination":"10.0.0.5","unit":0,"holding_registers":["100-119"," 7 "]},
			{"source":"10.0.0.0/16","coils":["0-65535"]}]}}}`,
	} {
		cfg, err := Parse([]byte(doc), ext)
		if err != nil {
			t.Fatalf("%s: %v", ext, err)
		}
		got := cfg.Industrial.ModbusWrite.WriteLimits()
		if len(got) != 2 {
			t.Fatalf("%s: limits = %+v", ext, got)
		}
		if got[0].Unit == nil || *got[0].Unit != 0 || got[1].Unit != nil {
			t.Fatalf("%s: unit 0 and unset must differ: %+v", ext, got)
		}
		want := []AddressRange{{First: 100, Last: 119}, {First: 7, Last: 7}}
		if !reflect.DeepEqual(got[0].HoldingRegisters, want) || got[0].Destination.String() != "10.0.0.5/32" || got[1].Destination.IsValid() {
			t.Fatalf("%s: limits = %+v", ext, got)
		}
	}
}

func TestParse_AllowedWritesValidation(t *testing.T) {
	t.Parallel()
	const ok = `source: 10.0.0.9, coils: ["1"]`
	tests := []struct {
		name, rule, entry, want string
	}{
		{"no source", "modbus_write", `coils: ["1"]`, "source"},
		{"bad source", "modbus_write", `source: plc-01, coils: ["1"]`, "source"},
		{"mac source", "modbus_write", `source: "00:1b:1b:aa:bb:cc", coils: ["1"]`, "source"},
		{"mistyped source", "modbus_write", `source: 10.0.0.90, coils: ["1"]`, "not in allowed_sources"},
		{"mapped cidr", "modbus_write", `source: "::ffff:10.0.0.0/120", coils: ["1"]`, "IPv4-mapped"},
		{"mapped destination", "modbus_write", ok + `, destination: "::ffff:10.0.0.0/120"`, "IPv4-mapped"},
		{"bad destination", "modbus_write", ok + `, destination: plc`, "destination"},
		{"no ranges", "modbus_write", `source: 10.0.0.9`, "at least one range"},
		{"reversed", "modbus_write", `source: 10.0.0.9, coils: ["119-100"]`, "zero-based"},
		{"too big", "modbus_write", `source: 10.0.0.9, coils: ["65536"]`, "zero-based"},
		{"not a number", "modbus_write", `source: 10.0.0.9, holding_registers: ["abc"]`, "zero-based"},
		{"open range", "modbus_write", `source: 10.0.0.9, holding_registers: ["9-"]`, "zero-based"},
		{"unit too big", "modbus_write", ok + `, unit: 256`, "parse alerts config"},
		{"other rule", "modbus_diagnostic", ok, "only supported on modbus_write"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := "industrial:\n  " + tt.rule + ":\n    allowed_sources: [10.0.0.9]\n    allowed_writes: [{" + tt.entry + "}]\n"
			_, err := Parse([]byte(doc), ".yaml")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
	// A misplaced key is reported even when the rule is off.
	_, err := Parse([]byte("industrial:\n  s7_write:\n    enabled: false\n    allowed_writes: [{"+ok+"}]\n"), ".yaml")
	if err == nil || !strings.Contains(err.Error(), "only supported on modbus_write") {
		t.Fatalf("err = %v", err)
	}
}

func TestParse_IndustrialUnknownFieldRejected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, ext, doc string
		bad            bool
	}{
		{"yaml typo", ".yaml", "industrial:\n  modbus_write:\n    allowed_source: [10.0.0.9]\n", true},
		{"allowed_writes typo", ".yaml", "industrial:\n  modbus_write:\n    allowed_sources: [10.0.0.9]\n    allowed_write: [{source: 10.0.0.9, coils: ['1']}]\n", true},
		{"allowed_writes entry typo", ".yaml", "industrial:\n  modbus_write:\n    allowed_sources: [10.0.0.9]\n    allowed_writes: [{source: 10.0.0.9, destinaton: 10.0.0.5, coils: ['1']}]\n", true},
		{"json typo", ".json", `{"industrial":{"modbus_write":{"allowed_source":["10.0.0.9"]}}}`, true},
		{"json typo, other case", ".json", `{"Industrial":{"modbus_write":{"allowed_source":["10.0.0.9"]}}}`, true},
		{"yaml valid with anchor", ".yaml", "x-scada: &s [10.0.0.9]\nindustrial:\n  modbus_write:\n    allowed_sources: *s\n", false},
		{"yaml unknown key elsewhere", ".yaml", "anomaly:\n  whatever: 1\nindustrial:\n  modbus_write:\n    severity: low\n", false},
		{"json unknown key elsewhere", ".json", `{"whatever":1,"industrial":{"modbus_write":{"severity":"low"}}}`, false},
		{"empty yaml", ".yaml", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tt.doc), tt.ext)
			if tt.bad != (err != nil) || tt.bad && !strings.Contains(err.Error(), "industrial: ") {
				t.Fatalf("err = %v, want error %v", err, tt.bad)
			}
		})
	}
}

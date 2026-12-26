package alerts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule ids raised by the industrial protocol decoders.
const (
	RuleModbusWrite      = "modbus_write"
	RuleModbusDiagnostic = "modbus_diagnostic"
	RuleS7Write          = "s7_write"
	RuleS7Control        = "s7_control"
	RuleS7Program        = "s7_program"
	RuleDNP3Control      = "dnp3_control"
	RuleDNP3Diagnostic   = "dnp3_diagnostic"
	RuleENIPWrite        = "enip_write"
	RuleENIPControl      = "enip_control"
	RuleBACnetWrite      = "bacnet_write"
	RuleBACnetControl    = "bacnet_control"
	RuleIEC104Control    = "iec104_control"
	RuleIEC104Diagnostic = "iec104_diagnostic"
	RuleOPCUAWrite       = "opcua_write"
	RuleOPCUAInsecure    = "opcua_insecure"
	RuleMQTTAnonymous    = "mqtt_anonymous"
	// RuleAssetChanged fires when a device reports a different model,
	// firmware or serial than before. Only enabled and severity apply.
	RuleAssetChanged = "asset_changed"
	// PROFINET DCP Set: renaming a station or changing its address takes
	// it off its controller; a factory reset wipes its configuration.
	RuleProfinetWrite   = "profinet_write"
	RuleProfinetControl = "profinet_control"
)

// defaultIndustrialRealertSeconds keeps a polling SCADA master that writes
// every few seconds from producing more than one alert an hour per target.
const defaultIndustrialRealertSeconds = 3600

// IndustrialRule configures an alert raised from a decoded control-protocol
// operation.
type IndustrialRule struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Severity string `yaml:"severity" json:"severity"`
	// AllowedSources lists addresses or CIDRs (typically the SCADA server
	// and engineering workstations) whose operations are counted but not
	// alerted on, except writes outside AllowedWrites.
	AllowedSources []string `yaml:"allowed_sources" json:"allowed_sources"`
	// RealertSeconds is the minimum gap between two alerts for the same
	// source, target and unit, and for writes outside AllowedWrites also
	// the same table and range.
	RealertSeconds int `yaml:"realert_seconds" json:"realert_seconds"`
	// AllowedWrites optionally limits what allowed sources may write. Only
	// valid on modbus_write. A source that no entry matches is not limited.
	AllowedWrites []AllowedWrite `yaml:"allowed_writes" json:"allowed_writes"`
}

// AllowedWrite lists the addresses a source may write. Ranges are
// zero-based protocol addresses ("100-119" or "100"), not 4xxxx notation.
type AllowedWrite struct {
	Source           string   `yaml:"source" json:"source"`           // IP or CIDR
	Destination      string   `yaml:"destination" json:"destination"` // IP or CIDR; empty matches any
	Unit             *uint8   `yaml:"unit" json:"unit"`               // nil matches any; 0 is a unit id
	Coils            []string `yaml:"coils" json:"coils"`
	HoldingRegisters []string `yaml:"holding_registers" json:"holding_registers"`
}

// AddressRange is an inclusive range of coil or register addresses.
type AddressRange struct{ First, Last uint16 }

// WriteLimit is a parsed AllowedWrite. An invalid (zero) Destination and a
// nil Unit match any.
type WriteLimit struct {
	Source, Destination     netip.Prefix
	Unit                    *uint8
	Coils, HoldingRegisters []AddressRange
}

func parseAddressRange(s string) (AddressRange, error) {
	first, last, isRange := strings.Cut(s, "-")
	if !isRange {
		last = first
	}
	a, errA := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
	b, errB := strconv.ParseUint(strings.TrimSpace(last), 10, 16)
	if errA != nil || errB != nil || a > b {
		return AddressRange{}, fmt.Errorf("%q is not a valid address or range; use zero-based protocol addresses 0-65535, like \"100\" or \"100-119\"", s)
	}
	return AddressRange{First: uint16(a), Last: uint16(b)}, nil
}

func parseAddressRanges(in []string) ([]AddressRange, error) {
	var out []AddressRange
	for _, s := range in {
		r, err := parseAddressRange(s)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// parseWritePrefix is parsePrefix without IPv4-mapped ranges. Packet
// addresses are matched unmapped, so such a range would never match.
func parseWritePrefix(s string) (netip.Prefix, error) {
	p, err := parsePrefix(s)
	if err == nil && p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is IPv4-mapped; write it as plain IPv4", s)
	}
	return p, err
}

func (w AllowedWrite) parse() (WriteLimit, error) {
	out := WriteLimit{Unit: w.Unit}
	var err error
	if out.Source, err = parseWritePrefix(w.Source); err != nil {
		return WriteLimit{}, fmt.Errorf("source: %w", err)
	}
	if w.Destination != "" {
		if out.Destination, err = parseWritePrefix(w.Destination); err != nil {
			return WriteLimit{}, fmt.Errorf("destination: %w", err)
		}
	}
	if out.Coils, err = parseAddressRanges(w.Coils); err != nil {
		return WriteLimit{}, fmt.Errorf("coils: %w", err)
	}
	if out.HoldingRegisters, err = parseAddressRanges(w.HoldingRegisters); err != nil {
		return WriteLimit{}, fmt.Errorf("holding_registers: %w", err)
	}
	if len(out.Coils) == 0 && len(out.HoldingRegisters) == 0 {
		return WriteLimit{}, errors.New("needs at least one range in coils or holding_registers")
	}
	return out, nil
}

// IndustrialConfig holds the alert rules for industrial protocols.
type IndustrialConfig struct {
	ModbusWrite      IndustrialRule `yaml:"modbus_write" json:"modbus_write"`
	ModbusDiagnostic IndustrialRule `yaml:"modbus_diagnostic" json:"modbus_diagnostic"`
	S7Write          IndustrialRule `yaml:"s7_write" json:"s7_write"`
	S7Control        IndustrialRule `yaml:"s7_control" json:"s7_control"`
	S7Program        IndustrialRule `yaml:"s7_program" json:"s7_program"`
	DNP3Control      IndustrialRule `yaml:"dnp3_control" json:"dnp3_control"`
	DNP3Diagnostic   IndustrialRule `yaml:"dnp3_diagnostic" json:"dnp3_diagnostic"`
	ENIPWrite        IndustrialRule `yaml:"enip_write" json:"enip_write"`
	ENIPControl      IndustrialRule `yaml:"enip_control" json:"enip_control"`
	BACnetWrite      IndustrialRule `yaml:"bacnet_write" json:"bacnet_write"`
	BACnetControl    IndustrialRule `yaml:"bacnet_control" json:"bacnet_control"`
	IEC104Control    IndustrialRule `yaml:"iec104_control" json:"iec104_control"`
	IEC104Diagnostic IndustrialRule `yaml:"iec104_diagnostic" json:"iec104_diagnostic"`
	OPCUAWrite       IndustrialRule `yaml:"opcua_write" json:"opcua_write"`
	OPCUAInsecure    IndustrialRule `yaml:"opcua_insecure" json:"opcua_insecure"`
	MQTTAnonymous    IndustrialRule `yaml:"mqtt_anonymous" json:"mqtt_anonymous"`
	AssetChanged     IndustrialRule `yaml:"asset_changed" json:"asset_changed"`
	ProfinetWrite    IndustrialRule `yaml:"profinet_write" json:"profinet_write"`
	ProfinetControl  IndustrialRule `yaml:"profinet_control" json:"profinet_control"`
}

// NamedIndustrialRule pairs a rule with its id.
type NamedIndustrialRule struct {
	ID   string
	Rule *IndustrialRule
}

// Rules lists every industrial rule with its id, pointing into c.
func (c *IndustrialConfig) Rules() []NamedIndustrialRule {
	return []NamedIndustrialRule{
		{RuleModbusWrite, &c.ModbusWrite},
		{RuleModbusDiagnostic, &c.ModbusDiagnostic},
		{RuleS7Write, &c.S7Write},
		{RuleS7Control, &c.S7Control},
		{RuleS7Program, &c.S7Program},
		{RuleDNP3Control, &c.DNP3Control},
		{RuleDNP3Diagnostic, &c.DNP3Diagnostic},
		{RuleENIPWrite, &c.ENIPWrite},
		{RuleENIPControl, &c.ENIPControl},
		{RuleBACnetWrite, &c.BACnetWrite},
		{RuleBACnetControl, &c.BACnetControl},
		{RuleIEC104Control, &c.IEC104Control},
		{RuleIEC104Diagnostic, &c.IEC104Diagnostic},
		{RuleOPCUAWrite, &c.OPCUAWrite},
		{RuleOPCUAInsecure, &c.OPCUAInsecure},
		{RuleMQTTAnonymous, &c.MQTTAnonymous},
		{RuleAssetChanged, &c.AssetChanged},
		{RuleProfinetWrite, &c.ProfinetWrite},
		{RuleProfinetControl, &c.ProfinetControl},
	}
}

type industrialRuleOverlay struct {
	Enabled        *bool    `yaml:"enabled" json:"enabled"`
	Severity       *string  `yaml:"severity" json:"severity"`
	AllowedSources []string `yaml:"allowed_sources" json:"allowed_sources"`
	RealertSeconds *int     `yaml:"realert_seconds" json:"realert_seconds"`

	AllowedWrites []AllowedWrite `yaml:"allowed_writes" json:"allowed_writes"`
}

// industrialOverlay maps rule ids to their file settings. Unknown ids are
// rejected so a typo does not silently leave a rule at its default.
type industrialOverlay map[string]*industrialRuleOverlay

// checkIndustrialFieldsYAML rejects unknown fields inside the industrial
// section, where a misspelled key would silently widen what a rule trusts.
// Other sections keep ignoring unknown keys.
func checkIndustrialFieldsYAML(data []byte) error {
	var doc struct {
		Industrial industrialOverlay `yaml:"industrial"`
		Rest       map[string]any    `yaml:",inline"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("industrial: %w", err)
	}
	return nil
}

// checkIndustrialFieldsJSON is checkIndustrialFieldsYAML for JSON files.
func checkIndustrialFieldsJSON(data []byte) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	for key, raw := range doc {
		// encoding/json matches keys without regard to case.
		if !strings.EqualFold(key, "industrial") {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var section industrialOverlay
		if err := dec.Decode(&section); err != nil {
			return fmt.Errorf("industrial: %w", err)
		}
	}
	return nil
}

func defaultIndustrialConfig() IndustrialConfig {
	rule := func(severity string) IndustrialRule {
		return IndustrialRule{Enabled: true, Severity: severity, RealertSeconds: defaultIndustrialRealertSeconds}
	}
	return IndustrialConfig{
		ModbusWrite:      rule("high"),
		ModbusDiagnostic: rule("high"),
		// HMIs write tags all day; a write is worth a look, a stop or a
		// download is worth a page.
		S7Write:   rule("medium"),
		S7Control: rule("high"),
		S7Program: rule("high"),
		// Operate and restart commands come from the master only, and
		// rarely; anything else sending them is worth a page.
		DNP3Control:    rule("high"),
		DNP3Diagnostic: rule("high"),
		// Tag writes from HMIs are routine, like S7 write_var.
		ENIPWrite:   rule("medium"),
		ENIPControl: rule("high"),
		// Building systems write setpoints constantly; disabling a device's
		// communication or reinitialising it is rare and disruptive.
		BACnetWrite:   rule("medium"),
		BACnetControl: rule("high"),
		// IEC 104 commands come from the control centre only.
		IEC104Control:    rule("high"),
		IEC104Diagnostic: rule("high"),
		OPCUAWrite:       rule("medium"),
		OPCUAInsecure:    rule("medium"),
		MQTTAnonymous:    rule("medium"),
		// A firmware or model change on a controller is either planned
		// maintenance or someone swapping hardware; both deserve a look.
		AssetChanged: rule("high"),
		// Both take a running station off the network; engineering tools
		// do it during commissioning, nothing should in production.
		ProfinetWrite:   rule("high"),
		ProfinetControl: rule("high"),
	}
}

func mergeIndustrial(dst *IndustrialConfig, src industrialOverlay) error {
	rules := dst.Rules()
	known := make(map[string]*IndustrialRule, len(rules))
	for _, r := range rules {
		known[r.ID] = r.Rule
	}
	for id, o := range src {
		rule, ok := known[id]
		if !ok {
			return fmt.Errorf("industrial: unknown rule %q", id)
		}
		mergeIndustrialRule(rule, o)
	}
	return nil
}

func mergeIndustrialRule(dst *IndustrialRule, src *industrialRuleOverlay) {
	if src == nil {
		return
	}
	if src.Enabled != nil {
		dst.Enabled = *src.Enabled
	}
	if src.Severity != nil {
		dst.Severity = *src.Severity
	}
	if src.AllowedSources != nil {
		dst.AllowedSources = append([]string(nil), src.AllowedSources...)
	}
	if src.RealertSeconds != nil {
		dst.RealertSeconds = *src.RealertSeconds
	}
	if src.AllowedWrites != nil {
		dst.AllowedWrites = append([]AllowedWrite(nil), src.AllowedWrites...)
	}
}

func validateIndustrial(c IndustrialConfig) error {
	for _, r := range c.Rules() {
		// A misplaced key is rejected even on a disabled rule.
		if r.ID != RuleModbusWrite && len(r.Rule.AllowedWrites) > 0 {
			return fmt.Errorf("industrial.%s: allowed_writes is only supported on %s", r.ID, RuleModbusWrite)
		}
		if !r.Rule.Enabled {
			continue
		}
		if !validSeverity(r.Rule.Severity) {
			return fmt.Errorf("industrial.%s: unknown severity %q (want low|medium|high)", r.ID, r.Rule.Severity)
		}
		if r.Rule.RealertSeconds < 0 {
			return fmt.Errorf("industrial.%s: realert_seconds must be >= 0", r.ID)
		}
		for _, s := range r.Rule.AllowedSources {
			if _, err := parsePrefix(s); err != nil {
				if _, macErr := net.ParseMAC(strings.TrimSpace(s)); macErr != nil {
					return fmt.Errorf("industrial.%s: allowed_sources: %w (MAC addresses are also accepted)", r.ID, err)
				}
			}
		}
		sources := r.Rule.SourcePrefixes()
		for i, w := range r.Rule.AllowedWrites {
			limit, err := w.parse()
			if err != nil {
				return fmt.Errorf("industrial.%s: allowed_writes[%d]: %w", r.ID, i, err)
			}
			// A mistyped source would match nothing and leave the intended
			// host unlimited.
			if !slices.ContainsFunc(sources, limit.Source.Overlaps) {
				return fmt.Errorf("industrial.%s: allowed_writes[%d]: source %q is not in allowed_sources", r.ID, i, w.Source)
			}
		}
	}
	return nil
}

// WriteLimits returns AllowedWrites parsed. The rule must have passed
// Validate; unparsable entries are dropped.
func (r IndustrialRule) WriteLimits() []WriteLimit {
	out := make([]WriteLimit, 0, len(r.AllowedWrites))
	for _, w := range r.AllowedWrites {
		if l, err := w.parse(); err == nil {
			out = append(out, l)
		}
	}
	return out
}

// SourceMACs returns the MAC addresses in AllowedSources, normalised to
// lower case, for protocols without IP such as PROFINET DCP.
func (r IndustrialRule) SourceMACs() []string {
	var out []string
	for _, s := range r.AllowedSources {
		if _, err := parsePrefix(s); err == nil {
			continue
		}
		if hw, err := net.ParseMAC(strings.TrimSpace(s)); err == nil {
			out = append(out, strings.ToLower(hw.String()))
		}
	}
	return out
}

// SourcePrefixes returns AllowedSources as prefixes. The rule must have
// passed Validate; unparsable entries are dropped.
func (r IndustrialRule) SourcePrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(r.AllowedSources))
	for _, s := range r.AllowedSources {
		if p, err := parsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

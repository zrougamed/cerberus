package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zrougamed/cerberus/internal/alerts"
	"github.com/zrougamed/cerberus/internal/databases"
	"github.com/zrougamed/cerberus/internal/industrial"
	"github.com/zrougamed/cerberus/internal/models"
	"github.com/zrougamed/cerberus/internal/network"
	"github.com/zrougamed/cerberus/internal/notify"
	"github.com/zrougamed/cerberus/internal/utils"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/oschwald/geoip2-golang"
	"github.com/tidwall/buntdb"
)

type NetworkMonitor struct {
	Cache          *lru.Cache[string, *models.DeviceInfo]
	db             *buntdb.DB
	ouiDB          *databases.OUIDatabase
	serviceDB      *databases.ServiceDatabase
	mu             sync.RWMutex
	newDeviceChan  chan *models.DeviceInfo
	newPatternChan chan *models.CommunicationPattern
	alerts         []models.AlertEvent
	alertRuleState map[string]bool
	alertConfig    alerts.Config
	baselines      *securityBaselines
	anomaly        *anomalyDetector
	notifier       *notify.Dispatcher
	geoipDB        *geoip2.Reader
	topology       *network.NetworkTopology
	watchlists     *alerts.WatchlistMatcher
	watchlistHits  map[string]uint64
	watchlistLast  map[string]time.Time // device|list|remote -> last alert
	// industrialRules maps "<protocol>|<class>" to its alert rule.
	industrialRules  map[string]*industrialRule
	industrialLast   map[string]time.Time // device|rule|target|unit[|source|table|range] -> last alert
	industrialCounts map[IndustrialCountKey]uint64
	modbusStreams    *industrial.ModbusStreams
	flowBaseline     *flowBaseline       // nil when disabled
	zones            *alerts.ZoneMatcher // nil without zones
	segmentation     alerts.SegmentationConfig
	segSource        string
	onSegChange      func(alerts.SegmentationConfig)
	zoneLast         map[string]time.Time // from|to|src|dst -> last alert
	zoneViolations   map[string]uint64    // "from>to" -> packets
	// alertHook runs for every rule alert before it is stored, with nm.mu
	// held; it must not block. It returns a capture id or "".
	alertHook func(models.AlertEvent) string
	Stats     struct {
		TotalPackets uint64
		ArpPackets   uint64
		TcpPackets   uint64
		UdpPackets   uint64
		IcmpPackets  uint64
		DnsPackets   uint64
		HttpPackets  uint64
		TlsPackets   uint64
	}
}

var knownDoHEndpoints = map[string]struct{}{
	"1.1.1.1":         {},
	"1.0.0.1":         {},
	"8.8.8.8":         {},
	"8.8.4.4":         {},
	"9.9.9.9":         {},
	"149.112.112.112": {},
	"208.67.222.222":  {},
	"208.67.220.220":  {},
	"94.140.14.14":    {},
	"94.140.15.15":    {},
}

// NewNetworkMonitor creates a monitor with built-in default alert config.
func NewNetworkMonitor(cacheSize int, dbPath string) (*NetworkMonitor, error) {
	return NewNetworkMonitorWithAlerts(cacheSize, dbPath, alerts.DefaultConfig())
}

// NewNetworkMonitorWithAlerts creates a monitor using the provided declarative alert config.
// cfg should already be validated (alerts.LoadFile / DefaultConfig + Validate).
func NewNetworkMonitorWithAlerts(cacheSize int, dbPath string, cfg alerts.Config) (*NetworkMonitor, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("alert config: %w", err)
	}

	cache, err := lru.New[string, *models.DeviceInfo](cacheSize)
	if err != nil {
		return nil, err
	}

	db, err := buntdb.Open(dbPath)
	if err != nil {
		return nil, err
	}

	// Indexes speed up lookups only; the monitor works without them.
	for _, idx := range []string{"mac", "last_seen"} {
		if err := db.CreateIndex(idx, "*", buntdb.IndexJSON(idx)); err != nil && !errors.Is(err, buntdb.ErrIndexExists) {
			log.Printf("monitor: create %s index: %v", idx, err)
		}
	}

	topology, err := network.DetectNetworkTopology()
	if err != nil {
		topology = nil
	}

	online := databases.OnlineDB()
	oui, _ := databases.NewOUIDatabase(online)
	svc, _ := databases.NewServiceDatabase(online)

	watchlists, err := alerts.NewWatchlistMatcher(cfg.Watchlists)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("watchlists: %w", err)
	}
	watchlistHits := make(map[string]uint64)
	for _, w := range cfg.Watchlists {
		if w.Enabled {
			watchlistHits[w.ID] = 0
		}
	}

	segmentation, segSource := loadSegmentation(db, cfg.Segmentation)
	zones, err := alerts.NewZoneMatcher(segmentation)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("segmentation: %w", err)
	}

	dispatcher, err := notify.New(cfg.Notifications)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("notifications: %w", err)
	}

	nm := &NetworkMonitor{
		Cache:            cache,
		db:               db,
		ouiDB:            oui,
		serviceDB:        svc,
		newDeviceChan:    make(chan *models.DeviceInfo, 100),
		newPatternChan:   make(chan *models.CommunicationPattern, 1000),
		alerts:           make([]models.AlertEvent, 0, 128),
		alertRuleState:   make(map[string]bool),
		alertConfig:      cfg,
		anomaly:          newAnomalyDetector(cfg.Anomaly),
		notifier:         dispatcher,
		topology:         topology,
		watchlists:       watchlists,
		watchlistHits:    watchlistHits,
		watchlistLast:    make(map[string]time.Time),
		industrialRules:  newIndustrialRules(cfg.Industrial),
		industrialLast:   make(map[string]time.Time),
		modbusStreams:    industrial.NewModbusStreams(),
		industrialCounts: make(map[IndustrialCountKey]uint64),
		zones:            zones,
		segmentation:     segmentation,
		segSource:        segSource,
		zoneLast:         make(map[string]time.Time),
		zoneViolations:   make(map[string]uint64),
	}
	nm.baselines = newSecurityBaselines(cfg.Baselines)
	nm.flowBaseline = newFlowBaseline(cfg.FlowBaseline, db, time.Now())
	if nm.anomaly != nil {
		nm.anomaly.onAlert = nm.notifyAnomaly
	}

	go nm.persistWorker()
	go nm.newDeviceNotifier()
	go nm.newPatternNotifier()

	return nm, nil
}

func (nm *NetworkMonitor) Close() error {
	close(nm.newDeviceChan)
	close(nm.newPatternChan)
	if nm.notifier != nil {
		nm.notifier.Close()
	}
	if nm.geoipDB != nil {
		_ = nm.geoipDB.Close()
	}
	nm.flushBaseline()
	return nm.db.Close()
}

func (nm *NetworkMonitor) EnableGeoIP(dbPath string) error {
	reader, err := geoip2.Open(dbPath)
	if err != nil {
		return err
	}
	nm.mu.Lock()
	if nm.geoipDB != nil {
		_ = nm.geoipDB.Close()
	}
	nm.geoipDB = reader
	nm.mu.Unlock()
	return nil
}

func (nm *NetworkMonitor) classifyTCPTraffic(srcIP, dstIP string, srcPort, dstPort uint16, tcpFlags uint8) models.TrafficType {
	// Check well-known services by port
	// TODO: Expand this list to include more services
	switch dstPort {
	case 80:
		return models.TrafficTCPHTTP
	case 443:
		return models.TrafficTCPHTTPS
	case 22:
		return models.TrafficTCPSSH
	}

	// Check TCP flags
	if tcpFlags&0x02 != 0 && tcpFlags&0x10 == 0 {
		return models.TrafficTCPSYN
	} else if tcpFlags&0x02 != 0 && tcpFlags&0x10 != 0 {
		return models.TrafficTCPSYNACK
	} else if tcpFlags&0x01 != 0 {
		return models.TrafficTCPFIN
	} else if tcpFlags&0x04 != 0 {
		return models.TrafficTCPRST
	} else if tcpFlags&0x10 != 0 {
		return models.TrafficTCPACK
	}

	return models.TrafficTCPCustom
}

func (nm *NetworkMonitor) classifyUDPTraffic(srcIP, dstIP string, srcPort, dstPort uint16) models.TrafficType {
	if dstPort == 53 || srcPort == 53 {
		return models.TrafficUDPDNS
	} else if dstPort == 67 || dstPort == 68 {
		return models.TrafficUDPDHCP
	} else if dstPort == 123 {
		return models.TrafficUDPNTP
	} else if dstPort == 161 || dstPort == 162 {
		return models.TrafficUDPSNMP
	}
	return models.TrafficUDPCustom
}

func (nm *NetworkMonitor) classifyARPTraffic(srcIP, dstIP string, op uint16) models.TrafficType {
	if srcIP == "0.0.0.0" {
		return models.TrafficARPProbe
	}
	if srcIP == dstIP {
		return models.TrafficARPAnnounce
	}
	if op == 1 {
		return models.TrafficARPRequest
	} else if op == 2 {
		return models.TrafficARPReply
	}
	return models.TrafficARPRequest
}

func (nm *NetworkMonitor) classifyICMPTraffic(icmpType, icmpCode uint8) models.TrafficType {
	switch icmpType {
	case 0:
		return models.TrafficICMPEchoReply
	case 3:
		return models.TrafficICMPDestUnreach
	case 5:
		return models.TrafficICMPRedirect
	case 8:
		return models.TrafficICMPEchoRequest
	case 11:
		return models.TrafficICMPTimeExceeded
	default:
		return models.TrafficICMPCustom
	}
}

func (nm *NetworkMonitor) classifyDNSTraffic(payload [models.L7PayloadSize]byte) models.TrafficType {
	// DNS queries have QR bit = 0, responses have QR bit = 1
	// Flags are in bytes 2-3, QR is the first bit of byte 2
	if len(payload) >= 3 {
		flags := uint16(payload[2])<<8 | uint16(payload[3])
		if flags&0x8000 != 0 {
			return models.TrafficDNSResponse
		}
	}
	return models.TrafficDNSQuery
}

func (nm *NetworkMonitor) classifyHTTPTraffic(payload [models.L7PayloadSize]byte) models.TrafficType {
	str := string(payload[:])
	if strings.HasPrefix(str, "GET ") {
		return models.TrafficHTTPGET
	} else if strings.HasPrefix(str, "POST ") {
		return models.TrafficHTTPPOST
	}
	return models.TrafficHTTPRequest
}

func (nm *NetworkMonitor) classifyTLSTraffic(payload [models.L7PayloadSize]byte) models.TrafficType {
	// TLS handshake record type 0x16, followed by version
	if len(payload) >= 6 {
		// Check for Client Hello (handshake type 0x01)
		if payload[0] == 0x16 && payload[5] == 0x01 {
			return models.TrafficTLSClientHello
		}
		// Check for Server Hello (handshake type 0x02)
		if payload[0] == 0x16 && payload[5] == 0x02 {
			return models.TrafficTLSServerHello
		}
	}
	return models.TrafficTLSHandshake
}

func (nm *NetworkMonitor) identifyEncryptedDNS(eventType uint8, srcPort, dstPort uint16, srcIP, dstIP string) string {
	if srcPort == 853 || dstPort == 853 {
		return "dot"
	}
	if eventType != models.EVENT_TYPE_TLS && eventType != models.EVENT_TYPE_TCP {
		return ""
	}
	if srcPort != 443 && dstPort != 443 {
		return ""
	}
	if _, ok := knownDoHEndpoints[srcIP]; ok {
		return "doh"
	}
	if _, ok := knownDoHEndpoints[dstIP]; ok {
		return "doh"
	}
	return ""
}

func isGeoIPEligible(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.IsValid() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return false
	}
	return true
}

// updateDeviceIP keeps device.IP pinned to a real LAN address even when a
// gateway forwards packets whose L3 source is some other host. ARP events are
// trusted (the eBPF parser puts the ARP sender protocol address in SrcIP);
// non-ARP IPv4 events only overwrite when srcIP is on a local subnet,
// otherwise the device is flagged as a gateway and the count bumped.
func (nm *NetworkMonitor) updateDeviceIP(device *models.DeviceInfo, evt *models.NetworkEvent, srcIP string) {
	if device == nil || srcIP == "" || srcIP == "0.0.0.0" {
		return
	}

	if evt.EventType == models.EVENT_TYPE_ARP {
		if device.IP != srcIP {
			device.IP = srcIP
		}
		return
	}

	if evt.IsIPv6 == 1 {
		if device.IP == "" {
			device.IP = srcIP
		}
		return
	}

	parsed := net.ParseIP(srcIP)
	if parsed == nil {
		return
	}
	if nm.isLocalIPv4(parsed) {
		if device.IP != srcIP {
			device.IP = srcIP
		}
		return
	}

	device.IsGateway = true
	device.ForwardedSourceCount++
}

// isLocalIPv4 reports whether ip belongs to one of the host's directly
// attached IPv4 subnets. Falls back to net.IP.IsPrivate when topology
// detection failed at startup so the rule still works on minimal hosts.
func (nm *NetworkMonitor) isLocalIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if nm.topology != nil && nm.topology.IsLocalIP(ip) {
		return true
	}
	if nm.topology == nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	}
	return false
}

func (nm *NetworkMonitor) updateGeoForIP(device *models.DeviceInfo, ipStr string) {
	if device == nil || !isGeoIPEligible(ipStr) || nm.geoipDB == nil {
		return
	}
	record, err := nm.geoipDB.City(net.ParseIP(ipStr))
	if err != nil {
		return
	}
	if record.Country.Names != nil {
		device.GeoCountry = record.Country.Names["en"]
	}
	device.GeoCountryCode = record.Country.IsoCode
	if record.City.Names != nil {
		device.GeoCity = record.City.Names["en"]
	}
}

func (nm *NetworkMonitor) getServiceName(port uint16, protocol string) string {
	if nm.serviceDB == nil {
		return fmt.Sprintf("%s/%d", protocol, port)
	}
	return nm.serviceDB.Lookup(port, protocol).Service
}

func (nm *NetworkMonitor) TrackEvent(evt *models.NetworkEvent) {
	nm.mu.Lock()
	defer nm.mu.Unlock()

	nm.Stats.TotalPackets++

	srcMAC := utils.MacToString(evt.SrcMac)
	srcIP := utils.EventSrcIPString(evt)
	dstIP := utils.EventDstIPString(evt)

	var trafficType models.TrafficType
	var service string
	var protocol string
	var l7Info string

	switch evt.EventType {
	case models.EVENT_TYPE_ARP:
		nm.Stats.ArpPackets++
		trafficType = nm.classifyARPTraffic(srcIP, dstIP, evt.ArpOp)
		protocol = "ARP"
		service = string(trafficType)

	case models.EVENT_TYPE_TCP:
		nm.Stats.TcpPackets++
		trafficType = nm.classifyTCPTraffic(srcIP, dstIP, evt.SrcPort, evt.DstPort, evt.TCPFlags)
		protocol = "TCP"
		service = nm.getServiceName(evt.DstPort, "TCP")
		l7Info = utils.GetL7Info(evt)

	case models.EVENT_TYPE_UDP:
		nm.Stats.UdpPackets++
		trafficType = nm.classifyUDPTraffic(srcIP, dstIP, evt.SrcPort, evt.DstPort)
		protocol = "UDP"
		service = nm.getServiceName(evt.DstPort, "UDP")
		l7Info = utils.GetL7Info(evt)

	case models.EVENT_TYPE_ICMP:
		nm.Stats.IcmpPackets++
		trafficType = nm.classifyICMPTraffic(evt.ICMPType, evt.ICMPCode)
		protocol = "ICMP"
		service = string(trafficType)

	case models.EVENT_TYPE_DNS:
		nm.Stats.DnsPackets++
		trafficType = nm.classifyDNSTraffic(evt.L7Payload)
		protocol = "DNS"
		service = "DNS"
		l7Info = utils.GetL7Info(evt)

	case models.EVENT_TYPE_HTTP:
		nm.Stats.HttpPackets++
		trafficType = nm.classifyHTTPTraffic(evt.L7Payload)
		protocol = "HTTP"
		service = "HTTP"
		l7Info = utils.GetL7Info(evt)

	case models.EVENT_TYPE_TLS:
		nm.Stats.TlsPackets++
		trafficType = nm.classifyTLSTraffic(evt.L7Payload)
		protocol = "TLS"
		service = "TLS"
		l7Info = utils.GetL7Info(evt)

	case models.EVENT_TYPE_PROFINET:
		trafficType = models.TrafficProfinetDCP
		protocol = "PROFINET"
		service = "PROFINET_DCP"
	}

	// Get or create device
	device, found := nm.Cache.Get(srcMAC)
	isNew := !found

	if !found {
		if device = nm.loadDevice(srcMAC); device != nil {
			isNew = false
		}
	}

	if device == nil {
		vendor := nm.lookupVendor(srcMAC)
		device = &models.DeviceInfo{
			MAC:                srcMAC,
			IP:                 srcIP,
			Vendor:             vendor,
			Interface:          utils.IfIndexToName(evt.IfIndex),
			FirstSeen:          time.Now(),
			LastSeen:           time.Now(),
			Targets:            []string{},
			Services:           make(map[string]int),
			DNSDomains:         make(map[string]int),
			DNSResponseDomains: make(map[string]int),
			DNSQueryTypes:      make(map[string]int),
			DNSResponseCodes:   make(map[string]int),
			EncryptedDNS:       make(map[string]int),
			CorrelatedDomains:  make(map[string]int),
			HTTPHosts:          make(map[string]int),
			TLSSNIs:            make(map[string]int),
			TLSVersions:        make(map[string]int),
			RecentDNSQueries:   make(map[string]time.Time),
			SeenPatterns:       make(map[string]bool),
			TrafficTypeCounts:  make(map[models.TrafficType]int),
			FlowStats:          make(map[string]*models.FlowStats),
		}
		isNew = true
	}

	// Initialize maps if nil
	if device.SeenPatterns == nil {
		device.SeenPatterns = make(map[string]bool)
	}
	if device.TrafficTypeCounts == nil {
		device.TrafficTypeCounts = make(map[models.TrafficType]int)
	}
	if device.Services == nil {
		device.Services = make(map[string]int)
	}
	if device.FlowStats == nil {
		device.FlowStats = make(map[string]*models.FlowStats)
	}
	if device.DNSDomains == nil {
		device.DNSDomains = make(map[string]int)
	}
	if device.HTTPHosts == nil {
		device.HTTPHosts = make(map[string]int)
	}
	if device.DNSResponseDomains == nil {
		device.DNSResponseDomains = make(map[string]int)
	}
	if device.DNSQueryTypes == nil {
		device.DNSQueryTypes = make(map[string]int)
	}
	if device.DNSResponseCodes == nil {
		device.DNSResponseCodes = make(map[string]int)
	}
	if device.EncryptedDNS == nil {
		device.EncryptedDNS = make(map[string]int)
	}
	if device.CorrelatedDomains == nil {
		device.CorrelatedDomains = make(map[string]int)
	}
	if device.TLSSNIs == nil {
		device.TLSSNIs = make(map[string]int)
	}
	if device.TLSVersions == nil {
		device.TLSVersions = make(map[string]int)
	}
	if device.RecentDNSQueries == nil {
		device.RecentDNSQueries = make(map[string]time.Time)
	}

	// Update device info
	device.LastSeen = time.Now()
	nm.updateDeviceIP(device, evt, srcIP)
	nm.updateGeoForIP(device, srcIP)

	device.TrafficTypeCounts[trafficType]++
	device.Services[service]++

	// Track L7 information
	if l7Info != "" {
		switch evt.EventType {
		case models.EVENT_TYPE_DNS:
			device.DNSDomains[l7Info]++
		case models.EVENT_TYPE_HTTP:
			device.HTTPHosts[l7Info]++
			device.HTTPRequests++
		case models.EVENT_TYPE_TLS:
			device.TLSSNIs[l7Info]++
			device.TLSConnections++
			if version := utils.TLSVersionFromPayload(evt.L7Payload); version != "" {
				device.TLSVersions[version]++
			}
		}
	}

	if evt.EventType == models.EVENT_TYPE_DNS {
		device.DNSQueries++
		queryDomain, queryType, responseCode, responseDomain, isResponse := utils.InspectDNSDetails(evt.L7Payload)
		if queryType != "" {
			device.DNSQueryTypes[queryType]++
		}
		if isResponse && responseCode != "" {
			device.DNSResponseCodes[responseCode]++
		}
		if isResponse && responseDomain != "" {
			device.DNSResponseDomains[responseDomain]++
		}
		if !isResponse && queryDomain != "" {
			device.RecentDNSQueries[queryDomain] = time.Now()
		} else if l7Info != "" {
			device.RecentDNSQueries[l7Info] = time.Now()
		}
	}
	if mode := nm.identifyEncryptedDNS(evt.EventType, evt.SrcPort, evt.DstPort, srcIP, dstIP); mode != "" {
		device.EncryptedDNS[mode]++
	}

	// Track connections
	switch evt.EventType {
	case models.EVENT_TYPE_TCP, models.EVENT_TYPE_HTTP, models.EVENT_TYPE_TLS:
		device.TCPConnections++
	case models.EVENT_TYPE_UDP, models.EVENT_TYPE_DNS:
		device.UDPConnections++
	case models.EVENT_TYPE_ICMP:
		device.ICMPPackets++
	case models.EVENT_TYPE_ARP:
		if evt.ArpOp == 1 {
			device.RequestCount++
		} else {
			device.ReplyCount++
		}
	}

	// Track targets (rolling unique dst IPs; size from alert config)
	if dstIP != "0.0.0.0" && !utils.Contains(device.Targets, dstIP) {
		device.Targets = append(device.Targets, dstIP)
		hist := nm.alertConfig.TargetHistorySize
		if hist < 1 {
			hist = 20
		}
		if len(device.Targets) > hist {
			device.Targets = device.Targets[len(device.Targets)-hist:]
		}
	}

	// Check for new communication pattern
	patternKey := fmt.Sprintf("%s:%s->%s:%d:%s", protocol, srcIP, dstIP, evt.DstPort, trafficType)
	if !device.SeenPatterns[patternKey] {
		device.SeenPatterns[patternKey] = true
		if evt.EventType != models.EVENT_TYPE_DNS && evt.EventType != models.EVENT_TYPE_ARP && evt.EventType != models.EVENT_TYPE_ICMP {
			if domain := nm.pickRecentDNSDomain(device, time.Now(), 2*time.Minute); domain != "" {
				device.DNSCorrelated++
				device.CorrelatedDomains[domain]++
			}
		}

		// Get interface name from index
		ifName := utils.IfIndexToName(evt.IfIndex)

		pattern := &models.CommunicationPattern{
			SrcMAC:      srcMAC,
			SrcIP:       srcIP,
			DstIP:       dstIP,
			DstPort:     evt.DstPort,
			Protocol:    protocol,
			TrafficType: trafficType,
			Service:     service,
			Timestamp:   time.Now(),
			L7Info:      l7Info,
			Interface:   ifName,
		}

		select {
		case nm.newPatternChan <- pattern:
		default:
		}
	}

	// Update cache
	nm.Cache.Add(srcMAC, device)
	nm.evaluateAlerts(device)
	// ARP and PROFINET frames have no IP header to match.
	if evt.EventType != models.EVENT_TYPE_ARP && evt.EventType != models.EVENT_TYPE_PROFINET {
		nm.checkWatchlists(device, srcIP, dstIP, time.Now())
		nm.checkZones(device, evt, srcIP, dstIP, protocol, time.Now())
	}
	nm.checkSecurityBaselines(device, evt, srcIP, trafficType)
	nm.trackIndustrial(device, evt, srcIP, dstIP, time.Now())
	if nm.anomaly != nil {
		nm.anomaly.observe(time.Now(), evt, srcMAC)
	}

	// Notify if new device
	if isNew {
		select {
		case nm.newDeviceChan <- device:
		default:
		}
	}
}

// loadDevice reads a stored device record, or returns nil when there is
// none or it cannot be decoded.
func (nm *NetworkMonitor) loadDevice(mac string) *models.DeviceInfo {
	var device *models.DeviceInfo
	_ = nm.db.View(func(tx *buntdb.Tx) error {
		val, err := tx.Get(mac)
		if err != nil {
			return nil // not stored yet
		}
		if err := json.Unmarshal([]byte(val), &device); err != nil {
			log.Printf("monitor: ignoring corrupt record for %s: %v", mac, err)
			device = nil
		}
		return nil
	})
	return device
}

// storeDevice writes one device record now instead of waiting for the
// periodic flush, for operator changes that must not be lost.
func (nm *NetworkMonitor) storeDevice(device *models.DeviceInfo) error {
	data, err := json.Marshal(device)
	if err != nil {
		return fmt.Errorf("encode %s: %w", device.MAC, err)
	}
	return nm.db.Update(func(tx *buntdb.Tx) error {
		_, _, err := tx.Set(device.MAC, string(data), nil)
		return err
	})
}

func (nm *NetworkMonitor) GetAnomalySnapshot() models.AnomalySnapshot {
	if nm.anomaly == nil {
		return models.AnomalySnapshot{Status: "disabled"}
	}
	return nm.anomaly.status()
}

func (nm *NetworkMonitor) checkSecurityBaselines(device *models.DeviceInfo, evt *models.NetworkEvent, srcIP string, trafficType models.TrafficType) {
	if nm.baselines == nil || device == nil {
		return
	}
	switch {
	case trafficType == models.TrafficUDPDHCP:
		nm.baselines.checkDHCP(nm, device, evt, srcIP)
	case evt.EventType == models.EVENT_TYPE_ICMP && evt.IsIPv6 == 1:
		nm.baselines.checkRA(nm, device, evt, srcIP)
	case evt.EventType == models.EVENT_TYPE_ARP:
		nm.baselines.checkARP(nm, device, evt, srcIP)
	}
}

func (nm *NetworkMonitor) evaluateAlerts(device *models.DeviceInfo) {
	if device == nil {
		return
	}
	for _, result := range alerts.EvaluateThresholds(nm.alertConfig, device) {
		nm.fireAlertIfNeeded(device, result.Rule.ID, result.Triggered, result.Rule.Severity, result.Message)
	}
}

func (nm *NetworkMonitor) fireAlertIfNeeded(device *models.DeviceInfo, rule string, triggered bool, severity, message string) {
	key := fmt.Sprintf("%s|%s", device.MAC, rule)
	if triggered {
		if nm.alertRuleState[key] {
			return
		}
		nm.alertRuleState[key] = true
		alert := models.AlertEvent{
			ID:         fmt.Sprintf("%d-%s-%s", time.Now().UnixNano(), device.MAC, rule),
			DeviceMAC:  device.MAC,
			DeviceIP:   device.IP,
			Vendor:     device.Vendor,
			Rule:       rule,
			Severity:   severity,
			Message:    message,
			ObservedAt: time.Now(),
		}
		nm.appendAlert(alert)
		return
	}
	delete(nm.alertRuleState, key)
}

// maxWatchlistAlertKeys bounds the re-alert state; past it, expired keys are
// pruned and, if that is not enough, the state is reset (worst case: one
// early re-alert per key).
const maxWatchlistAlertKeys = 4096

// checkWatchlists counts every packet whose address is on a watchlist and
// raises a "watchlist:<id>" alert, at most once per realert_seconds for the
// same device and remote address. Caller holds nm.mu.
func (nm *NetworkMonitor) checkWatchlists(device *models.DeviceInfo, srcIP, dstIP string, now time.Time) {
	if nm.watchlists.Empty() || device == nil {
		return
	}
	src, _ := netip.ParseAddr(srcIP)
	dst, _ := netip.ParseAddr(dstIP)
	for _, hit := range nm.watchlists.Match(src, dst) {
		nm.watchlistHits[hit.List.ID]++

		remote := hit.Remote.String()
		key := device.MAC + "|" + hit.List.ID + "|" + remote
		gap := time.Duration(hit.List.RealertSeconds) * time.Second
		if last, ok := nm.watchlistLast[key]; ok && now.Sub(last) < gap {
			continue
		}
		nm.pruneWatchlistState(now)
		nm.watchlistLast[key] = now

		msg := hit.List.Message
		if msg == "" {
			msg = "traffic with a watchlisted address"
		}
		rule := "watchlist:" + hit.List.ID
		alert := models.AlertEvent{
			ID:         fmt.Sprintf("%d-%s-%s", now.UnixNano(), device.MAC, rule),
			DeviceMAC:  device.MAC,
			DeviceIP:   device.IP,
			Vendor:     device.Vendor,
			Rule:       rule,
			Severity:   hit.List.Severity,
			Message:    fmt.Sprintf("%s (%s, list %s)", msg, remote, hit.List.ID),
			ObservedAt: now,
		}
		nm.appendAlert(alert)
	}
}

func (nm *NetworkMonitor) pruneWatchlistState(now time.Time) {
	if len(nm.watchlistLast) < maxWatchlistAlertKeys {
		return
	}
	// Generous cut-off: anything older than the longest realert window.
	var longest time.Duration
	for _, w := range nm.alertConfig.Watchlists {
		longest = max(longest, time.Duration(w.RealertSeconds)*time.Second)
	}
	for k, t := range nm.watchlistLast {
		if now.Sub(t) >= longest {
			delete(nm.watchlistLast, k)
		}
	}
	if len(nm.watchlistLast) >= maxWatchlistAlertKeys {
		clear(nm.watchlistLast)
	}
}

// RecordAlert adds an alert raised outside the packet path (for example a
// policy rule hit) to the alert list and the notification sinks.
func (nm *NetworkMonitor) RecordAlert(alert models.AlertEvent) {
	nm.mu.Lock()
	defer nm.mu.Unlock()
	if alert.ObservedAt.IsZero() {
		alert.ObservedAt = time.Now()
	}
	if alert.ID == "" {
		alert.ID = fmt.Sprintf("%d-%s-%s", alert.ObservedAt.UnixNano(), alert.DeviceMAC, alert.Rule)
	}
	nm.appendAlert(alert)
}

// SetAlertHook registers fn to run for every rule alert before it is
// stored (packet capture uses it). fn runs with the monitor lock held and
// must return quickly without calling back into the monitor.
func (nm *NetworkMonitor) SetAlertHook(fn func(models.AlertEvent) string) {
	nm.mu.Lock()
	defer nm.mu.Unlock()
	nm.alertHook = fn
}

// ErrUnknownAlert is returned for an alert id not in the history.
var ErrUnknownAlert = errors.New("unknown alert")

// maxNoteLen bounds acknowledgement notes.
const maxNoteLen = 500

// AckAlert records who acknowledged an alert, with an optional note. A
// second acknowledgement replaces the first.
func (nm *NetworkMonitor) AckAlert(id, by, note string, now time.Time) (models.AlertEvent, error) {
	if utf8.RuneCountInString(note) > maxNoteLen {
		return models.AlertEvent{}, fmt.Errorf("note is longer than %d characters", maxNoteLen)
	}
	nm.mu.Lock()
	defer nm.mu.Unlock()
	for i := range nm.alerts {
		if nm.alerts[i].ID == id {
			at := now.UTC()
			nm.alerts[i].AckedBy, nm.alerts[i].AckedAt, nm.alerts[i].Note = by, &at, strings.TrimSpace(note)
			return nm.alerts[i], nil
		}
	}
	return models.AlertEvent{}, fmt.Errorf("%w %s", ErrUnknownAlert, id)
}

// maxAlerts bounds the in-memory rule alert history.
const maxAlerts = 500

// appendAlert stores a rule alert and hands it to the notifiers. Caller
// holds nm.mu.
func (nm *NetworkMonitor) appendAlert(alert models.AlertEvent) {
	if alert.Techniques == nil {
		alert.Techniques = slices.Clone(alerts.TechniquesFor(alert.Rule))
	}
	if nm.alertHook != nil && alert.CaptureID == "" {
		alert.CaptureID = nm.alertHook(alert)
	}
	nm.alerts = append(nm.alerts, alert)
	if len(nm.alerts) > maxAlerts {
		nm.alerts = dropFloodingAlert(nm.alerts)
	}
	nm.notifyRule(alert)
}

// dropFloodingAlert removes the oldest alert of the device and rule holding
// the most, so one noisy device cannot push out everyone else's alerts. Ties
// go to the group whose oldest alert is oldest.
func dropFloodingAlert(list []models.AlertEvent) []models.AlertEvent {
	type group struct{ mac, rule string }
	counts := make(map[group]int)
	most := 0
	for _, a := range list {
		g := group{a.DeviceMAC, a.Rule}
		counts[g]++
		most = max(most, counts[g])
	}
	i := slices.IndexFunc(list, func(a models.AlertEvent) bool { return counts[group{a.DeviceMAC, a.Rule}] == most })
	return slices.Delete(list, i, i+1)
}

// GetWatchlistHits returns packets matched per enabled watchlist since start.
func (nm *NetworkMonitor) GetWatchlistHits() map[string]uint64 {
	nm.mu.RLock()
	defer nm.mu.RUnlock()
	return maps.Clone(nm.watchlistHits)
}

func (nm *NetworkMonitor) notifyRule(alert models.AlertEvent) {
	if nm.notifier == nil {
		return
	}
	nm.notifier.Notify(notify.Event{
		Kind:       notify.KindRule,
		Severity:   alert.Severity,
		Title:      fmt.Sprintf("Rule alert: %s", alert.Rule),
		Message:    alert.Message,
		DeviceMAC:  alert.DeviceMAC,
		DeviceIP:   alert.DeviceIP,
		Vendor:     alert.Vendor,
		Rule:       alert.Rule,
		Techniques: techniqueLabels(alert.Techniques),
		ObservedAt: alert.ObservedAt,
	})
}

// techniqueLabels renders techniques as "T0855 Unauthorized Command
// Message" for the notification sinks.
func techniqueLabels(ts []models.Technique) []string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.ID+" "+t.Name)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (nm *NetworkMonitor) notifyAnomaly(a models.AnomalyAlert) {
	if nm.notifier == nil {
		return
	}
	msg := a.Summary
	if msg == "" {
		msg = a.Reason
	}
	nm.notifier.Notify(notify.Event{
		Kind:       notify.KindAnomaly,
		Severity:   a.Severity,
		Title:      "Traffic anomaly detected",
		Message:    msg,
		Score:      a.Score,
		ObservedAt: a.ObservedAt,
	})
}

func (nm *NetworkMonitor) notifyNewDevice(device *models.DeviceInfo) {
	if nm.notifier == nil || device == nil {
		return
	}
	nm.notifier.Notify(notify.Event{
		Kind:       notify.KindNewDevice,
		Severity:   "medium",
		Title:      "New device detected",
		Message:    fmt.Sprintf("New device %s (%s) vendor=%s", device.MAC, device.IP, device.Vendor),
		DeviceMAC:  device.MAC,
		DeviceIP:   device.IP,
		Vendor:     device.Vendor,
		Rule:       "new_device",
		ObservedAt: device.FirstSeen,
	})
}

func (nm *NetworkMonitor) GetAlerts() []models.AlertEvent {
	nm.mu.RLock()
	defer nm.mu.RUnlock()
	out := make([]models.AlertEvent, len(nm.alerts))
	copy(out, nm.alerts)
	return out
}

func (nm *NetworkMonitor) pickRecentDNSDomain(device *models.DeviceInfo, now time.Time, ttl time.Duration) string {
	var latestDomain string
	var latestTime time.Time
	for domain, seenAt := range device.RecentDNSQueries {
		if now.Sub(seenAt) > ttl {
			delete(device.RecentDNSQueries, domain)
			continue
		}
		if latestDomain == "" || seenAt.After(latestTime) {
			latestDomain = domain
			latestTime = seenAt
		}
	}
	return latestDomain
}

func (nm *NetworkMonitor) persistWorker() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		nm.mu.RLock()
		keys := nm.Cache.Keys()
		nm.mu.RUnlock()

		err := nm.db.Update(func(tx *buntdb.Tx) error {
			for _, mac := range keys {
				if device, ok := nm.Cache.Get(mac); ok {
					data, err := json.Marshal(device)
					if err != nil {
						return fmt.Errorf("encode %s: %w", mac, err)
					}
					if _, _, err := tx.Set(mac, string(data), nil); err != nil {
						return fmt.Errorf("store %s: %w", mac, err)
					}
				}
			}
			return nil
		})
		if err != nil {
			log.Printf("monitor: persisting devices failed: %v", err)
		}
		nm.flushBaseline()
	}
}

func (nm *NetworkMonitor) newDeviceNotifier() {
	for device := range nm.newDeviceChan {
		fmt.Printf("\nNEW DEVICE DETECTED!\n")
		fmt.Printf("   MAC:     %s\n", device.MAC)
		fmt.Printf("   IP:      %s\n", device.IP)
		fmt.Printf("   Vendor:  %s\n", device.Vendor)
		fmt.Printf("   First Seen: %s\n\n", device.FirstSeen.Format("2006-01-02 15:04:05"))
		nm.notifyNewDevice(device)
	}
}

func (nm *NetworkMonitor) newPatternNotifier() {
	for pattern := range nm.newPatternChan {
		device, _ := nm.Cache.Get(pattern.SrcMAC)

		vendor := "Unknown"
		if device != nil {
			vendor = device.Vendor
		}

		l7Suffix := ""
		if pattern.L7Info != "" {
			l7Suffix = fmt.Sprintf(" [%s]", pattern.L7Info)
		}

		// Add interface name to output
		ifPrefix := ""
		if pattern.Interface != "" {
			ifPrefix = fmt.Sprintf("[%s] ", pattern.Interface)
		}

		if pattern.DstPort > 0 {
			fmt.Printf("%s[%s] %s (%s) [%s] → %s:%d (%s)%s\n",
				ifPrefix,
				pattern.Protocol,
				pattern.SrcIP,
				pattern.SrcMAC,
				vendor,
				pattern.DstIP,
				pattern.DstPort,
				pattern.Service,
				l7Suffix,
			)
		} else {
			fmt.Printf("%s[%s] %s (%s) [%s] → %s (%s)%s\n",
				ifPrefix,
				pattern.Protocol,
				pattern.SrcIP,
				pattern.SrcMAC,
				vendor,
				pattern.DstIP,
				pattern.Service,
				l7Suffix,
			)
		}
	}
}

func (nm *NetworkMonitor) lookupVendor(mac string) string {
	if nm.ouiDB == nil {
		return "Unknown"
	}
	return nm.ouiDB.Lookup(mac)
}

// SnapshotPacketStats returns a copy of aggregate packet counters (reads under nm.mu.RLock).
func (nm *NetworkMonitor) SnapshotPacketStats() map[string]uint64 {
	nm.mu.RLock()
	defer nm.mu.RUnlock()
	return map[string]uint64{
		"total": nm.Stats.TotalPackets,
		"arp":   nm.Stats.ArpPackets,
		"tcp":   nm.Stats.TcpPackets,
		"udp":   nm.Stats.UdpPackets,
		"icmp":  nm.Stats.IcmpPackets,
		"dns":   nm.Stats.DnsPackets,
		"http":  nm.Stats.HttpPackets,
		"tls":   nm.Stats.TlsPackets,
	}
}

// GetStats returns a deep copy of each device suitable for concurrent JSON encoding or printing.
// Live cache entries are mutated by TrackEvent; callers must not retain pointers across unlock.
func (nm *NetworkMonitor) GetStats() map[string]*models.DeviceInfo {
	nm.mu.RLock()
	defer nm.mu.RUnlock()

	stats := make(map[string]*models.DeviceInfo)
	for _, mac := range nm.Cache.Keys() {
		if device, ok := nm.Cache.Get(mac); ok {
			stats[mac] = cloneDeviceInfo(device)
		}
	}
	return stats
}

func cloneStringIntMap(m map[string]int) map[string]int {
	if m == nil {
		return nil
	}
	out := make(map[string]int, len(m))
	maps.Copy(out, m)
	return out
}

func cloneTrafficTypeIntMap(m map[models.TrafficType]int) map[models.TrafficType]int {
	if m == nil {
		return nil
	}
	out := make(map[models.TrafficType]int, len(m))
	maps.Copy(out, m)
	return out
}

func cloneDeviceInfo(d *models.DeviceInfo) *models.DeviceInfo {
	if d == nil {
		return nil
	}
	c := *d
	c.Targets = append([]string(nil), d.Targets...)
	c.Services = cloneStringIntMap(d.Services)
	c.DNSDomains = cloneStringIntMap(d.DNSDomains)
	c.DNSResponseDomains = cloneStringIntMap(d.DNSResponseDomains)
	c.DNSQueryTypes = cloneStringIntMap(d.DNSQueryTypes)
	c.DNSResponseCodes = cloneStringIntMap(d.DNSResponseCodes)
	c.EncryptedDNS = cloneStringIntMap(d.EncryptedDNS)
	c.CorrelatedDomains = cloneStringIntMap(d.CorrelatedDomains)
	c.HTTPHosts = cloneStringIntMap(d.HTTPHosts)
	c.TLSSNIs = cloneStringIntMap(d.TLSSNIs)
	c.TLSVersions = cloneStringIntMap(d.TLSVersions)
	c.TrafficTypeCounts = cloneTrafficTypeIntMap(d.TrafficTypeCounts)
	c.Industrial = cloneIndustrial(d.Industrial)
	if d.Asset != nil {
		a := *d.Asset
		c.Asset = &a
	}
	c.RecentDNSQueries = nil
	c.SeenPatterns = nil
	c.FlowStats = nil
	return &c
}

func (nm *NetworkMonitor) PrintStats() {
	stats := nm.GetStats()
	pkt := nm.SnapshotPacketStats()

	fmt.Printf("\n╔═══════════════════════════════════════════════════════════════╗\n")
	fmt.Printf("║              NETWORK STATISTICS SUMMARY                       ║\n")
	fmt.Printf("╠═══════════════════════════════════════════════════════════════╣\n")
	fmt.Printf("║ Total Devices: %-46d ║\n", len(stats))
	fmt.Printf("║ Total Packets: %-46d ║\n", pkt["total"])
	fmt.Printf("║   - ARP:  %-51d ║\n", pkt["arp"])
	fmt.Printf("║   - TCP:  %-51d ║\n", pkt["tcp"])
	fmt.Printf("║   - UDP:  %-51d ║\n", pkt["udp"])
	fmt.Printf("║   - ICMP: %-51d ║\n", pkt["icmp"])
	fmt.Printf("║   - DNS:  %-51d ║\n", pkt["dns"])
	fmt.Printf("║   - HTTP: %-51d ║\n", pkt["http"])
	fmt.Printf("║   - TLS:  %-51d ║\n", pkt["tls"])
	fmt.Printf("╚═══════════════════════════════════════════════════════════════╝\n\n")

	for mac, device := range stats {
		fmt.Printf("┌─ Device: %s\n", mac)
		fmt.Printf("│  IP: %s | Vendor: %s\n", device.IP, device.Vendor)
		fmt.Printf("│  ARP: Req=%d Reply=%d | TCP: %d | UDP: %d | ICMP: %d\n",
			device.RequestCount, device.ReplyCount, device.TCPConnections,
			device.UDPConnections, device.ICMPPackets)

		if device.DNSQueries > 0 {
			fmt.Printf("│  DNS Queries: %d", device.DNSQueries)
			if len(device.DNSDomains) > 0 {
				fmt.Printf(" | Top Domains: ")
				count := 0
				for domain, cnt := range device.DNSDomains {
					if count >= 3 {
						break
					}
					fmt.Printf("%s(%d) ", domain, cnt)
					count++
				}
			}
			fmt.Println()
		}

		if device.HTTPRequests > 0 {
			fmt.Printf("│  HTTP Requests: %d\n", device.HTTPRequests)
		}

		if device.TLSConnections > 0 {
			fmt.Printf("│  TLS Connections: %d\n", device.TLSConnections)
		}

		if len(device.Services) > 0 {
			fmt.Printf("│  Top Services: ")
			count := 0
			for svc, cnt := range device.Services {
				if count >= 5 {
					break
				}
				fmt.Printf("%s(%d) ", svc, cnt)
				count++
			}
			fmt.Println()
		}

		fmt.Printf("│  First: %s | Last: %s\n",
			device.FirstSeen.Format("15:04:05"),
			device.LastSeen.Format("15:04:05"))

		if len(device.Targets) > 0 {
			fmt.Printf("│  Recent Targets: %v\n", device.Targets[max(0, len(device.Targets)-3):])
		}
		fmt.Println("└─")
	}
}

package api

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zrougamed/cerberus/internal/alerts"
	"github.com/zrougamed/cerberus/internal/kstats"
	"github.com/zrougamed/cerberus/internal/models"
	"github.com/zrougamed/cerberus/internal/monitor"
	"github.com/zrougamed/cerberus/internal/version"
)

func TestTopMapOrdersAndLimits(t *testing.T) {
	input := map[string]int{
		"http": 8,
		"dns":  11,
		"tls":  4,
		"ssh":  9,
	}

	got := topMap(input, 2)
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(got))
	}
	if got["dns"] != 11 {
		t.Fatalf("expected dns to be kept")
	}
	if got["ssh"] != 9 {
		t.Fatalf("expected ssh to be kept")
	}
	if _, exists := got["tls"]; exists {
		t.Fatalf("did not expect tls in top 2")
	}
}

func TestEscapeLabelValue(t *testing.T) {
	got := escapeLabelValue("Acme \"Corp\"\\line")
	want := "Acme \\\"Corp\\\"\\\\line"
	if got != want {
		t.Fatalf("unexpected escaped label: got %q want %q", got, want)
	}
}

func TestMetricsEndpointIncludesCoreCounters(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	mon, err := monitor.NewNetworkMonitor(10, dbPath)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	defer func() {
		_ = mon.Close()
		_ = os.Remove(dbPath)
	}()

	mon.Stats.TotalPackets = 12
	mon.Stats.DnsPackets = 4
	now := time.Now()
	mon.Cache.Add("aa:bb:cc:dd:ee:ff", &models.DeviceInfo{
		MAC:            "aa:bb:cc:dd:ee:ff",
		Vendor:         `Acme "Corp"`,
		LastSeen:       now,
		FirstSeen:      now,
		DNSQueries:     3,
		HTTPRequests:   1,
		TLSConnections: 2,
		TCPConnections: 5,
		UDPConnections: 3,
		ICMPPackets:    0,
		TLSVersions: map[string]int{
			"TLS 1.3": 2,
		},
		EncryptedDNS: map[string]int{
			"dot": 1,
			"doh": 2,
		},
		DNSCorrelated: 2,
		CorrelatedDomains: map[string]int{
			"example.com": 2,
		},
	})

	srv := NewServer(mon)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	srv.handleMetrics(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	body := rr.Body.String()
	mustContain := []string{
		`cerberus_build_info{commit=`,
		`cerberus_packets_total{protocol="total"} 12`,
		`cerberus_packets_total{protocol="dns"} 4`,
		`cerberus_devices_total 1`,
		`cerberus_device_protocol_events_total{mac="aa:bb:cc:dd:ee:ff",vendor="Acme \"Corp\"",protocol="dns"} 3`,
		`cerberus_tls_versions_total{version="TLS 1.3"} 2`,
		`cerberus_encrypted_dns_total{mac="aa:bb:cc:dd:ee:ff",mode="dot"} 1`,
		`cerberus_encrypted_dns_total{mac="aa:bb:cc:dd:ee:ff",mode="doh"} 2`,
		`cerberus_dns_correlated_connections_total{mac="aa:bb:cc:dd:ee:ff"} 2`,
		`cerberus_dns_correlated_connections_total{mac="aa:bb:cc:dd:ee:ff",domain="example.com"} 2`,
	}
	for _, token := range mustContain {
		if !strings.Contains(body, token) {
			t.Fatalf("metrics body missing token %q", token)
		}
	}
}

func TestAlertsEndpointReturnsRecentAlertsFirst(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	mon, err := monitor.NewNetworkMonitor(10, dbPath)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	defer func() {
		_ = mon.Close()
		_ = os.Remove(dbPath)
	}()

	for range 201 {
		mon.TrackEvent(&models.NetworkEvent{
			EventType: models.EVENT_TYPE_DNS,
			SrcMac:    [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01},
			SrcIP:     0xC0A8010A, // 192.168.1.10
			DstIP:     0x08080808, // 8.8.8.8
			DstPort:   53,
		})
	}
	time.Sleep(2 * time.Millisecond)
	for range 501 {
		mon.TrackEvent(&models.NetworkEvent{
			EventType: models.EVENT_TYPE_TCP,
			SrcMac:    [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02},
			SrcIP:     0xC0A80114, // 192.168.1.20
			DstIP:     0x01010101, // 1.1.1.1
			DstPort:   443,
			TCPFlags:  0x02,
		})
	}

	srv := NewServer(mon)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/alerts", nil)
	rr := httptest.NewRecorder()
	srv.handleAlerts(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var out []models.AlertEvent
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(out) == 0 {
		t.Fatalf("expected alerts response to contain items")
	}
	if len(out) < 2 {
		t.Fatalf("expected at least two alerts, got %d", len(out))
	}
	if out[0].Rule != "tcp_connection_volume" {
		t.Fatalf("expected most recent alert to be tcp_connection_volume, got %q", out[0].Rule)
	}
	if out[1].Rule != "dns_query_volume" {
		t.Fatalf("expected second alert to be dns_query_volume, got %q", out[1].Rule)
	}
	for i := 1; i < len(out); i++ {
		if out[i-1].ObservedAt.Before(out[i].ObservedAt) {
			t.Fatalf("expected alerts in descending order by observed_at")
		}
	}
}

func TestVersionEndpointReturnsBuildInfo(t *testing.T) {
	prevCommit, prevDate := version.Commit, version.Date
	version.Commit = "abc1234"
	version.Date = "2026-05-14T12:00:00Z"
	t.Cleanup(func() {
		version.Commit = prevCommit
		version.Date = prevDate
	})

	dbPath := filepath.Join(t.TempDir(), "test.db")
	mon, err := monitor.NewNetworkMonitor(10, dbPath)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	defer func() {
		_ = mon.Close()
		_ = os.Remove(dbPath)
	}()

	srv := NewServer(mon)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	rr := httptest.NewRecorder()
	srv.handleVersion(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var out version.Info
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if out.Commit != "abc1234" || out.Date != "2026-05-14T12:00:00Z" {
		t.Fatalf("unexpected version payload: %+v", out)
	}
}

func TestAnomaliesEndpointReturnsSnapshot(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	mon, err := monitor.NewNetworkMonitor(10, dbPath)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	defer func() {
		_ = mon.Close()
		_ = os.Remove(dbPath)
	}()
	srv := NewServer(mon)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/anomalies", nil)
	rr := httptest.NewRecorder()
	srv.handleAnomalies(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var out models.AnomalySnapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if out.WindowSeconds <= 0 {
		t.Fatalf("expected positive window size, got %d", out.WindowSeconds)
	}
}

func TestHandler_SetsSecurityHeaders(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	mon, err := monitor.NewNetworkMonitor(10, dbPath)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	t.Cleanup(func() { _ = mon.Close() })

	handler, err := NewServer(mon).Handler()
	if err != nil {
		t.Fatalf("failed to build handler: %v", err)
	}

	common := map[string]string{
		"Content-Security-Policy": contentSecurityPolicy,
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
	}
	tests := []struct {
		path      string
		wantCache string
	}{
		{path: "/", wantCache: ""},
		{path: "/api/v1/summary", wantCache: "no-store"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("GET %s: status %d", tc.path, rr.Code)
			}
			for name, want := range common {
				if got := rr.Header().Get(name); got != want {
					t.Errorf("%s: got %q, want %q", name, got, want)
				}
			}
			if !strings.Contains(rr.Header().Get("Permissions-Policy"), "camera=()") {
				t.Errorf("Permissions-Policy missing camera=(): %q", rr.Header().Get("Permissions-Policy"))
			}
			if got := rr.Header().Get("Cache-Control"); got != tc.wantCache {
				t.Errorf("Cache-Control: got %q, want %q", got, tc.wantCache)
			}
		})
	}
}

func TestMetrics_KernelCounters(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	mon, err := monitor.NewNetworkMonitor(10, dbPath)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	t.Cleanup(func() { _ = mon.Close() })

	scrape := func(srv *Server) string {
		t.Helper()
		rr := httptest.NewRecorder()
		srv.handleMetrics(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rr.Body.String()
	}

	t.Run("omitted without a source", func(t *testing.T) {
		body := scrape(NewServer(mon))
		if strings.Contains(body, "cerberus_kernel_packets_total") {
			t.Fatalf("kernel series should be absent:\n%s", body)
		}
	})

	t.Run("exported from the source", func(t *testing.T) {
		srv := NewServer(mon)
		srv.SetKernelStats(func() (kstats.Snapshot, error) {
			return kstats.Snapshot{
				Total:       kstats.Counter{Packets: 42, Bytes: 4200},
				IPv6:        kstats.Counter{Packets: 7, Bytes: 700},
				RingbufFull: kstats.Counter{Packets: 3, Bytes: 192},
			}, nil
		})
		body := scrape(srv)
		for _, want := range []string{
			`cerberus_kernel_packets_total{class="total"} 42`,
			`cerberus_kernel_packets_total{class="ipv6"} 7`,
			`cerberus_kernel_bytes_total{class="total"} 4200`,
			`cerberus_ringbuf_dropped_events_total 3`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("missing %q in:\n%s", want, body)
			}
		}
	})

	t.Run("error is reported as a comment", func(t *testing.T) {
		srv := NewServer(mon)
		srv.SetKernelStats(func() (kstats.Snapshot, error) {
			return kstats.Snapshot{}, errors.New("map\nclosed")
		})
		body := scrape(srv)
		if !strings.Contains(body, "# kernel counters unavailable: map closed") {
			t.Fatalf("expected single-line error comment:\n%s", body)
		}
		if strings.Contains(body, "cerberus_ringbuf_dropped_events_total ") {
			t.Fatalf("no samples expected on error:\n%s", body)
		}
	})
}

func TestMetrics_WatchlistHits(t *testing.T) {
	cfg := alerts.DefaultConfig()
	cfg.Watchlists = []alerts.Watchlist{
		{ID: "zeta", Enabled: true, CIDRs: []string{"192.0.2.0/24"}, Direction: alerts.DirectionAny, Severity: "low"},
		{ID: "alpha", Enabled: true, CIDRs: []string{"198.51.100.0/24"}, Direction: alerts.DirectionAny, Severity: "low"},
	}
	mon, err := monitor.NewNetworkMonitorWithAlerts(10, filepath.Join(t.TempDir(), "test.db"), cfg)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	t.Cleanup(func() { _ = mon.Close() })

	rr := httptest.NewRecorder()
	NewServer(mon).handleMetrics(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rr.Body.String()

	alpha := strings.Index(body, `cerberus_watchlist_hits_total{list="alpha"} 0`)
	zeta := strings.Index(body, `cerberus_watchlist_hits_total{list="zeta"} 0`)
	if alpha < 0 || zeta < 0 {
		t.Fatalf("watchlist series missing:\n%s", body)
	}
	if alpha > zeta {
		t.Fatal("watchlist series should be sorted by list id")
	}
}

func TestContentSecurityPolicy_Directives(t *testing.T) {
	for _, want := range []string{
		"default-src 'none'",
		"script-src 'self'",
		"frame-ancestors 'none'",
		"base-uri 'none'",
	} {
		if !strings.Contains(contentSecurityPolicy, want) {
			t.Errorf("CSP missing %q: %s", want, contentSecurityPolicy)
		}
	}
	if strings.Contains(contentSecurityPolicy, "unsafe-") {
		t.Errorf("CSP must not allow unsafe-* sources: %s", contentSecurityPolicy)
	}
}

// The CSP forbids inline script and style; fail fast if the embedded UI
// shell reintroduces them. Bundled JS is not scanned for the substring
// "style=" (React/Chart.js may mention it without emitting HTML attrs).
func TestEmbeddedWeb_NoInlineScriptOrStyle(t *testing.T) {
	html, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	src := string(html)
	for _, bad := range []string{"style=", "<style", " onclick=", " onload=", "javascript:"} {
		if strings.Contains(src, bad) {
			t.Errorf("index.html contains %q, which the CSP blocks", bad)
		}
	}
	// Only external module/classic scripts with src= are allowed.
	if strings.Contains(src, "<script>") {
		t.Errorf("index.html has an inline <script> block")
	}
	if !strings.Contains(src, `<script type="module"`) && !strings.Contains(src, `<script src="`) {
		t.Errorf("index.html must load the SPA via an external script")
	}
}

// React/Tailwind CSS must keep the hidden attribute winning over utility
// display classes (same bug class as the former plain CSS console).
func TestEmbeddedCSS_HiddenAttributeWins(t *testing.T) {
	entries, err := fs.ReadDir(webFS, "web/assets")
	if err != nil {
		t.Fatalf("list web/assets: %v", err)
	}
	var css []byte
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".css") {
			css, err = webFS.ReadFile("web/assets/" + e.Name())
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if len(css) == 0 {
		t.Fatal("no CSS asset embedded under web/assets")
	}
	compact := strings.Join(strings.Fields(string(css)), " ")
	if !strings.Contains(compact, "[hidden]{display:none!important}") &&
		!strings.Contains(compact, "[hidden] { display: none !important; }") {
		t.Fatal("embedded CSS must keep `[hidden]{display:none!important}`")
	}
}

func TestDocsAndOpenAPIEndpoints(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	mon, err := monitor.NewNetworkMonitor(10, dbPath)
	if err != nil {
		t.Fatalf("failed to create monitor: %v", err)
	}
	defer func() {
		_ = mon.Close()
		_ = os.Remove(dbPath)
	}()

	h, err := NewServer(mon).Handler()
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/openapi.yaml", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("openapi: expected 200, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "openapi:") {
		t.Fatal("openapi.yaml missing openapi marker")
	}
	if !strings.Contains(rr.Body.String(), "/api/v1/policy/rules") {
		t.Fatal("openapi.yaml missing policy rules path")
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/docs", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("docs: expected 200, got %d", rr.Code)
	}
	if csp := rr.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "unpkg.com") {
		t.Fatalf("docs CSP should allow swagger CDN, got %q", csp)
	}
	if !strings.Contains(rr.Body.String(), "SwaggerUIBundle") {
		t.Fatal("docs HTML missing Swagger UI bootstrap")
	}
}

func TestEscapeLabelValue_DropsControlAndInvalidUTF8(t *testing.T) {
	// A DNS name observed on the wire could carry a newline, a NUL or invalid
	// UTF-8; none may reach the /metrics text exposition verbatim.
	got := escapeLabelValue("ok\nnext\x00\xff end")
	for _, r := range got {
		if r == '\n' || r == 0 || r == utf8.RuneError {
			t.Fatalf("control/invalid byte survived: %q", got)
		}
	}
	if !utf8.ValidString(got) {
		t.Fatalf("not valid UTF-8: %q", got)
	}
	if !strings.Contains(got, `\n`) || !strings.Contains(got, "ok") || !strings.Contains(got, "end") {
		t.Fatalf("expected escaped newline and kept text: %q", got)
	}
}

# How to trigger and use alerts

Cerberus exposes **two kinds** of alerts in the API and Control Room:

| Kind | Where in UI | Endpoint | What fires them |
|------|-------------|----------|-----------------|
| **Rule-based** | **Rule alerts** | `GET /api/v1/alerts` | Declarative **threshold** rules (DNS/TCP/target spread by default) plus **security baselines** (rogue DHCP/RA, gateway MAC) |
| **Anomaly (ML-lite)** | **Anomalies** | `GET /api/v1/anomalies` | Global 30-second windows vs a learned baseline (combined score ≥ threshold) |

Policy is loaded from **`CERBERUS_ALERTS_CONFIG`** (YAML/JSON) or built-in defaults. See [`configs/`](../configs/README.md) for scenario examples, [`configs/alerts.example.yaml`](../configs/alerts.example.yaml) for the full schema, and [configuration.md](configuration.md).

---

## 1. Threshold alerts (`AlertEvent`)

Evaluation runs whenever a device is updated (`evaluateAlerts` in `internal/monitor`). Defaults (when no config file is set):

| Rule ID | Metric | Condition | Default |
|---------|--------|-----------|---------|
| `dns_query_volume` | `dns_queries` | `gt` | **200** |
| `tcp_connection_volume` | `tcp_connections` | `gt` | **500** |
| `target_spread` | `unique_targets` | `gt` | **18** |

`unique_targets` is the length of a rolling list of destination IPs per device (`target_history_size`, default **20**). The threshold value must stay **below** that size or the rule never fires.

**Deduplication:** For each `(device MAC, rule)` pair, Cerberus emits **one** alert the first time the condition becomes true. It does **not** spam a new row on every packet while the condition stays true. When the condition **clears**, the internal latch resets; crossing again can produce a **new** alert.

### Tune or disable without rebuilding

```yaml
# configs/alerts.yaml — overlay only what you need
target_history_size: 40
thresholds:
  - id: target_spread
    value: 30          # raise for busy LANs
  # or silence false positives:
  # - id: target_spread
  #   enabled: false
```

```bash
CERBERUS_ALERTS_CONFIG=./configs/alerts.yaml sudo ./build/cerberus
```

Invalid configs **fail startup** (fail-closed).

### How to trigger them (testing / demos)

1. **`dns_query_volume`** — From one MAC, generate more DNS queries than the configured threshold.
2. **`tcp_connection_volume`** — Open more TCP connections than the threshold from one source MAC.
3. **`target_spread`** — Contact more distinct destination IPs than the threshold (within the rolling history window).

**View:** Control Room → **Rule alerts**, or `curl -s http://127.0.0.1:8080/api/v1/alerts`.

### Adding a threshold rule

Append a new `id` under `thresholds` using a known metric (`dns_queries`, `tcp_connections`, `udp_connections`, `unique_targets`, `icmp_packets`, `http_requests`, `tls_connections`, `dns_correlated`) and an op (`gt`, `gte`, `lt`, `lte`, `eq`). No rebuild required for policy changes; new **metrics** still need code.

### Security baselines

Also appear as rule alerts. Configure under `baselines:` — enable/disable and optional `known_good` IP lists (non-empty → strict mode).

| Rule ID | Meaning |
|---------|---------|
| `rogue_dhcp_server` | Unexpected DHCP server reply |
| `rogue_ipv6_ra_source` | Unexpected IPv6 Router Advertisement |
| `gateway_mac_changed` | DHCP-server IP claimed by a new MAC |

---

## 2. Anomaly alerts (`AnomalyAlert`)

Configured under `anomaly:` (window, baseline window count, score threshold). Defaults: **20** completed 30-second windows (~10 minutes), then score ≥ **3.5** records an alert. Set `enabled: false` to turn the detector off.

### How to trigger them (testing / demos)

- **SYN / port-scan style traffic:** Many SYN packets, high SYN rate, many uncommon destination ports, or sharp jumps in overall event rate vs baseline (e.g. `hping3`, `nmap -sS`, or lab SYN flood tools **only on networks you own**).
- **Volume spikes:** Sudden bulk DNS, HTTP, or mixed traffic that pushes `packet_rate`, per-protocol rates, or **packet_rate_slope** far from the first baseline windows.

**View:** Control Room → **Anomalies**, or `GET /api/v1/anomalies`.

**Warm-up:** Until baseline is ready, you will see `warming_up` and no anomaly scores for alerting.

See [threat-and-anomaly-patterns.md](threat-and-anomaly-patterns.md) and [ml-anomaly-detection.md](ml-anomaly-detection.md).

### SYN floods and DDoS (short version)

- There is **no** separate “SYN flood” or “DDoS” rule ID. Both usually appear as **anomaly alerts** when related features jump vs baseline.
- Alerts never block traffic by themselves; Cerberus **observes** and **scores**. To block, add a rule on the **Policy** page ([active-response.md](active-response.md)).

---

## 3. Outbound notifications (webhook / Slack / Teams / syslog)

Optional sinks under `notifications:` push the same events off-box. Disabled by default.

| Sink | Config | Notes |
|------|--------|-------|
| Generic webhook | `webhook.url` | `POST` raw Event JSON |
| **Slack** | `slack.webhook_url` | Incoming Webhook + Block Kit |
| **Microsoft Teams** | `teams.webhook_url` | Adaptive Card (default) or `format: message_card` |
| Syslog | `syslog.address` | e.g. `127.0.0.1:514` with `network: udp` |

Shared filters: `min_severity`, `kinds` (`rule` / `anomaly` / `new_device`).

Full setup (Slack app URL, Teams Workflow URL, payload shapes): **[notifications.md](notifications.md)**.  
Example: [`configs/alerts.notifications.yaml`](../configs/alerts.notifications.yaml).

Delivery is asynchronous (never blocks packet processing). Full buffers drop events with a log line.

---

## 4. Watchlists (CIDR sets)

A watchlist is a named set of IPv4/IPv6 prefixes. Any TCP, UDP, ICMP, DNS,
HTTP or TLS event whose source or destination is in the set:

- increments `cerberus_watchlist_hits_total{list="<id>"}` (every packet), and
- raises a rule alert `watchlist:<id>`, at most once per `realert_seconds`
  for the same device and remote address.

ARP is not matched. The idea comes from bpfilter's `(ip4.snet) in <set>`
rules with a `counter` and a rate-limited `log`. Cerberus only observes,
so nothing is dropped.

```yaml
watchlists:
  - id: known-c2             # letters, digits, _ or -; unique
    cidrs:                   # prefixes or single addresses (/32, /128)
      - 203.0.113.0/24
      - 2001:db8:bad::/48
      - 198.51.100.7
    direction: dst           # any (default) | src | dst
    severity: high           # low | medium | high (default high)
    message: "Outbound connection to known C2 range"
    realert_seconds: 600     # default 600; 0 alerts on every packet
  - id: lab-only
    enabled: false           # kept in the file, not evaluated
```

Limits: 10,000 prefixes across all lists (matching is a linear scan per
packet). Invalid prefixes, duplicate ids or an unknown direction refuse to
start. Example: [`configs/alerts.watchlists.yaml`](../configs/alerts.watchlists.yaml).

---

## 4b. Industrial protocol alerts

The industrial rules (`modbus_*`, `s7_*`, `dnp3_*`, `enip_*`, `bacnet_*`, `iec104_*`, `opcua_*`, `mqtt_*`) fire when a device sends that kind of request and its IP is not
in the rule's `allowed_sources`. `modbus_write` can also limit which addresses an
allowed source writes (`allowed_writes`). They re-alert per source, target and unit (plus table and range for `allowed_writes`) after
`realert_seconds` (default one hour). To test, point any Modbus client at a
simulator on port 502 and write a register. Configuration and limits:
[industrial-protocols.md](industrial-protocols.md).

---

### Zones and conduits

`zone_no_conduit` and `zone_level_skip` fire for traffic between two
configured zones that no conduit allows. Define a `segmentation` section,
then connect from a host in one zone to a host in another on a port the
conduit does not list. See
[industrial-protocols.md](industrial-protocols.md#zones-and-conduits).

### Flow baseline

`baseline_new_flow` fires once for each industrial (client, server,
protocol, operation) tuple first seen after the learning period. To test it,
set `flow_baseline.learning_hours: 1`, wait an hour, then send a Modbus
write from a host that only read before. See
[industrial-protocols.md](industrial-protocols.md#flow-baseline).

---

## 5. Prometheus (optional)

`GET /metrics` exposes packet and device counters. You can **route Prometheus alerts** on those series for ops-level paging—outside Cerberus’s built-in alert list.

---

## 6. Quick checklist

| Goal | Action |
|------|--------|
| See rule alerts | Exceed configured DNS / TCP / target thresholds from one device, then open **Rule alerts** |
| Silence `target_spread` | `enabled: false` (or raise `value` / `target_history_size`) in alerts config |
| See anomaly alerts | Wait for baseline, then generate traffic very different from the first warm-up windows |
| Reset rule latch | Let counts drop under threshold; next crossing can alert again |
| No alerts at all | Quiet traffic; or disable rules / anomaly in config |
| Flag traffic to known-bad ranges | Add a `watchlists:` entry; watch `watchlist:<id>` alerts and `cerberus_watchlist_hits_total` |
| Silence Modbus writes from the SCADA server | Add its IP to `industrial.modbus_write.allowed_sources` |
| `outside allowed_writes` alerts from an allowed source | Compare the address, unit and target with its `industrial.modbus_write.allowed_writes` entries |
| Webhook / Slack / Teams | Enable `notifications` and set `webhook.url`, `slack.webhook_url`, and/or `teams.webhook_url` — see [notifications.md](notifications.md) |

---

## Related

- [api-reference.md](api-reference.md) — JSON shapes  
- [web-ui.md](web-ui.md) — where alerts appear in the Control Room  
- [notifications.md](notifications.md) — Slack / Teams / webhook / syslog  
- [configuration.md](configuration.md) — `CERBERUS_*` including `CERBERUS_ALERTS_CONFIG`  

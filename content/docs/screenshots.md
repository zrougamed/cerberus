---
title: Screenshots
description: The Control Room and the terminal console, filled with sample data from an invented plant.
---

Every device, address and alert on this page is made up. Select an image to open it at full size.

## Dashboard

{{< shot name="shot-dashboard" alt="Dashboard with packet counters by protocol, ten devices, the anomaly score, a protocol mix chart and packets per refresh." >}}
Packet counters by protocol, device totals and the anomaly score.
{{< /shot >}}

## Devices

{{< shot name="shot-devices" alt="Table of ten devices with MAC address, IP address, vendor, DNS, HTTP and TLS counts and last-seen time. One is marked as a gateway." >}}
Every device seen on the network. Select one for its services, DNS names, peers and industrial counters.
{{< /shot >}}

## Assets

{{< shot name="shot-assets" alt="Six industrial assets with role, protocol, vendor and model, firmware and advisories. A Schneider Electric M580 has two matching advisories, the worst rated high." >}}
Industrial devices with their role, reported model and firmware, and [matching advisories](/docs/advisories/).
{{< /shot >}}

## Zones

{{< shot name="control-room-zones" alt="Five zones arranged by Purdue level from the office LAN to two control zones, and 17 packets from the office to a control zone without a conduit." >}}
[Zones by Purdue level](/docs/industrial-protocols/#zones-and-conduits), and traffic that no conduit allows.
{{< /shot >}}

## Rule alerts

{{< shot name="shot-alerts" alt="Five alerts: a PLC stop, a Modbus write, office traffic that skips two zone levels, a new industrial flow and an EtherNet/IP tag write, each with ATT&CK for ICS techniques." >}}
Alerts with their [ATT&CK for ICS techniques](/docs/attack-mapping/) and [packet captures](/docs/packet-capture/). Analysts acknowledge them here.
{{< /shot >}}

## Flow baseline

{{< shot name="shot-baseline" alt="Flow baseline with three learned flows, one approved and one new: an S7comm program operation from 10.20.0.12 to 10.20.0.40." >}}
A flow that was not seen during [learning](/docs/industrial-protocols/#flow-baseline) waits for review.
{{< /shot >}}

## Terminal console

{{< shot name="terminal-console" alt="Terminal console overview with packet rates by protocol, alert counts, policy and baseline status, top services and vendors, and the latest alerts." >}}
The overview in the [terminal console](/docs/tui/).
{{< /shot >}}

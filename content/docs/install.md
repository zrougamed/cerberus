---
title: Install Cerberus
description: Run Cerberus from the container image, a release binary or source.
---

## Requirements

- Linux with kernel 6.6 or later, on amd64 or arm64. Check with `uname -r`.
- Root, because Cerberus loads eBPF programs and attaches them to network interfaces.

Some distributions ship an older kernel by default. Debian 12 has 6.1 and Ubuntu 22.04 has 5.15, so both need a newer kernel package before Cerberus can attach.

Cerberus sees the traffic that reaches the host it runs on. To watch a whole network, run it on the gateway, or on a host connected to a switch mirror (SPAN) port.

## Run the container image

```bash
docker run -d --name cerberus \
  --privileged --network host \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v /sys/fs/bpf:/sys/fs/bpf \
  -v "$PWD/data:/app/data" \
  ghcr.io/zrougamed/cerberus:{{< version >}}
```

`--privileged` and `--network host` let Cerberus load eBPF programs and attach to the host's interfaces. Device history and settings are kept in `./data`.

The repository also has a [`docker-compose.yml`](https://github.com/zrougamed/cerberus/blob/{{< version >}}/docker-compose.yml). It builds the image from source and listens on every address, so read [Before opening it to the network](#before-opening-it-to-the-network) first.

## Run a release binary

Each [release](https://github.com/zrougamed/cerberus/releases) has archives for amd64 and arm64, with checksums. For amd64:

```bash
base=https://github.com/zrougamed/cerberus/releases/download/{{< version >}}
curl -fLO "$base/cerberus_{{< version >}}_linux-amd64.tar.gz"
curl -fLO "$base/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS

mkdir cerberus
tar -xzf cerberus_{{< version >}}_linux-amd64.tar.gz -C cerberus
cd cerberus
sudo ./cerberus
```

Start it from the folder that holds `cerberus_tc.o`. Cerberus loads that file from the working directory and writes to `./data` next to it.

## Build from source

Building needs the Go version named in `go.mod`, plus Clang, LLVM, make and the libbpf headers. On Ubuntu or Debian:

```bash
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) make gcc
git clone --branch {{< version >}} https://github.com/zrougamed/cerberus.git
cd cerberus
make
sudo ./build/cerberus
```

## Open the console

Open [http://127.0.0.1:8080](http://127.0.0.1:8080) on the same machine for the [Control Room](/docs/web-ui/), or use the [terminal console](/docs/tui/):

```bash
./cerberus tui                               # release binary
./build/cerberus tui                         # built from source
docker exec -it cerberus ./cerberus tui      # container
```

Neither console needs root. To reach the Control Room of a remote sensor without exposing it, forward the port over SSH:

```bash
ssh -L 8080:127.0.0.1:8080 sensor.example
```

## Choose the interfaces

Cerberus attaches to every interface that is up, except loopback. `CERBERUS_INTERFACES` narrows that down with names or patterns, and `!` excludes:

```bash
sudo CERBERUS_INTERFACES='eth0,wlan*' ./cerberus
sudo CERBERUS_INTERFACES='!docker*,!veth*' ./cerberus
```

## Before opening it to the network

Cerberus listens on `127.0.0.1:8080` unless `CERBERUS_HTTP_ADDR` says otherwise. By default anyone who can reach that address can read device names, addresses and alerts, though nobody can change anything.

Before listening on another address, set `protect_reads: true` with named tokens or OIDC sign-in, and put HTTPS in front. [Access control](/docs/access-control/) has the steps.

## Next steps

- [Tune the alert thresholds](/docs/how-to-alerts/) for the size of the network.
- [Send alerts](/docs/notifications/) to Slack, Teams, a webhook or syslog.
- On an industrial network, [list the known masters](/docs/industrial-protocols/#alerts) and [define zones](/docs/industrial-protocols/#zones-and-conduits).

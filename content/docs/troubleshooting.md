---
title: Troubleshooting
description: Fix start-up errors, missing traffic and noisy alerts.
---

## "Operation not permitted" at start-up

Cerberus needs root to load eBPF programs. Start it with `sudo`, or run the container with `--privileged`.

## It cannot attach to an interface

Attaching uses TCX, which needs kernel 6.6 or later. Check the version with `uname -r`.

If the kernel is recent enough, compare the names in `CERBERUS_INTERFACES` with the output of `ip link show`. Interfaces that are down are skipped.

## It cannot find `cerberus_tc.o`

The eBPF object is loaded from the working directory. Start Cerberus from the folder that holds both `cerberus` and `cerberus_tc.o`.

## No traffic appears

Check that the interface carries traffic, then generate some:

```bash
sudo tcpdump -i eth0 -c 10
ping -c 3 192.0.2.1
```

If `tcpdump` sees packets and Cerberus does not, list what is attached:

```bash
sudo bpftool net show
```

Traffic between two other machines only reaches Cerberus when it passes through the host, or when a switch mirrors it there.

## "Short packet" warnings

The binary and `cerberus_tc.o` come from different versions. Replace both files from the same release, or rebuild both with `make`.

## Cerberus refuses to start after a configuration change

An invalid alerts, access or policy file stops start-up, so that a typo cannot switch a protection off. The error names the setting. [Configuration](/docs/configuration/) lists each file.

## Too many alerts on a busy network

Raise the thresholds, or start from one of the [example files](https://github.com/zrougamed/cerberus/tree/{{< version >}}/configs), such as `alerts.busy-lan.yaml`. [Rules and thresholds](/docs/how-to-alerts/) explains each rule.

## Stopping Cerberus

The kernel detaches the programs when the process exits, so nothing is left to clean up.

## Report a problem

Open an [issue](https://github.com/zrougamed/cerberus/issues) with the kernel version, the distribution and the log output. Report vulnerabilities privately, as described in the [security policy](https://github.com/zrougamed/cerberus/blob/{{< version >}}/SECURITY.md).

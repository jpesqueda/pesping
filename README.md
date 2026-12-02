# pesping v1.2.2

**Cross-platform ICMP/TCP network scanner and live upgrade monitor.** [Documentación en español](README.es.md).

Supports Windows, Linux, and macOS, Python 3.10+. A host list produces a **terminal table showing the host name, target, DNS-resolved address, and IP that actually replied**. A failed probe shows `-` in `REPLY IP`; it never falsely claims the resolved address answered.

## Install

```powershell
py -m pip install -e .
# For Excel exports:
py -m pip install -e ".[excel]"
pesping --help
```

After releasing to PyPI: `pip install 'pesping[excel]'`.

## Host file

```text
# Hostname or alias, IPv4 address
switch01.example.test,192.0.2.10
switch02.example.test,192.0.2.11
router01.example.test
192.0.2.12
```

The host file may contain resolvable DNS names alone or labeled addresses (`name,address`). **These are fictitious RFC 5737 and .test examples.** No credentials are required.

## Usage

```powershell
pesping -ho 192.0.2.10
pesping -hf hosts.txt
pesping -hf hosts.txt --show up
pesping -r 192.0.2.100-200
pesping -r 192.0.2.100-192.0.2.200
pesping -s 198.51.100.0/26
pesping -sf networks.txt --exclude 192.0.2.1
pesping -hf hosts.txt --monitor
pesping -hf hosts.txt --watch --interval 3 --cycles 20
pesping -hf hosts.txt --monitor --only-changes --stop-when-all-up
pesping -hf hosts.txt --tcp 443
pesping -ho 2001:db8::10 --ipv6
pesping -hf hosts.txt --reverse-dns --json scan.json --excel scan.xlsx
pesping -hf hosts.txt --monitor --json results.json --excel upgrade.xlsx --history history.csv --csv events.csv --log events.log
pesping -sf networks.txt --show down --workers 20 --max-hosts 4096
```

`networks.txt` may mix IPv4/IPv6 CIDRs, IPv4 ranges, individual hosts, and comments; duplicates are removed. IPv4 subnet scanning excludes network/broadcast addresses for ordinary prefixes and supports `/31` and `/32` as special cases. IPv4 full and abbreviated ranges include both endpoints. Large scans need an explicit `--max-hosts` increase.

## Table fields

| Field | Meaning |
|---|---|
| HOST | Original hostname or friendly name |
| TARGET | Supplied IP/hostname |
| RESOLVED IP | IP selected after DNS resolution, even if the probe fails |
| REPLY IP | The address probed **only when the probe succeeds**, otherwise `-` |
| STATUS | UP, DOWN, or PENDING while monitoring initializes |
| RTT ms | Last successful ICMP RTT, or TCP connection duration |
| LOSS % | Percentage of probes without a success |
| OUTAGES | Confirmed DOWN transitions |

When a hostname resolves to several IPs, this version probes the first preferred address, normally IPv4 unless `--ipv6` is specified. **It does not enumerate all A/AAAA records.** With TCP checks, an accepted TCP connection counts as UP, not an ICMP reply.

## Monitoring and statistics

- Dashboard: `rich` refreshes an in-place table when monitoring. `--no-live` prints a table each cycle; `--only-changes` prints events only.
- Reliability: default `--fail-threshold 3`, `--recovery-threshold 2`, `--interval 2`, `--timeout 1`, `--workers 50`.
- Warnings: `--latency-warning 100` (milliseconds) and `--loss-warning 20` (percent) highlight rows in yellow. These do **not** change UP/DOWN states.
- Statistics in JSON/Excel: minimum/average/maximum RTT, loss percentage, successful probe percentage, estimated availability percentage during the current monitoring run, outages, and elapsed downtime.
- `--reverse-dns`: optional PTR lookup stored in reports (may add delay during startup).
- Reports: `--json`, `--excel`, `--history` (append-only per-device CSV snapshots), `--csv` (event log), and `--log`.
- Exit: Ctrl+C prints the last table and writes enabled reports. `--cycles N` limits monitored runs, and `--wait-for-up` / `--stop-when-all-up` retain original purposes.

**Accuracy:** RTT is parsed from the operating system's localized ping output. On systems whose ping text differs, RTT may be `-` even if status is UP. Packet-loss and success percentages represent sampled probes, not an independent SLA measurement. Estimated availability is derived from confirmed state transitions during this one execution; it is **not** a contract-grade SLA and does not reconstruct outages between runs. A non-reply can mean a firewall blocks ICMP, not that a host is offline. Scan only authorized systems.

## Development

```powershell
py -m pip install -e ".[excel]" pytest
py -m pytest -q
py -m pip install build twine
py -m build
py -m twine check dist/*
```

## Security

No real production targets, usernames, or passwords are stored in source or examples. The reports generated at runtime may contain real user-supplied host names or addresses; protect them appropriately. MIT license.

## Multi-packet scans and expected IP (v1.2.2)

A one-time scan sends four probes per target by default. Use `-c 100` to send 100 probes **per target** and calculate sent, received, packet-loss percentage and average/min/max RTT of successful replies. All targets run concurrently across each round. `--probe-interval` controls the delay between rounds (default 0.2 seconds).

```powershell
pesping -hf hosts.txt -c 100
pesping -ho 192.0.2.10 -c 100 --probe-interval 0.1
pesping -s 198.51.100.0/26 -c 5 --show down
```

The terminal always prints TARGET (original input) and EXPECTED IP (DNS-resolved IP even when DOWN), plus REPLY IP (last successfully observed address, or `-` when none replied). If DNS fails, expected IP shows `-` and the original hostname remains in TARGET. For a finite scan, UP means at least one successful reply, while LOSS % reveals intermittent failure. For ongoing monitoring, use `--monitor --cycles N` rather than `-c`. An ICMP response confirms reachability only, not application health.

## Default table and detailed output (v1.2.2)
A one-time scan now sends **4 probes per target by default**. The default table displays only **HOST | IP | STATUS**; the IP column is the intended/last DNS-resolved destination even if no reply arrives. For unresolved names it shows `-`.

```powershell
pesping -hf hosts.txt                  # 4 probes, compact table
pesping -hf hosts.txt --all            # RTT, packet loss, sent/received, reply IP
pesping -hf hosts.txt -c 100 --all     # 100 probes per host
pesping -hf hosts.txt --show up        # UP rows only
pesping -hf hosts.txt --show all --all # all statuses and full columns
```

`--show all` means *all status rows*, while `--all` means *all columns*. In continuous monitor mode, `-c` is not used; each monitoring cycle probes once.
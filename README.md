# pesping v1.3.0rc1

**Local evaluation build — not released to GitHub or PyPI.**

Simple network diagnostics for engineers: concurrent ICMP scan, availability monitoring, native IPv4 ICMP traceroute with tabulate-style tables, JSON and Excel exports.

## Install from this folder

```powershell
py -m pip install -e ".[excel]"
pesping --help
```

## Short CLI flags

| Short | Long | Purpose |
| --- | --- | --- |
| `-h` | `--host` | One host or IP; `--help` displays help |
| `-hf` | `--hostfile` | Named or unnamed hosts file |
| `-t` | `--traceroute` | Native ICMP IPv4 traceroute |
| `-s` | `--subnet` | CIDR subnet |
| `-r` | `--range` | Inclusive IP range |
| `-a` | `--all` | Full scan statistics |

Other existing options remain: `-sf`, `-c` (4 probes per target by default), `--monitor`, `--timeout`, `--workers`, `--show`, `--json`, `--excel`, `--exclude`, and others.

## Examples

```powershell
pesping -h 192.0.2.10
pesping -hf hosts.txt
pesping -hf hosts.txt -a
pesping -hf hosts.txt -c 100 -a
pesping -r 192.0.2.100-200
pesping -s 198.51.100.0/26
pesping -h 192.0.2.50 -t
pesping -hf hosts.txt -t --max-hops 30 --trace-probes 3
pesping -h 192.0.2.50 -t --json trace.json --excel trace.xlsx
pesping --help
```

Normal ping output has `HOST | IP | STATUS`. Use `-a` for detailed ICMP results. `UP` means all sent probes received verified replies; `DEGRADED` means some valid replies; `DOWN` means zero valid replies. Errors such as `Destination host unreachable` are not accepted as successful replies.

Traceroute displays `HOP | IP | RTT 1 | RTT 2 | RTT 3 | STATUS` and a familiar summary. Each hop uses three native IPv4 ICMP Echo Requests with incrementing TTL. On Windows it calls IP Helper's `IcmpSendEcho`; Linux/macOS require privileges for raw ICMP sockets (`sudo` / `CAP_NET_RAW` or equivalent). Native traceroute is available for IPv4 only in this preview. Per-hop addresses can differ due to ECMP; the table shows the first address observed for that TTL. Windows-specific behavior is not yet validated on Windows machines.

**Important:** The normal ping scanner still executes the system `ping` command but now checks its output for a valid reply to the expected IP. A full cross-platform migration to a native ping engine is a separate step. Neither an ICMP failure nor an unresponsive traceroute hop proves the destination device is off. Traceroute results are not proof of application-layer health.

All example addresses belong to RFC 5737 documentation ranges. Do not scan systems without authorization.

## Interactive Textual UI

When a **finite** scan or traceroute completes in an interactive terminal, pesping displays a table with expandable `PING SCAN SUMMARY` / `TRACEROUTE SUMMARY` and optional `DETAILED STATISTICS` (`-a`). Click or use the keyboard to expand/collapse; press `q` to quit. Supported in PowerShell and the VS Code integrated terminal when attached to a real TTY.

- `--tui`: force the interactive results UI.
- `--no-tui`: print traditional `tabulate` output and `rich.Panel`/ASCII summaries for scripting and logs.
- Continuous `--monitor` still uses classic output; an interactive live monitoring view is not included yet.

**Note:** IPv4 traceroute sends native ICMP probes. Standard ping still invokes the OS `ping` command and checks for a valid Echo Reply. Validate Windows ICMP APIs and Linux/macOS raw socket permissions before publishing.
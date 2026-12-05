# pesping v1.3.2

**Stable console-only release with colorama status colors.**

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

## Plain console output

pesping prints a simple `tabulate` table and a fixed, ASCII-bordered `PING SCAN SUMMARY` or `TRACEROUTE SUMMARY` after the results. There are **no popups, TUI controls, or collapsible widgets**. UP appears green, DOWN red and DEGRADED yellow in interactive terminals. Set `NO_COLOR=1` to disable colors; redirected output remains plain. Use `-a` for expanded scan columns. `--monitor` prints each cycle as ordinary console output, suitable for PowerShell, VS Code, and logs.

**Note:** IPv4 traceroute uses native ICMP probes. Standard ping still invokes the OS `ping` command with strict Echo Reply validation. Windows traceroute and Linux/macOS raw-socket permissions require environment-specific testing.

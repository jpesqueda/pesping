#!/usr/bin/env python3
"""pesping: cross-platform concurrent ICMP/TCP availability scanner.

No credentials, real infrastructure IPs, or secrets are embedded. Examples use
RFC 5737 documentation addresses and fictional .test hostnames.
"""
from __future__ import annotations

import argparse
import ctypes
import struct
import select
import random
import concurrent.futures as futures
import csv
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import time
from typing import Optional

__version__ = '1.3.0rc1'

try:
    from tabulate import tabulate
except ImportError:
    tabulate = None


@dataclass
class Probe:
    """A single ICMP or TCP probe result; rtt_ms is None on a failure."""
    ok: bool
    ip: str = '-'
    rtt_ms: Optional[float] = None
    error: str = ''
    service: str = 'ICMP'
    timestamp: str = field(default_factory=lambda: datetime.now().astimezone().isoformat(timespec='seconds'))


@dataclass
class Target:
    name: str
    address: str


@dataclass
class Stats:
    """Rolling counters, transition state, and measured downtime per target."""
    state: str = 'PENDING'
    sent: int = 0
    received: int = 0
    rtts: list[float] = field(default_factory=list)
    failures: int = 0
    successes: int = 0
    down_start: Optional[float] = None
    first_failure: Optional[float] = None
    first_success: Optional[float] = None
    outages: int = 0
    downtime_s: float = 0.0
    last: Optional[Probe] = None
    reverse_name: str = '-'
    last_reply_ip: str = '-'  # Preserve last verified reply across later lost packets.

    def loss_pct(self) -> float:
        return 100 * (self.sent - self.received) / self.sent if self.sent else 0.0

    def downtime(self, now: Optional[float] = None) -> float:
        return self.downtime_s + (max(0.0, (now or time.monotonic()) - self.down_start) if self.down_start is not None else 0.0)

    def rtt_avg(self) -> Optional[float]:
        return sum(self.rtts) / len(self.rtts) if self.rtts else None


def now_text() -> str:
    return datetime.now().astimezone().isoformat(timespec='seconds')


def parse_range(spec: str) -> tuple[int, int]:
    """Return inclusive IPv4 endpoints; accept A.B.C.100-200 shorthand."""
    parts = [x.strip() for x in spec.split('-')]
    if len(parts) != 2 or not all(parts):
        raise ValueError('Range must be START-IP-END-IP or START-IP-LAST-OCTET')
    start = ipaddress.IPv4Address(parts[0])
    if '.' not in parts[1]:
        if not parts[1].isdecimal() or not 0 <= int(parts[1]) <= 255:
            raise ValueError('Last octet must be from 0 to 255')
        end_str = '.'.join(parts[0].split('.')[:3]) + '.' + str(int(parts[1]))
    else:
        end_str = parts[1]
    end = ipaddress.IPv4Address(end_str)
    if int(end) < int(start):
        raise ValueError('Range end must not precede start')
    return int(start), int(end)


def expand_line(spec: str, max_hosts: int) -> list[Target]:
    """Expand one CIDR/range/host token, respecting the safety cap."""
    if '-' in spec and re.match(r'^\d{1,3}(?:\.\d{1,3}){3}\s*-', spec):
        start, end = parse_range(spec)
        count = end - start + 1
        if count > max_hosts:
            raise ValueError(f'Range contains {count:,} addresses (limit {max_hosts:,})')
        return [Target(str(ipaddress.IPv4Address(i)), str(ipaddress.IPv4Address(i))) for i in range(start, end + 1)]
    if '/' in spec:
        network = ipaddress.ip_network(spec, strict=False)
        count = network.num_addresses if network.prefixlen >= network.max_prefixlen - 1 else network.num_addresses - 2
        if count > max_hosts:
            raise ValueError(f'Subnet contains {count:,} addresses (limit {max_hosts:,})')
        return [Target(str(ip), str(ip)) for ip in network.hosts()]
    return [Target(spec, spec)]


def load_targets(args: argparse.Namespace) -> list[Target]:
    """Read host inputs, accept optional friendly labels, deduplicate, exclude."""
    specs: list[str] = []
    if args.host: specs.append(args.host)
    if args.range: specs.append(args.range)
    if args.subnet: specs.append(args.subnet)
    if args.host_file or args.subnet_file:
        for path in [x for x in (args.host_file, args.subnet_file) if x]:
            with open(path, encoding='utf-8-sig') as f:
                specs.extend(line.strip() for line in f if line.strip() and not line.lstrip().startswith('#'))
    exclude: set[str] = set()
    for raw in args.exclude or []:
        for part in raw.split(','):
            for entry in expand_line(part.strip(), args.max_hosts):
                exclude.add(entry.address)
    targets: list[Target] = []
    seen: set[str] = set()
    for spec in specs:
        # A CSV line can be a labeled target: DEVICE,192.0.2.10
        if ',' in spec and not '/' in spec and not re.match(r'^\d{1,3}(?:\.\d{1,3}){3}\s*-', spec):
            label, addr = [s.strip() for s in spec.split(',', 1)]
            entries = [Target(label, addr)]
        else:
            entries = expand_line(spec, args.max_hosts)
        for target in entries:
            if target.address not in exclude and target.address not in seen:
                seen.add(target.address)
                targets.append(target)
                if len(targets) > args.max_hosts:
                    raise ValueError(f'Target count exceeds --max-hosts {args.max_hosts}')
    if not targets:
        raise ValueError('No valid targets remain after filtering')
    return targets


def resolve_ip(address: str, ipv6: bool = False) -> str:
    """Resolve the concrete IPv4/IPv6 address used for the probe."""
    family = socket.AF_INET6 if ipv6 else socket.AF_UNSPEC
    candidates = socket.getaddrinfo(address, None, family, socket.SOCK_STREAM)
    if not candidates:
        raise OSError('DNS produced no address')
    preferred = next((x for x in candidates if x[0] == (socket.AF_INET6 if ipv6 else socket.AF_INET)), candidates[0])
    return preferred[4][0]


def extract_rtt(output: str) -> Optional[float]:
    """Parse individual ICMP RTT in EN and common localized ping outputs."""
    # Windows: time<1ms, tiempo=4ms, time=12.3 ms; Unix: time=5.23 ms.
    match = re.search(r'\b(?:time|tiempo|zeit|temps)\s*([=<])\s*([\d.,]+)\s*ms\b', output, re.I)
    if match:
        value = float(match.group(2).replace(',', '.'))
        return value if match.group(1) == '=' else max(0.0, value / 2)
    return None


def valid_echo_reply(output: str, expected_ip: str) -> bool:
    """Validate an actual ICMP Echo Reply from the intended address."""
    for line in output.splitlines():
        line = line.strip()
        if any(item in line.lower() for item in (
            'unreachable', 'inaccesible', 'inalcanzable', 'timed out',
            'ttl expired', 'time exceeded', 'general failure', 'fallo general',
            'transmit failed', 'fragmented but df', 'packet too big')):
            continue
        match = re.search(r'^(?:reply from|respuesta desde)\s+([^:\s]+)', line, re.I)
        if match is None:
            match = re.search(r'\bbytes from\s+([^:\s]+)', line, re.I)
        if match is None:
            continue
        try:
            reply = ipaddress.ip_address(match.group(1).split('%')[0])
            expected = ipaddress.ip_address(expected_ip.split('%')[0])
        except ValueError:
            continue
        if reply == expected and re.search(r'\b(?:time|tiempo|zeit|temps)\s*[=<]\s*[\d.,]+\s*ms\b', line, re.I):
            return True
    return False


def probe(target: Target, args: argparse.Namespace) -> Probe:
    """Return a structured probe with the resolved response IP and RTT."""
    service = f'TCP:{args.tcp}' if args.tcp else 'ICMP'
    try:
        ip = resolve_ip(target.address, args.ipv6)
    except (socket.gaierror, OSError) as e:
        return Probe(False, error=f'DNS: {e}', service=service)
    if args.tcp:
        started = time.monotonic()
        try:
            with socket.create_connection((ip, args.tcp), timeout=args.timeout):
                return Probe(True, ip, round((time.monotonic() - started) * 1000, 2), service=service)
        except OSError as e:
            return Probe(False, ip, error=f'TCP: {e}', service=service)
    system = platform.system().lower()
    if system == 'windows':
        cmd = ['ping', '-6' if ':' in ip else '-4', '-n', '1', '-w', str(max(1, int(args.timeout * 1000))), ip]
    elif system == 'darwin':
        cmd = ['ping6' if ':' in ip else 'ping', '-c', '1', '-W', str(max(1, int(args.timeout * 1000))), ip]
    else:
        cmd = ['ping', '-6' if ':' in ip else '-4', '-n', '-c', '1', '-W', str(max(1, math.ceil(args.timeout))), ip]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=args.timeout + 1.5)
        output = result.stdout + '\n' + result.stderr
        ok = result.returncode == 0 and valid_echo_reply(output, ip)
        return Probe(ok, ip, extract_rtt(output) if ok else None,
                     '' if ok else 'No verified ICMP Echo Reply', service)
    except (subprocess.TimeoutExpired, OSError) as e:
        return Probe(False, ip, error=f'Ping: {e}', service=service)


def run_cycle(targets: list[Target], args: argparse.Namespace) -> dict[str, Probe]:
    """Bound the worker pool; preserve the original host ordering."""
    with futures.ThreadPoolExecutor(max_workers=min(args.workers, len(targets))) as pool:
        values = list(pool.map(lambda target: probe(target, args), targets))
    return {target.address: result for target, result in zip(targets, values)}


def update(stats: Stats, result: Probe, args: argparse.Namespace, at: Optional[float] = None) -> Optional[str]:
    """Apply consecutive-failure/recovery thresholds; return transition event."""
    at = time.monotonic() if at is None else at
    stats.sent += 1
    stats.last = result
    if result.ok:
        stats.last_reply_ip = result.ip
        stats.received += 1
        if result.rtt_ms is not None: stats.rtts.append(result.rtt_ms)
        stats.failures = 0
        stats.first_failure = None
        if stats.state != 'UP':
            if stats.successes == 0: stats.first_success = at
            stats.successes += 1
            if stats.successes >= args.recovery_threshold:
                previous = stats.state
                if previous == 'DOWN' and stats.down_start is not None:
                    stats.downtime_s += max(0, (stats.first_success or at) - stats.down_start)
                    stats.down_start = None
                stats.state = 'UP'
                stats.successes = 0
                return 'RECOVERED' if previous == 'DOWN' else 'INITIAL_UP'
        else: stats.successes = 0
    else:
        stats.successes = 0
        stats.first_success = None
        if stats.state != 'DOWN':
            if stats.failures == 0: stats.first_failure = at
            stats.failures += 1
            if stats.failures >= args.fail_threshold:
                previous = stats.state
                stats.down_start = stats.first_failure if stats.first_failure is not None else at
                stats.state = 'DOWN'
                stats.outages += 1
                stats.failures = 0
                return 'DOWN' if previous == 'UP' else 'INITIAL_DOWN'
        else: stats.failures = 0
    return None


def _table_data(targets: list[Target], states: dict[str, Stats], args: argparse.Namespace, monitor: bool):
    """Build display cells; default output is HOST, IP, STATUS only.

    IP is the attempted/resolved destination even if the probe failed.
    Detailed mode retains separate target and actual reply address fields.
    """
    detailed = args.all_details
    columns = (['HOST', 'TARGET', 'EXPECTED IP', 'REPLY IP', 'STATUS', 'SENT', 'RECV',
                'RTT AVG', 'LOSS %', 'OUTAGES'] if detailed else ['HOST', 'IP', 'STATUS'])
    data = []
    for target in targets:
        stats = states[target.address]
        status = stats.state
        if not monitor and args.show != 'all':
            if args.show == 'up' and status not in ('UP', 'DEGRADED'): continue
            if args.show == 'down' and status != 'DOWN': continue
        expected = stats.last.ip if stats.last and stats.last.ip != '-' else '-'
        # Literal IP targets are known without DNS, even before any successful probe.
        if expected == '-':
            try:
                expected = str(ipaddress.ip_address(target.address))
            except ValueError:
                pass
        shown_name = (stats.reverse_name if args.reverse_dns and target.name == target.address
                      and stats.reverse_name != '-' else target.name)
        color = 'green' if status == 'UP' else 'red' if status == 'DOWN' else 'yellow'
        if stats.sent >= 2 and stats.loss_pct() >= args.loss_warning and status == 'UP':
            color = 'yellow'
        if stats.last and stats.last.rtt_ms is not None and stats.last.rtt_ms >= args.latency_warning and status == 'UP':
            color = 'yellow'
        values = ([shown_name, target.address, expected, stats.last_reply_ip, status,
                   str(stats.sent), str(stats.received),
                   f'{stats.rtt_avg():.2f}' if stats.rtt_avg() is not None else '-',
                   f'{stats.loss_pct():.1f}', str(stats.outages)] if detailed
                  else [shown_name, expected, status])
        data.append((values, color))
    return columns, data


def display_rows(targets: list[Target], states: dict[str, Stats], args: argparse.Namespace, monitor: bool = False):
    """Build a simple tabulate table for network engineers."""
    columns, data = _table_data(targets, states, args, monitor)
    values = [row for row, _ in data]
    if tabulate:
        return tabulate(values, headers=columns, tablefmt='simple', disable_numparse=True)
    return '\n'.join([' | '.join(columns)] + [' | '.join(row) for row in values])


def format_duration(seconds: float) -> str:
    duration = max(0, int(seconds))
    return f'{duration // 3600:02}:{duration // 60 % 60:02}:{duration % 60:02}'


def print_table(targets: list[Target], states: dict[str, Stats], args: argparse.Namespace, monitor=False) -> None:
    """Display scan results without a heavy TUI dependency."""
    print(f'\nPESPING v{__version__} - {"NETWORK MONITOR" if monitor else "SCAN RESULTS"}')
    print(display_rows(targets, states, args, monitor))


def rows(targets: list[Target], states: dict[str, Stats]) -> list[dict]:
    data = []
    for target in targets:
        s = states[target.address]
        rtts = s.rtts
        data.append(dict(host=target.name, target=target.address, resolved_ip=s.last.ip if s.last else '-',
                         response_ip=s.last_reply_ip, reverse_dns=s.reverse_name,
                         status=s.state, service=s.last.service if s.last else 'ICMP', sent=s.sent, received=s.received,
                         loss_pct=round(s.loss_pct(), 2), min_rtt_ms=min(rtts) if rtts else None,
                         avg_rtt_ms=round(s.rtt_avg(), 2) if rtts else None, max_rtt_ms=max(rtts) if rtts else None,
                         outages=s.outages, downtime_seconds=round(s.downtime(), 2),
                         ping_success_pct=round(100 * (s.received / s.sent), 2) if s.sent else None,
                         last_error=s.last.error if s.last else ''))
    return data


def save_report(args: argparse.Namespace, data: list[dict], events: list[dict]) -> None:
    """Write JSON/Excel reports on normal or interrupted completion."""
    payload = dict(version=__version__, generated=now_text(), devices=data, events=events,
                   summary=dict(total=len(data), up=sum(x['status'] == 'UP' for x in data),
                                degraded=sum(x['status'] == 'DEGRADED' for x in data),
                                down=sum(x['status'] == 'DOWN' for x in data)))
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding='utf-8')
    if args.history:
        output = Path(args.history)
        output.parent.mkdir(parents=True, exist_ok=True)
        first = not output.exists() or output.stat().st_size == 0
        with output.open('a', encoding='utf-8', newline='') as f:
            historical = [dict(timestamp=payload['generated'], **row) for row in data]
            writer = csv.DictWriter(f, fieldnames=historical[0].keys())
            if first: writer.writeheader()
            writer.writerows(historical)
    if args.excel:
        try:
            from openpyxl import Workbook
            from openpyxl.styles import Font, PatternFill
        except ImportError as exc:
            raise RuntimeError('Excel export requires openpyxl: pip install pesping[excel]') from exc
        wb = Workbook()
        summary = wb.active
        summary.title = 'Summary'
        for record in [('PESPING MONITORING REPORT', ''), ('Generated', payload['generated']),
                       ('Total devices', len(data)), ('UP', payload['summary']['up']), ('DEGRADED', payload['summary']['degraded']), ('DOWN', payload['summary']['down'])]:
            summary.append(record)
        for sheet_name, records in [('Devices', data), ('Events', events), ('Statistics', [
            {k: r[k] for k in ('host','resolved_ip','sent','received','loss_pct','min_rtt_ms','avg_rtt_ms','max_rtt_ms','ping_success_pct','estimated_availability_pct','outages','downtime_seconds')}
            for r in data])]:
            sheet = wb.create_sheet(sheet_name)
            if records:
                headings = list(records[0].keys())
                sheet.append(headings)
                for record in records:
                    sheet.append([(chr(39) + v if isinstance(v, str) and v.startswith(('=', '+', '-', '@')) else v) for v in [record.get(k) for k in headings]])
                sheet.freeze_panes = 'A2'
                sheet.auto_filter.ref = sheet.dimensions
                for cell in sheet[1]:
                    cell.font = Font(color='FFFFFF', bold=True)
                    cell.fill = PatternFill('solid', fgColor='17365D')
                for col in sheet.columns:
                    letter = col[0].column_letter
                    sheet.column_dimensions[letter].width = min(36, max(12, max(len(str(c.value or '')) for c in list(col)[:250]) + 2))
        path = Path(args.excel)
        path.parent.mkdir(parents=True, exist_ok=True)
        wb.save(path)


def add_event(events: list[dict], event: str, target: Target, s: Stats, args: argparse.Namespace):
    record = dict(timestamp=now_text(), event=event, host=target.name, target=target.address,
                  response_ip=s.last_reply_ip, status=s.state,
                  outages=s.outages, downtime_seconds=round(s.downtime(), 2))
    events.append(record)
    if args.log:
        with open(args.log, 'a', encoding='utf-8') as f:
            f.write(f'{record["timestamp"]} {event} {target.name} ({target.address}) response={record["response_ip"]}\n')
    if args.csv:
        output = Path(args.csv)
        new_file = not output.exists() or output.stat().st_size == 0
        with output.open('a', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=record.keys())
            if new_file: writer.writeheader()
            writer.writerow(record)


def ping_summary_lines(data: list[dict], elapsed: float, monitor: bool = False) -> list[tuple[str, str]]:
    """Canonical summary values reused by CLI and Textual UI."""
    lines = [
        ('Devices', str(len(data))),
        ('UP', str(sum(x['status'] == 'UP' for x in data))),
        ('DEGRADED', str(sum(x['status'] == 'DEGRADED' for x in data))),
        ('DOWN', str(sum(x['status'] == 'DOWN' for x in data))),
        ('Monitoring time' if monitor else 'Scan time', format_duration(elapsed)),
    ]
    if monitor and data:
        longest = max(data, key=lambda d: d['downtime_seconds'])
        lines.append(('Longest outage', f"{longest['host']} - {format_duration(longest['downtime_seconds'])}"))
    return lines


def trace_summary_lines(traces: list[dict], elapsed: float) -> list[tuple[str, str]]:
    """Shared summary values for ICMP traceroute."""
    return [
        ('Devices', str(len(traces))),
        ('REACHED', str(sum(t['status'] == 'REACHED' for t in traces))),
        ('UNREACHABLE', str(sum(t['status'] == 'UNREACHABLE' for t in traces))),
        ('INCOMPLETE', str(sum(t['status'] in ('MAX_HOPS', 'ERROR') for t in traces))),
        ('Trace time', format_duration(elapsed)),
    ]


def summary_text(lines: list[tuple[str, str]]) -> str:
    """Return predictable aligned text inside a bordered panel."""
    width = max((len(k) for k, _ in lines), default=0)
    return '\n'.join(f'{k:<{width}}  : {v}' for k, v in lines)


def print_summary(title: str, lines: list[tuple[str, str]]) -> None:
    """Rich Panel in regular terminals, plain ASCII fallback."""
    try:
        from rich.console import Console
        from rich.panel import Panel
    except ImportError:
        border = '=' * 54
        print(f'\n{border}\n{title}\n{border}\n{summary_text(lines)}\n{border}')
    else:
        Console().print(Panel(summary_text(lines), title=title, expand=False, border_style='cyan'))


def show_summary(targets: list[Target], data: list[dict], elapsed: float, monitor: bool) -> None:
    """Classic monitoring summary with an optional detail table."""
    if monitor:
        headers = ['DEVICE', 'STATUS', 'OUTAGES', 'TOTAL DOWNTIME', 'ADDRESS']
        records = [[d['host'], d['status'], d['outages'], format_duration(d['downtime_seconds']), d['resolved_ip']] for d in data]
        print(tabulate(records, headers=headers, tablefmt='simple', disable_numparse=True) if tabulate else records)
    print_summary('UPGRADE MONITOR SUMMARY' if monitor else 'PING SCAN SUMMARY', ping_summary_lines(data, elapsed, monitor))


def run(targets: list[Target], args: argparse.Namespace) -> tuple[list[dict], list[dict]]:
    """Perform a one-time scan or a monitored sequence with optional Live UI."""
    states = {t.address: Stats() for t in targets}
    if args.reverse_dns:
        with futures.ThreadPoolExecutor(max_workers=min(args.workers,len(targets))) as pool:
            def reverse(target):
                try:
                    ip = resolve_ip(target.address, args.ipv6)
                    return socket.gethostbyaddr(ip)[0]
                except (OSError, socket.herror):
                    return '-'
            names = list(pool.map(reverse, targets))
        for target, name in zip(targets, names): states[target.address].reverse_name = name
    events: list[dict] = []
    monitor = args.monitor or args.watch or args.wait_for_up or args.stop_when_all_up
    fail_seen = False
    start = time.monotonic()
    live = None
    try:
        if live: live.start()
        while True:
            cycle_start = time.monotonic()
            results = run_cycle(targets, args)
            for t in targets:
                s = states[t.address]
                event = update(s, results[t.address], args, time.monotonic()) if monitor else None
                if not monitor:
                    # Count each attempt even when it fails or DNS cannot resolve.
                    result = results[t.address]
                    s.sent += 1
                    s.received += int(result.ok)
                    s.last = result
                    if result.ok:
                        s.last_reply_ip = result.ip
                        if result.rtt_ms is not None:
                            s.rtts.append(result.rtt_ms)
                    # Overall result: any reply counts as reachable, with packet
                    # loss separately capturing intermittent failures.
                    s.state = 'DOWN' if s.received == 0 else 'UP' if s.received == s.sent else 'DEGRADED'
                elif event:
                    if 'DOWN' in event: fail_seen = True
                    add_event(events, event, t, s, args)
                    if args.only_changes:
                        print(f'[{now_text()}] {event:<13} {t.name:<28} target={t.address} response={results[t.address].ip}')
            if not monitor:
                if all(s.sent >= args.count for s in states.values()): break
                time.sleep(args.probe_interval)
                continue
            if not args.only_changes:
                if not args.no_live and sys.stdout.isatty(): print('\033[2J\033[H', end='')
                print_table(targets, states, args, True)
            if args.stop_when_all_up and fail_seen and all(s.state == 'UP' for s in states.values()): break
            if args.wait_for_up and not args.stop_when_all_up and all(s.state == 'UP' for s in states.values()): break
            if args.cycles and sum(s.sent for s in states.values()) >= args.cycles * len(targets): break
            time.sleep(max(0, args.interval - (time.monotonic() - cycle_start)))
    except KeyboardInterrupt:
        pass
    finally:
        if live: live.stop()
        if not getattr(args, 'tui', False):
            print_table(targets, states, args, monitor)
        data = rows(targets, states)
        elapsed = max(0.001, time.monotonic() - start)
        for entry in data:
            entry['estimated_availability_pct'] = round(max(0, 100 * (1 - entry['downtime_seconds'] / elapsed)), 2) if monitor else None
        if not getattr(args, 'tui', False):
            show_summary(targets, data, time.monotonic() - start, monitor)
        save_report(args, data, events)
        if getattr(args, 'tui', False):
            try:
                from pesping_tui import show_scan
                columns, records = _table_data(targets, states, args, False)
                show_scan(columns, [v for v, _ in records], data, time.monotonic() - start, args)
            except ImportError as exc:
                print(f'Textual UI unavailable ({exc}); showing plain results.', file=sys.stderr)
                print_table(targets, states, args, monitor)
                show_summary(targets, data, time.monotonic() - start, monitor)
    return data, events


@dataclass
class TraceReply:
    address: str = '*'
    rtt_ms: Optional[float] = None
    status: str = 'TIMEOUT'  # REPLY, REACHED, UNREACHABLE, TIMEOUT, ERROR


def _windows_trace_probe(destination: str, ttl: int, timeout: float) -> TraceReply:
    """Send one Windows IPv4 ICMP echo with TTL via IcmpSendEcho (no tracert.exe)."""
    from ctypes import wintypes

    class IP_OPTION_INFORMATION(ctypes.Structure):
        _fields_ = [('Ttl', ctypes.c_ubyte), ('Tos', ctypes.c_ubyte),
                    ('Flags', ctypes.c_ubyte), ('OptionsSize', ctypes.c_ubyte),
                    ('OptionsData', ctypes.c_void_p)]

    class ICMP_ECHO_REPLY(ctypes.Structure):
        _fields_ = [('Address', ctypes.c_uint32), ('Status', ctypes.c_uint32),
                    ('RoundTripTime', ctypes.c_uint32), ('DataSize', ctypes.c_uint16),
                    ('Reserved', ctypes.c_uint16), ('Data', ctypes.c_void_p),
                    ('Options', IP_OPTION_INFORMATION)]

    library = ctypes.WinDLL('iphlpapi.dll', use_last_error=True)
    library.IcmpCreateFile.restype = ctypes.c_void_p
    library.IcmpSendEcho.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                                     ctypes.c_uint16, ctypes.POINTER(IP_OPTION_INFORMATION),
                                     ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
    library.IcmpSendEcho.restype = ctypes.c_uint32
    library.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    library.IcmpCloseHandle.restype = ctypes.c_bool
    handle = library.IcmpCreateFile()
    if handle in (None, ctypes.c_void_p(-1).value):
        raise OSError('IcmpCreateFile failed')
    try:
        packet = ctypes.create_string_buffer(b'pesping-trace')
        reply_buffer = ctypes.create_string_buffer(ctypes.sizeof(ICMP_ECHO_REPLY) + len(packet) + 64)
        opts = IP_OPTION_INFORMATION(ttl, 0, 0, 0, None)
        # Windows IPAddr expects the IPv4 address as little-endian ULONG bytes.
        ipv4_uint = struct.unpack('<I', socket.inet_aton(destination))[0]
        count = library.IcmpSendEcho(handle, ipv4_uint, packet, len(packet.raw) - 1,
                                     ctypes.byref(opts), reply_buffer, len(reply_buffer),
                                     max(1, int(timeout * 1000)))
        if not count:
            return TraceReply()
        result = ICMP_ECHO_REPLY.from_buffer_copy(reply_buffer.raw[:ctypes.sizeof(ICMP_ECHO_REPLY)])
        address = socket.inet_ntoa(struct.pack('<I', result.Address))
        if result.Status == 0:
            return TraceReply(address, float(result.RoundTripTime), 'REACHED' if address == destination else 'ERROR')
        if result.Status == 11013:  # IP_TTL_EXPIRED_TRANSIT
            return TraceReply(address, float(result.RoundTripTime), 'REPLY')
        if result.Status in (11002, 11003, 11004, 11005, 11006, 11007, 11008, 11009, 11010, 11011, 11012, 11014, 11015):
            return TraceReply(address, None, 'UNREACHABLE')
        return TraceReply(address, None, 'TIMEOUT' if result.Status == 11010 else f'ICMP_{result.Status}')
    finally:
        library.IcmpCloseHandle(handle)


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack(f'!{len(data)//2}H', data))
    total = (total & 0xffff) + (total >> 16)
    total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def _unix_trace_probe(destination: str, ttl: int, timeout: float) -> TraceReply:
    """Trace one hop with IPv4 raw ICMP; permissions/CAP_NET_RAW required."""
    identifier = (os.getpid() ^ random.randrange(65536)) & 0xffff
    sequence = random.randrange(65536)
    payload = b'pesping-trace'
    packet = struct.pack('!BBHHH', 8, 0, 0, identifier, sequence) + payload
    packet = packet[:2] + struct.pack('!H', _checksum(packet)) + packet[4:]
    try:
        recv = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError as exc:
        raise PermissionError('Raw ICMP receive socket requires root or CAP_NET_RAW') from exc
    with recv:
        start = time.monotonic()
        # send via raw ICMP to preserve identifier/sequence for matching
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as raw_sender:
            raw_sender.setsockopt(socket.SOL_IP, socket.IP_TTL, ttl)
            raw_sender.sendto(packet, (destination, 0))
        until = start + timeout
        while time.monotonic() < until:
            ready, _, _ = select.select([recv], [], [], max(0, until - time.monotonic()))
            if not ready:
                break
            message, (sender, _) = recv.recvfrom(65535)
            ihl = (message[0] & 15) * 4
            if len(message) < ihl + 8:
                continue
            icmp_type, icmp_code = message[ihl], message[ihl + 1]
            if icmp_type == 0:
                _, _, _, recv_id, recv_seq = struct.unpack('!BBHHH', message[ihl:ihl+8])
                if (recv_id, recv_seq) == (identifier, sequence) and sender == destination:
                    return TraceReply(sender, round((time.monotonic()-start)*1000, 2), 'REACHED')
            if icmp_type in (3, 11):
                offset = ihl + 8
                if len(message) < offset + 20:
                    continue
                inner_ihl = (message[offset] & 15) * 4
                inner_icmp = offset + inner_ihl
                if len(message) < inner_icmp + 8:
                    continue
                inner_type, _, _, inner_id, inner_seq = struct.unpack('!BBHHH', message[inner_icmp:inner_icmp+8])
                if inner_type == 8 and (inner_id, inner_seq) == (identifier, sequence):
                    return TraceReply(sender, round((time.monotonic()-start)*1000, 2),
                                      'REPLY' if icmp_type == 11 else 'UNREACHABLE')
    return TraceReply()


def trace_probe(destination: str, ttl: int, timeout: float) -> TraceReply:
    """Platform-aware native ICMP traceroute probe."""
    if platform.system().lower() == 'windows':
        return _windows_trace_probe(destination, ttl, timeout)
    return _unix_trace_probe(destination, ttl, timeout)


def traceroute_target(target: Target, args: argparse.Namespace) -> dict:
    """Run sequential TTL increments; do not infer a path through timed-out hops."""
    output = dict(host=target.name, target=target.address, ip='-', status='ERROR', hops=[])
    try:
        destination = resolve_ip(target.address, ipv6=False)
        if ':' in destination:
            raise ValueError('IPv6 traceroute not yet supported; use an IPv4 target')
        output['ip'] = destination
        for ttl in range(1, args.max_hops + 1):
            probes = [trace_probe(destination, ttl, args.timeout) for _ in range(args.trace_probes)]
            replies = [x for x in probes if x.address != '*']
            hop_ip = replies[0].address if replies else '*'
            reached = any(x.status == 'REACHED' for x in probes)
            unreachable = any(x.status == 'UNREACHABLE' for x in probes)
            status = 'REACHED' if reached else 'UNREACHABLE' if unreachable else 'REPLY' if replies else 'TIMEOUT'
            output['hops'].append(dict(hop=ttl, ip=hop_ip, probes=[f'{x.rtt_ms:g} ms' if x.rtt_ms is not None else '*' for x in probes],
                                       status=status))
            if reached or unreachable:
                output['status'] = status
                break
        else:
            output['status'] = 'MAX_HOPS'
    except (OSError, ValueError, PermissionError) as exc:
        output['error'] = str(exc)
    return output


def trace_table(trace: dict, args: argparse.Namespace) -> tuple[list[str], list[list[str]]]:
    headers = ['HOP', 'IP'] + [f'RTT {i}' for i in range(1, args.trace_probes + 1)] + ['STATUS']
    records = [[str(h['hop']), h['ip'], *h['probes'], h['status']] for h in trace['hops']]
    return headers, records


def run_traceroute(targets: list[Target], args: argparse.Namespace) -> list[dict]:
    """Gather ICMP traceroutes; show Textual UI on TTY or plain tabulate output."""
    started = time.monotonic()
    with futures.ThreadPoolExecutor(max_workers=min(args.workers, len(targets))) as pool:
        traces = list(pool.map(lambda t: traceroute_target(t, args), targets))
    elapsed = time.monotonic() - started
    if not getattr(args, 'tui', False):
        for trace in traces:
            print(f'\nPESPING v{__version__} - ICMP TRACEROUTE')
            print(f'Target: {trace["host"]} ({trace["ip"]}) | Max hops: {args.max_hops} | Probes/hop: {args.trace_probes}')
            headings, table_rows = trace_table(trace, args)
            print(tabulate(table_rows, headers=headings, tablefmt='simple', disable_numparse=True))
            if trace.get('error'):
                print(f'Error: {trace["error"]}')
            print(f'Trace status: {trace["status"]}')
        print_summary('TRACEROUTE SUMMARY', trace_summary_lines(traces, elapsed))
    if args.json:
        file = Path(args.json)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(json.dumps(dict(version=__version__, traces=traces), indent=2), encoding='utf-8')
    if args.excel:
        try:
            from openpyxl import Workbook
        except ImportError as exc:
            raise RuntimeError('Excel export requires openpyxl: pip install pesping[excel]') from exc
        wb = Workbook()
        summary = wb.active
        summary.title = 'Summary'
        summary.append(['HOST', 'TARGET', 'IP', 'STATUS', 'HOPS'])
        for trace in traces:
            summary.append([trace['host'], trace['target'], trace['ip'], trace['status'], len(trace['hops'])])
        details = wb.create_sheet('Traceroute')
        details.append(['HOST', 'TARGET', 'HOP', 'HOP IP', *[f'RTT {i}' for i in range(1, args.trace_probes + 1)], 'STATUS'])
        for trace in traces:
            for hop in trace['hops']:
                values = [trace['host'], trace['target'], hop['hop'], hop['ip'], *hop['probes'], hop['status']]
                details.append([("'" + v if isinstance(v, str) and v.startswith(('=', '+', '-', '@')) else v) for v in values])
        file = Path(args.excel)
        file.parent.mkdir(parents=True, exist_ok=True)
        wb.save(file)
    if getattr(args, 'tui', False):
        try:
            from pesping_tui import show_traceroute
            show_traceroute(traces, args, elapsed)
        except ImportError as exc:
            print(f'Textual UI unavailable ({exc}); results saved where requested.', file=sys.stderr)
            for trace in traces:
                h, rr = trace_table(trace, args)
                print(f'\n{trace["host"]}: {trace["status"]}\n' + tabulate(rr, headers=h, tablefmt='simple'))
            print_summary('TRACEROUTE SUMMARY', trace_summary_lines(traces, elapsed))
    return traces


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=f'pesping v{__version__} - ICMP/TCP scanner and live upgrade monitor',
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter, add_help=False,
                                     epilog='Examples: pesping -hf hosts.txt --monitor --excel report.xlsx\n'
                                            '          pesping -r 192.0.2.100-200 --show up\n'
                                            '          pesping -h 192.0.2.10 -c 100 --all --probe-interval 0.2\n'
                                            '          pesping -s 198.51.100.0/26 --json scan.json\n'
                                            '          pesping -sf networks.txt --exclude 192.0.2.1')
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument('-h', '--host', help='Single host or IP')
    src.add_argument('-hf', '--hostfile', '--host_file', dest='host_file', help='UTF-8 file: host,IP or one host per line')
    src.add_argument('-r', '--range', help='Inclusive IPv4 range, full or short notation')
    src.add_argument('-s', '--subnet', help='IPv4/IPv6 CIDR subnet')
    src.add_argument('-sf', '--subnet-file', help='File containing multiple CIDRs, ranges or hosts')
    parser.add_argument('-t', '--traceroute', action='store_true', help='Native ICMP traceroute mode')
    parser.add_argument('--exclude', action='append', metavar='IP,CIDR,RANGE', help='Exclude specific targets; repeatable')
    parser.add_argument('-c', '--count', type=int, default=4, metavar='N', help='Send N probes per target in a single scan (default: 4)')
    parser.add_argument('--probe-interval', type=float, default=0.2, metavar='SEC', help='Delay between probe rounds when --count > 1 (default: 0.2s)')
    parser.add_argument('--monitor', action='store_true', help='Continuous UP/DOWN monitoring')
    parser.add_argument('--watch', action='store_true', help='Repeated availability table')
    parser.add_argument('--interval', type=float, default=2, help='Seconds between monitoring cycles')
    parser.add_argument('--timeout', type=float, default=1, help='Timeout per probe in seconds')
    parser.add_argument('--workers', type=int, default=50, help='Concurrent workers')
    parser.add_argument('--max-hosts', type=int, default=4096, help='Safety limit for target expansion')
    parser.add_argument('--fail-threshold', type=int, default=3, help='Failed probes to declare DOWN')
    parser.add_argument('--recovery-threshold', type=int, default=2, help='Successful probes to declare UP')
    parser.add_argument('--latency-warning', type=float, default=100, help='Warning RTT in ms')
    parser.add_argument('--loss-warning', type=float, default=20, help='Warning accumulated packet loss percent')
    parser.add_argument('--tcp', type=int, metavar='PORT', help='Use TCP connection probe instead of ICMP')
    parser.add_argument('--ipv6', action='store_true', help='Prefer IPv6 during DNS resolution')
    parser.add_argument('--reverse-dns', action='store_true', help='Resolve PTR hostnames (included in reports)')
    parser.add_argument('-a', '--all', dest='all_details', action='store_true', help='Show full table: target, expected/reply IP, sent/recv, RTT, loss and outages')
    parser.add_argument('--show', choices=('all', 'up', 'down'), default='all', help='Filter one-time scan by status; independent of --all')
    parser.add_argument('--only-changes', action='store_true', help='Show only monitor transition events')
    parser.add_argument('--no-live', action='store_true', help='Disable in-place Rich live display')
    parser.add_argument('--wait-for-up', action='store_true', help='Stop when all hosts become UP')
    parser.add_argument('--stop-when-all-up', action='store_true', help='Stop after detected DOWN and all recover')
    parser.add_argument('--cycles', type=int, default=0, help='Stop after N monitor cycles; 0=unlimited')
    parser.add_argument('--log', metavar='FILE', help='Text transition log')
    parser.add_argument('--csv', metavar='FILE', help='CSV transition log')
    parser.add_argument('--json', metavar='FILE', help='Final JSON report')
    parser.add_argument('--history', metavar='FILE', help='Append cumulative per-device history CSV')
    parser.add_argument('--excel', metavar='FILE', help='Final Excel workbook (pesping[excel])')
    parser.add_argument('--version', action='version', version=__version__)
    parser.add_argument('--help', action='help', help='Show this help message and exit')
    parser.add_argument('--tui', action='store_true', help='Show an interactive Textual results view (requires terminal)')
    parser.add_argument('--no-tui', action='store_true', help='Always print plain tables and summary panels')
    parser.add_argument('--max-hops', type=int, default=30, metavar='N', help='Maximum traceroute TTL (default: 30)')
    parser.add_argument('--trace-probes', type=int, default=3, metavar='N', help='ICMP probes per traceroute hop (default: 3)')
    supplied = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(supplied)
    for field in ('interval', 'timeout', 'workers', 'max_hosts', 'fail_threshold', 'recovery_threshold', 'max_hops', 'trace_probes'):
        if getattr(args, field) <= 0: parser.error(f'--{field.replace("_", "-")} must be > 0')
    if args.count < 1: parser.error('--count must be >= 1')
    if args.tui and args.no_tui: parser.error('--tui and --no-tui cannot be combined')
    if args.traceroute and (args.monitor or args.watch or args.tcp or args.ipv6):
        parser.error('Traceroute IPv4 cannot be combined with --monitor, --watch, --tcp or --ipv6')
    if args.probe_interval < 0: parser.error('--probe-interval must be >= 0')
    if (args.monitor or args.watch or args.wait_for_up or args.stop_when_all_up) and ('-c' in supplied or '--count' in supplied):
        parser.error('-c/--count is for a finite scan; use --cycles for monitoring')
    if args.cycles < 0: parser.error('--cycles must be >= 0')
    if args.tcp is not None and not 1 <= args.tcp <= 65535: parser.error('--tcp must be a port from 1 to 65535')
    if args.loss_warning < 0 or args.loss_warning > 100: parser.error('--loss-warning must be from 0 to 100')
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        targets = load_targets(args)
        monitor = args.monitor or args.watch or args.wait_for_up or args.stop_when_all_up
        if args.tui and monitor:
            raise ValueError('--tui is currently supported for finite scans and traceroutes, not continuous monitoring')
        args.tui = bool((args.tui or (sys.stdin.isatty() and sys.stdout.isatty())) and not args.no_tui and not monitor)
        if args.traceroute:
            run_traceroute(targets, args)
        else:
            run(targets, args)
    except (ValueError, OSError, RuntimeError) as e:
        print(f'ERROR: {e}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
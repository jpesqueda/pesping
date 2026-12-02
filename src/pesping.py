#!/usr/bin/env python3
"""pesping: cross-platform concurrent ICMP/TCP availability scanner.

No credentials, real infrastructure IPs, or secrets are embedded. Examples use
RFC 5737 documentation addresses and fictional .test hostnames.
"""
from __future__ import annotations

import argparse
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

__version__ = '1.2.3'

try:
    from rich.console import Console
    from rich.table import Table
    from rich.live import Live
except ImportError:
    Console = Table = Live = None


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
        if ',' in spec and not any(c in spec for c in ('/', '-')):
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
    """Require an actual echo reply from the expected IP, not an ICMP error.

    Windows ping can exit successfully even when an intermediary reports
    'Destination host unreachable'. Never trust only the process exit code.
    """
    for line in output.splitlines():
        line = line.strip()
        lower = line.lower()
        if any(term in lower for term in (
            'unreachable', 'inaccessible', 'inaccesible', 'unreach',
            'timed out', 'timeout', 'ttl expired', 'time exceeded',
            'general failure', 'error general', 'error de transmisión',
            'host de destino', 'red de destino',
        )):
            continue
        # Validate the reply's source, not the address in a ping header.
        windows_reply = re.search(r'^(?:reply from|respuesta desde)\\s+([^:\\s]+)', line, re.I)
        unix_reply = re.search(r'\\bbytes from\\s+([^:\\s]+)', line, re.I)
        match = windows_reply or unix_reply
        if not match:
            continue
        source = match.group(1).rstrip(':')
        try:
            source_ip = ipaddress.ip_address(source.split('%', 1)[0])
            target_ip = ipaddress.ip_address(expected_ip.split('%', 1)[0])
        except ValueError:
            continue
        if source_ip == target_ip and re.search(r'\\b(?:time|tiempo|zeit|temps)\\s*[=<]\\s*[\\d.,]+\\s*ms\\b', line, re.I):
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
        error = '' if ok else ('Destination host unreachable' if re.search(
            r'(destination host unreachable|host de destino inaccesible|host de destino inalcanzable)', output, re.I
        ) else 'No valid echo reply from target')
        return Probe(ok, ip, extract_rtt(output) if ok else None, error, service)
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
            if args.show == 'up' and status not in ('UP', 'DEGRADED'):
                continue
            if args.show == 'down' and status != 'DOWN':
                continue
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
    """Build Rich table, compact by default or verbose with --all."""
    columns, data = _table_data(targets, states, args, monitor)
    table = Table(title=f'pesping v{__version__} | {"NETWORK MONITOR" if monitor else "SCAN RESULTS"}', show_lines=False)
    for column in columns:
        table.add_column(column, justify='right' if column in ('SENT', 'RECV', 'RTT AVG', 'LOSS %', 'OUTAGES') else 'left', overflow='fold', no_wrap=True)
    for values, color in data:
        table.add_row(*(f'[{color}]{value}[/{color}]' if column == 'STATUS' else value
                        for column, value in zip(columns, values)))
    return table


def format_duration(seconds: float) -> str:
    duration = max(0, int(seconds))
    return f'{duration // 3600:02}:{duration // 60 % 60:02}:{duration % 60:02}'


def print_table(targets: list[Target], states: dict[str, Stats], args: argparse.Namespace, monitor=False) -> None:
    """Print a compact or detailed table with a plain-text fallback."""
    if Console:
        Console().print(display_rows(targets, states, args, monitor))
        return
    columns, data = _table_data(targets, states, args, monitor)
    widths = [max(len(col), *(len(vals[idx]) for vals, _ in data)) if data else len(col)
              for idx, col in enumerate(columns)]
    print('  '.join(col.ljust(widths[i]) for i, col in enumerate(columns)))
    print('  '.join('-' * width for width in widths))
    for values, _ in data:
        print('  '.join(value.ljust(widths[i]) for i, value in enumerate(values)))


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
                                down=sum(x['status'] == 'DOWN' for x in data),
                                degraded=sum(x['status'] == 'DEGRADED' for x in data)))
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
                       ('Total devices', len(data)), ('UP', payload['summary']['up']), ('DOWN', payload['summary']['down'])]:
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
    console = Console() if Console else None
    live = Live(display_rows(targets, states, args, True), console=console, refresh_per_second=2) if monitor and console and not args.only_changes and not args.no_live else None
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
                    s.state = ('DOWN' if not s.received else 'UP' if s.received == s.sent else 'DEGRADED')
                elif event:
                    if 'DOWN' in event: fail_seen = True
                    add_event(events, event, t, s, args)
                    if args.only_changes:
                        print(f'[{now_text()}] {event:<13} {t.name:<28} target={t.address} response={results[t.address].ip}')
            if not monitor:
                if all(s.sent >= args.count for s in states.values()): break
                time.sleep(args.probe_interval)
                continue
            if live: live.update(display_rows(targets, states, args, True))
            elif not args.only_changes: print_table(targets, states, args, True)
            if args.stop_when_all_up and fail_seen and all(s.state == 'UP' for s in states.values()): break
            if args.wait_for_up and not args.stop_when_all_up and all(s.state == 'UP' for s in states.values()): break
            if args.cycles and sum(s.sent for s in states.values()) >= args.cycles * len(targets): break
            time.sleep(max(0, args.interval - (time.monotonic() - cycle_start)))
    except KeyboardInterrupt:
        pass
    finally:
        if live: live.stop()
        print_table(targets, states, args, monitor)
        data = rows(targets, states)
        elapsed = max(0.001, time.monotonic() - start)
        for entry in data:
            entry['estimated_availability_pct'] = round(max(0, 100 * (1 - entry['downtime_seconds'] / elapsed)), 2) if monitor else None
        print(f'SUMMARY: {len(data)} targets | UP {sum(r["status"] == "UP" for r in data)} | DEGRADED {sum(r["status"] == "DEGRADED" for r in data)} | DOWN {sum(r["status"] == "DOWN" for r in data)} | elapsed {format_duration(time.monotonic() - start)}')
        save_report(args, data, events)
    return data, events


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=f'pesping v{__version__} - ICMP/TCP scanner and live upgrade monitor',
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter,
                                     epilog='Examples: pesping -hf hosts.txt --monitor --excel report.xlsx\n'
                                            '          pesping -r 192.0.2.100-200 --show up\n'
                                            '          pesping -ho 192.0.2.10 -c 100 --all --probe-interval 0.2\n'
                                            '          pesping -s 198.51.100.0/26 --json scan.json\n'
                                            '          pesping --subnet-file networks.txt --exclude 192.0.2.1')
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument('-ho', '--host', help='Single host or IP')
    src.add_argument('-hf', '--host_file', help='UTF-8 file: host,IP or one host per line')
    src.add_argument('-r', '--range', help='Inclusive IPv4 range, full or short notation')
    src.add_argument('-s', '--subnet', help='IPv4/IPv6 CIDR subnet')
    src.add_argument('-sf', '--subnet-file', help='File containing multiple CIDRs, ranges or hosts')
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
    parser.add_argument('--all', dest='all_details', action='store_true', help='Show full table: target, expected/reply IP, sent/recv, RTT, loss and outages')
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
    supplied = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(supplied)
    for field in ('interval', 'timeout', 'workers', 'max_hosts', 'fail_threshold', 'recovery_threshold'):
        if getattr(args, field) <= 0: parser.error(f'--{field.replace("_", "-")} must be > 0')
    if args.count < 1: parser.error('--count must be >= 1')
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
        run(targets, args)
    except (ValueError, OSError, RuntimeError) as e:
        print(f'ERROR: {e}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
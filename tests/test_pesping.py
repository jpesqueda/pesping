"""Offline validation: no production ICMP probes are required."""
import json
from unittest.mock import patch

import pytest
import pesping


def args(*tokens):
    return pesping.parse_args(list(tokens))


def test_range_full_and_short():
    assert pesping.parse_range('192.0.2.100-200') == pesping.parse_range('192.0.2.100-192.0.2.200')
    assert len(pesping.load_targets(args('-r', '192.0.2.100-200'))) == 101


def test_cidr_sizes():
    assert len(pesping.load_targets(args('-s', '198.51.100.0/26'))) == 62
    assert len(pesping.load_targets(args('-s', '192.0.2.0/22'))) == 1022
    assert len(pesping.load_targets(args('-s', '192.0.2.99/32'))) == 1
    assert len(pesping.load_targets(args('-s', '2001:db8::/127'))) == 2


def test_invalid_range():
    with pytest.raises(ValueError):
        pesping.parse_range('192.0.2.200-100')


def test_safety_limit():
    with pytest.raises(ValueError):
        pesping.load_targets(args('-s', '198.51.100.0/24', '--max-hosts', '20'))


def test_targets_file_and_excludes(tmp_path):
    host_file = tmp_path / 'hosts.txt'
    host_file.write_text('router01.example.test,192.0.2.10\n192.0.2.11\n192.0.2.11\n')
    hosts = pesping.load_targets(args('-hf', str(host_file), '--exclude', '192.0.2.11'))
    assert [(h.name, h.address) for h in hosts] == [('router01.example.test', '192.0.2.10')]


def test_multi_subnets_and_deduplicate(tmp_path):
    path = tmp_path / 'networks.txt'
    path.write_text('192.0.2.0/30\n192.0.2.1\n192.0.2.100-101\n')
    hosts = pesping.load_targets(args('-sf', str(path)))
    assert [h.address for h in hosts] == ['192.0.2.1', '192.0.2.2', '192.0.2.100', '192.0.2.101']


def test_hostname_with_hyphen():
    assert pesping.expand_line('router-edge.example.test', 10)[0].address == 'router-edge.example.test'


def test_rtt_parsing():
    assert pesping.extract_rtt('Reply from 192.0.2.10: time=17ms TTL=100') == 17.0
    assert pesping.extract_rtt('64 bytes time=2.84 ms') == 2.84
    assert pesping.extract_rtt('tiempo=4ms') == 4.0


def test_transitions_and_downtime():
    conf = args('-ho', '192.0.2.10', '--fail-threshold', '2', '--recovery-threshold', '2')
    stats = pesping.Stats()
    assert pesping.update(stats, pesping.Probe(True), conf, 10) is None
    assert pesping.update(stats, pesping.Probe(True), conf, 12) == 'INITIAL_UP'
    assert pesping.update(stats, pesping.Probe(False), conf, 14) is None
    assert pesping.update(stats, pesping.Probe(False), conf, 16) == 'DOWN'
    assert stats.down_start == 14
    assert pesping.update(stats, pesping.Probe(True), conf, 20) is None
    assert pesping.update(stats, pesping.Probe(True), conf, 22) == 'RECOVERED'
    assert stats.downtime_s == 6


def test_table_and_response_ip_only_on_success():
    target = pesping.Target('router01.example.test', 'router01.example.test')
    stats = pesping.Stats(state='DOWN', sent=1, last=pesping.Probe(False, '192.0.2.10'))
    data = pesping.rows([target], {target.address: stats})
    assert data[0]['resolved_ip'] == '192.0.2.10'
    assert data[0]['response_ip'] == '-'
    stats.last = pesping.Probe(True, '192.0.2.10', 2.1)
    stats.last_reply_ip = '192.0.2.10'
    assert pesping.rows([target], {target.address: stats})[0]['response_ip'] == '192.0.2.10'


def test_mock_scan_outputs(tmp_path):
    report = tmp_path / 'report.json'
    excel = tmp_path / 'report.xlsx'
    conf = args('-ho', 'router01.example.test', '--json', str(report), '--excel', str(excel))
    with patch.object(pesping, 'probe', return_value=pesping.Probe(True, '192.0.2.10', 1.5)):
        data, events = pesping.run([pesping.Target('router01.example.test', 'router01.example.test')], conf)
    assert data[0]['response_ip'] == '192.0.2.10'
    assert json.loads(report.read_text())['summary']['up'] == 1
    assert excel.exists()


def test_mock_monitor_cycles():
    conf = args('-ho', '192.0.2.10', '--monitor', '--cycles', '3', '--fail-threshold', '1', '--recovery-threshold', '1', '--only-changes')
    sequence = iter([pesping.Probe(True, '192.0.2.10', 2), pesping.Probe(False, '192.0.2.10'), pesping.Probe(True, '192.0.2.10', 3)])
    with patch.object(pesping, 'probe', side_effect=lambda *_: next(sequence)), patch.object(pesping.time, 'sleep'):
        data, events = pesping.run([pesping.Target('test', '192.0.2.10')], conf)
    assert [e['event'] for e in events] == ['INITIAL_UP', 'DOWN', 'RECOVERED']
    assert data[0]['status'] == 'UP'


def test_count_100_and_last_response_ip_persists():
    conf = args('-ho', '192.0.2.10', '-c', '100', '--probe-interval', '0')
    target = pesping.Target('SW-LAB-01', '192.0.2.10')
    observations = [pesping.Probe(True, '192.0.2.10', 2.0)] * 75 + [pesping.Probe(False, '192.0.2.10')] * 25
    seq = iter(observations)
    with patch.object(pesping, 'probe', side_effect=lambda *_: next(seq)):
        data, _ = pesping.run([target], conf)
    assert data[0]['sent'] == 100
    assert data[0]['received'] == 75
    assert data[0]['loss_pct'] == 25
    assert data[0]['status'] == 'UP'
    assert data[0]['resolved_ip'] == '192.0.2.10'
    assert data[0]['response_ip'] == '192.0.2.10'


def test_count_all_lost_expected_ip_visible():
    conf = args('-ho', 'router01.example.test', '-c', '3', '--probe-interval', '0')
    target = pesping.Target('router01.example.test', 'router01.example.test')
    with patch.object(pesping, 'probe', return_value=pesping.Probe(False, '198.51.100.42')):
        data, _ = pesping.run([target], conf)
    assert data[0]['sent'] == 3
    assert data[0]['received'] == 0
    assert data[0]['status'] == 'DOWN'
    assert data[0]['resolved_ip'] == '198.51.100.42'
    assert data[0]['response_ip'] == '-'


def test_count_invalid_or_unsupported_mode():
    with pytest.raises(SystemExit):
        args('-ho', '192.0.2.10', '-c', '0')
    with pytest.raises(SystemExit):
        args('-ho', '192.0.2.10', '-c', '100', '--monitor')


def test_default_four_and_all_flag():
    assert pesping.parse_args(['-ho', '192.0.2.10']).count == 4
    assert not pesping.parse_args(['-ho', '192.0.2.10']).all_details
    assert pesping.parse_args(['-ho', '192.0.2.10', '--all']).all_details
    assert pesping.parse_args(['-ho', '192.0.2.10', '-c', '100']).count == 100


def test_compact_table_down_shows_expected_ip():
    conf = pesping.parse_args(['-ho', '192.0.2.10'])
    tgt = pesping.Target('router01.example.test', '192.0.2.10')
    stats = pesping.Stats(state='DOWN', sent=4, received=0, last=pesping.Probe(False, '192.0.2.10'))
    columns, data = pesping._table_data([tgt], {tgt.address: stats}, conf, False)
    assert columns == ['HOST', 'IP', 'STATUS']
    assert data[0][0] == ['router01.example.test', '192.0.2.10', 'DOWN']
    conf.all_details = True
    cols, detail = pesping._table_data([tgt], {tgt.address: stats}, conf, False)
    assert cols[2] == 'EXPECTED IP'
    assert detail[0][0][3] == '-'


def test_monitor_accepts_default_four_but_rejects_count():
    assert pesping.parse_args(['-ho', '192.0.2.10', '--monitor']).count == 4
    with pytest.raises(SystemExit):
        pesping.parse_args(['-ho', '192.0.2.10', '--monitor', '-c', '100'])

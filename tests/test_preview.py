from unittest.mock import patch
from types import SimpleNamespace
import pesping


def test_arguments():
    assert pesping.parse_args(['-h','192.0.2.10']).host == '192.0.2.10'
    assert pesping.parse_args(['-hf','hosts.txt']).host_file == 'hosts.txt'
    assert pesping.parse_args(['-r','192.0.2.100-200']).range is not None
    assert pesping.parse_args(['-s','198.51.100.0/26']).subnet is not None
    assert pesping.parse_args(['-h','192.0.2.10','-t']).traceroute
    assert pesping.parse_args(['-h','192.0.2.10','-a']).all_details
    assert pesping.parse_args(['-h','192.0.2.10']).count == 4


def test_unreachable_not_success():
    assert not pesping.valid_echo_reply('Reply from 192.0.2.1: Destination host unreachable.', '192.0.2.10')
    assert pesping.valid_echo_reply('Reply from 192.0.2.10: bytes=32 time<1ms TTL=128', '192.0.2.10')
    assert not pesping.valid_echo_reply('Reply from 192.0.2.11: bytes=32 time=1ms TTL=128', '192.0.2.10')


def test_simple_table():
    conf = pesping.parse_args(['-h','192.0.2.10'])
    target = pesping.Target('SW-LAB', '192.0.2.10')
    state = pesping.Stats(state='DOWN', last=pesping.Probe(False, '192.0.2.10'))
    out = pesping.display_rows([target], {target.address:state}, conf)
    assert 'SW-LAB' in out and '192.0.2.10' in out and 'DOWN' in out
    assert 'LOSS' not in out


def test_degraded():
    conf = pesping.parse_args(['-h','192.0.2.10','--probe-interval','0'])
    target = pesping.Target('SW-LAB', '192.0.2.10')
    replies = iter([pesping.Probe(True,'192.0.2.10',2.0),pesping.Probe(False,'192.0.2.10'),pesping.Probe(False,'192.0.2.10'),pesping.Probe(False,'192.0.2.10')])
    with patch.object(pesping,'probe',side_effect=lambda *_:next(replies)):
        rows, events = pesping.run([target],conf)
    assert rows[0]['status'] == 'DEGRADED'
    assert rows[0]['sent'] == 4 and rows[0]['received'] == 1


def test_traceroute_and_json_excel(tmp_path):
    conf = pesping.parse_args(['-h','192.0.2.50','-t','--json',str(tmp_path/'trace.json'),'--excel',str(tmp_path/'trace.xlsx')])
    def mock(ip,ttl,timeout):
        if ttl == 1: return pesping.TraceReply('192.0.2.1',1.2,'REPLY')
        if ttl == 2: return pesping.TraceReply('198.51.100.1',4.4,'REPLY')
        return pesping.TraceReply('192.0.2.50',10.2,'REACHED')
    with patch.object(pesping,'trace_probe',side_effect=mock):
        traces=pesping.run_traceroute([pesping.Target('LAB-SW','192.0.2.50')],conf)
    assert traces[0]['status']=='REACHED'
    assert len(traces[0]['hops'])==3
    assert (tmp_path/'trace.json').exists() and (tmp_path/'trace.xlsx').exists()


def test_monitor_args():
    assert pesping.parse_args(['-hf','hosts.txt','--monitor']).monitor


def test_hostfile_with_hyphenated_switch_names(tmp_path):
    file = tmp_path/'hosts.txt'
    file.write_text('SW-CORE-01,192.0.2.10\nSW-ACCESS-02,192.0.2.11\n',encoding='utf-8')
    targets=pesping.load_targets(pesping.parse_args(['-hf',str(file)]))
    assert [(t.name,t.address) for t in targets] == [('SW-CORE-01','192.0.2.10'), ('SW-ACCESS-02','192.0.2.11')]


def test_main_routes_traceroute_plain():
    with patch.object(pesping, 'run_traceroute', return_value=[]) as traced, \
         patch.object(pesping, 'run') as pinged:
        code = pesping.main(['-h', '192.0.2.50', '-t'])
    assert code == 0
    traced.assert_called_once()
    pinged.assert_not_called()


def test_main_routes_scan_plain():
    with patch.object(pesping, 'run') as pinged, \
         patch.object(pesping, 'run_traceroute') as traced:
        code = pesping.main(['-h', '192.0.2.10'])
    assert code == 0
    pinged.assert_called_once()
    traced.assert_not_called()


def test_summary_counts_and_duration():
    data = [
        {'status': 'UP'}, {'status': 'DEGRADED'}, {'status': 'DOWN'},
    ]
    assert dict(pesping.ping_summary_lines(data, 4.3)) == {
        'Devices': '3', 'UP': '1', 'DEGRADED': '1',
        'DOWN': '1', 'Scan time': '00:00:04',
    }
    traces = [{'status': 'REACHED'}, {'status': 'UNREACHABLE'}, {'status': 'MAX_HOPS'}]
    assert dict(pesping.trace_summary_lines(traces, 5.2))['INCOMPLETE'] == '1'


def test_plain_console_only():
    assert not hasattr(pesping.parse_args(['-h', '192.0.2.10']), 'tui')


def test_scan_plain_output_and_summary(capsys):
    conf = pesping.parse_args(['-h', '192.0.2.10', '--probe-interval', '0'])
    with patch.object(pesping, 'probe', return_value=pesping.Probe(True, '192.0.2.10', 1.1)):
        records, _ = pesping.run([pesping.Target('SW-LAB', '192.0.2.10')], conf)
    text = capsys.readouterr().out
    assert 'SW-LAB' in text
    assert 'PING SCAN SUMMARY' in text
    assert records[0]['status'] == 'UP'


def test_traceroute_plain_output_and_summary(capsys):
    conf = pesping.parse_args(['-h', '192.0.2.50', '-t'])
    with patch.object(pesping, 'trace_probe', return_value=pesping.TraceReply('192.0.2.50', 3, 'REACHED')):
        traces = pesping.run_traceroute([pesping.Target('SW-LAB', '192.0.2.50')], conf)
    text = capsys.readouterr().out
    assert 'TRACEROUTE SUMMARY' in text
    assert 'HOP' in text
    assert traces[0]['status'] == 'REACHED'

def test_color_status_on_interactive_console(monkeypatch):
    import os
    from colorama import Fore, Style
    conf = pesping.parse_args(['-h', '192.0.2.10'])
    target = pesping.Target('SW-LAB', '192.0.2.10')
    fake = pesping.Stats(state='DOWN', sent=4, last=pesping.Probe(False, '192.0.2.10'))
    monkeypatch.setattr(pesping, '_color_enabled', lambda: True)
    output = pesping.display_rows([target], {target.address: fake}, conf)
    assert Fore.RED + 'DOWN' + Style.RESET_ALL in output


def test_color_disabled_for_redirected_output(monkeypatch):
    conf = pesping.parse_args(['-h', '192.0.2.10'])
    target = pesping.Target('SW-LAB', '192.0.2.10')
    fake = pesping.Stats(state='UP', sent=4, received=4, last=pesping.Probe(True, '192.0.2.10'))
    monkeypatch.setattr(pesping, '_color_enabled', lambda: False)
    output = pesping.display_rows([target], {target.address: fake}, conf)
    assert 'UP' in output and '\\x1b[' not in output


def test_summary_colors_and_alignment(monkeypatch, capsys):
    from colorama import Fore
    monkeypatch.setattr(pesping, '_color_enabled', lambda: True)
    pesping.print_summary('PING SCAN SUMMARY', [('Devices', '3'), ('UP', '1'), ('DOWN', '2')])
    out = capsys.readouterr().out
    assert Fore.GREEN + '1' in out and Fore.RED + '2' in out
    assert 'PING SCAN SUMMARY' in out

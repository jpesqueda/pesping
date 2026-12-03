"""Textual terminal results view: data tables and collapsible summary panels."""
from __future__ import annotations

from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Collapsible, DataTable, Footer, Header, Static

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from argparse import Namespace


class ResultsApp(App):
    """Static results explorer that supports mouse and keyboard expansion."""

    CSS = """
    Screen { background: $surface; }
    #results { height: 1fr; margin: 1 2; }
    DataTable { height: auto; max-height: 60vh; min-height: 5; }
    Collapsible { margin: 1 0; border: round $primary; }
    .subtitle { color: $text-muted; margin-bottom: 1; }
    """
    BINDINGS = [("q", "quit", "Quit"), ("escape", "quit", "Quit")]

    def __init__(self, title: str, sections: list[tuple[str, list[str], list[list[str]]]],
                 summary_title: str, summary: list[tuple[str, str]], details: list[tuple[str, str]] | None = None):
        super().__init__()
        self.title = title
        self.sections = sections
        self.summary_title = summary_title
        self.summary = summary
        self.details = details or []

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="results"):
            for index, (subtitle, columns, rows) in enumerate(self.sections):
                yield Static(subtitle, classes="subtitle")
                yield DataTable(id=f"data-{index}", zebra_stripes=True, cursor_type="row")
            with Collapsible(title=self.summary_title, collapsed=False):
                for key, value in self.summary:
                    yield Static(f"{key:<18} : {value}")
            if self.details:
                with Collapsible(title="DETAILED STATISTICS", collapsed=True):
                    for key, value in self.details:
                        yield Static(f"{key:<18} : {value}")
        yield Footer()

    def on_mount(self) -> None:
        for index, (_, columns, rows) in enumerate(self.sections):
            table = self.query_one(f"#data-{index}", DataTable)
            table.add_columns(*columns)
            for row in rows:
                table.add_row(*[str(value) for value in row])


def show_scan(headers: list[str], rows: list[list[str]], data: list[dict], elapsed: float, args: Namespace) -> None:
    from pesping import format_duration, ping_summary_lines, __version__
    summary = ping_summary_lines(data, elapsed)
    detailed = []
    if args.all_details:
        detailed = [(f"{d['host']}", f"sent={d['sent']} recv={d['received']} loss={d['loss_pct']}%") for d in data]
    ResultsApp(f"pesping {__version__} - SCAN RESULTS", [('PING SCAN RESULTS', headers, rows)],
               'PING SCAN SUMMARY', summary, detailed).run()


def show_traceroute(traces: list[dict], args: Namespace, elapsed: float) -> None:
    from pesping import trace_table, trace_summary_lines, __version__
    sections = []
    for trace in traces:
        headers, rows = trace_table(trace, args)
        sections.append((f"{trace['host']} ({trace['ip']}) - {trace['status']}", headers, rows))
    ResultsApp(f"pesping {__version__} - TRACEROUTE", sections,
               'TRACEROUTE SUMMARY', trace_summary_lines(traces, elapsed)).run()
"""Reporting layer: terminal, JSON, CSV, and HTML.

Consumes the aggregated run object and renders it for humans (rich terminal +
HTML) and machines (JSON + SIEM-ready CSV). All exporters are defensive about
missing optional fields so a partial run still produces valid reports.
"""

from __future__ import annotations

import csv
import json
import os
from typing import Any, Dict, List

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

_VERDICT_STYLE = {
    "Malicious": "bold white on red",
    "Suspicious": "bold black on yellow",
    "Low": "black on cyan",
    "Clean": "bold white on green",
}
_VERDICT_COLOR = {
    "Malicious": "red",
    "Suspicious": "yellow",
    "Low": "cyan",
    "Clean": "green",
}


class Reporter:
    """Render an aggregated run in multiple formats."""

    def __init__(self, aggregated: Dict[str, Any],
                 console: Console = None) -> None:
        """:param aggregated: output of :meth:`Aggregator.summarize`."""
        self.data = aggregated
        self.console = console or Console()

    # -- terminal ------------------------------------------------------------
    def print_terminal_report(self) -> None:
        """Pretty-print the run to the terminal with rich."""
        self._banner()

        table = Table(title="IOC Verdicts", header_style="bold magenta",
                      expand=True)
        table.add_column("IOC", overflow="fold", max_width=44)
        table.add_column("Type", justify="center")
        table.add_column("Score", justify="right")
        table.add_column("Verdict", justify="center")
        table.add_column("Top reason", overflow="fold")

        for rec in self.data.get("iocs", []):
            verdict = rec.get("verdict", "Clean")
            score_txt = Text(str(rec.get("score", 0)),
                             style=_VERDICT_COLOR.get(verdict, "white"))
            verdict_txt = Text(f" {verdict} ",
                               style=_VERDICT_STYLE.get(verdict, "white"))
            reason = rec["reasons"][0] if rec.get("reasons") else ""
            if rec.get("ml", {}).get("available"):
                reason += f"  (ML: {rec['ml']['ml_risk_probability']:.2f})"
            table.add_row(rec.get("ioc", ""), rec.get("type", ""),
                          score_txt, verdict_txt, reason)

        self.console.print(table)
        self._summary_panel()

    def _banner(self) -> None:
        banner = Text("ThreatLens", style="bold cyan")
        banner.append("  CTI IOC Enrichment & Scoring\n", style="cyan")
        banner.append("For authorized defensive / threat-intel use only",
                      style="dim")
        self.console.print(Panel(banner, border_style="cyan"))

    def _summary_panel(self) -> None:
        d = self.data
        summary = Text()
        summary.append(f"Run: {d.get('run_date', '')}\n", style="dim")
        summary.append(f"Total IOCs: {d.get('total_iocs', 0)}    ")
        summary.append(f"Malicious: {d.get('malicious', 0)}  ", style="red")
        summary.append(f"Suspicious: {d.get('suspicious', 0)}  ", style="yellow")
        summary.append(f"Low: {d.get('low', 0)}  ", style="cyan")
        summary.append(f"Clean: {d.get('clean', 0)}", style="green")
        self.console.print(Panel(summary, title="Run Summary",
                                 border_style="magenta"))

    # -- exporters -----------------------------------------------------------
    def export_json(self, path: str) -> str:
        """Write the full run object as pretty JSON."""
        self._ensure_dir(path)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2, default=str)
        return path

    def export_csv(self, path: str) -> str:
        """Write a flat, SIEM-importable CSV (one row per IOC)."""
        self._ensure_dir(path)
        fields = ["ioc", "type", "score", "verdict", "sources_hit",
                  "attack_techniques", "ml_risk_probability", "top_reason"]
        with open(path, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for rec in self.data.get("iocs", []):
                attack = "; ".join(
                    f"{t['technique_id']}:{t['technique_name']}"
                    for t in rec.get("attack", []))
                ml_p = rec.get("ml", {}).get("ml_risk_probability", "")
                writer.writerow({
                    "ioc": rec.get("ioc", ""),
                    "type": rec.get("type", ""),
                    "score": rec.get("score", 0),
                    "verdict": rec.get("verdict", ""),
                    "sources_hit": "; ".join(rec.get("sources_hit", [])),
                    "attack_techniques": attack,
                    "ml_risk_probability": ml_p,
                    "top_reason": rec["reasons"][0] if rec.get("reasons") else "",
                })
        return path

    def export_stix(self, path: str, min_score: int = 50) -> str:
        """Write a STIX 2.1 bundle of at-risk indicators."""
        from modules.exporter import to_stix_bundle
        self._ensure_dir(path)
        bundle = to_stix_bundle(self.data, min_score=min_score)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh, indent=2)
        return path

    def export_misp(self, path: str, min_score: int = 50) -> str:
        """Write a MISP event JSON of at-risk indicators."""
        from modules.exporter import to_misp_event
        self._ensure_dir(path)
        event = to_misp_event(self.data, min_score=min_score)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(event, fh, indent=2)
        return path

    def export_html(self, path: str, template_dir: str = None) -> str:
        """Render the dark-themed analyst HTML report via Jinja2."""
        self._ensure_dir(path)
        from jinja2 import Environment, FileSystemLoader, select_autoescape

        if template_dir is None:
            template_dir = os.path.join(
                os.path.dirname(os.path.dirname(__file__)), "templates")

        env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(["html", "xml"]),
        )
        template = env.get_template("report.html")
        html = template.render(
            run=self.data, verdict_color=_VERDICT_COLOR,
            source_coverage=self._source_coverage(),
            attack_coverage=self._attack_coverage(),
        )
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        return path

    def _source_coverage(self) -> List[Dict[str, Any]]:
        """Count, per source, how many IOCs it produced a positive hit on."""
        counts: Dict[str, int] = {}
        for rec in self.data.get("iocs", []):
            for src in rec.get("sources_hit", []):
                counts[src] = counts.get(src, 0) + 1
        return [{"name": k, "count": v}
                for k, v in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)]

    def _attack_coverage(self) -> List[Dict[str, Any]]:
        """Count how often each ATT&CK technique appears across IOCs."""
        counts: Dict[str, Dict[str, Any]] = {}
        for rec in self.data.get("iocs", []):
            for tech in rec.get("attack", []):
                tid = tech.get("technique_id")
                if not tid:
                    continue
                entry = counts.setdefault(
                    tid, {"id": tid, "name": tech.get("technique_name", tid), "count": 0})
                entry["count"] += 1
        return sorted(counts.values(), key=lambda e: e["count"], reverse=True)

    @staticmethod
    def _ensure_dir(path: str) -> None:
        """Create the parent directory for ``path`` if needed."""
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)

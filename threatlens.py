#!/usr/bin/env python3
"""ThreatLens — CTI IOC enrichment, risk scoring, ATT&CK mapping & reporting.

For authorized defensive / threat-intel / educational use only. All data
sources are public threat-intel APIs; respect their ToS and rate limits.

Usage examples::

    python threatlens.py --input data/sample_iocs.txt
    python threatlens.py --input 8.8.8.8,example.com --report html
    python threatlens.py --input iocs.txt --ml --report all
    python threatlens.py --input iocs.txt --workers 16 --report stix,misp
    python threatlens.py --train
"""

from __future__ import annotations

import argparse
import configparser
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.logging import RichHandler
from rich.progress import (BarColumn, MofNCompleteColumn, Progress, SpinnerColumn,
                           TextColumn, TimeElapsedColumn)

from modules.aggregator import Aggregator
from modules.attack_mapper import AttackMapper
from modules.enrich_abuseipdb import AbuseIPDBEnricher
from modules.enrich_malwarebazaar import MalwareBazaarEnricher
from modules.enrich_otx import OTXEnricher
from modules.enrich_passive import PassiveEnricher
from modules.enrich_threatfox import ThreatFoxEnricher
from modules.enrich_urlhaus import URLhausEnricher
from modules.enrich_virustotal import VirusTotalEnricher
from modules.http_client import build_default_client
from modules.ioc_parser import IOCParser
from modules.ml_scorer import MLScorer
from modules.reporter import Reporter
from modules.scorer import RiskScorer

__version__ = "2.0.0"
__author__ = "Mohamed SABKARI"

# Ensure a UTF-8 console so rich glyphs (✓, em-dashes, box-drawing) render on
# Windows legacy terminals instead of raising UnicodeEncodeError under cp1252.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

console = Console()
log = logging.getLogger("threatlens")

ALL_MODULES = ["virustotal", "abuseipdb", "otx", "threatfox", "urlhaus",
               "malwarebazaar", "passive"]
ALL_REPORTS = ["terminal", "json", "html", "csv", "stix", "misp"]

# Map source name -> (config.ini key, env var). Env var wins over the file.
_ENV_KEYS = {
    "virustotal": "VT_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "otx": "OTX_API_KEY",
    "threatfox": "THREATFOX_AUTH_KEY",
    "urlhaus": "URLHAUS_AUTH_KEY",
    "malwarebazaar": "MALWAREBAZAAR_AUTH_KEY",
}

# Sources that genuinely require a key to do anything useful.
_KEY_REQUIRED = {"virustotal", "abuseipdb", "otx"}


def setup_logging(verbose: bool, quiet: bool) -> None:
    """Configure rich-backed logging at the requested verbosity."""
    level = logging.INFO
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING
    logging.basicConfig(
        level=level, format="%(message)s", datefmt="[%X]",
        handlers=[RichHandler(console=console, show_path=False,
                              rich_tracebacks=True, markup=True)],
    )


def banner() -> None:
    """Print the startup banner + defensive-use notice."""
    console.print(
        f"[bold cyan]ThreatLens[/] v{__version__} — "
        "CTI IOC Enrichment & Scoring Platform")
    console.print(
        "[dim]Authorized defensive / threat-intel use only. "
        "Public APIs — respect their ToS & rate limits.[/]\n")


def load_config(config_path: str) -> Dict[str, Optional[str]]:
    """Resolve API keys from the INI file, then override with env vars.

    Environment variables always take precedence over file values. Missing
    keys resolve to ``None`` so the owning module can skip gracefully.
    """
    keys: Dict[str, Optional[str]] = {k: None for k in _ENV_KEYS}

    parser = configparser.ConfigParser()
    if config_path and os.path.isfile(config_path):
        try:
            parser.read(config_path, encoding="utf-8")
        except configparser.Error as exc:
            log.warning("Could not parse %s: %s", config_path, exc)

    if parser.has_section("api_keys"):
        section = parser["api_keys"]
        for source in _ENV_KEYS:
            keys[source] = section.get(source) or None

    for source, env_name in _ENV_KEYS.items():  # env wins
        env_val = os.environ.get(env_name)
        if env_val:
            keys[source] = env_val

    for source, value in list(keys.items()):  # treat placeholders as unset
        if value and value.strip().upper().startswith(("YOUR_", "PASTE", "CHANGEME")):
            keys[source] = None

    return keys


def build_enrichers(selected: List[str], keys: Dict[str, Optional[str]],
                    client: Any) -> Dict[str, Any]:
    """Instantiate the enrichers the user selected, warning on missing keys."""
    classes = {
        "virustotal": VirusTotalEnricher,
        "abuseipdb": AbuseIPDBEnricher,
        "otx": OTXEnricher,
        "threatfox": ThreatFoxEnricher,
        "urlhaus": URLhausEnricher,
        "malwarebazaar": MalwareBazaarEnricher,
    }
    enrichers: Dict[str, Any] = {}
    for name in selected:
        if name == "passive":
            e = PassiveEnricher()
            if not e.enabled:
                console.print("[yellow]Warning:[/] python-whois/dnspython missing — "
                              "skipping passive DNS/WHOIS.")
            enrichers["passive"] = e
            continue
        cls = classes.get(name)
        if cls is None:
            continue
        e = cls(keys.get(name), client=client)
        if name in _KEY_REQUIRED and not e.enabled:
            console.print(f"[yellow]Warning:[/] {name} key missing — skipping {name}.")
        enrichers[name] = e
    return enrichers


def enrich_ioc(ioc: str, ioc_type: str,
               enrichers: Dict[str, Any]) -> Dict[str, Any]:
    """Run every selected enricher against one IOC, never raising."""
    out: Dict[str, Any] = {}
    for name, enricher in enrichers.items():
        try:
            out[name] = enricher.lookup(ioc, ioc_type)
        except Exception as exc:  # last-resort guard; modules already catch
            log.debug("Enricher %s raised on %s: %s", name, ioc, exc)
            out[name] = {"source": name, "available": False, "error": str(exc)}
    return out


def parse_csv_choice(value: str, allowed: List[str], label: str) -> List[str]:
    """Resolve a comma-list flag (with ``all``) against an allow-list."""
    value = (value or "all").strip().lower()
    if value == "all":
        return list(allowed)
    chosen = [v.strip() for v in value.split(",") if v.strip()]
    invalid = [v for v in chosen if v not in allowed]
    if invalid:
        console.print(f"[yellow]Ignoring unknown {label}: {', '.join(invalid)}[/]")
    return [v for v in chosen if v in allowed] or list(allowed)


def run(args: argparse.Namespace) -> int:
    """Execute a full enrichment + scoring + reporting run."""
    banner()

    parser = IOCParser()
    iocs = parser.parse_input(args.input)
    if not iocs:
        console.print("[red]No valid IOCs found in input.[/]")
        return 1
    console.print(f"Parsed [bold]{len(iocs)}[/] unique IOC(s).")

    keys = load_config(args.config)
    selected_modules = parse_csv_choice(args.modules, ALL_MODULES, "modules")

    cache_path = os.path.join(args.output_dir, ".cache", "threatlens_cache.sqlite")
    client = build_default_client(
        cache_path=cache_path, ttl=args.cache_ttl,
        use_cache=not args.no_cache, rate_interval=args.rate_interval)
    if args.clear_cache and client.cache is not None:
        removed = client.cache.clear()
        console.print(f"[dim]Cleared {removed} cached entries.[/]")

    enrichers = build_enrichers(selected_modules, keys, client)
    log.info("Sources: %s | workers=%d | cache=%s",
             ", ".join(enrichers), args.workers, not args.no_cache)

    scorer = RiskScorer()
    mapper = AttackMapper()
    aggregator = Aggregator()
    ml_scorer = MLScorer() if args.ml else None
    if args.ml and ml_scorer and not ml_scorer.available:
        console.print(f"[yellow]ML scorer disabled:[/] {ml_scorer.load_error}\n")

    def process(entry: Dict[str, str]) -> Dict[str, Any]:
        ioc, ioc_type = entry["ioc"], entry["type"]
        enrichment = enrich_ioc(ioc, ioc_type, enrichers)
        score = scorer.score(enrichment)
        attack = mapper.map(enrichment)
        ml_result = None
        if ml_scorer and ml_scorer.available:
            ml_result = ml_scorer.score(ioc, ioc_type, enrichment)
        return aggregator.build_record(ioc, ioc_type, enrichment, score,
                                       attack, ml_result)

    records = _run_concurrent(process, iocs, max(1, args.workers))
    # Preserve input order for deterministic reports.
    order = {entry["ioc"]: i for i, entry in enumerate(iocs)}
    records.sort(key=lambda r: order.get(r["ioc"], 0))

    aggregated = aggregator.summarize(records)
    reports = parse_csv_choice(args.report, ALL_REPORTS, "reports")
    emit_reports(aggregated, reports, args.output_dir, args.min_export_score)

    console.print(
        f"\n[bold green][✓][/] Analyzed {aggregated['total_iocs']} IOCs. "
        f"Malicious: {aggregated['malicious']}, "
        f"Suspicious: {aggregated['suspicious']}. "
        f"Reports in {os.path.abspath(args.output_dir)}")
    return 0


def _run_concurrent(process, iocs: List[Dict[str, str]],
                    workers: int) -> List[Dict[str, Any]]:
    """Enrich IOCs concurrently with a live progress bar."""
    records: List[Dict[str, Any]] = []
    columns = [
        SpinnerColumn(),
        TextColumn("[cyan]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
    ]
    with Progress(*columns, console=console, transient=True) as progress:
        task = progress.add_task("Enriching IOCs", total=len(iocs))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(process, entry): entry for entry in iocs}
            for future in as_completed(futures):
                try:
                    records.append(future.result())
                except Exception as exc:  # never let one IOC kill the run
                    entry = futures[future]
                    log.error("Failed to process %s: %s", entry.get("ioc"), exc)
                progress.advance(task)
    return records


def emit_reports(aggregated: Dict[str, Any], reports: List[str],
                 output_dir: str, min_export_score: int) -> None:
    """Render every requested report format."""
    reporter = Reporter(aggregated)
    if "terminal" in reports:
        reporter.print_terminal_report()
    os.makedirs(output_dir, exist_ok=True)

    def _emit(label: str, fn, filename: str, *fn_args: Any) -> None:
        try:
            path = fn(os.path.join(output_dir, filename), *fn_args)
            console.print(f"[green]{label:5}->[/] {path}")
        except Exception as exc:
            console.print(f"[yellow]{label} report failed: {exc}[/]")

    if "json" in reports:
        _emit("JSON", reporter.export_json, "threatlens_report.json")
    if "csv" in reports:
        _emit("CSV", reporter.export_csv, "threatlens_report.csv")
    if "html" in reports:
        _emit("HTML", reporter.export_html, "threatlens_report.html")
    if "stix" in reports:
        _emit("STIX", reporter.export_stix, "threatlens_stix.json", min_export_score)
    if "misp" in reports:
        _emit("MISP", reporter.export_misp, "threatlens_misp.json", min_export_score)


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    p = argparse.ArgumentParser(
        prog="threatlens.py",
        description="CTI IOC enrichment, risk scoring, ATT&CK mapping & reporting.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--input",
                   help="IOC(s): a file path OR a comma-separated list.")
    p.add_argument("--modules", default="all",
                   help="comma list: " + ",".join(ALL_MODULES) + ",all (default all)")
    p.add_argument("--ml", action="store_true",
                   help="also run the ML risk scorer (default off)")
    p.add_argument("--report", default="all",
                   help="comma list: " + ",".join(ALL_REPORTS) + ",all (default all)")
    p.add_argument("--output-dir", default="output",
                   help="directory for report files (default ./output)")
    p.add_argument("--config", default=os.path.join("config", "config.ini"),
                   help="path to config.ini (default config/config.ini)")
    p.add_argument("--workers", type=int, default=8,
                   help="concurrent enrichment workers (default 8)")
    p.add_argument("--rate-interval", type=float, default=0.0,
                   help="min seconds between calls to the same host (default 0)")
    p.add_argument("--cache-ttl", type=int, default=86400,
                   help="cache TTL in seconds (default 86400 = 24h)")
    p.add_argument("--no-cache", action="store_true",
                   help="disable the response cache")
    p.add_argument("--clear-cache", action="store_true",
                   help="clear the response cache before running")
    p.add_argument("--min-export-score", type=int, default=50,
                   help="min score for an IOC to appear in STIX/MISP (default 50)")
    p.add_argument("--verbose", action="store_true", help="debug logging")
    p.add_argument("--quiet", action="store_true", help="warnings only")
    p.add_argument("--train", action="store_true",
                   help="train the ML model (ml/train.py) and exit")
    p.add_argument("--serve", action="store_true",
                   help="launch the web UI instead of a CLI scan")
    p.add_argument("--host", default="127.0.0.1",
                   help="web UI bind host (with --serve, default localhost)")
    p.add_argument("--port", type=int, default=5000,
                   help="web UI bind port (with --serve, default 5000)")
    p.add_argument("--version", action="version",
                   version=f"ThreatLens {__version__}")
    return p


def main(argv: List[str] = None) -> int:
    """Top-level entry point."""
    args = build_arg_parser().parse_args(argv)
    setup_logging(args.verbose, args.quiet)

    if args.train:
        from ml.train import train
        train()
        return 0

    if args.serve:
        from web.app import create_app
        app = create_app()
        console.print(f"[bold cyan]ThreatLens web UI[/] -> "
                      f"http://{args.host}:{args.port}")
        app.run(host=args.host, port=args.port)
        return 0

    if not args.input:
        console.print("[red]--input is required (unless --train).[/] See --help.")
        return 2

    try:
        return run(args)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user.[/]")
        return 130


if __name__ == "__main__":
    sys.exit(main())

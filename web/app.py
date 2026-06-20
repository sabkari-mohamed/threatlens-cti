"""Flask web application for ThreatLens.

Thin web layer over the existing scan pipeline: a browser UI for pasting IOCs
and viewing an interactive dashboard, plus a JSON API. It reuses the very same
enrichers, scorer, ATT&CK mapper, aggregator, ML scorer, and reporters as the
CLI — the web tier only orchestrates and presents.

Security note: this tool sends submitted IOCs to *fixed* public threat-intel
endpoints (its whole purpose); it never fetches arbitrary user-supplied URLs.
Bind to localhost for authorized, single-analyst use; put it behind auth/TLS if
you expose it.
"""

from __future__ import annotations

import datetime as _dt
import os
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

from flask import (Flask, abort, jsonify, redirect, render_template, request,
                   send_from_directory, url_for)

# Make the project root importable whether launched as a module or a script.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import threatlens as tl  # noqa: E402  reuse CLI building blocks
from modules.aggregator import Aggregator  # noqa: E402
from modules.attack_mapper import AttackMapper  # noqa: E402
from modules.http_client import build_default_client  # noqa: E402
from modules.ioc_parser import IOCParser  # noqa: E402
from modules.ml_scorer import MLScorer  # noqa: E402
from modules.reporter import Reporter  # noqa: E402
from modules.scorer import RiskScorer  # noqa: E402

MAX_IOCS = 500
WEB_OUTPUT = os.path.join(_ROOT, "output", "web")
CONFIG_PATH = os.path.join(_ROOT, "config", "config.ini")

# Report files, in display order, with download labels.
_REPORT_FILES = [
    ("threatlens_report.json", "JSON"),
    ("threatlens_report.csv", "CSV"),
    ("threatlens_report.html", "HTML"),
    ("threatlens_stix.json", "STIX 2.1"),
    ("threatlens_misp.json", "MISP"),
]


def perform_scan(raw_input: str, modules: List[str], use_ml: bool,
                 workers: int, min_export_score: int = 50,
                 write_dir: Optional[str] = None) -> Dict[str, Any]:
    """Run the full pipeline over ``raw_input`` and return the aggregated run.

    :param raw_input: free-text IOC blob (newline/comma separated, may be defanged).
    :param modules: requested source names; invalid ones are dropped.
    :param write_dir: if given, all report files are written there.
    """
    parser = IOCParser()
    iocs = parser.parse(raw_input)[:MAX_IOCS]
    if not iocs:
        return Aggregator().summarize([])

    keys = tl.load_config(CONFIG_PATH)
    selected = [m for m in modules if m in tl.ALL_MODULES] or list(tl.ALL_MODULES)
    cache_path = os.path.join(_ROOT, "output", ".cache", "threatlens_cache.sqlite")
    client = build_default_client(cache_path=cache_path, ttl=86400, use_cache=True)
    enrichers = tl.build_enrichers(selected, keys, client)

    scorer, mapper, agg = RiskScorer(), AttackMapper(), Aggregator()
    ml = MLScorer() if use_ml else None
    ml_ok = bool(ml and ml.available)

    def process(entry: Dict[str, str]) -> Dict[str, Any]:
        ioc, ioc_type = entry["ioc"], entry["type"]
        enrichment = tl.enrich_ioc(ioc, ioc_type, enrichers)
        score = scorer.score(enrichment)
        attack = mapper.map(enrichment)
        ml_result = ml.score(ioc, ioc_type, enrichment) if ml_ok else None
        return agg.build_record(ioc, ioc_type, enrichment, score, attack, ml_result)

    records: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(process, e): e for e in iocs}
        for fut in as_completed(futures):
            try:
                records.append(fut.result())
            except Exception:  # one IOC failing never kills the scan
                pass

    order = {e["ioc"]: i for i, e in enumerate(iocs)}
    records.sort(key=lambda r: order.get(r["ioc"], 0))
    aggregated = agg.summarize(records)

    if write_dir:
        os.makedirs(write_dir, exist_ok=True)
        reporter = Reporter(aggregated)
        reporter.export_json(os.path.join(write_dir, "threatlens_report.json"))
        reporter.export_csv(os.path.join(write_dir, "threatlens_report.csv"))
        reporter.export_html(os.path.join(write_dir, "threatlens_report.html"))
        reporter.export_stix(os.path.join(write_dir, "threatlens_stix.json"),
                             min_export_score)
        reporter.export_misp(os.path.join(write_dir, "threatlens_misp.json"),
                             min_export_score)

    aggregated["ml_requested"] = use_ml
    aggregated["ml_available"] = ml_ok
    aggregated["modules"] = selected
    return aggregated


def _new_run_dir() -> tuple:
    """Create a unique per-run output directory; return ``(run_id, path)``."""
    run_id = _dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    path = os.path.join(WEB_OUTPUT, run_id)
    os.makedirs(path, exist_ok=True)
    return run_id, path


def _safe_run_dir(run_id: str) -> str:
    """Resolve a run_id to its directory, rejecting path traversal."""
    path = os.path.normpath(os.path.join(WEB_OUTPUT, run_id))
    if not path.startswith(os.path.abspath(WEB_OUTPUT) + os.sep) and \
            path != os.path.abspath(WEB_OUTPUT):
        abort(400)
    if not os.path.isdir(path):
        abort(404)
    return path


def create_app() -> Flask:
    """Application factory."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB upload cap

    @app.get("/")
    def index():
        return render_template("index.html", modules=tl.ALL_MODULES,
                               version=tl.__version__, max_iocs=MAX_IOCS)

    @app.post("/scan")
    def scan():
        raw = request.form.get("iocs", "")
        upload = request.files.get("file")
        if upload and upload.filename:
            raw += "\n" + upload.read().decode("utf-8", errors="ignore")
        modules = request.form.getlist("modules") or list(tl.ALL_MODULES)
        use_ml = request.form.get("ml") == "on"
        try:
            workers = max(1, min(32, int(request.form.get("workers", 8))))
        except ValueError:
            workers = 8
        try:
            min_export = max(0, min(100, int(request.form.get("min_export_score", 50))))
        except ValueError:
            min_export = 50

        if not raw.strip():
            return render_template("index.html", modules=tl.ALL_MODULES,
                                   version=tl.__version__, max_iocs=MAX_IOCS,
                                   error="Please paste or upload at least one IOC."), 400

        run_id, run_dir = _new_run_dir()
        aggregated = perform_scan(raw, modules, use_ml, workers, min_export,
                                  write_dir=run_dir)
        if aggregated["total_iocs"] == 0:
            return render_template("index.html", modules=tl.ALL_MODULES,
                                   version=tl.__version__, max_iocs=MAX_IOCS,
                                   error="No valid IOCs detected in your input."), 400
        return redirect(url_for("results", run_id=run_id))

    @app.get("/results/<run_id>")
    def results(run_id: str):
        run_dir = _safe_run_dir(run_id)
        import json
        with open(os.path.join(run_dir, "threatlens_report.json"),
                  encoding="utf-8") as fh:
            run = json.load(fh)
        downloads = [(fn, label) for fn, label in _REPORT_FILES
                     if os.path.isfile(os.path.join(run_dir, fn))]
        return render_template("results.html", run=run, run_id=run_id,
                               downloads=downloads, version=tl.__version__)

    @app.get("/report/<run_id>/<path:filename>")
    def report_file(run_id: str, filename: str):
        run_dir = _safe_run_dir(run_id)
        as_attachment = request.args.get("dl") == "1"
        return send_from_directory(run_dir, filename, as_attachment=as_attachment)

    @app.post("/api/scan")
    def api_scan():
        """JSON API: ``{iocs, modules?, ml?, workers?, min_export_score?}``."""
        data = request.get_json(silent=True) or {}
        iocs = data.get("iocs", "")
        if isinstance(iocs, list):
            iocs = "\n".join(str(i) for i in iocs)
        if not str(iocs).strip():
            return jsonify({"error": "no IOCs provided"}), 400
        modules = data.get("modules") or list(tl.ALL_MODULES)
        aggregated = perform_scan(
            str(iocs), modules, bool(data.get("ml", False)),
            int(data.get("workers", 8)), int(data.get("min_export_score", 50)))
        return jsonify(aggregated)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "version": tl.__version__})

    return app


def main(argv: Optional[List[str]] = None) -> int:
    """Launch the development server."""
    import argparse
    p = argparse.ArgumentParser(description="Run the ThreatLens web app.")
    p.add_argument("--host", default="127.0.0.1", help="bind host (default localhost)")
    p.add_argument("--port", type=int, default=5000, help="bind port (default 5000)")
    p.add_argument("--debug", action="store_true", help="Flask debug mode")
    args = p.parse_args(argv)
    app = create_app()
    print(f"ThreatLens web UI -> http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""ThreatLens enrichment, scoring, and reporting modules.

Each module is independently importable and testable. Enrichment modules
follow a common contract: a small class with a ``lookup`` method that returns
a plain ``dict`` and never raises on network/API errors (it returns an
``{"error": ...}`` dict instead) so a single failing source never kills a run.
"""

__all__ = [
    "ioc_parser",
    "http_client",
    "cache",
    "enrich_virustotal",
    "enrich_abuseipdb",
    "enrich_otx",
    "enrich_threatfox",
    "enrich_urlhaus",
    "enrich_malwarebazaar",
    "enrich_passive",
    "scorer",
    "ml_scorer",
    "attack_mapper",
    "aggregator",
    "reporter",
    "exporter",
]

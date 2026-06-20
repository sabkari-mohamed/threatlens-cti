"""Passive DNS + WHOIS enrichment and lightweight pivoting hints.

For domains and IPs this resolves current DNS records, pulls WHOIS, computes
domain age, and flags newly registered domains (a classic phishing/C2 signal).
Both ``python-whois`` and ``dnspython`` are optional at runtime: if they are
not installed the module degrades to a graceful skip.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, List, Optional

try:
    import whois as _whois  # python-whois
except Exception:  # pragma: no cover - optional dependency
    _whois = None

try:
    import dns.resolver as _dnsresolver  # dnspython
except Exception:  # pragma: no cover - optional dependency
    _dnsresolver = None

NEW_DOMAIN_DAYS = 30


class PassiveEnricher:
    """WHOIS + DNS enrichment for domains and IPs."""

    source = "passive"

    def __init__(self, new_domain_days: int = NEW_DOMAIN_DAYS,
                 dns_timeout: float = 5.0) -> None:
        """:param new_domain_days: age threshold (days) for the NRD flag."""
        self.new_domain_days = new_domain_days
        self.dns_timeout = dns_timeout

    @property
    def enabled(self) -> bool:
        """Enabled if at least one passive backend is importable."""
        return _whois is not None or _dnsresolver is not None

    def lookup(self, ioc: str, ioc_type: str) -> Dict[str, Any]:
        """Enrich a domain or IP with WHOIS + DNS context.

        :returns: dict with ``registrar``, ``creation_date``,
            ``domain_age_days``, ``newly_registered`` (bool), ``dns`` records,
            and ``pivots`` hints, plus the common ``source``/``available`` keys.
        """
        if ioc_type not in ("domain", "ipv4", "ipv6", "url"):
            return {"source": self.source, "available": False,
                    "reason": f"passive enrichment skips type {ioc_type}"}
        if not self.enabled:
            return {"source": self.source, "available": False, "skipped": True,
                    "reason": "python-whois/dnspython not installed"}

        result: Dict[str, Any] = {"source": self.source, "available": True}

        if ioc_type == "domain":
            result.update(self._whois_domain(ioc))
            result["dns"] = self._dns_records(ioc)
        elif ioc_type == "url":
            host = self._host_from_url(ioc)
            if host:
                result.update(self._whois_domain(host))
                result["dns"] = self._dns_records(host)
        else:  # IP
            result["dns"] = {"ptr": self._reverse_dns(ioc)}

        result["pivots"] = self._pivots(result)
        return result

    # -- WHOIS ---------------------------------------------------------------
    def _whois_domain(self, domain: str) -> Dict[str, Any]:
        """Fetch WHOIS for a domain and compute its age."""
        if _whois is None:
            return {"whois_error": "python-whois not installed"}
        try:
            data = _whois.whois(domain)
        except Exception as exc:  # broad: whois libs raise many error types
            return {"whois_error": str(exc)}

        created = self._first(data.creation_date) if data else None
        registrar = getattr(data, "registrar", None)
        registrant = getattr(data, "name", None) or getattr(data, "org", None)
        name_servers = getattr(data, "name_servers", None) or []
        if isinstance(name_servers, str):
            name_servers = [name_servers]

        age_days: Optional[int] = None
        newly_registered = False
        if isinstance(created, _dt.datetime):
            age_days = (_dt.datetime.now(created.tzinfo) - created).days \
                if created.tzinfo else (_dt.datetime.now() - created).days
            newly_registered = 0 <= age_days < self.new_domain_days

        return {
            "registrar": registrar,
            "registrant": registrant,
            "creation_date": created.isoformat() if isinstance(created, _dt.datetime) else None,
            "domain_age_days": age_days,
            "newly_registered": newly_registered,
            "name_servers": sorted(set(ns.lower() for ns in name_servers if ns)),
        }

    # -- DNS -----------------------------------------------------------------
    def _dns_records(self, domain: str) -> Dict[str, List[str]]:
        """Resolve A / MX / NS records for a domain (best effort)."""
        records: Dict[str, List[str]] = {"A": [], "MX": [], "NS": []}
        if _dnsresolver is None:
            return records
        resolver = _dnsresolver.Resolver()
        resolver.lifetime = self.dns_timeout
        resolver.timeout = self.dns_timeout
        for rtype in ("A", "MX", "NS"):
            try:
                answers = resolver.resolve(domain, rtype)
                records[rtype] = sorted(str(r.to_text()) for r in answers)
            except Exception:
                records[rtype] = []
        return records

    def _reverse_dns(self, ip: str) -> List[str]:
        """PTR lookup for an IP (best effort)."""
        if _dnsresolver is None:
            return []
        try:
            import dns.reversename as _rev
            rev = _rev.from_address(ip)
            resolver = _dnsresolver.Resolver()
            resolver.lifetime = self.dns_timeout
            answers = resolver.resolve(rev, "PTR")
            return sorted(str(r.to_text()) for r in answers)
        except Exception:
            return []

    # -- helpers -------------------------------------------------------------
    @staticmethod
    def _pivots(result: Dict[str, Any]) -> List[str]:
        """Build simple analyst pivoting hints from collected data."""
        hints: List[str] = []
        if result.get("newly_registered"):
            hints.append("Newly registered domain — pivot on registrant/NS for sibling domains")
        ns = result.get("name_servers") or []
        if ns:
            hints.append(f"Shared name servers: {', '.join(ns[:3])}")
        registrant = result.get("registrant")
        if registrant:
            hints.append(f"Pivot on registrant '{registrant}'")
        return hints

    @staticmethod
    def _first(value: Any) -> Any:
        """WHOIS fields are sometimes a list; take the first entry."""
        if isinstance(value, list):
            return value[0] if value else None
        return value

    @staticmethod
    def _host_from_url(url: str) -> Optional[str]:
        """Extract the hostname from a URL for WHOIS/DNS."""
        from urllib.parse import urlparse
        try:
            return urlparse(url).hostname
        except Exception:
            return None

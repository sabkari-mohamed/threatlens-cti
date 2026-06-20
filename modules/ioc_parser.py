"""IOC parsing, defanging/refanging, and type detection.

Analysts paste indicators in many shapes: defanged (``hxxp://evil[.]com``),
upper/lower case, with or without a scheme, etc. ``IOCParser`` normalizes all
of that into a clean list of ``{"ioc": ..., "type": ...}`` records, with
duplicates removed while preserving first-seen order.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Dict, List
from urllib.parse import urlparse

# Detection regexes. Order matters in ``detect_type`` (most specific first).
_RE_MD5 = re.compile(r"^[a-f0-9]{32}$", re.IGNORECASE)
_RE_SHA1 = re.compile(r"^[a-f0-9]{40}$", re.IGNORECASE)
_RE_SHA256 = re.compile(r"^[a-f0-9]{64}$", re.IGNORECASE)
_RE_EMAIL = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$", re.IGNORECASE)
_RE_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:(?!-)[a-z0-9\-]{1,63}(?<!-)\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
_RE_URL = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


class IOCParser:
    """Detect and normalize indicators of compromise from raw analyst input."""

    def parse(self, raw_input: str) -> List[Dict[str, str]]:
        """Parse a blob of text into a deduplicated list of typed IOCs.

        :param raw_input: Newline- and/or comma-separated indicators. May be
            defanged. Lines beginning with ``#`` are treated as comments.
        :returns: ``[{"ioc": <normalized>, "type": <ioc_type>}, ...]`` with
            duplicates removed (first occurrence wins).
        """
        tokens = self._tokenize(raw_input)
        seen: set = set()
        out: List[Dict[str, str]] = []
        for token in tokens:
            refanged = self.refang(token)
            ioc_type = self.detect_type(refanged)
            if ioc_type == "unknown":
                continue
            normalized = self.normalize(refanged, ioc_type)
            key = (normalized, ioc_type)
            if key in seen:
                continue
            seen.add(key)
            out.append({"ioc": normalized, "type": ioc_type})
        return out

    def parse_input(self, value: str) -> List[Dict[str, str]]:
        """Parse from a file path *or* a comma-separated string.

        If ``value`` points to an existing file, its contents are read
        (one IOC per line). Otherwise ``value`` is treated as an inline,
        comma-separated indicator list.
        """
        if value and os.path.isfile(value):
            with open(value, "r", encoding="utf-8") as fh:
                raw = fh.read()
        else:
            raw = value or ""
        return self.parse(raw)

    @staticmethod
    def _tokenize(raw_input: str) -> List[str]:
        """Split raw text on newlines/commas/whitespace, dropping comments."""
        tokens: List[str] = []
        for line in (raw_input or "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            for piece in re.split(r"[,\s]+", line):
                piece = piece.strip().strip("\"'")
                if piece:
                    tokens.append(piece)
        return tokens

    @staticmethod
    def refang(value: str) -> str:
        """Convert a defanged indicator back to its live form.

        Handles the common analyst conventions: ``hxxp`` -> ``http``,
        ``[.]``/``(.)``/``{.}`` -> ``.``, ``[:]`` -> ``:``, and
        ``[@]``/``[at]`` -> ``@``.
        """
        v = value.strip()
        v = re.sub(r"h[x*]{2}p(s?)://", r"http\1://", v, flags=re.IGNORECASE)
        v = re.sub(r"h[x*]{2}p(s?)\b", r"http\1", v, flags=re.IGNORECASE)
        v = v.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
        v = v.replace("[dot]", ".").replace(" dot ", ".")
        v = v.replace("[:]", ":").replace("[://]", "://")
        v = v.replace("[@]", "@").replace("[at]", "@")
        return v.strip()

    @staticmethod
    def defang(value: str) -> str:
        """Defang an indicator for safe display in reports/logs."""
        v = value.replace("http", "hxxp")
        v = v.replace(".", "[.]")
        return v

    @staticmethod
    def _ip_type(value: str) -> str:
        """Return ``ipv4``/``ipv6`` if ``value`` is a valid IP, else ``""``.

        Uses the stdlib ``ipaddress`` parser so compressed IPv6 (``::``) and
        all edge cases are handled correctly. A bare integer like ``"123"`` is
        rejected (it has no dot/colon) so it is not misread as an IP.
        """
        if "." not in value and ":" not in value:
            return ""
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return ""
        return "ipv6" if ip.version == 6 else "ipv4"

    @staticmethod
    def detect_type(value: str) -> str:
        """Return the IOC type for a (refanged) indicator.

        One of: ``md5``, ``sha1``, ``sha256``, ``email``, ``url``, ``ipv4``,
        ``ipv6``, ``domain``, or ``unknown``.
        """
        v = value.strip()
        if not v:
            return "unknown"
        # Hashes are unambiguous by length.
        if _RE_SHA256.match(v):
            return "sha256"
        if _RE_SHA1.match(v):
            return "sha1"
        if _RE_MD5.match(v):
            return "md5"
        if _RE_EMAIL.match(v):
            return "email"
        if _RE_URL.match(v):
            return "url"
        ip_type = IOCParser._ip_type(v)
        if ip_type:
            return ip_type
        if _RE_DOMAIN.match(v):
            return "domain"
        return "unknown"

    @staticmethod
    def normalize(value: str, ioc_type: str) -> str:
        """Canonicalize an indicator for a given type.

        Domains/emails are lowercased; hashes are lowercased; URLs keep their
        path/query but the host is lowercased; IPs are returned as-is.
        """
        v = value.strip()
        if ioc_type in ("md5", "sha1", "sha256", "domain"):
            return v.lower()
        if ioc_type == "email":
            return v.lower()
        if ioc_type == "url":
            parsed = urlparse(v)
            if parsed.netloc:
                netloc = parsed.netloc.lower()
                rebuilt = parsed._replace(netloc=netloc)
                return rebuilt.geturl()
            return v
        return v  # ipv4 / ipv6 / unknown

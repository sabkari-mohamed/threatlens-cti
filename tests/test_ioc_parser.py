"""Tests for IOC detection, refanging, normalization, and dedup."""

from modules.ioc_parser import IOCParser


def test_detect_basic_types():
    p = IOCParser()
    assert p.detect_type("8.8.8.8") == "ipv4"
    assert p.detect_type("2001:4860:4860::8888") == "ipv6"
    assert p.detect_type("example.com") == "domain"
    assert p.detect_type("http://example.com/x") == "url"
    assert p.detect_type("user@example.com") == "email"
    assert p.detect_type("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert p.detect_type("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "sha1"
    assert p.detect_type("e" * 64) == "sha256"
    assert p.detect_type("not an ioc!!") == "unknown"


def test_refang():
    p = IOCParser()
    assert p.refang("hxxp://evil[.]com") == "http://evil.com"
    assert p.refang("hxxps://evil[.]com") == "https://evil.com"
    assert p.refang("evil[.]com") == "evil.com"
    assert p.refang("user[@]evil[.]com") == "user@evil.com"


def test_normalize_lowercases_domains_and_hashes():
    p = IOCParser()
    assert p.normalize("EXAMPLE.COM", "domain") == "example.com"
    assert p.normalize("D41D8CD98F00B204E9800998ECF8427E", "md5") == \
        "d41d8cd98f00b204e9800998ecf8427e"


def test_parse_dedup_and_defanged_input():
    p = IOCParser()
    raw = "8.8.8.8\n8.8.8.8\nhxxp://example[.]com\nexample[.]com\n# comment\n"
    results = p.parse(raw)
    iocs = [r["ioc"] for r in results]
    assert "8.8.8.8" in iocs
    assert iocs.count("8.8.8.8") == 1          # deduped
    assert "http://example.com" in iocs        # refanged URL
    assert "example.com" in iocs               # refanged domain
    types = {r["ioc"]: r["type"] for r in results}
    assert types["8.8.8.8"] == "ipv4"
    assert types["http://example.com"] == "url"


def test_parse_comma_list():
    p = IOCParser()
    results = p.parse_input("8.8.8.8, example.com, user@example.com")
    assert len(results) == 3

"""Tests for ML feature extraction."""

from ml.features import (FEATURE_NAMES, extract_features, features_to_vector,
                         shannon_entropy)


def test_entropy_monotonic():
    assert shannon_entropy("aaaa") < shannon_entropy("abcd")
    assert shannon_entropy("") == 0.0


def test_extract_features_covers_all_names():
    feats = extract_features("example.com", "domain", {})
    assert set(feats.keys()) == set(FEATURE_NAMES)


def test_vector_length_matches_names():
    feats = extract_features("8.8.8.8", "ipv4", {})
    vec = features_to_vector(feats)
    assert len(vec) == len(FEATURE_NAMES)
    assert feats["is_ip"] == 1.0


def test_suspicious_tld_and_subdomains():
    feats = extract_features("login.secure.evil.xyz", "domain", {})
    assert feats["has_suspicious_tld"] == 1.0
    assert feats["number_of_subdomains"] >= 1.0


def test_enrichment_values_flow_through():
    enrichment = {
        "virustotal": {"malicious": 9, "total_engines": 70, "reputation": -5},
        "abuseipdb": {"abuse_confidence": 88, "total_reports": 12},
        "otx": {"pulse_count": 4},
        "threatfox": {"threatfox_hit": True},
        "passive": {"domain_age_days": 7, "newly_registered": True},
    }
    enrichment["urlhaus"] = {"urlhaus_hit": True}
    enrichment["malwarebazaar"] = {"malwarebazaar_hit": True}
    feats = extract_features("evil.com", "domain", enrichment)
    assert feats["vt_malicious_count"] == 9.0
    assert feats["abuseipdb_confidence"] == 88.0
    assert feats["threatfox_hit"] == 1.0
    assert feats["newly_registered"] == 1.0
    assert feats["urlhaus_hit"] == 1.0
    assert feats["malwarebazaar_hit"] == 1.0

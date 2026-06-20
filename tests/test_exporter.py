"""Tests for STIX 2.1 and MISP exporters."""

from modules.aggregator import Aggregator
from modules.attack_mapper import AttackMapper
from modules.exporter import to_misp_event, to_stix_bundle
from modules.scorer import RiskScorer


def _run():
    scorer, mapper, agg = RiskScorer(), AttackMapper(), Aggregator()
    cases = [
        ("evil.com", "domain", {
            "threatfox": {"available": True, "threatfox_hit": True,
                          "threat_type": "botnet_cc", "threat_types": ["botnet_cc"]},
            "virustotal": {"available": True, "malicious": 40}}),
        ("44d88612fea8a8f36de82e1278abb02f", "md5", {
            "malwarebazaar": {"available": True, "malwarebazaar_hit": True,
                              "signature": "AgentTesla"}}),
        ("ok.com", "domain", {"virustotal": {"available": True, "malicious": 0}}),
    ]
    records = []
    for ioc, t, enr in cases:
        records.append(agg.build_record(ioc, t, enr, scorer.score(enr),
                                        mapper.map(enr), None))
    return agg.summarize(records)


def test_stix_bundle_structure():
    bundle = to_stix_bundle(_run(), min_score=50)
    assert bundle["type"] == "bundle" and bundle["id"].startswith("bundle--")
    inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
    # ok.com (score 0) excluded; two malicious IOCs remain
    assert len(inds) == 2
    for ind in inds:
        assert ind["spec_version"] == "2.1"
        assert ind["pattern_type"] == "stix"
        assert ind["pattern"].startswith("[")


def test_stix_hash_pattern():
    bundle = to_stix_bundle(_run(), min_score=50)
    patterns = [o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"]
    assert any("file:hashes.'MD5'" in p for p in patterns)
    assert any("domain-name:value" in p for p in patterns)


def test_stix_has_attack_patterns_and_relationships():
    objs = to_stix_bundle(_run(), min_score=50)["objects"]
    assert any(o["type"] == "attack-pattern" for o in objs)
    rels = [o for o in objs if o["type"] == "relationship"]
    assert rels and all(r["relationship_type"] == "indicates" for r in rels)


def test_misp_event_filters_and_flags():
    event = to_misp_event(_run(), min_score=50)["Event"]
    assert len(event["Attribute"]) == 2  # ok.com excluded
    assert event["threat_level_id"] == 1  # highest = Malicious
    for attr in event["Attribute"]:
        assert attr["to_ids"] is True
        assert attr["type"] in ("domain", "md5")


def test_min_score_threshold():
    # With a very high threshold nothing is exported.
    assert to_misp_event(_run(), min_score=101)["Event"]["Attribute"] == []
    assert [o for o in to_stix_bundle(_run(), min_score=101)["objects"]] == []

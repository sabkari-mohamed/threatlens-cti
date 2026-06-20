"""Network-free tests for every HTTP enricher via a fake client.

Each enricher is exercised for its success path plus the error paths it must
handle (401/404/429/transport). Proving the parsing + status handling offline
is what makes the tool trustworthy without burning live API quota.
"""

from _fakes import FakeHTTPClient, err, ok

from modules.enrich_abuseipdb import AbuseIPDBEnricher
from modules.enrich_malwarebazaar import MalwareBazaarEnricher
from modules.enrich_otx import OTXEnricher
from modules.enrich_threatfox import ThreatFoxEnricher
from modules.enrich_urlhaus import URLhausEnricher
from modules.enrich_virustotal import VirusTotalEnricher


# -- VirusTotal --------------------------------------------------------------
def test_vt_success_parses_stats():
    body = {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 12, "suspicious": 3,
                                "harmless": 50, "undetected": 5},
        "reputation": -20,
        "categories": {"BitDefender": "malware"},
        "last_analysis_results": {"Kaspersky": {"category": "malicious",
                                                "result": "Trojan"}},
    }}}
    vt = VirusTotalEnricher("KEY", client=FakeHTTPClient(ok(body)))
    out = vt.lookup("evil.com", "domain")
    assert out["available"] and out["malicious"] == 12
    assert out["suspicious"] == 3 and out["total_engines"] == 70
    assert out["reputation"] == -20
    assert out["top_vendors"][0]["vendor"] == "Kaspersky"


def test_vt_no_key_skips():
    vt = VirusTotalEnricher("", client=FakeHTTPClient(ok({})))
    out = vt.lookup("8.8.8.8", "ipv4")
    assert out["available"] is False and out["skipped"] is True


def test_vt_404_is_found_false():
    vt = VirusTotalEnricher("KEY", client=FakeHTTPClient(ok(None, status=404)))
    out = vt.lookup("nope.com", "domain")
    assert out["available"] is True and out["found"] is False
    assert out["malicious"] == 0


def test_vt_401_and_429_and_transport():
    for status, needle in [(401, "401"), (429, "429")]:
        vt = VirusTotalEnricher("KEY", client=FakeHTTPClient(ok(None, status=status)))
        out = vt.lookup("x.com", "domain")
        assert out["available"] is False and needle in out["error"]
    vt = VirusTotalEnricher("KEY", client=FakeHTTPClient(err(0, "conn reset")))
    out = vt.lookup("x.com", "domain")
    assert out["available"] is False and "conn reset" in out["error"]


def test_vt_url_uses_base64_id():
    client = FakeHTTPClient(ok({"data": {"attributes": {}}}))
    vt = VirusTotalEnricher("KEY", client=client)
    vt.lookup("http://evil.com/x", "url")
    # The endpoint must hit /urls/ with an unpadded base64 id (no '=').
    assert "/urls/" in client.calls[0]["url"]
    assert "=" not in client.calls[0]["url"].split("/urls/")[1]


# -- AbuseIPDB ---------------------------------------------------------------
def test_abuseipdb_success():
    body = {"data": {"abuseConfidenceScore": 88, "totalReports": 42,
                     "countryCode": "RU", "isp": "EvilISP",
                     "usageType": "Data Center", "isTor": True}}
    ab = AbuseIPDBEnricher("KEY", client=FakeHTTPClient(ok(body)))
    out = ab.lookup("1.2.3.4", "ipv4")
    assert out["abuse_confidence"] == 88 and out["total_reports"] == 42
    assert out["country"] == "RU" and out["is_tor"] is True


def test_abuseipdb_skips_non_ip():
    ab = AbuseIPDBEnricher("KEY", client=FakeHTTPClient(ok({})))
    out = ab.lookup("evil.com", "domain")
    assert out["available"] is False and "only supports IPs" in out["reason"]


def test_abuseipdb_429():
    ab = AbuseIPDBEnricher("KEY", client=FakeHTTPClient(ok(None, status=429)))
    out = ab.lookup("1.2.3.4", "ipv4")
    assert out["available"] is False and "429" in out["error"]


# -- OTX ---------------------------------------------------------------------
def test_otx_success_counts_pulses():
    body = {"pulse_info": {"count": 3, "pulses": [
        {"name": "Emotet camp", "adversary": "TA542", "tags": ["emotet", "c2"]},
        {"name": "Banker", "tags": ["banker"]},
    ], "related": {"alienvault": {"malware_families": ["Emotet"]}}}}
    otx = OTXEnricher("KEY", client=FakeHTTPClient(ok(body)))
    out = otx.lookup("evil.com", "domain")
    assert out["pulse_count"] == 3 and "Emotet camp" in out["pulse_names"]
    assert "Emotet" in out["malware_families"] and "TA542" in out["adversaries"]


def test_otx_404_clean():
    otx = OTXEnricher("KEY", client=FakeHTTPClient(ok(None, status=404)))
    out = otx.lookup("ok.com", "domain")
    assert out["available"] is True and out["pulse_count"] == 0


# -- ThreatFox ---------------------------------------------------------------
def test_threatfox_hit():
    body = {"query_status": "ok", "data": [
        {"malware_printable": "Cobalt Strike", "threat_type": "botnet_cc",
         "confidence_level": 100, "reference": "https://tf/1"},
    ]}
    tf = ThreatFoxEnricher(client=FakeHTTPClient(ok(body)))
    out = tf.lookup("1.2.3.4", "ipv4")
    assert out["threatfox_hit"] is True and out["malware"] == "Cobalt Strike"
    assert out["threat_type"] == "botnet_cc" and out["confidence"] == 100


def test_threatfox_no_result():
    tf = ThreatFoxEnricher(client=FakeHTTPClient(ok({"query_status": "no_result"})))
    out = tf.lookup("8.8.8.8", "ipv4")
    assert out["available"] is True and out["threatfox_hit"] is False


def test_threatfox_always_enabled():
    assert ThreatFoxEnricher(client=FakeHTTPClient(ok({}))).enabled is True


# -- URLhaus -----------------------------------------------------------------
def test_urlhaus_url_hit():
    body = {"query_status": "ok", "threat": "malware_download",
            "url_status": "online", "tags": ["emotet"],
            "urlhaus_reference": "https://urlhaus/1", "urls": []}
    uh = URLhausEnricher(client=FakeHTTPClient(ok(body)))
    out = uh.lookup("http://evil.com/x.exe", "url")
    assert out["urlhaus_hit"] is True and out["threat"] == "malware_download"
    assert "emotet" in out["tags"]


def test_urlhaus_payload_signature():
    body = {"query_status": "ok", "signature": "AgentTesla", "urls": [{}]}
    uh = URLhausEnricher(client=FakeHTTPClient(ok(body)))
    out = uh.lookup("44d88612fea8a8f36de82e1278abb02f", "md5")
    assert out["urlhaus_hit"] is True and out["signature"] == "AgentTesla"


def test_urlhaus_no_results():
    uh = URLhausEnricher(client=FakeHTTPClient(ok({"query_status": "no_results"})))
    out = uh.lookup("http://safe.com/", "url")
    assert out["available"] is True and out["urlhaus_hit"] is False


def test_urlhaus_unsupported_type():
    uh = URLhausEnricher(client=FakeHTTPClient(ok({})))
    out = uh.lookup("user@x.com", "email")
    assert out["available"] is False


# -- MalwareBazaar -----------------------------------------------------------
def test_malwarebazaar_hit():
    body = {"query_status": "ok", "data": [
        {"signature": "AgentTesla", "file_type": "exe",
         "tags": ["AgentTesla", "exe"], "delivery_method": "email_attachment"},
    ]}
    mb = MalwareBazaarEnricher(client=FakeHTTPClient(ok(body)))
    out = mb.lookup("44d88612fea8a8f36de82e1278abb02f", "md5")
    assert out["malwarebazaar_hit"] is True and out["signature"] == "AgentTesla"
    assert out["delivery_method"] == "email_attachment"


def test_malwarebazaar_not_found():
    mb = MalwareBazaarEnricher(client=FakeHTTPClient(ok({"query_status": "hash_not_found"})))
    out = mb.lookup("00" * 16, "md5")
    assert out["available"] is True and out["malwarebazaar_hit"] is False


def test_malwarebazaar_skips_non_hash():
    mb = MalwareBazaarEnricher(client=FakeHTTPClient(ok({})))
    out = mb.lookup("evil.com", "domain")
    assert out["available"] is False and "only supports hashes" in out["reason"]
